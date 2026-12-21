import { X509Certificate } from "node:crypto";
import { lookup } from "node:dns/promises";
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { createServer } from "node:https";
import type { RequestListener } from "node:http";
import { Readable } from "node:stream";
import { endpoint, parseAccess, parseEndpoint } from "./lan.js";
import { localAudit } from "./local.js";
import { privateIP } from "./source.js";

export function validateRoute(bind: string, addresses: string[]) {
  if (!privateIP(bind) || addresses.length === 0 || addresses.some((a) => a !== bind))
    throw Error("route");
}

export function listener(url: URL, serve: ReturnType<typeof endpoint>): RequestListener {
  return async (req, res) => {
    const stop = (status: number) => {
      res.writeHead(status, { "cache-control": "no-store", connection: "close" });
      res.end();
    };
    try {
      if (req.headers.host !== url.host || req.url !== url.pathname) return stop(403);
      const headers = new Headers();
      for (const [name, values] of Object.entries(req.headersDistinct)) {
        if (!values || values.length !== 1) return stop(400);
        headers.set(name, values[0]);
      }
      const body =
        req.method === "POST" ? (Readable.toWeb(req) as ReadableStream<Uint8Array>) : undefined;
      const request = new Request(url, {
        method: req.method,
        headers,
        body,
        duplex: "half",
      } as RequestInit);
      const response = await serve(request, req.socket.remoteAddress ?? "");
      const bytes = Buffer.from(await response.arrayBuffer());
      res.writeHead(response.status, {
        ...Object.fromEntries(response.headers),
        connection: "close",
      });
      res.end(bytes);
    } catch {
      if (!res.headersSent) stop(400);
      else res.destroy();
    }
  };
}

function read(path: string, secret = true) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const file = fstatSync(fd);
    if (
      !file.isFile() ||
      file.size > 65536 ||
      file.mode & (secret ? 0o077 : 0o022) ||
      (file.uid !== process.getuid?.() && file.uid !== 0)
    )
      throw Error("unsafe file");
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

export async function prepare(env = process.env) {
  const {
    FW_ENDPOINT: target,
    FW_BIND: bind,
    FW_ACCESS_FILE: file,
    FW_TLS_CERT: chain,
    FW_TLS_KEY: key,
  } = env;
  if (!target || !bind || !file || !chain || !key || env.NODE_TLS_REJECT_UNAUTHORIZED === "0")
    throw Error("configuration");
  const url = parseEndpoint(target);
  const access = () => parseAccess(JSON.parse(read(file).toString("utf8")));
  access();
  const audit = localAudit(env);
  const cert = read(chain, false);
  const leaf = new X509Certificate(cert);
  if (
    !leaf.checkHost(url.hostname) ||
    Date.parse(leaf.validFrom) > Date.now() ||
    Date.parse(leaf.validTo) <= Date.now()
  )
    throw Error("certificate");
  validateRoute(
    bind,
    (await lookup(url.hostname, { all: true })).map((r) => r.address),
  );
  const server = createServer(
    {
      key: read(key),
      cert,
      minVersion: "TLSv1.2",
      maxHeaderSize: 8192,
      requestTimeout: 10000,
      headersTimeout: 5000,
      connectionsCheckingInterval: 1000,
      handshakeTimeout: 5000,
    },
    listener(url, endpoint(url, access, audit)),
  );
  server.maxConnections = 16;
  server.maxRequestsPerSocket = 1;
  server.setTimeout(35000);
  return { server, host: bind, port: Number(url.port || 443) };
}
