import { writeFileSync } from "node:fs";
import { createServer, type RequestListener } from "node:http";
import { createRequire } from "node:module";
import { lookup } from "node:dns/promises";
import type { Socket } from "node:net";
import { listener, validateRoute } from "./https.js";
import { parseEndpoint, parseAccess, endpoint } from "./lan.js";
import { readProtected } from "./files.js";
import { localAudit } from "./local.js";
import { privateIP } from "./source.js";

export function claim(path: string) {
  writeFileSync(path, JSON.stringify({ pid: process.pid, time: new Date().toISOString() }), {
    flag: "wx",
    mode: 0o600,
    flush: true,
  });
}

export function viaGateway(
  url: URL,
  access: () => ReturnType<typeof parseAccess>,
  serve: ReturnType<typeof endpoint>,
  validPeer: (s: Socket) => boolean,
): RequestListener {
  return (req, res) => {
    const deny = () => {
      res.writeHead(403, { "cache-control": "no-store", connection: "close" });
      res.end();
    };
    try {
      if (!validPeer(req.socket)) return deny();
      const single = (key: string) =>
        req.headersDistinct[key]?.length === 1 ? req.headersDistinct[key]![0] : null;
      const ip = single("x-forwarded-for");
      if (
        !ip ||
        !privateIP(ip) ||
        single("x-forwarded-proto") !== "https" ||
        single("x-forwarded-host") !== url.host ||
        single("host") !== url.host ||
        req.headers.forwarded !== undefined
      )
        return deny();
      if (req.url === "/health") {
        if (
          req.method !== "GET" ||
          req.headers["transfer-encoding"] !== undefined ||
          Number(req.headers["content-length"] ?? 0) !== 0 ||
          !access().some((e) => e.address === ip)
        )
          return deny();
        res.writeHead(200, {
          "cache-control": "no-store",
          "content-type": "application/json",
          connection: "close",
        });
        res.end(JSON.stringify({ status: "ok", service: "firewalla-mcp" }));
        return;
      }
      return listener(url, (request) => serve(request, ip))(req, res);
    } catch {
      return deny();
    }
  };
}

export async function prepareGateway(env = process.env) {
  const {
    FW_BIND: bind,
    FW_ENDPOINT: target,
    FW_ACCESS_FILE: file,
    FW_START_RECEIPT: receipt,
  } = env;
  if (
    !target ||
    !bind ||
    !file ||
    !receipt?.startsWith("/") ||
    env.FW_TLS_CERT ||
    env.FW_TLS_KEY ||
    process.getuid?.() === 0
  )
    throw Error();
  const url = parseEndpoint(target);
  if (url.port || !url.hostname.startsWith("firewalla-mcp.")) throw Error();
  validateRoute(
    bind,
    (await lookup(url.hostname, { all: true })).map((a) => a.address),
  );
  const access = () => {
    const grants = parseAccess(JSON.parse(readProtected(file).toString("utf8")));
    if (grants.length > 2 || new Set(grants.map((g) => g.address)).size !== grants.length)
      throw Error();
    return grants;
  };
  access();
  const audit = localAudit(env);
  const native = createRequire(import.meta.url)("./gateway.node") as {
    activate(): number;
    peer(fd: number): number;
    gateway(): number;
  };
  const uid = native.gateway();
  if (uid !== 460) throw Error();
  const handler = viaGateway(url, access, endpoint(url, access, audit), (socket) => {
    // macOS Node 26 exposes the accepted descriptor on the stream handle.
    // Missing or changed internals fail closed before trusting forwarded headers.
    const fd = (socket as Socket & { _handle?: { fd?: number } })._handle?.fd;
    return fd !== undefined && Number.isInteger(fd) && fd >= 0 && native.peer(fd) === uid;
  });
  const server = createServer(
    {
      maxHeaderSize: 8192,
      requestTimeout: 10000,
      headersTimeout: 5000,
      connectionsCheckingInterval: 1000,
    },
    handler,
  );
  server.maxConnections = 16;
  server.maxRequestsPerSocket = 1;
  server.setTimeout(14500);
  server.on("checkContinue", (_req, res) => {
    res.writeHead(417, { connection: "close" });
    res.end();
  });
  return {
    server,
    start: () => {
      claim(receipt);
      const fd = native.activate();
      server.listen({ fd, exclusive: true });
    },
  };
}
