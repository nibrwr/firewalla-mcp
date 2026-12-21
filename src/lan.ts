import { createHash, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import { privateIP } from "./source.js";
import type { Audit } from "./audit.js";

const grants = z
  .array(
    z.strictObject({
      address: z.string().refine(privateIP),
      sha256: z.string().regex(/^[a-f0-9]{64}$/),
    }),
  )
  .min(1)
  .max(16);
export function parseAccess(input: unknown) {
  const entries = grants.parse(input);
  if (new Set(entries.map((x) => x.sha256)).size !== entries.length) throw Error("duplicate grant");
  return entries;
}
export function parseEndpoint(value: string) {
  const url = new URL(value);
  if (
    url.protocol !== "https:" ||
    url.port === "0" ||
    isIP(url.hostname) ||
    !url.hostname.includes(".") ||
    !/^[a-z0-9.-]+$/.test(url.hostname) ||
    value !== url.origin + "/mcp"
  )
    throw Error("endpoint");
  return url;
}
type Access = () => ReturnType<typeof parseAccess>;
function authorized(req: Request, peer: string, access: Access): boolean {
  const token = /^Bearer ([A-Za-z0-9._~+/=-]{32,512})$/.exec(
    req.headers.get("authorization") ?? "",
  )?.[1];
  if (!token) return false;
  const digest = createHash("sha256").update(token).digest();
  try {
    return access().some(
      (e) => e.address === peer && timingSafeEqual(Buffer.from(e.sha256, "hex"), digest),
    );
  } catch {
    return false;
  }
}

const settings = "firewalla_security_snapshot";
const health = "firewalla_health";
const readOnly = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};
function serverFor(audit: Audit) {
  const server = new McpServer({ name: "firewalla-mcp", version: "2.0.0" });
  server.registerTool(
    health,
    {
      title: "Firewalla snapshot health",
      inputSchema: z.strictObject({}),
      annotations: { ...readOnly, openWorldHint: false },
      description:
        "Returns state, observedAt and maxAgeSeconds for the last snapshot. Unknown before the first read. Does not contact the appliance.",
    },
    async () => ({ content: [{ type: "text", text: JSON.stringify(audit.health()) }] }),
  );
  server.registerTool(
    settings,
    {
      title: "Firewalla settings review",
      inputSchema: z.strictObject({}),
      annotations: readOnly,
      description:
        "Read bounded policy conditions, exception match classes, profile controls, VPN and monitoring. Evidence rows are snapshot-local. Check omitted counts and review.facts. JSON null means unknown. Coverage is per feed. No effective access verdict. Check firewalla_health afterwards.",
    },
    async () => {
      try {
        return { content: [{ type: "text", text: JSON.stringify(await audit.read()) }] };
      } catch {
        return {
          isError: true,
          content: [{ type: "text", text: "No fresh snapshot. Check health and retry later." }],
        };
      }
    },
  );
  return server;
}

const call = z.strictObject({
  name: z.enum([settings, health]),
  arguments: z.strictObject({}).optional(),
  _meta: z.record(z.string(), z.unknown()).optional(),
});
const rpc = z.strictObject({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.string().max(128), z.number().int()]).optional(),
  method: z.enum(["initialize", "notifications/initialized", "ping", "tools/list", "tools/call"]),
  params: z.record(z.string(), z.unknown()).optional(),
});
const deny = (status: number) =>
  new Response(null, {
    status,
    headers: {
      "cache-control": "no-store",
      ...(status === 401 ? { "www-authenticate": 'Bearer realm="firewalla"' } : {}),
      ...(status === 405 ? { allow: "POST" } : {}),
    },
  });
const limit = 16384;
async function readBody(req: Request) {
  if (Number(req.headers.get("content-length")) > limit) return null;
  const reader = req.body?.getReader();
  if (!reader) throw Error();
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) return null;
      chunks.push(Buffer.from(value));
    }
  } finally {
    await reader.cancel();
  }
  return Buffer.concat(chunks).toString("utf8");
}

// Per-request SDK instances. No sessions, raw headers, caller-selected upstream
// parameters, SSE backlog or per-client caches reach the shared appliance reader.
export function endpoint(url: URL, access: Access, audit: Audit) {
  let active = 0;
  return async (req: Request, peer: string): Promise<Response> => {
    if (req.url !== url.href) return deny(404);
    if (!privateIP(peer) || (req.headers.has("origin") && req.headers.get("origin") !== url.origin))
      return deny(403);
    if (!authorized(req, peer, access)) return deny(401);
    if (req.method !== "POST") return deny(405);
    if (req.headers.has("mcp-session-id") || req.headers.has("content-encoding")) return deny(400);
    if (active >= 8) return deny(429);
    active++;
    try {
      const body = await readBody(req);
      if (body === null) return deny(413);
      const message = rpc.parse(JSON.parse(body));
      if ((message.id === undefined) !== (message.method === "notifications/initialized"))
        return deny(400);
      if (message.method === "tools/call") call.parse(message.params);
      const headers = new Headers();
      for (const h of ["accept", "content-type", "mcp-protocol-version"]) {
        const v = req.headers.get(h);
        if (v) headers.set(h, v);
      }
      if (!authorized(req, peer, access)) return deny(401);
      const server = serverFor(audit);
      try {
        const transport = new WebStandardStreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
          enableJsonResponse: true,
        });
        await server.connect(transport);
        const clean = new Request(url, { method: "POST", headers, body });
        const res = await transport.handleRequest(clean, { parsedBody: message });
        if (!authorized(req, peer, access)) return deny(401);
        if (!res.ok) return deny(res.status);
        res.headers.set("cache-control", "no-store");
        return res;
      } finally {
        await server.close();
      }
    } catch {
      return deny(400);
    } finally {
      active--;
    }
  };
}
