import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { endpoint, parseAccess, parseEndpoint } from "../dist/lan.js";
import { Audit } from "../dist/audit.js";
const url = "https://audit.example.test:8443/mcp",
  ip = "192.168.1.10",
  other = "192.168.1.11";
const stubA = "a".repeat(40),
  stubB = "b".repeat(40);
const digest = (s) => createHash("sha256").update(s).digest("hex");
const clients = [
  { address: ip, sha256: digest(stubA) },
  { address: other, sha256: digest(stubB) },
];
const payload = {
  jsonrpc: "2.0",
  id: 2,
  method: "tools/call",
  params: { name: "firewalla_security_snapshot", arguments: {} },
};
function request(headers = {}, body = payload, dest = url) {
  return new Request(dest, {
    method: "POST",
    headers: {
      authorization: "Bearer " + stubA,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}
function fixture(
  read = async (op) =>
    ({ policies: [], init: { policy: {} }, networkConfig: { interface: {} } })[op],
) {
  const list = structuredClone(clients);
  return {
    list,
    serve: endpoint(parseEndpoint(url), () => parseAccess(list), new Audit({ read })),
  };
}
test("rejects unsafe service configurations and duplicate or nonprivate grants", () => {
  for (const d of [
    url.replace("https:", "http:"),
    url + "?secret",
    url + "/",
    url.replace("audit", "user@audit"),
    url.replace("audit.example.test", "0.0.0.0"),
  ])
    assert.throws(() => parseEndpoint(d));
  for (const c of [
    [],
    [clients[0], clients[0]],
    [{ ...clients[1], address: "203.0.113.1" }],
    [{ address: ip, sha256: "short" }],
  ])
    assert.throws(() => parseAccess(c));
});
test("denies cross-client credentials, missing or revoked tokens, origins, sessions and alternate paths before any read", async () => {
  let calls = 0;
  const { serve, list } = fixture(async () => {
    calls++;
  });
  for (const [req, peer, code] of [
    [request({ authorization: "" }), ip, 401],
    [request({ authorization: "Bearer " + stubB }), ip, 401],
    [request(), other, 401],
    [request(), "8.8.8.8", 403],
    [request({ origin: "https://other.test" }), ip, 403],
    [request({ "mcp-session-id": "other" }), ip, 400],
    [request({}, payload, url + "?token=x"), ip, 404],
    [request({}, [payload]), ip, 400],
    [
      request({}, { ...payload, params: { ...payload.params, arguments: { url: "private" } } }),
      ip,
      400,
    ],
    [request({}, { ...payload, params: { name: "get_devices" } }), ip, 400],
    [request({}, { ...payload, method: "tools/mutate" }), ip, 400],
    [request({}, "x".repeat(17000)), ip, 413],
  ])
    assert.equal((await serve(req, peer)).status, code);
  list.shift();
  assert.equal((await serve(request(), ip)).status, 401);
  assert.equal(calls, 0);
});
test("real SDK clients initialize, list and concurrently read fixed tools with no cross-session state", async () => {
  const { serve, list } = fixture();
  const connect = async (token, peer) => {
    const c = new Client({ name: "test", version: "1" });
    await c.connect(
      new StreamableHTTPClientTransport(new URL(url), {
        requestInit: { headers: { authorization: "Bearer " + token } },
        fetch: async (input, opts) => serve(new Request(input, opts), peer),
      }),
    );
    return c;
  };
  const a = await connect(stubA, ip),
    b = await connect(stubB, other);
  try {
    const tools = (await a.listTools()).tools;
    assert.deepEqual(tools.map((t) => t.name).sort(), [
      "firewalla_health",
      "firewalla_security_snapshot",
    ]);
    assert.ok(tools.every((t) => t.annotations.readOnlyHint && !t.annotations.destructiveHint));
    for (const result of await Promise.all([a, b].map((c) => c.callTool(payload.params))))
      assert.equal(JSON.parse(result.content[0].text).effectiveAccess, "unknown");
    list.shift();
    assert.equal((await serve(request(), ip)).status, 401);
    const reply = await b.callTool({ name: "firewalla_health", arguments: {} });
    assert.equal(JSON.parse(reply.content[0].text).state, "fresh");
  } finally {
    await a.close();
    await b.close();
  }
});
test("errors never include upstream content, and mid-flight revocation withholds results", async () => {
  const bad = fixture(async () => {
    throw Error("private");
  });
  const answer = await (await bad.serve(request(), ip)).json();
  assert.equal(answer.result.isError, true);
  assert.doesNotMatch(JSON.stringify(answer), /private/);
  const { serve, list } = fixture(async () => {
    list.shift();
    throw Error("secret");
  });
  assert.equal((await serve(request(), ip)).status, 401);
});

test("client-side origin and malformed requests never authorize server-side actions", async () => {
  let calls = 0;
  const { serve } = fixture(async () => {
    calls++;
  });
  for (const params of [
    { name: "firewalla_security_snapshot", arguments: { target: "private" } },
    { name: "firewalla_health", arguments: { operation: "speedtest" } },
    { name: "get_rules" },
  ]) {
    assert.equal((await serve(request({}, { ...payload, params }), ip)).status, 400);
  }
  assert.equal(
    (await serve(new Request(url, { headers: { authorization: "Bearer " + stubA } }), ip)).status,
    405,
  );
  assert.equal(calls, 0);
});
test("does not substitute a random listener for a zero port", () => {
  assert.throws(() => parseEndpoint("https://audit.example.test:0/mcp"));
});
