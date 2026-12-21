import { test } from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { registerRuleTools } from "../dist/tools/rules.js";
import { sanitizeNetworkConfig } from "../dist/sanitize.js";

test("stdio preserves default and explicit disabled filters across wire encodings", async () => {
  const server = new McpServer({ name: "fixture", version: "1" });
  registerRuleTools(server, {
    getRules: async () => [{}, ...[0, "0", false, true, "1", 1].map((disabled) => ({ disabled }))],
  });
  const client = new Client({ name: "local", version: "1" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([client.connect(a), server.connect(b)]);
  try {
    for (const [args, n] of [
      [{}, 4],
      [{ disabled: true }, 7],
    ]) {
      const reply = await client.callTool({ name: "get_rules", arguments: args });
      assert.equal(JSON.parse(reply.content[0].text).summary.total, n);
    }
  } finally {
    await client.close();
    await server.close();
  }
});
test("legacy sanitization covers nested peers, alternate casing, arrays and objects", () => {
  const clean = sanitizeNetworkConfig({
    extra: {
      peers: [{ privateKey: "X", api_key: ["X"], authToken: "X" }],
      credentials: { data: "X" },
    },
    "Pre-Shared-Key": "X",
    safe: 1,
  });
  assert.equal(clean.safe, 1);
  assert.doesNotMatch(JSON.stringify(clean), /X/);
});

test("existing stdio client keeps all names and hides credential paths on failed login", async () => {
  const { StdioClientTransport } = await import("@modelcontextprotocol/sdk/client/stdio.js");
  const t = new StdioClientTransport({
    command: process.execPath,
    args: ["dist/index.js"],
    stderr: "pipe",
    env: {
      FIREWALLA_IP: "192.168.1.1",
      FIREWALLA_PUBLIC_KEY_PATH: "/PRIVATE-NOT-A-KEY",
      FIREWALLA_PRIVATE_KEY_PATH: "/PRIVATE-NOT-A-KEY",
    },
  });
  let log = "";
  t.stderr.on("data", (b) => (log += b));
  const client = new Client({ name: "legacy", version: "1" });
  try {
    await client.connect(t);
    const tools = (await client.listTools()).tools;
    assert.equal(tools.length, 19);
    assert.ok(tools.some((t) => t.name === "get_network_status"));
    const reply = await client.callTool({ name: "get_rules", arguments: {} });
    assert.equal(reply.isError, true);
    assert.doesNotMatch(log + JSON.stringify(reply), /PRIVATE|192\.168|ENOENT/);
  } finally {
    await client.close();
  }
});

test("only the named legacy reads and ping are allowed, including flat flow requests", async () => {
  const { LegacyReader } = await import("../dist/source.js");
  const calls = [];
  const source = new LegacyReader("192.168.1.1", undefined, {
    login: async () => ({
      access_token: "stub",
      groups: [{ _id: "x", eid: "a", symmetricKeys: [{ eid: "b", key: "k" }] }],
    }),
    encode: (x) => x,
    decode: (x) => x,
    open: () => "q".repeat(32),
    send: async (url, body) => {
      const msg = JSON.parse(body.message).message.obj;
      calls.push([msg.mtype, msg.data.item ?? null, msg.data.count ?? null]);
      return { message: JSON.stringify({ replyid: msg.id, code: 200, data: { ok: true } }) };
    },
  });
  await source.get("ping");
  await source.get("init");
  await source.get("flows", { item: "flows", count: 12 });
  await assert.rejects(source.get("flows", { item: "set", count: 12 }));
  await assert.rejects(source.get("runInternetSpeedtest"));
  assert.deepEqual(calls, [
    ["cmd", "ping", null],
    ["init", null, null],
    ["get", "flows", 12],
  ]);
});

test("legacy settings and labels stay usable while credential-shaped subtrees are stripped", async () => {
  const { LegacyReader } = await import("../dist/source.js");
  const reader = new LegacyReader("192.168.0.1", undefined, {
    login: async () => ({
      access_token: "mock",
      groups: [{ _id: "g", eid: "a", symmetricKeys: [{ eid: "k", key: "k" }] }],
    }),
    encode: (x) => x,
    decode: (x) => x,
    open: () => "z".repeat(32),
    send: async (_url, b) => ({
      message: JSON.stringify({
        code: 200,
        replyid: JSON.parse(b.message).message.obj.id,
        data: {
          label: "test",
          policy: { authorization: "hidden", keyMaterial: "hidden", passwords: ["hidden"] },
        },
      }),
    }),
  });
  const result = await reader.get("init");
  assert.equal(result.label, "test");
  assert.doesNotMatch(JSON.stringify(result), /hidden/);
});

test("legacy feature booleans cannot turn an unknown wire state on or invent a disabled setting", async () => {
  const { FirewallaClient } = await import("../dist/firewalla-client.js");
  class FixtureClient extends FirewallaClient {
    async getInit() {
      return {
        policy: { doh: { state: "false" } },
        networkProfiles: { a: { policy: { doh: { state: false, enabled: true } } } },
      };
    }
  }
  const result = await new FixtureClient("192.168.1.1", "fixture", "fixture").getFeatures();
  assert.equal(result.dohStatus.globalEnabled, null);
  assert.equal(result.dohStatus.activeAnywhere, null);
  assert.equal(result.dohStatus.perNetwork.a.enabled, false);
  assert.equal(result.scanStatus.systemVulnerabilities.deviceServiceScan, null);
});
