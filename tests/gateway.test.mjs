import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { request, createServer } from "node:http";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { endpoint, parseEndpoint } from "../dist/lan.js";
import { Audit } from "../dist/audit.js";
import { claim } from "../dist/claim.js";
import { viaGateway } from "../dist/gateway.js";

test("a start receipt is exclusive across restarts and preserves the first claim", () => {
  const file = join(mkdtempSync(join(tmpdir(), "gate-")), "start");
  claim(file);
  const before = readFileSync(file);
  assert.throws(() => claim(file));
  assert.deepEqual(readFileSync(file), before);
});
test("only a verified gateway can supply one private client IP and HTTPS authority", async () => {
  const path = join(mkdtempSync("/tmp/gate-"), "a.sock");
  const url = parseEndpoint("https://fixture.example.test/mcp");
  const token = "a".repeat(42);
  const entries = [
    { address: "192.168.10.4", sha256: createHash("sha256").update(token).digest("hex") },
  ];
  const access = () => entries;
  const audit = new Audit({
    read: async (op) =>
      ({ policies: [], init: { policy: {} }, networkConfig: { interface: {} } })[op],
  });
  const serve = endpoint(url, access, audit);
  const native =
    process.platform === "darwin" && process.env.TEST_GATEWAY_NATIVE === "1"
      ? createRequire(import.meta.url)("../dist/gateway.node")
      : null;
  let accepted = true;
  const handler = viaGateway(
    url,
    access,
    serve,
    (socket) => accepted && (!native || native.peer(socket._handle.fd) === process.getuid()),
  );
  function post(changes = {}, health = false) {
    return new Promise((resolve, reject) => {
      const q = request(
        {
          socketPath: path,
          method: health ? "GET" : "POST",
          path: health ? "/health" : "/mcp",
          agent: false,
          headers: {
            host: url.host,
            "x-forwarded-host": url.host,
            "x-forwarded-proto": "https",
            "x-forwarded-for": entries[0].address,
            authorization: "Bearer " + token,
            accept: "application/json, text/event-stream",
            "content-type": "application/json",
            ...changes,
          },
        },
        (res) => {
          let body = "";
          res.on("data", (b) => (body += b));
          res.on("end", () => resolve([res.statusCode, body]));
        },
      );
      q.on("error", reject);
      q.end(
        health
          ? undefined
          : JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "tools/call",
              params: { name: "firewalla_security_snapshot", arguments: {} },
            }),
      );
    });
  }
  for (let i = 0; i < 2; i++) {
    const server = createServer(handler);
    await new Promise((r, j) => server.once("error", j).listen(path, r));
    try {
      accepted = false;
      assert.equal((await post())[0], 403);
      accepted = true;
      assert.equal((await post({ origin: "https://other.invalid" }, true))[0], 403);
      for (const change of [
        { "x-forwarded-for": "192.168.10.4, 192.168.10.5" },
        { "x-forwarded-proto": "http" },
        { "x-forwarded-host": "other.invalid" },
        { forwarded: "for=evil" },
        { "x-forwarded-for": "127.0.0.1" },
        { host: "other.invalid" },
      ])
        assert.equal((await post(change))[0], 403);
      assert.equal((await post({ authorization: "" }))[0], 401);
      assert.equal((await post({ "x-forwarded-for": "192.168.10.5" }))[0], 401);
      assert.deepEqual(JSON.parse((await post({ authorization: "" }, true))[1]), {
        status: "ok",
        service: "firewalla-mcp",
      });
      const [status, out] = await post();
      assert.equal(status, 200);
      assert.equal(
        JSON.parse(JSON.parse(out).result.content[0].text).review.facts.wireguard,
        "unknown",
      );
    } finally {
      await new Promise((r) => server.close(r));
    }
  }
});
test("failed startup consumes exactly one receipt before preflight, --check consumes none", async () => {
  const { spawnSync } = await import("node:child_process");
  const { existsSync } = await import("node:fs");
  const file = join(mkdtempSync("/tmp/origin-negative-"), "start");
  const invoke = (...args) =>
    spawnSync(process.execPath, ["dist/origin.js", ...args], {
      env: { FW_START_RECEIPT: file },
      encoding: "utf8",
      timeout: 3000,
    });
  assert.equal(invoke("--check").status, 1);
  assert.equal(existsSync(file), false);
  assert.equal(invoke().status, 1);
  const original = readFileSync(file);
  assert.equal(invoke().status, 1);
  assert.deepEqual(readFileSync(file), original);
  const plist = readFileSync("deploy/com.nibrwr.firewalla-security-mcp.plist.in", "utf8");
  assert.match(plist, /<key>LaunchOnlyOnce<\/key>\s*<true\/>/);
  assert.match(plist, /<key>KeepAlive<\/key>\s*<false\/>/);
});
test("a malformed release cannot bypass controlled receipt accounting", async () => {
  const { spawnSync } = await import("node:child_process");
  const file = join(mkdtempSync("/tmp/origin-negative-"), "start");
  const r = spawnSync(process.execPath, ["dist/origin.js"], {
    env: { FW_START_RECEIPT: file, FW_RELEASE: "?" },
    timeout: 3000,
  });
  assert.equal(r.status, 1);
  assert.equal(JSON.parse(readFileSync(file)).pid, r.pid);
});
