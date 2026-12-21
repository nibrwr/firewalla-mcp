import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { createServer, request } from "node:https";
import { listener, validateRoute } from "../dist/https.js";
import { endpoint, parseAccess, parseEndpoint } from "../dist/lan.js";
import { Audit } from "../dist/audit.js";

test("no wildcard, public, mixed, empty or unexpected DNS destinations", () => {
  for (const [bind, resolved] of [
    ["0.0.0.0", ["0.0.0.0"]],
    ["192.168.1.3", ["8.8.8.8", "192.168.1.3"]],
    ["192.168.1.3", []],
    ["203.0.113.1", ["203.0.113.1"]],
    ["192.168.1.3", ["192.168.1.2"]],
  ])
    assert.throws(() => validateRoute(bind, resolved));
  validateRoute("192.168.1.3", ["192.168.1.3"]);
});

// Use CPython's public localhost-only test fixture, never a live credential.
test(
  "TLS fixture checks trust, Host, missing and accepted credentials and recovery after close",
  {
    skip:
      !process.env.CPYTHON_TEST_CERT && "set CPYTHON_TEST_CERT to public test/certdata/keycert.pem",
  },
  async () => {
    const cert = readFileSync(process.env.CPYTHON_TEST_CERT);
    const token = "a".repeat(40);
    const route = parseEndpoint("https://audit.example.test:8443/mcp");
    const access = () =>
      parseAccess([
        { address: "192.168.1.6", sha256: createHash("sha256").update(token).digest("hex") },
      ]);
    const serve = endpoint(
      route,
      access,
      new Audit({
        read: async () => {
          throw Error("no live reads");
        },
      }),
    );
    const handler = listener(route, (req) => serve(req, "192.168.1.6"));
    const server = createServer({ cert, key: cert, minVersion: "TLSv1.2" }, handler);
    await new Promise((resolve, reject) =>
      server.once("error", reject).listen(0, "127.0.0.1", resolve),
    );
    const port = server.address().port;
    function post(host, auth, ca = cert) {
      return new Promise((resolve, reject) => {
        const r = request(
          {
            hostname: "127.0.0.1",
            port,
            servername: "localhost",
            ca,
            agent: false,
            path: "/mcp",
            method: "POST",
            headers: {
              host,
              authorization: auth,
              accept: "application/json, text/event-stream",
              "content-type": "application/json",
            },
          },
          (res) => {
            let data = "";
            res.on("data", (chunk) => (data += chunk));
            res.on("end", () => resolve([res.statusCode, data]));
          },
        );
        r.on("error", reject);
        r.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }));
      });
    }
    try {
      await assert.rejects(post(route.host, "", []));
      assert.equal((await post("wrong.example", "Bearer " + token))[0], 403);
      assert.equal((await post(route.host, ""))[0], 401);
      const [status, body] = await post(route.host, "Bearer " + token);
      assert.equal(status, 200);
      assert.equal(JSON.parse(body).result.tools.length, 2);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
    await assert.rejects(post(route.host, ""), { code: "ECONNREFUSED" });
  },
);

test("startup and check mode fail closed without private deployment inputs", async () => {
  const { spawnSync } = await import("node:child_process");
  for (const args of [[], ["--check"]]) {
    const r = spawnSync(process.execPath, ["dist/serve.js", ...args], {
      env: { FW_ENDPOINT: "https://private.test/mcp" },
      encoding: "utf8",
      timeout: 4000,
    });
    assert.equal(r.status, 1);
    assert.doesNotMatch(r.stderr, /private\.test/);
  }
});
