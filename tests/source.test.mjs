import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Reader, boundedJson, select } from "../dist/source.js";
const ip = "192.168.10.2";
const pin = createHash("sha256")
  .update(JSON.stringify([ip, "group", "app", "key-id"]))
  .digest("hex");
const group = { _id: "group", eid: "app", symmetricKeys: [{ eid: "key-id", key: "v1" }] };
const login = { access_token: "mock", groups: [group] };
const io = {
  login: async () => login,
  open: (x) => x.repeat(32),
  encode: (x) => x,
  decode: (x) => x,
  send: async (url, body) => ({
    message: JSON.stringify({
      replyid: JSON.parse(body.message).message.obj.id,
      code: 200,
      data: { ok: true },
    }),
  }),
};
test("selects exact group, app, key record and private target, never first available", () => {
  assert.equal(
    select({ ...login, groups: [{ ...group, _id: "other" }, group] }, ip, pin).id,
    "group",
  );
  for (const groups of [
    [],
    [group, group],
    [{ ...group, eid: "changed" }],
    [{ ...group, symmetricKeys: [] }],
    [{ ...group, symmetricKeys: [...group.symmetricKeys, ...group.symmetricKeys] }],
    [{ ...group, _id: "../escape" }],
  ])
    assert.throws(() => select({ ...login, groups }, ip, pin));
  assert.throws(() => select(login, "192.168.10.3", pin));
  assert.throws(() => select(login, "203.0.113.1", undefined));
  assert.throws(() => select({ ...login, groups: [group, group] }, ip, undefined));
});
test("rejects unlisted operations before login, and forged reply ids before returning data", async () => {
  let n = 0;
  const source = new Reader(ip, pin, {
    ...io,
    login: async () => {
      n++;
      return login;
    },
    send: async () => ({
      message: JSON.stringify({ replyid: "forged", code: 200, data: "secret" }),
    }),
  });
  for (const op of ["runInternetSpeedtest", "set", "cmd", "alarm:ignore", "__proto__", "flows"])
    await assert.rejects(source.read(op), /denied/);
  assert.equal(n, 0);
  await assert.rejects(source.read("policies"), /^Error: invalid response$/);
});
test("refreshes on rotation once and bounds retries on outage, then recovers", async () => {
  let n = 0;
  let down = false;
  let calls = 0;
  const source = new Reader(ip, pin, {
    ...io,
    login: async () =>
      ++n === 1
        ? login
        : {
            ...login,
            groups: [
              { ...group, symmetricKeys: [{ eid: "key-id", rkey: '{"key":"v2","ts":42}' }] },
            ],
          },
    send: async (url, body) => {
      calls++;
      if (down) throw Error("private");
      if (calls === 1) return { status: "expired" };
      assert.equal(body.rkeyts, 42);
      return io.send(url, body);
    },
  });
  assert.deepEqual(await source.read("networkConfig"), { ok: true });
  assert.equal(n, 2);
  down = true;
  await assert.rejects(source.read("init"), /^Error: source unavailable$/);
  assert.equal(calls, 4);
  down = false;
  assert.deepEqual(await source.read("init"), { ok: true });
});
test("stream cap, timeout, malformed JSON, status and redirects fail closed", async () => {
  for (const res of [
    new Response("x".repeat(40)),
    new Response("x"),
    new Response("private", { status: 401 }),
    new Response(null, { status: 302 }),
  ])
    await assert.rejects(boundedJson(res, 30));
  const r = new Reader(
    ip,
    pin,
    {
      ...io,
      send: async (_url, _body, _token, signal) => {
        await new Promise((_, reject) =>
          signal.addEventListener("abort", () => reject(Error("private"))),
        );
      },
    },
    40,
  );
  await assert.rejects(r.read("init"), /^Error: source unavailable$/);
});
test("rotated records fail closed on invalid key time and ambiguous identities", () => {
  for (const rkey of ["not-json", '{"key":"v","ts":0}', '{"key":"v","ts":"42"}']) {
    assert.throws(() =>
      select(
        { ...login, groups: [{ ...group, symmetricKeys: [{ eid: "key-id", rkey }] }] },
        ip,
        pin,
      ),
    );
  }
  assert.throws(() => new Reader(ip, undefined, io));
});
test("a contradictory successful envelope never supplies data", async () => {
  const src = new Reader(ip, pin, {
    ...io,
    send: async (...args) => ({ ...(await io.send(...args)), status: "expired" }),
  });
  await assert.rejects(src.read("policies"));
});
test("unknown outer failure and nested error markers cannot override a 200", async () => {
  for (const mode of ["status", "error"]) {
    const src = new Reader(ip, pin, {
      ...io,
      send: async (...args) => {
        const ok = await io.send(...args);
        return mode === "status"
          ? { ...ok, status: "failed" }
          : { message: JSON.stringify({ ...JSON.parse(ok.message), error: "private" }) };
      },
    });
    await assert.rejects(src.read("policies"));
  }
});
test("drift in local pairing files denies login before network I/O", async (t) => {
  const { deviceIO } = await import("../dist/source.js");
  const { mkdtempSync, writeFileSync, symlinkSync, renameSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(tmpdir() + "/m4-read-fixture-");
  t.after(() => rmSync(dir, { recursive: true }));
  const prev = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async () => {
    requests++;
    throw Error("unexpected request");
  };
  t.after(() => {
    globalThis.fetch = prev;
  });
  const file = dir + "/input";
  writeFileSync(file, "synthetic", { mode: 0o600 });
  const source = deviceIO(file, file);
  renameSync(file, dir + "/prior");
  symlinkSync(dir + "/prior", file);
  await assert.rejects(source.login());
  assert.equal(requests, 0);
  renameSync(file, dir + "/link");
  writeFileSync(file, "changed", { mode: 0o600 });
  await assert.rejects(source.login());
  assert.equal(requests, 0);
});
