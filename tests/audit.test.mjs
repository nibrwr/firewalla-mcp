import assert from "node:assert/strict";
import { test } from "node:test";
import { Audit } from "../dist/audit.js";
const states = { policies: [], init: { policy: {} }, networkConfig: { interface: {} } };
test("one in-flight operation per appliance, bounded waiters, no stale fallback or failure leak", async () => {
  let now = 100000,
    calls = 0,
    fail = false;
  const audit = new Audit(
    {
      async read(op) {
        calls++;
        if (fail) throw Error("PRIVATE");
        return states[op];
      },
    },
    () => now,
  );
  assert.equal(audit.health().state, "unknown");
  const a = audit.read(),
    b = audit.read();
  await assert.rejects(audit.read(), /busy/);
  assert.deepEqual(await a, await b);
  assert.equal(calls, 3);
  await audit.read();
  assert.equal(calls, 3);
  assert.equal(audit.health().state, "fresh");
  now += 31000;
  fail = true;
  assert.equal(audit.health().state, "stale");
  await assert.rejects(audit.read(), /^Error: unavailable$/);
  assert.equal(audit.health().state, "unavailable");
  await assert.rejects(audit.read(), /busy/);
  now += 6000;
  fail = false;
  await audit.read();
  assert.equal(audit.health().state, "fresh");
  now -= 60000;
  assert.equal(audit.health().state, "stale");
});
test("long and backwards observations cannot be returned as live", async () => {
  for (const jump of [-500, 12000]) {
    let time = 1000000;
    const audit = new Audit(
      {
        async read(op) {
          time += jump;
          return states[op];
        },
      },
      () => time,
    );
    await assert.rejects(audit.read(), /unavailable/);
  }
});
