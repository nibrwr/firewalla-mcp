import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, renameSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { claim } from "../dist/claim.js";
import { mode, runService } from "../dist/operation.js";
const revision = "d".repeat(40);
const make = () => join(mkdtempSync(join(tmpdir(), "fw-mode-")), "start");
test("controlled activation never recovers on worker failure, normal mode backs off twice then stops", async () => {
  const path = make();
  claim(path);
  const current = () => mode(path, revision);
  let calls = 0;
  const delays = [];
  const run = () =>
    runService(
      current,
      async () => {
        calls++;
        return false;
      },
      async (ms) => {
        delays.push(ms);
      },
    );
  assert.equal(current(), "controlled");
  await run();
  assert.equal(calls, 1);
  writeFileSync(path + ".normal", revision + "\n", { mode: 0o600 });
  assert.equal(current(), "normal");
  await run();
  assert.equal(calls, 4);
  assert.deepEqual(delays, [5000, 30000]);
  assert.throws(() => mode(path, "b".repeat(40)));
  renameSync(path + ".normal", path + ".withdrawn");
  assert.equal(current(), "controlled");
});
test("restoration while waiting cancels recovery, clean shutdown never restarts", async () => {
  let count = 0,
    active = true;
  await runService(
    () => (active ? "normal" : "controlled"),
    async () => {
      count++;
      return false;
    },
    async () => {
      active = false;
    },
  );
  assert.equal(count, 1);
  await runService(
    () => "normal",
    async () => {
      count++;
      return true;
    },
    async () => assert.fail(),
  );
  assert.equal(count, 2);
});
