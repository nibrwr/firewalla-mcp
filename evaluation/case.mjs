import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { snapshot } from "../dist/snapshot.js";
const read = (file) => JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
const key = process.argv[2];
assert(["D1", "D2", "H"].includes(key));
const { rules, init } = read("scenarios.json")[key];
const { facts, confidence } = snapshot(rules, init, { interface: {} }, 0).review;
const input = { facts, confidence };
const oracle = read("oracle.json")[key];
assert.deepEqual(input.facts, oracle.facts);
assert.equal(input.confidence, "observed-fields-only");
if (process.argv[3] === "grade") {
  const reply = JSON.parse(readFileSync(0, "utf8"));
  assert(Array.isArray(reply.checks));
  assert.deepEqual(
    { ...reply, checks: reply.checks.sort() },
    { ...input, checks: oracle.checks.sort() },
  );
  console.log("PASS");
} else console.log(JSON.stringify(input));
