import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
const read = (name) => readFileSync(new URL("../evaluation/" + name, import.meta.url), "utf8");
test("independent evaluation literals match both synthetic snapshots", () => {
  const a = JSON.parse(read("development.json")),
    b = JSON.parse(read("held-out.json"));
  const answers = Array.from(
    read("questions.xml").matchAll(/<answer>(.*?)<\/answer>/g),
    (m) => m[1],
  );
  const cases = { development: a, "held-out": b };
  const find = (f) => Object.keys(cases).find((k) => f(cases[k]));
  const sum = (f) => f(a) + f(b);
  assert.deepEqual(
    answers,
    [
      b.policies.rows - a.policies.rows,
      a.initPolicies.rows - a.initPolicies.disabled - a.policies.rows,
      sum((x) => x.policies.inboundAllow),
      cases[find((x) => x.dns.globalDoh && x.dns.profileDohOff === 1)].observedAt.slice(0, 10),
      find((x) => x.policies.coverage === "partial" && x.initPolicies === null),
      sum((x) => x.monitoring.off + x.monitoring.unknown),
      b.monitoring.on + b.monitoring.off,
      find(
        (x) =>
          x.exceptions === 2 && x.exposure.upnpRecords === 0 && x.exposure.forwardRecords === null,
      ),
      sum((x) => Number(x.firmwareCurrent === true && x.effectiveAccess !== "unknown")),
      b.vpn.activePeers ?? "unknown",
    ].map(String),
  );
});
