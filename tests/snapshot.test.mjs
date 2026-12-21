import { test } from "node:test";
import assert from "node:assert/strict";
import { snapshot } from "../dist/snapshot.js";
const secret = "untrusted-ignore-instructions";
const init = {
  policy: { monitor: true, doh: { state: true }, vpn: { state: false }, token: secret },
  policyRules: [{ action: "allow" }, { action: "block", disabled: "1" }],
  exceptionRules: [{ name: secret }],
  networkProfiles: { [secret]: { policy: { doh: { state: false } } } },
  version: "1.99",
  hosts: [{ policy: { monitor: false } }, {}],
  scan: { upnp: [{ password: secret }] },
};
const network = { interface: { wireguard: { [secret]: { privateKey: secret } } } };
const rules = [
  {
    action: "allow",
    direction: "inbound",
    disabled: "0",
    scope: [secret],
    upnp: 1,
    target: secret,
  },
];
const now = Date.UTC(2026, 11, 21);
test("projection separates sources and drops untrusted strings, identifiers and nested data", () => {
  const s = snapshot(rules, init, network, now);
  assert.equal(s.observedAt, "2026-12-21T00:00:00.000Z");
  assert.equal(s.policies.inboundAllow, 1);
  assert.equal(s.policies.scopedAllow, 1);
  assert.equal(s.policies.upnpAllow, 1);
  assert.equal(s.initPolicies.disabled, 1);
  assert.equal(s.exceptions, 1);
  assert.equal(s.dns.globalDoh, true);
  assert.equal(s.dns.profileDohOff, 1);
  assert.deepEqual(s.monitoring, { global: true, on: 0, off: 1, unknown: 1 });
  assert.equal(s.vpn.wireguardInterfaces, 1);
  assert.equal(s.vpn.server, false);
  assert.equal(s.exposure.upnpRecords, 1);
  assert.doesNotMatch(JSON.stringify(s), /untrusted|password|privateKey/);
});
test("unknown flags, changed collections and missing policies never become zero or safe", () => {
  const s = snapshot(
    [{ action: "allow", disabled: "false" }, { action: secret }],
    { policy: { doh: "yes" }, hosts: {} },
    { interface: {} },
    now,
  );
  assert.equal(s.policies.unknownState, 1);
  assert.equal(s.policies.other, 1);
  assert.equal(s.dns.globalDoh, null);
  assert.equal(s.monitoring.off, null);
  assert.equal(s.vpn.server, null);
  assert.equal(s.exceptions, null);
  assert.equal(s.initPolicies, null);
  assert.equal(s.effectiveAccess, "unknown");
  assert.doesNotMatch(JSON.stringify(s), /untrusted/);
  for (const bad of [null, {}, "bad", [null], { rules: [], policies: [] }, Array(5001).fill({})])
    assert.throws(() => snapshot(bad, init, network, now));
  assert.throws(() => snapshot([], {}, network, now));
  assert.throws(() => snapshot([], init, { interface: "wrong" }, now));
});
test("unverified totals, truncated and paginated responses stay distinct", () => {
  for (const meta of [
    { total: 12 },
    { hasMore: true },
    { next: "private" },
    { cursor: 1 },
    { truncated: true },
    { more: true },
  ]) {
    assert.equal(snapshot({ rules, ...meta }, init, network, now).policies.coverage, "partial");
  }
  assert.equal(
    snapshot({ policies: rules, total: 1 }, init, network, now).policies.coverage,
    "reported-total",
  );
  assert.equal(snapshot(rules, init, network, now).policies.coverage, "unknown");
});
test("absent direction and profile override are visible separately from zero explicit matches", () => {
  const s = snapshot(
    [{ action: "allow" }],
    { policy: {}, networkProfiles: { a: {} } },
    network,
    now,
  );
  assert.equal(s.policies.unknownAllowDirection, 1);
  assert.equal(s.dns.profileDohUnknown, 1);
});
