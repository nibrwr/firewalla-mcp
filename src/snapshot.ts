// Positive projection. Names, arbitrary object keys, targets and firmware text
// never leave the reader. Null means that this source cannot support a count.
type Row = Record<string, unknown>;
const object = (x: unknown): x is Row => !!x && typeof x === "object" && !Array.isArray(x);
const row = (x: unknown): Row => (object(x) ? x : {});
const bool = (x: unknown) => (typeof x === "boolean" ? x : null);
const flag = (x: unknown) => (x === 1 || x === "1" ? true : x === 0 || x === "0" ? false : bool(x));
export const policyState = (x: unknown) => bool(object(x) ? x.state : x);
function records(value: unknown, map = false): Row[] | null {
  const list = map && object(value) ? Object.values(value) : value;
  return Array.isArray(list) && list.length <= 5000 && list.every(object) ? list : null;
}
function count(list: Row[] | null, match: (r: Row) => boolean) {
  return list?.filter(match).length ?? null;
}

function summary(input: unknown) {
  const meta = row(input);
  if ("rules" in meta && "policies" in meta) throw Error("schema");
  const list = records(Array.isArray(input) ? input : (meta.policies ?? meta.rules));
  if (!list) throw Error("schema");
  const partial =
    [
      "cursor",
      "next",
      "nextCursor",
      "nextPage",
      "more",
      "hasMore",
      "truncated",
      "offset",
      "page",
    ].some((k) => meta[k] != null && meta[k] !== false) ||
    ("total" in meta && meta.total !== list.length);
  const coverage = partial ? "partial" : meta.total === list.length ? "reported-total" : "unknown";
  // Missing disabled is the legacy policy default. Neither set is an effective ACL.
  const disabled = (r: Row) => (r.disabled === undefined ? false : flag(r.disabled));
  const candidates = list.filter((r) => disabled(r) === false);
  const allows = candidates.filter((r) => r.action === "allow");
  return {
    coverage,
    rows: list.length,
    disabled: count(list, (r) => disabled(r) === true),
    implicitState: count(list, (r) => r.disabled === undefined),
    unknownState: count(list, (r) => disabled(r) === null),
    allow: allows.length,
    block: count(candidates, (r) => r.action === "block"),
    other: count(candidates, (r) => r.action !== "allow" && r.action !== "block"),
    inboundAllow: count(allows, (r) => r.direction === "inbound"),
    unknownAllowDirection: count(
      allows,
      (r) =>
        r.direction !== "inbound" && r.direction !== "outbound" && r.direction !== "bidirection",
    ),
    scopedAllow: count(allows, (r) =>
      [r.scope, r.tag, r.intf].some((v) => Array.isArray(v) && v.length > 0),
    ),
    upnpAllow: count(allows, (r) => flag(r.upnp) === true),
    conditional: count(candidates, (r) => !!(r.cronTime || r.duration || r.expire)),
  };
}

export function snapshot(policies: unknown, init: unknown, config: unknown, observed: number) {
  const interfaces = row(config).interface;
  if (!object(init) || !object(init.policy) || !object(interfaces)) throw Error("schema");
  const policy = init.policy;
  const profiles = records(init.networkProfiles, true);
  const hosts = records(init.hosts);
  const monitor = (host: Row) => policyState(row(host.policy).monitor);
  const doh = (profile: Row) => policyState(row(profile.policy).doh);
  const initial = records(init.policyRules);
  const exceptions = records(init.exceptionRules);
  const runtime = row(init.runtimeFeatures);
  return {
    schema: 1,
    observedAt: new Date(observed).toISOString(),
    sources: ["policies", "init", "networkConfig"],
    effectiveAccess: "unknown",
    policies: summary(policies),
    initPolicies: initial && summary(initial),
    exceptions: exceptions?.length ?? null,
    monitoring: {
      global: policyState(policy.monitor),
      on: count(hosts, (h) => monitor(h) === true),
      off: count(hosts, (h) => monitor(h) === false),
      unknown: count(hosts, (h) => monitor(h) === null),
    },
    dns: {
      globalDoh: policyState(policy.doh),
      profileDohOff: count(profiles, (p) => doh(p) === false),
      profileDohUnknown: count(profiles, (p) => doh(p) === null),
      profileDohOn: count(profiles, (p) => doh(p) === true),
      adBlock: policyState(policy.adblock),
      unbound: policyState(policy.unbound),
    },
    security: {
      acl: policyState(policy.acl),
      cyberSecurityRuntime: policyState(runtime.cyber_security),
      deviceServiceScanPolicy: policyState(policy.device_service_scan),
      newDeviceTag: policyState(policy.newDeviceTag),
    },
    exposure: {
      upnpRecords: records(row(init.scan).upnp)?.length ?? null,
      forwardRecords: records(row(init.portforward).maps)?.length ?? null,
    },
    segmentation: {
      profiles: profiles?.length ?? null,
      bridges: records(interfaces.bridge, true)?.length ?? null,
      vlans: records(interfaces.vlan, true)?.length ?? null,
    },
    vpn: {
      server: policyState(policy.vpn),
      wireguardServer: policyState(policy.wireguard),
      wireguardInterfaces: records(interfaces.wireguard, true)?.length ?? null,
      peers: records(init.wgPeers)?.length ?? null,
      outgoingProfiles: records(init.vpnProfiles, true)?.length ?? null,
    },
    firmwareVersionObserved:
      (typeof init.version === "number" && Number.isFinite(init.version)) ||
      (typeof init.version === "string" && /^\d+(\.\d+){1,4}$/.test(init.version)),
    firmwareCurrent: null,
  };
}
export type Snapshot = ReturnType<typeof snapshot>;
