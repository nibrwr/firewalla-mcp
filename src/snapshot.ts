import { classify } from "./classify.js";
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

const disabled = (r: Row) => (r.disabled === undefined ? false : flag(r.disabled));
const conditional = (r: Row) => !!(r.cronTime || r.duration || r.expire);
const oneOf = (x: unknown, values: string[]) =>
  typeof x === "string" && values.includes(x) ? x : "unknown";
function port(x: unknown) {
  if (x === undefined) return "absent";
  if (typeof x !== "number" && typeof x !== "string") return "unknown";
  const parts = String(x).split("-");
  if (
    parts.length > 2 ||
    parts.some((v) => !/^\d{1,5}$/.test(v) || Number(v) < 1 || Number(v) > 65535)
  )
    return "unknown";
  return parts.length === 1 ? "single" : Number(parts[0]) <= Number(parts[1]) ? "range" : "unknown";
}
function detail<T>(
  list: Row[] | null,
  project: (v: Row) => T,
  match: (v: Row) => boolean = () => true,
) {
  if (!list) return null;
  const items: Array<T & { row: number }> = [];
  let omitted = 0;
  list.forEach((value, i) => {
    if (!match(value)) return;
    if (items.length < 24) items.push({ row: i + 1, ...project(value) });
    else omitted++;
  });
  return { items, omitted };
}
const scopes = (r: Row, keys: string[][]) =>
  keys
    .filter(([key]) =>
      Array.isArray(r[key]) ? r[key].length > 0 : typeof r[key] === "string" && r[key].length > 0,
    )
    .map(([, label]) => label);
function allowDetail(r: Row) {
  const hits =
    typeof r.hitCount === "number" || typeof r.hitCount === "string" ? String(r.hitCount) : "";
  return {
    direction: oneOf(r.direction, ["inbound", "outbound", "bidirection"]),
    kind: oneOf(r.type, [
      "ip",
      "net",
      "mac",
      "internet",
      "category",
      "domain",
      "dns",
      "devicePort",
      "remotePort",
      "country",
    ]),
    scope: scopes(r, [
      ["scope", "device"],
      ["tag", "tag"],
      ["intf", "interface"],
    ]),
    protocol: oneOf(r.protocol, ["tcp", "udp", "icmp", "tcpudp"]),
    localPort: port(r.localPort),
    remotePort: port(r.remotePort),
    state: r.disabled === undefined ? "implicit" : "explicit",
    conditional: conditional(r),
    hits: /^\d{1,20}$/.test(hits) ? (Number(hits) > 0 ? "positive" : "zero") : "unknown",
    upnp: flag(r.upnp),
  };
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
    conditional: count(candidates, conditional),
    allowEvidence: detail(list, allowDetail, (r) => disabled(r) === false && r.action === "allow"),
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
  const wg = records(interfaces.wireguard, true);
  const data = {
    schema: 2,
    evidence: {
      profiles: detail(profiles, (p) => ({
        kind: oneOf(p.type, ["lan", "wan", "vpn"]),
        doh: doh(p),
        monitor: policyState(row(p.policy).monitor),
        acl: policyState(row(p.policy).acl),
        adBlock: policyState(row(p.policy).adblock),
      })),
      exceptions: detail(exceptions, (e) => ({
        matches: scopes(e, [
          ["p.device.mac", "device"],
          ["p.intf.id", "interface"],
          ["p.tag.ids", "tag"],
          ["p.dest.ip", "destination"],
          ["p.dest.name", "name"],
        ]),
        expiryPresent: e.expire != null,
      })),
      monitoring: detail(
        hosts,
        (h) => ({ monitor: monitor(h) }),
        (h) => monitor(h) !== true,
      ),
    },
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
      wireguardInterfaces: wg?.length ?? null,
      wireguardEnabledInterfaces: count(wg, (i) => i.enabled === true),
      wireguardInterfaceUnknown: count(wg, (i) => bool(i.enabled) === null),
      peers: records(init.wgPeers)?.length ?? null,
      outgoingProfiles: records(init.vpnProfiles, true)?.length ?? null,
    },
    firmwareVersionObserved:
      (typeof init.version === "number" && Number.isFinite(init.version)) ||
      (typeof init.version === "string" && /^\d+(\.\d+){1,4}$/.test(init.version)),
    firmwareCurrent: null,
  };
  return { ...data, review: classify(data) };
}
export type Snapshot = ReturnType<typeof snapshot>;
