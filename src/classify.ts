// This compact record is the only model input. Never echo untrusted source values.
type State = boolean | null;
type Count = number | null;
type Feed = {
  coverage: string;
  inboundAllow: Count;
  unknownState: Count;
  unknownAllowDirection: Count;
  allowEvidence: { omitted: number } | null;
};
type Evidence = {
  policies: Feed;
  initPolicies: Feed | null;
  monitoring: { off: Count; unknown: Count };
  dns: { globalDoh: State; profileDohOff: Count; profileDohUnknown: Count };
  vpn: { server: State; wireguardServer: State };
  exceptions: Count;
  evidence: {
    profiles: { omitted: number } | null;
    monitoring: { omitted: number } | null;
    exceptions: { omitted: number } | null;
  };
};
const state = (v: State) => (v === true ? "on" : v === false ? "off" : "unknown");
export function classify(s: Evidence) {
  const incomplete = (f: Feed | null) =>
    !f ||
    f.coverage !== "reported-total" ||
    f.unknownState !== 0 ||
    f.unknownAllowDirection !== 0 ||
    f.allowEvidence?.omitted !== 0;
  const { off, unknown } = s.monitoring;
  const { profileDohOff, profileDohUnknown } = s.dns;
  const facts = {
    coverage:
      incomplete(s.policies) ||
      incomplete(s.initPolicies) ||
      s.evidence.profiles?.omitted !== 0 ||
      s.evidence.monitoring?.omitted !== 0 ||
      s.evidence.exceptions?.omitted !== 0
        ? "incomplete"
        : "reported-only",
    rules:
      s.policies.inboundAllow || s.initPolicies?.inboundAllow
        ? "inbound"
        : "no-explicit-inbound-observed",
    exceptions: s.exceptions === null ? "unknown" : s.exceptions ? "present" : "none-observed",
    dns: profileDohOff
      ? profileDohUnknown !== 0
        ? "profile-off-and-unknown"
        : "profile-off"
      : profileDohOff === null || profileDohUnknown !== 0
        ? "unknown"
        : "no-explicit-off-observed",
    globalDoh: state(s.dns.globalDoh),
    monitoring: off
      ? unknown !== 0
        ? "excluded-and-unknown"
        : "excluded"
      : off === null || unknown !== 0
        ? "unknown"
        : "no-exclusion-observed",
    vpn: state(s.vpn.server),
    wireguard: state(s.vpn.wireguardServer),
    effectiveAccess: "unknown",
    activePeers: "unknown",
    firmwareCurrent: "unknown",
  };
  return { facts, checks: checks(facts), confidence: "observed-fields-only" };
}
function checks(facts: Record<string, string>) {
  const steps = ["check-forwarding", "confirm-patch", "verify-peer-activity"];
  if (facts.coverage === "incomplete") steps.push("reconcile-feeds");
  if (facts.rules === "inbound") steps.push("review-inbound-scope");
  if (facts.exceptions === "present") steps.push("review-suppressions");
  if (facts.exceptions === "unknown") steps.push("obtain-exceptions");
  if (facts.dns === "profile-off" || facts.dns === "profile-off-and-unknown")
    steps.push("check-profile-resolvers");
  if (facts.dns === "unknown" || facts.dns === "profile-off-and-unknown")
    steps.push("obtain-profile-policy");
  if (["excluded", "excluded-and-unknown"].includes(facts.monitoring))
    steps.push("confirm-exclusions");
  if (["unknown", "excluded-and-unknown"].includes(facts.monitoring))
    steps.push("verify-monitoring");
  if (facts.wireguard === "unknown") steps.push("check-wireguard-policy");
  if (facts.wireguard === "on") steps.push("review-peer-grants");
  if (facts.vpn === "on") steps.push("review-vpn-grants");
  return steps;
}
