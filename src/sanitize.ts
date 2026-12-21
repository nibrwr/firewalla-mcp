// Legacy tools intentionally return local operational detail. LAN output instead
// uses a positive projection in snapshot.ts and never passes through this filter.
const sensitive =
  /(?:passwords?|passphrase|secrets?|psk|tokens?|credentials?|keys?|keymaterial|encryption|authorization|cookies?|certificate|passwd)$/i;

export function sanitizeNetworkConfig(value: unknown, depth = 0): unknown {
  if (depth >= 32) return "[REDACTED]";
  if (typeof value === "string" && /-----BEGIN .*PRIVATE KEY-----/.test(value)) return "[REDACTED]";
  if (!value || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => sanitizeNetworkConfig(item, depth + 1));
  return Object.fromEntries(
    Object.entries(value).map(([key, child]) => [
      key,
      sensitive.test(key.replace(/[^a-z]/gi, ""))
        ? "[REDACTED]"
        : sanitizeNetworkConfig(child, depth + 1),
    ]),
  );
}
