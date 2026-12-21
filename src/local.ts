import { Audit } from "./audit.js";
import { Reader, deviceIO } from "./source.js";

export function localAudit(env = process.env): Audit {
  const {
    FIREWALLA_IP: ip,
    FIREWALLA_IDENTITY_SHA256: pin,
    FIREWALLA_PUBLIC_KEY_PATH: pub,
    FIREWALLA_PRIVATE_KEY_PATH: priv,
  } = env;
  if (!ip || !pin || !pub || !priv || process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0")
    throw Error("configuration");
  return new Audit(new Reader(ip, pin, deviceIO(pub, priv)));
}
