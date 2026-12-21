import { createHash } from "node:crypto";
import { isIPv4 } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { z } from "zod";
import { sanitizeNetworkConfig } from "./sanitize.js";
import { readProtected } from "./files.js";
import { sdk, requireBoundedLogin } from "./sdk.js";
import { boundedJson } from "./wire.js";
export { boundedJson };

export function privateIP(s: string): boolean {
  if (!isIPv4(s)) return false;
  const [a, b] = s.split(".").map(Number);
  return a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}
const id = z.string().regex(/^[a-zA-Z0-9_-]{1,128}$/);
const cipher = z.string().min(1).max(4096);
const pair = z.object({ eid: id, key: cipher.optional(), rkey: z.string().max(16384).optional() });
const auth = z.object({
  access_token: z.string().regex(/^[a-zA-Z0-9_.=+/-]{1,8192}$/),
  groups: z
    .array(z.object({ _id: id, eid: id, symmetricKeys: z.array(pair).min(1).max(128) }))
    .min(1)
    .max(64),
});
const rotation = z.object({ key: cipher, ts: z.number().int().positive() });

export function select(login: unknown, ip: string, pin?: string) {
  if (!privateIP(ip)) throw Error("identity");
  const { groups, access_token } = auth.parse(login);
  // The app eid and wrapping-key eid need not match. Pin both. Never
  // substitute the first group or key if the pairing changes.
  const choices = groups.flatMap((g) =>
    g.symmetricKeys.map((k) => ({
      id: g._id,
      eid: g.eid,
      pair: k,
      pin: createHash("sha256")
        .update(JSON.stringify([ip, g._id, g.eid, k.eid]))
        .digest("hex"),
    })),
  );
  const matches = choices.filter((v) => pin === undefined || v.pin === pin);
  if (matches.length !== 1) throw Error("identity");
  const match = matches[0];
  if (groups.filter((g) => g._id === match.id).length !== 1) throw Error("identity");
  const material =
    match.pair.rkey === undefined
      ? { key: cipher.parse(match.pair.key), ts: undefined }
      : rotation.parse(JSON.parse(match.pair.rkey));
  return { ...match, token: access_token, ...material };
}

interface IO {
  login(): Promise<unknown>;
  open(cipher: string): string;
  encode(raw: string, key: string): string;
  decode(raw: string, key: string): string;
  send(url: string, body: object, token: string, signal: AbortSignal): Promise<unknown>;
}
export function deviceIO(publicPath: string, privatePath: string, lan = true): IO {
  if (lan) requireBoundedLogin();
  const digest = (data: Buffer) => createHash("sha256").update(data).digest("hex");
  const pairing = (path: string) => {
    const expected = digest(readProtected(path, "pairing"));
    return () => {
      const bytes = readProtected(path, "pairing");
      if (digest(bytes) !== expected) throw Error("pairing changed");
      return bytes.toString("utf8");
    };
  };
  const files = lan ? { pub: pairing(publicPath), priv: pairing(privatePath) } : undefined;
  return {
    login: async () => {
      if (files) sdk.SecureUtil.importKeyPairFromString(files.pub(), files.priv());
      else sdk.SecureUtil.importKeyPair(publicPath, privatePath);
      return sdk.FWGroupApi.login();
    },
    open: (s) => sdk.SecureUtil.rsaDecrypt(s),
    encode: (s, k) => sdk.SecureUtil.aesEncrypt(s, k),
    decode: (s, k) => sdk.SecureUtil.aesDecrypt(s, k),
    async send(url, body, token, signal) {
      const res = await fetch(url, {
        method: "POST",
        redirect: "error",
        signal,
        headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      return boundedJson(res, 8 * 1024 * 1024);
    },
  };
}

const operations = ["policies", "init", "networkConfig"] as const;
type Operation = (typeof operations)[number];
type Session = ReturnType<typeof select> & { plain: string };
class Invalid extends Error {}
const envelope = z.object({
  message: z.string().min(1),
  status: z.enum(["ok", "success"]).optional(),
  error: z.null().optional(),
});
const reply = z.object({
  replyid: z.string(),
  code: z.literal(200),
  data: z.unknown(),
  error: z.null().optional(),
});

class Connection {
  private pending?: Promise<Session>;
  constructor(
    private ip: string,
    private pin: string | undefined,
    private io: IO,
    private timeout = 6500,
  ) {
    if (!privateIP(ip) || (pin !== undefined && !/^[a-f0-9]{64}$/.test(pin)))
      throw Error("identity");
  }

  private async authorize(): Promise<Session> {
    const raw = await this.io.login();
    try {
      const s = select(raw, this.ip, this.pin);
      this.pin ??= s.pin;
      const plain = this.io.open(s.key);
      if (plain.length < 32 || Buffer.byteLength(plain.slice(0, 32)) !== 32) throw Error();
      return { ...s, plain };
    } catch {
      throw new Invalid("identity unavailable");
    }
  }

  protected async request(msg: import("node-firewalla").FWMessage): Promise<unknown> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const pending = (this.pending ??= this.authorize());
      try {
        const current = await pending;

        const body = {
          timestamp: Math.floor(Date.now() / 1000),
          rkeyts: current.ts,
          message: this.io.encode(JSON.stringify(msg.toJSON(current.eid)), current.plain),
        };
        const url = "http://" + this.ip + ":8833/v1/encipher/message/" + current.id;
        const raw = await this.io.send(url, body, current.token, AbortSignal.timeout(this.timeout));
        const parsed = envelope.safeParse(raw);
        if (!parsed.success) throw Error("unavailable");
        const decoded = this.io.decode(parsed.data.message, current.plain);
        try {
          const r = reply.parse(JSON.parse(decoded));
          if (r.replyid !== msg.uuid || r.data == null) throw Error();
          return r.data;
        } catch {
          throw new Invalid("invalid response");
        }
      } catch (error) {
        if (this.pending === pending) this.pending = undefined;
        if (error instanceof Invalid) throw error;
        if (attempt) throw Error("source unavailable");
        await sleep(150);
      }
    }
    throw Error("source unavailable");
  }
}

export class Reader extends Connection {
  constructor(ip: string, pin: string, io: IO, timeout?: number) {
    if (!pin) throw Error("identity");
    super(ip, pin, io, timeout);
  }
  async read(op: Operation): Promise<unknown> {
    if (!operations.includes(op)) throw Error("denied");
    return this.request(op === "init" ? new sdk.FWInitMessage() : new sdk.FWGetMessage(op));
  }
}

// Only the local stdio surface has the original operational tools. Construct
// every message here so clients cannot choose a command or raw API route.
const legacyReads = [
  "policies",
  "networkConfig",
  "targetLists",
  "hosts",
  "alarms",
  "monthlyDataUsage",
  "networkMonitorData",
  "internetSpeedtestResults",
] as const;
type LocalRead = (typeof legacyReads)[number] | "ping" | "init" | "flows" | "auditLogs";
export class LegacyReader extends Connection {
  async get(op: LocalRead, data?: Record<string, unknown>, target = "0.0.0.0"): Promise<unknown> {
    return sanitizeNetworkConfig(await this.local(op, data, target));
  }
  private async local(
    op: LocalRead,
    data: Record<string, unknown> | undefined,
    target: string,
  ): Promise<unknown> {
    if (op === "ping") return this.request(new sdk.FWCmdMessage("ping"));
    if (op === "init") return this.request(new sdk.FWInitMessage());
    if (op === "flows" || op === "auditLogs") {
      if (
        data?.item !== op ||
        !Number.isInteger(data.count) ||
        Number(data.count) < 1 ||
        Number(data.count) > 5000
      )
        throw Error("denied");
      return this.request(new sdk.FWMessage("get", data, target));
    }
    if (!legacyReads.includes(op)) throw Error("denied");
    return this.request(
      new sdk.FWGetMessage(op, op === "internetSpeedtestResults" ? { begin: 0 } : {}),
    );
  }
}
