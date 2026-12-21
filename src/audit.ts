import { snapshot, type Snapshot } from "./snapshot.js";
import type { Reader } from "./source.js";

const TTL = 30_000;
export class Audit {
  private last?: Snapshot;
  private failed?: number;
  private active?: Promise<Snapshot>;
  private waiting = 0;
  constructor(
    private reader: Pick<Reader, "read">,
    private clock = Date.now,
  ) {}

  health() {
    const age = this.last ? this.clock() - Date.parse(this.last.observedAt) : null;
    const state =
      this.failed !== undefined
        ? "unavailable"
        : age === null
          ? "unknown"
          : age < 0 || age >= TTL
            ? "stale"
            : "fresh";
    return { state, observedAt: this.last?.observedAt ?? null, maxAgeSeconds: TTL / 1000 };
  }

  private async collect(): Promise<Snapshot> {
    const start = this.clock();
    const get = async (op: Parameters<Reader["read"]>[0]) => {
      const data = await this.reader.read(op);
      const age = this.clock() - start;
      if (age < 0 || age >= TTL) throw Error("stale");
      return data;
    };
    try {
      // Sequential, read only the three fixed sources. Cache the projection only.
      this.last = snapshot(
        await get("policies"),
        await get("init"),
        await get("networkConfig"),
        start,
      );
      this.failed = undefined;
      return this.last;
    } catch {
      this.failed = this.clock();
      throw Error("unavailable");
    }
  }

  async read(): Promise<Snapshot> {
    if (this.last && this.health().state === "fresh") return this.last;
    const since = this.failed === undefined ? Infinity : this.clock() - this.failed;
    if (this.waiting >= 2 || (since >= 0 && since < 5000)) throw Error("busy");
    this.waiting++;
    try {
      this.active ??= this.collect().finally(() => {
        this.active = undefined;
      });
      return await this.active;
    } finally {
      this.waiting--;
    }
  }
}
