import { writeFileSync } from "node:fs";
export function claim(path: string) {
  writeFileSync(path, JSON.stringify({ pid: process.pid, time: new Date().toISOString() }), {
    flag: "wx",
    mode: 0o600,
    flush: true,
  });
}
