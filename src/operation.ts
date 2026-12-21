import { lstatSync } from "node:fs";
import { readProtected } from "./files.js";

export function mode(receipt: string, revision: string) {
  if (!/^[0-9a-f]{40}$/.test(revision)) throw Error("invalid revision");
  const marker = receipt + ".normal";
  if (!lstatSync(marker, { throwIfNoEntry: false })) return "controlled";
  if (readProtected(marker).toString() !== revision + "\n" || !readProtected(receipt).length)
    throw Error("invalid promotion");
  return "normal";
}

// launchd starts one supervisor per boot. Never restart a controlled worker.
// A stop or withdrawal during backoff cancels the pending recovery.
export async function runService(
  current: () => string,
  worker: () => Promise<boolean>,
  wait: (ms: number) => Promise<void>,
) {
  for (const delay of [0, 5000, 30000]) {
    if (delay) {
      if (current() !== "normal") return;
      await wait(delay);
      if (current() !== "normal") return;
    }
    if (await worker()) return;
  }
}
