import { claim } from "./claim.js";
import { createRequire } from "node:module";
import { spawn, type ChildProcess } from "node:child_process";
import { lstatSync, watch, writeFileSync, renameSync } from "node:fs";
import { basename, dirname } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import { mode, runService } from "./operation.js";

async function supervise() {
  const receipt = process.env.FW_START_RECEIPT,
    revision = process.env.FW_RELEASE;
  if (!receipt?.startsWith("/") || process.getuid?.() === 0) throw Error();
  // A malformed or missing release still consumes the controlled start.
  const current = () => mode(receipt, revision ?? "");
  if (!lstatSync(receipt + ".normal", { throwIfNoEntry: false })) claim(receipt);
  if (!revision) throw Error();
  current();
  const native = createRequire(import.meta.url)("./gateway.node") as { activate(): number };
  const fd = native.activate();
  let child: ChildProcess | undefined;
  let stopping = false;
  const cancel = new AbortController();
  let starts = 0;
  function status() {
    const file = receipt + ".status";
    const temp = file + "." + process.pid;
    writeFileSync(
      temp,
      JSON.stringify({
        pid: process.pid,
        child: child?.pid ?? null,
        starts,
        mode: current(),
        revision,
      }),
      { flag: "wx", mode: 0o600, flush: true },
    );
    renameSync(temp, file);
  }
  for (const signal of ["SIGTERM", "SIGINT"] as const)
    process.once(signal, () => {
      stopping = true;
      cancel.abort();
      child?.kill("SIGTERM");
    });
  const watcher = watch(dirname(receipt), { persistent: false }, (_event, name) => {
    if (name !== basename(receipt) + ".normal" || stopping || !child) return;
    try {
      status();
    } catch {
      stopping = true;
      cancel.abort();
      child?.kill("SIGTERM");
    }
  });
  await runService(
    () => (stopping ? "stopped" : current()),
    () =>
      new Promise<boolean>((resolve, reject) => {
        starts++;
        child = spawn(process.execPath, [process.argv[1], "--worker"], {
          stdio: ["ignore", "ignore", "ignore", fd],
        });
        child.once("error", reject);
        child.once("exit", () => {
          child = undefined;
          resolve(stopping);
        });
        try {
          status();
        } catch (error) {
          stopping = true;
          child.kill("SIGTERM");
          reject(error);
        }
      }),
    async (ms) => {
      await wait(ms, undefined, { signal: cancel.signal }).catch(() => {});
    },
  );
  watcher.close();
  if (!stopping) throw Error();
}

try {
  if (process.argv.length === 2) await supervise();
  else if (process.argv.length === 3 && ["--worker", "--check"].includes(process.argv[2])) {
    const { prepareGateway } = await import("./gateway.js");
    const { server, start } = await prepareGateway();
    if (process.argv[2] === "--check")
      console.log("Origin configuration parsed. No socket activated.");
    else {
      server.on("error", () => {
        process.exitCode = 1;
        server.close();
      });
      start();
      for (const sign of ["SIGTERM", "SIGINT"] as const) process.once(sign, () => server.close());
    }
  } else throw Error();
} catch {
  console.error("Origin unavailable. Check private route, activation receipt and configuration.");
  process.exitCode = 1;
}
