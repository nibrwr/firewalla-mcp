import { localAudit } from "./local.js";
try {
  console.log(JSON.stringify(await localAudit().read()));
} catch {
  console.error(
    "No current snapshot. Check local settings, pairing identity and upstream availability.",
  );
  process.exitCode = 1;
}
