import { claim } from "./claim.js";
try {
  const check = process.argv.length === 3 && process.argv[2] === "--check";
  if (!check) {
    const receipt = process.env.FW_START_RECEIPT;
    if (!receipt?.startsWith("/") || process.getuid?.() === 0) throw Error();
    claim(receipt);
  }
  const { prepareGateway } = await import("./gateway.js");
  const { server, start } = await prepareGateway();
  if (check) console.log("Origin configuration parsed. No socket activated.");
  else {
    if (process.argv.length !== 2) throw Error();
    server.on("error", () => {
      console.error("Origin unavailable.");
      process.exitCode = 1;
      server.close();
    });
    start();
    for (const sign of ["SIGTERM", "SIGINT"] as const) process.once(sign, () => server.close());
  }
} catch {
  console.error("Origin unavailable. Check private route, activation receipt and configuration.");
  process.exitCode = 1;
}
