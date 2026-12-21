import { prepareGateway } from "./gateway.js";
try {
  const { server, start } = await prepareGateway();
  if (process.argv.length === 3 && process.argv[2] === "--check")
    console.log("Origin configuration parsed. No socket activated.");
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
