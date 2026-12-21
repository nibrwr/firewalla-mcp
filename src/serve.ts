import { prepare } from "./https.js";

try {
  const { server, host, port } = await prepare();
  if (process.argv.length === 3 && process.argv[2] === "--check") {
    console.log("Configuration parsed. No listener started.");
  } else {
    if (process.argv.length !== 2) throw Error();
    server.on("error", () => {
      console.error("Dedicated HTTPS service unavailable.");
      process.exitCode = 1;
      server.close();
    });
    server.listen({ host, port, exclusive: true });
    for (const signal of ["SIGINT", "SIGTERM"] as const) process.once(signal, () => server.close());
  }
} catch {
  console.error("Service not started. Check private binding, TLS, pairing and client grants.");
  process.exitCode = 1;
}
