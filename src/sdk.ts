import * as moduleApi from "node:module";

// Scope the adapter to this dependency's ESM login import. The legacy stdio
// entry still runs on older Node releases. LAN requires the bounded adapter.
let constrained = false;
const hook = moduleApi.registerHooks?.({
  resolve(specifier, context, next) {
    if (
      specifier === "node-fetch" &&
      context.parentURL?.endsWith("/node-firewalla/lib/esm/api/FWGroupApi.js")
    ) {
      constrained = true;
      return { url: new URL("./wire.js", import.meta.url).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
export const sdk = await import("node-firewalla").finally(() => hook?.deregister());
export function requireBoundedLogin() {
  if (!constrained) throw Error("unsupported SDK runtime");
}
