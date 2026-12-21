import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { FirewallaClient } from "./firewalla-client.js";
import { registerAlarmTools } from "./tools/alarms.js";
import { registerDeviceTools } from "./tools/devices.js";
import { registerNetworkTools } from "./tools/network.js";
import { registerFlowTools } from "./tools/flows.js";
import { registerRuleTools } from "./tools/rules.js";
import { registerDnsTools } from "./tools/dns.js";
import { registerVlanTools } from "./tools/vlans.js";
import { registerSystemTools } from "./tools/system.js";
import { registerVpnTools } from "./tools/vpn.js";

const FIREWALLA_IP = process.env.FIREWALLA_IP || "10.0.1.1";
const PUBLIC_KEY_PATH = process.env.FIREWALLA_PUBLIC_KEY_PATH;
const PRIVATE_KEY_PATH = process.env.FIREWALLA_PRIVATE_KEY_PATH;

if (!PUBLIC_KEY_PATH || !PRIVATE_KEY_PATH) {
  console.error(
    "Missing required environment variables: FIREWALLA_PUBLIC_KEY_PATH and FIREWALLA_PRIVATE_KEY_PATH",
  );
  process.exit(1);
}

const server = new McpServer({
  name: "firewalla-mcp",
  version: "2.0.0",
});

const client = new FirewallaClient(
  FIREWALLA_IP,
  PUBLIC_KEY_PATH,
  PRIVATE_KEY_PATH,
  process.env.FIREWALLA_IDENTITY_SHA256,
);

registerAlarmTools(server, client);
registerDeviceTools(server, client);
registerNetworkTools(server, client);
registerFlowTools(server, client);
registerRuleTools(server, client);
registerDnsTools(server, client);
registerVlanTools(server, client);
registerSystemTools(server, client);
registerVpnTools(server, client);

async function main() {
  // Authenticate lazily. Discovery stays available through an outage and a
  // later request can recover without restarting the client's subprocess.
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Firewalla MCP server running on stdio");
}

main().catch(() => {
  console.error("Stdio transport unavailable.");
  process.exit(1);
});
