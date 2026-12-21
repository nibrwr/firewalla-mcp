import { policyState } from "./snapshot.js";
import { LegacyReader, deviceIO } from "./source.js";

export interface FlowFilter {
  domain?: string;
  ip?: string;
  port?: number;
  protocol?: string;
  category?: string;
  app?: string;
}

export interface FlowQueryOptions {
  mac?: string;
  count?: number;
  ts?: number;
  ets?: number;
  asc?: boolean;
  include?: FlowFilter[];
  exclude?: FlowFilter[];
}

export class FirewallaClient {
  private reader: LegacyReader;

  constructor(ip: string, publicPath: string, privatePath: string, pin?: string) {
    this.reader = new LegacyReader(ip, pin, deviceIO(publicPath, privatePath, false));
  }

  async getAlarms() {
    return this.reader.get("alarms");
  }
  async getDevices() {
    const data = await this.reader.get("hosts");
    return data && typeof data === "object" && "hosts" in data ? data.hosts : data;
  }
  async ping() {
    return this.reader.get("ping");
  }
  async getMonthlyDataUsage() {
    return this.reader.get("monthlyDataUsage");
  }
  async getSpeedtestResults() {
    return this.reader.get("internetSpeedtestResults");
  }
  async getNetworkMonitorData() {
    return this.reader.get("networkMonitorData");
  }
  async getInit(): Promise<any> {
    return this.reader.get("init");
  }

  async searchFlows(options: FlowQueryOptions = {}): Promise<any> {
    const target = options.mac || "0.0.0.0";
    const data: Record<string, any> = {
      item: "flows",
      apiVer: 3,
      count: options.count ?? 100,
      regular: true,
      dns: false,
      audit: false,
    };
    if (options.ts) data.ts = options.ts;
    if (options.ets) data.ets = options.ets;
    if (options.asc !== undefined) data.asc = options.asc;
    if (options.include?.length) data.include = options.include;
    if (options.exclude?.length) data.exclude = options.exclude;

    return this.reader.get("flows", data, target);
  }

  async getDnsQueries(options: FlowQueryOptions = {}): Promise<any> {
    const target = options.mac || "0.0.0.0";
    const data: Record<string, any> = {
      item: "flows",
      apiVer: 3,
      count: options.count ?? 100,
      regular: false,
      dns: true,
      audit: false,
    };
    if (options.ts) data.ts = options.ts;
    if (options.ets) data.ets = options.ets;
    if (options.asc !== undefined) data.asc = options.asc;
    if (options.include?.length) data.include = options.include;
    if (options.exclude?.length) data.exclude = options.exclude;

    return this.reader.get("flows", data, target);
  }

  async getRules(): Promise<any> {
    return this.reader.get("policies");
  }

  async getFeatures(): Promise<any> {
    const init: any = await this.getInit();

    const globalPolicy = init.policy ?? {};

    // Build per-network policy overrides from networkProfiles
    const perNetworkPolicies: Record<string, any> = Object.create(null);
    const networkProfiles = init.networkProfiles ?? {};
    for (const [id, profile] of Object.entries<any>(networkProfiles)) {
      const policy = profile?.policy;
      if (policy && Object.keys(policy).length > 0) {
        perNetworkPolicies[profile.name ?? id] = policy;
      }
    }

    // Build comprehensive DoH status
    const dohConfig = init.dohConfig ?? {};
    const globalDohPolicy = globalPolicy.doh;
    const dohStatus: Record<string, any> = {
      globalEnabled: policyState(globalDohPolicy),
      selectedServers: dohConfig.selectedServers ?? [],
      customizedServers: dohConfig.customizedServers ?? [],
      allServers: dohConfig.allServers ?? [],
    };

    // Check per-network DoH overrides
    const perNetworkDoh: Record<string, any> = Object.create(null);
    for (const [id, profile] of Object.entries<any>(networkProfiles)) {
      const networkDoh = profile?.policy?.doh;
      if (networkDoh != null) {
        perNetworkDoh[profile.name ?? id] = {
          ...networkDoh,
          enabled: policyState(networkDoh),
        };
      }
    }
    if (Object.keys(perNetworkDoh).length > 0) {
      dohStatus.perNetwork = perNetworkDoh;
    }
    const states = [dohStatus.globalEnabled, ...Object.values(perNetworkDoh).map((n) => n.enabled)];
    dohStatus.activeAnywhere = states.includes(true) ? true : states.includes(null) ? null : false;

    // System Vulnerabilities scan status
    // The "System Vulnerabilities" feature in the Firewalla app maps to two policies:
    //   - device_service_scan: open port/service detection
    //   - weak_password_scan: weak password detection on common ports
    // Note: vulScan is a DIFFERENT feature and should NOT be used here.
    const deviceServiceScan = globalPolicy.device_service_scan;
    const weakPasswordScan = globalPolicy.weak_password_scan ?? {};

    const scanStatus: Record<string, any> = {
      systemVulnerabilities: {
        deviceServiceScan: policyState(deviceServiceScan),
        weakPasswordScan: {
          state: policyState(weakPasswordScan),
          cron: weakPasswordScan.cron ?? null,
        },
        lastScanTimestamp: init.lastScanTimestamp ?? null,
      },
      externalPortScan: init.extScan ?? {},
      portForwarding: {
        upnp: init.scan ?? {},
      },
      weakPasswordScanResult: init.weakPasswordScanResult ?? {},
    };

    return {
      features: init.features ?? {},
      runtimeFeatures: init.runtimeFeatures ?? {},
      runtimeDynamicFeatures: init.runtimeDynamicFeatures ?? {},
      globalPolicy,
      perNetworkPolicies,
      dohStatus,
      scanStatus,
    };
  }

  async getNetworkConfig(): Promise<any> {
    return this.reader.get("networkConfig");
  }

  async getTargetLists(): Promise<any> {
    return this.reader.get("targetLists");
  }

  async getAuditLogs(options: FlowQueryOptions = {}): Promise<any> {
    const target = options.mac || "0.0.0.0";
    const data: Record<string, any> = {
      item: "auditLogs",
      apiVer: 3,
      count: options.count ?? 100,
      audit: true,
    };
    if (options.ts) data.ts = options.ts;
    if (options.ets) data.ets = options.ets;
    if (options.asc !== undefined) data.asc = options.asc;
    if (options.include?.length) data.include = options.include;
    if (options.exclude?.length) data.exclude = options.exclude;

    return this.reader.get("auditLogs", data, target);
  }
}
