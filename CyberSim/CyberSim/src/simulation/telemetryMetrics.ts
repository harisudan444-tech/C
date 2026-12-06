import type { NetworkNode, NetworkSimulationState } from './networkEngine';

export interface NodeTelemetryMetrics {
  cpuPercent: number;
  connPoolPercent: number;
  latencyMs: number;
  exfiltratedMb: number;
}

export type TelemetrySnapshot = Record<string, NodeTelemetryMetrics>;

export const CROWN_JEWEL_NODE_TYPES = new Set([
  'database',
  'iam-idp',
  'llm-gateway',
]);

export const MAX_EXFIL_MB = 500;

export function createInitialTelemetry(nodes: NetworkNode[]): TelemetrySnapshot {
  const snap: TelemetrySnapshot = {};
  for (const n of nodes) {
    snap[n.id] = {
      cpuPercent: 5,
      connPoolPercent: 12,
      latencyMs: 8,
      exfiltratedMb: 0,
    };
  }
  return snap;
}

export function isPathMitigated(
  simState: NetworkSimulationState,
  defenseEnabled: boolean
): boolean {
  if (defenseEnabled) return true;
  const latest = simState.packetHistory[0];
  if (latest && latest.verdict === 'blocked') return true;
  const hasActiveControl = simState.nodes.some(
    (n) =>
      n.xdpActive ||
      n.wasmActive ||
      n.mtlsEnabled ||
      n.policies.customAclRules.some((r) => r.action === 'DENY')
  );
  if (hasActiveControl && latest?.verdict !== 'delivered') {
    return true;
  }
  return false;
}

export function stepTelemetryMetrics(
  prev: TelemetrySnapshot,
  simState: NetworkSimulationState,
  defenseEnabled: boolean
): TelemetrySnapshot {
  const next: TelemetrySnapshot = {};
  const mitigated = isPathMitigated(simState, defenseEnabled);

  const hasFloodTraffic =
    simState.packets.some((p) => p.protocol === 'SYN_FLOOD') ||
    simState.packetHistory.slice(0, 3).some((p) => p.protocol === 'SYN_FLOOD' && p.verdict !== 'blocked');

  const hasDeliveredMalicious = simState.packetHistory
    .slice(0, 5)
    .some((p) => p.verdict === 'delivered' && p.protocol !== 'HTTPS');

  const hasCompromisedNode = simState.nodes.some((n) => n.compromised);
  const activeBreachOpen = !mitigated && (hasCompromisedNode || hasDeliveredMalicious);

  for (const node of simState.nodes) {
    const cur = prev[node.id] ?? {
      cpuPercent: 5,
      connPoolPercent: 12,
      latencyMs: 8,
      exfiltratedMb: 0,
    };

    if (node.type === 'attacker') {
      next[node.id] = {
        cpuPercent: simState.packets.length > 0 ? 24 : 8,
        connPoolPercent: simState.packets.length > 0 ? 28 : 12,
        latencyMs: 8,
        exfiltratedMb: 0,
      };
      continue;
    }

    const xdpProtected = node.xdpActive || simState.nodes.some((n) => n.xdpActive);
    const underSaturation =
      !mitigated &&
      !xdpProtected &&
      (hasFloodTraffic || node.compromised || (hasDeliveredMalicious && simState.packets.length > 0));

    let cpu = cur.cpuPercent;
    let conn = cur.connPoolPercent;
    let latency = cur.latencyMs;
    let exfil = cur.exfiltratedMb;

    if (underSaturation) {
      cpu = Math.min(98, Math.max(cpu + 28, node.compromised ? 92 : 68));
      conn = Math.min(100, Math.max(conn + 32, hasFloodTraffic ? 88 : 64));
      latency = Math.min(2850, latency + 720);
    } else {
      cpu = Math.max(5, cpu - 20);
      conn = Math.max(12, conn - 24);
      latency = Math.max(8, latency - 650);
    }

    if (
      CROWN_JEWEL_NODE_TYPES.has(node.type) &&
      activeBreachOpen &&
      (node.compromised || hasDeliveredMalicious)
    ) {
      exfil = Math.min(MAX_EXFIL_MB, Number((exfil + 18.5).toFixed(1)));
    }

    next[node.id] = {
      cpuPercent: Math.round(cpu),
      connPoolPercent: Math.round(conn),
      latencyMs: Math.round(latency),
      exfiltratedMb: exfil,
    };
  }

  return next;
}

export function getTotalExfiltratedMb(
  telemetry: TelemetrySnapshot,
  nodes: NetworkNode[]
): number {
  let maxVal = 0;
  for (const n of nodes) {
    if (CROWN_JEWEL_NODE_TYPES.has(n.type)) {
      const val = telemetry[n.id]?.exfiltratedMb ?? 0;
      if (val > maxVal) maxVal = val;
    }
  }
  return maxVal;
}
