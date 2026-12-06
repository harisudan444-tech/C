import {
  NetworkSimulationState,
  PacketProtocol,
  spawnPacket,
  updateNodeProperties,
} from './networkEngine';

export interface AdaptivePivotResult {
  pivoted: boolean;
  nextSimState: NetworkSimulationState;
  logMessage: string;
  newAttackerIp?: string;
  evasionProtocol?: PacketProtocol;
}

const ROTATION_IPS = [
  '198.51.100.77',
  '192.0.2.99',
  '203.0.113.211',
];

export function hasDeepDefense(
  simState: NetworkSimulationState,
  defenseEnabled: boolean
): boolean {
  if (defenseEnabled) return true;
  return simState.nodes.some(
    (n) =>
      (n.wasmActive && Boolean(n.wasmScript?.includes('decodeURIComponent'))) ||
      n.mtlsEnabled ||
      n.xdpActive
  );
}

export function evaluateAdaptiveAdversaryPivot(
  simState: NetworkSimulationState,
  defenseEnabled: boolean,
  pivotCount: number
): AdaptivePivotResult {
  if (hasDeepDefense(simState, defenseEnabled) || pivotCount >= ROTATION_IPS.length) {
    return {
      pivoted: false,
      nextSimState: simState,
      logMessage: '',
    };
  }

  const latestBlocked = simState.packetHistory.find((p) => p.verdict === 'blocked');
  const hasShallowAclBlock =
    Boolean(latestBlocked?.blockReason?.includes('ACL DENY')) ||
    simState.nodes.some((n) =>
      n.policies.customAclRules.some((r) => r.action === 'DENY')
    );

  if (!hasShallowAclBlock) {
    return {
      pivoted: false,
      nextSimState: simState,
      logMessage: '',
    };
  }

  const att = simState.nodes.find((n) => n.type === 'attacker');
  const dst =
    simState.nodes.find((n) => n.type === 'web-server') ||
    simState.nodes.find((n) => n.type === 'database') ||
    simState.nodes[simState.nodes.length - 1];

  if (!att || !dst) {
    return {
      pivoted: false,
      nextSimState: simState,
      logMessage: '',
    };
  }

  const newIp = ROTATION_IPS[pivotCount % ROTATION_IPS.length];
  const rotatedState = updateNodeProperties(simState, att.id, { ip: newIp });
  const evasionProtocol: PacketProtocol =
    pivotCount % 2 === 0 ? 'SQLI' : 'SSRF';
  const evasionPayload =
    evasionProtocol === 'SQLI'
      ? "admin%27%20OR%201%3D1--"
      : 'http://2852039166/latest/meta-data/';

  const nextSimState = spawnPacket(rotatedState, {
    srcNodeId: att.id,
    dstNodeId: dst.id,
    protocol: evasionProtocol,
    payload: evasionPayload,
  });

  return {
    pivoted: true,
    nextSimState,
    newAttackerIp: newIp,
    evasionProtocol,
    logMessage: `Adversary rotated IP (${att.ip} -> ${newIp}) & switched to URL-encoded ${evasionProtocol} evasion`,
  };
}
