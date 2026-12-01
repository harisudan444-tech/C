import { wasmEngine } from '@/sandbox/wasmEngine';
import {
  computePostureScore,
  NetworkNode,
  NetworkPacket,
  NetworkSimulationState,
} from './networkEngine';

export interface WasmPacketVerdict {
  action: 'ALLOW' | 'DROP' | 'ALERT';
  reason: string;
  executionTimeMs?: number;
  memoryUsedBytes?: number;
  fallback?: boolean;
}

export interface WasmDpiTemplate {
  id: string;
  label: string;
  description: string;
  code: string;
}

export interface NetworkWinConditions {
  minPostureScore: number;
  maxCompromisedNodes: number;
  requiredBlockedAttacks: number;
}

export interface WinConditionStatus {
  passed: boolean;
  postureScore: number;
  compromisedCount: number;
  blockedCount: number;
  postureOk: boolean;
  compromisedOk: boolean;
  blockedOk: boolean;
}

export const DEFAULT_WASM_PACKET_SCRIPT = `function inspectPacket(packet, node) {
  // packet: { srcIp, dstIp, srcPort, dstPort, protocol, httpMethod, payload, mitreId }
  // node: { id, label, type, ipAddress, zone }
  if (packet.protocol === 'SQLI' || /UNION\\s+SELECT|OR\\s+'1'='1/i.test(packet.payload)) {
    return { action: 'DROP', reason: 'Wasm DPI blocked SQLi payload on ' + node.label };
  }
  return { action: 'ALLOW', reason: 'Clean traffic' };
}`;

export const WASM_DPI_TEMPLATES: WasmDpiTemplate[] = [
  {
    id: 'sqli-union',
    label: 'Block SQLi & UNION Payloads',
    description: 'Drops SQL injection tautologies and UNION SELECT queries at L7.',
    code: DEFAULT_WASM_PACKET_SCRIPT,
  },
  {
    id: 'ssrf-imds',
    label: 'Drop Cloud Metadata 169.254.169.254 SSRF',
    description: 'Blocks SSRF probes targeting AWS/GCP link-local metadata endpoints.',
    code: `function inspectPacket(packet, node) {
  if (packet.protocol === 'SSRF' || /169\\.254\\.169\\.254|latest\\/meta-data/i.test(packet.payload)) {
    return { action: 'DROP', reason: 'Wasm DPI blocked IMDSv1 SSRF on ' + node.label };
  }
  return { action: 'ALLOW', reason: 'No SSRF indicator' };
}`,
  },
  {
    id: 'dns-entropy',
    label: 'Detect Base32 DNS Tunneling Entropy',
    description: 'Alerts or drops high-entropy DNS_TUNNEL exfiltration queries.',
    code: `function inspectPacket(packet, node) {
  if (packet.protocol === 'DNS_TUNNEL' || /[a-z0-9]{12,}\\.exfil\\./i.test(packet.payload)) {
    return { action: 'ALERT', reason: 'High-entropy DNS tunnel detected by ' + node.label };
  }
  return { action: 'ALLOW', reason: 'Normal DNS query' };
}`,
  },
  {
    id: 'jwt-zero-trust',
    label: 'Zero-Trust JWT Header Enforcement',
    description: 'Drops unsigned alg:none tokens and alerts on C2_BEACON traffic.',
    code: `function inspectPacket(packet, node) {
  if (/"alg"\\s*:\\s*"none"/i.test(packet.payload)) {
    return { action: 'DROP', reason: 'Rejected insecure alg:none JWT at ' + node.label };
  }
  if (packet.protocol === 'C2_BEACON') {
    return { action: 'DROP', reason: 'Zero-Trust DPI dropped C2 beacon on ' + node.label };
  }
  return { action: 'ALLOW', reason: 'Zero-Trust check passed' };
}`,
  },
  {
    id: 'iam-jwt-guard',
    label: 'IAM / IdP JWT & Credential Guard',
    description: 'For iam-idp: drops alg:none JWTs and credential-stuffing bursts.',
    code: `function inspectPacket(packet, node) {
  if (/"alg"\\s*:\\s*"none"/i.test(packet.payload) || /password=.*1234|admin'\\s*--/i.test(packet.payload)) {
    return { action: 'DROP', reason: 'IAM Guard blocked forged JWT / credential attack on ' + node.label };
  }
  return { action: 'ALLOW', reason: 'Identity token valid' };
}`,
  },
  {
    id: 'vpn-tunnel-enforcer',
    label: 'VPN Tunnel Cipher & Auth Enforcer',
    description: 'For vpn-gateway: drops unencrypted or unauthorized WAN tunnel probes.',
    code: `function inspectPacket(packet, node) {
  if (packet.srcIp.indexOf('203.') === 0 && packet.protocol !== 'HTTPS') {
    return { action: 'DROP', reason: 'VPN Concentrator dropped unauthenticated WAN ' + packet.protocol + ' on ' + node.label };
  }
  return { action: 'ALLOW', reason: 'Encrypted tunnel verified' };
}`,
  },
  {
    id: 'lb-rate-limiter',
    label: 'L7 Load Balancer Volumetric Rate Limiter',
    description: 'For load-balancer: drops SYN_FLOOD and volumetric burst attacks.',
    code: `function inspectPacket(packet, node) {
  if (packet.protocol === 'SYN_FLOOD' || /Flood Burst/i.test(packet.payload)) {
    return { action: 'DROP', reason: 'L7 Load Balancer rate-limited SYN_FLOOD on ' + node.label };
  }
  return { action: 'ALLOW', reason: 'Traffic within burst threshold' };
}`,
  },
  {
    id: 'honeypot-canary',
    label: 'Deception Honeypot Canary & SIEM Forwarder',
    description: 'For honeypot: emits ALERT with canary telemetry to connected SIEM.',
    code: `function inspectPacket(packet, node) {
  return {
    action: 'ALERT',
    reason: 'CANARY TRAP on ' + node.label + ': ' + packet.protocol + ' from ' + packet.srcIp
  };
}`,
  },
];

export async function evaluatePacketWithWasm(
  scriptSource: string,
  packet: Pick<
    NetworkPacket,
    'srcIp' | 'dstIp' | 'srcPort' | 'dstPort' | 'protocol' | 'httpMethod' | 'payload' | 'mitreId'
  >,
  node: Pick<NetworkNode, 'id' | 'hostname' | 'type' | 'ip' | 'securityZone'>
): Promise<WasmPacketVerdict> {
  if (!scriptSource || !scriptSource.trim()) {
    return { action: 'ALLOW', reason: 'No Wasm script attached', fallback: true };
  }

  const packetArg = JSON.stringify({
    srcIp: packet.srcIp,
    dstIp: packet.dstIp,
    srcPort: packet.srcPort,
    dstPort: packet.dstPort,
    protocol: packet.protocol,
    httpMethod: packet.httpMethod,
    payload: packet.payload,
    mitreId: packet.mitreId,
  });

  const nodeArg = JSON.stringify({
    id: node.id,
    label: node.hostname,
    type: node.type,
    ipAddress: node.ip,
    zone: node.securityZone || 'DMZ',
  });

  const runnerCode = `
${scriptSource}
if (typeof inspectPacket !== 'function') {
  throw new Error('inspectPacket(packet, node) function is not defined');
}
const __verdict = inspectPacket(${packetArg}, ${nodeArg});
JSON.stringify(__verdict || { action: 'ALLOW', reason: 'Empty verdict' });
`;

  try {
    const res = await wasmEngine.execute(runnerCode, {
      timeoutMs: 300,
      memoryLimitBytes: 16 * 1024 * 1024,
    });
    if (res.crashed || res.timedOut) {
      return {
        action: 'ALLOW',
        reason: res.stderr[0] || 'Wasm script fallback (timeout/error)',
        executionTimeMs: res.executionTimeMs,
        memoryUsedBytes: res.memoryUsedBytes,
        fallback: true,
      };
    }
    const parsed = JSON.parse(String(res.returnValue || '{}')) as Partial<WasmPacketVerdict>;
    const action =
      parsed.action === 'DROP' || parsed.action === 'ALERT' ? parsed.action : 'ALLOW';
    return {
      action,
      reason: String(parsed.reason || `Wasm DPI verdict: ${action}`),
      executionTimeMs: res.executionTimeMs,
      memoryUsedBytes: res.memoryUsedBytes,
      fallback: false,
    };
  } catch {
    return {
      action: 'ALLOW',
      reason: 'Wasm execution fallback',
      fallback: true,
    };
  }
}

export function evaluateNetworkWinConditions(
  state: NetworkSimulationState,
  winConditions: NetworkWinConditions
): WinConditionStatus {
  const posture = computePostureScore(state);
  const compromisedCount = state.nodes.filter((n) => n.compromised).length;
  const blockedCount = state.stats.blocked;

  const postureOk = posture.score >= winConditions.minPostureScore;
  const compromisedOk = compromisedCount <= winConditions.maxCompromisedNodes;
  const blockedOk = blockedCount >= winConditions.requiredBlockedAttacks;

  return {
    passed: postureOk && compromisedOk && blockedOk,
    postureScore: posture.score,
    compromisedCount,
    blockedCount,
    postureOk,
    compromisedOk,
    blockedOk,
  };
}
