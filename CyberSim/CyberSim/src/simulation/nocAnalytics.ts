import {
  computePostureScore,
  findShortestPath,
  NetworkNode,
  NetworkPacket,
  NetworkSimulationState,
  PacketProtocol,
} from './networkEngine';
import { collectActiveD3fendCoverage, resolveD3fendForProtocol } from './d3fendMapping';
import { computeSha256Hex } from './pcapExporter';
import { DEFAULT_XDP_CONFIG, XDP_ELIGIBLE_NODE_TYPES } from './wasmPacketHook';

export interface TopTalkerEntry {
  srcIp: string;
  dstIp: string;
  packets: number;
  bytes: number;
  dominantProtocol: PacketProtocol;
}

export interface ProtocolShare {
  protocol: PacketProtocol;
  count: number;
  pct: number;
}

export interface EntropyBeaconAnomaly {
  id: string;
  srcIp: string;
  dstIp: string;
  protocol: PacketProtocol;
  entropy: number;
  jitterMs: number | null;
  mitreId: string;
  reason: string;
}

export interface HopProfileEntry {
  hop: number;
  fromNodeId: string;
  fromHostname: string;
  toNodeId: string;
  toHostname: string;
  interfacePair: string;
  ttl: number;
  natIp: string | null;
  latencyMs: number;
  wasmActive: boolean;
  wasmEvalMs: number;
}

export function computeShannonEntropy(text: string): number {
  if (!text || text.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of text) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  const len = text.length;
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

export function computeNetFlowTopTalkers(packets: NetworkPacket[]): {
  topTalkers: TopTalkerEntry[];
  protocolBreakdown: ProtocolShare[];
} {
  const flowMap = new Map<
    string,
    { srcIp: string; dstIp: string; packets: number; bytes: number; protos: Map<PacketProtocol, number> }
  >();
  const protoCounts = new Map<PacketProtocol, number>();

  for (const pkt of packets) {
    const key = `${pkt.srcIp}->${pkt.dstIp}`;
    const bytes = (pkt.payload?.length || 0) + 54;
    const entry = flowMap.get(key) || {
      srcIp: pkt.srcIp,
      dstIp: pkt.dstIp,
      packets: 0,
      bytes: 0,
      protos: new Map<PacketProtocol, number>(),
    };
    entry.packets += 1;
    entry.bytes += bytes;
    entry.protos.set(pkt.protocol, (entry.protos.get(pkt.protocol) || 0) + 1);
    flowMap.set(key, entry);

    protoCounts.set(pkt.protocol, (protoCounts.get(pkt.protocol) || 0) + 1);
  }

  const topTalkers: TopTalkerEntry[] = Array.from(flowMap.values())
    .map((f) => {
      let dominant: PacketProtocol = 'HTTPS';
      let maxC = -1;
      for (const [p, c] of f.protos.entries()) {
        if (c > maxC) {
          maxC = c;
          dominant = p;
        }
      }
      return {
        srcIp: f.srcIp,
        dstIp: f.dstIp,
        packets: f.packets,
        bytes: f.bytes,
        dominantProtocol: dominant,
      };
    })
    .sort((a, b) => b.bytes - a.bytes || b.packets - a.packets)
    .slice(0, 8);

  const total = Math.max(1, packets.length);
  const protocolBreakdown: ProtocolShare[] = Array.from(protoCounts.entries())
    .map(([protocol, count]) => ({
      protocol,
      count,
      pct: Math.round((count / total) * 100),
    }))
    .sort((a, b) => b.count - a.count);

  return { topTalkers, protocolBreakdown };
}

export function detectEntropyAndBeaconing(packets: NetworkPacket[]): {
  maxEntropy: number;
  avgEntropy: number;
  anomalies: EntropyBeaconAnomaly[];
} {
  if (packets.length === 0) {
    return { maxEntropy: 0, avgEntropy: 0, anomalies: [] };
  }

  const entropies = packets.map((p) => computeShannonEntropy(p.payload || ''));
  const maxEntropy = Math.max(...entropies);
  const avgEntropy = Number(
    (entropies.reduce((a, b) => a + b, 0) / entropies.length).toFixed(2)
  );

  const anomalies: EntropyBeaconAnomaly[] = [];
  const beaconGroups = new Map<string, NetworkPacket[]>();

  packets.forEach((pkt, idx) => {
    const ent = entropies[idx];
    if (ent >= 4.2 || pkt.protocol === 'DNS_TUNNEL') {
      anomalies.push({
        id: `ent-${pkt.id}`,
        srcIp: pkt.srcIp,
        dstIp: pkt.dstIp,
        protocol: pkt.protocol,
        entropy: ent,
        jitterMs: null,
        mitreId: pkt.mitreId || 'T1071.004',
        reason: `High-entropy payload (${ent} bits/byte) indicates covert tunneling/exfiltration`,
      });
    }
    if (pkt.protocol === 'C2_BEACON') {
      const k = `${pkt.srcIp}->${pkt.dstIp}`;
      beaconGroups.set(k, [...(beaconGroups.get(k) || []), pkt]);
    }
  });

  for (const [key, list] of beaconGroups.entries()) {
    if (list.length >= 2) {
      const [srcIp, dstIp] = key.split('->');
      const seqDiffs: number[] = [];
      for (let i = 1; i < list.length; i++) {
        seqDiffs.push(Math.abs(list[i - 1].seq - list[i].seq));
      }
      const mean = seqDiffs.reduce((a, b) => a + b, 0) / seqDiffs.length;
      const variance =
        seqDiffs.reduce((acc, d) => acc + Math.pow(d - mean, 2), 0) / seqDiffs.length;
      const jitterMs = Number((Math.sqrt(variance) * 25).toFixed(1));
      anomalies.push({
        id: `c2-${key}`,
        srcIp,
        dstIp,
        protocol: 'C2_BEACON',
        entropy: computeShannonEntropy(list[0].payload || ''),
        jitterMs,
        mitreId: 'T1071',
        reason: `Periodic C2 beaconing detected (${list.length} callbacks, jitter ~${jitterMs}ms)`,
      });
    }
  }

  return { maxEntropy, avgEntropy, anomalies: anomalies.slice(0, 8) };
}

export function profileHopLatency(
  state: NetworkSimulationState,
  srcNodeId: string,
  dstNodeId: string,
  avgWasmEvalMs = 1.2
): { hops: HopProfileEntry[]; totalLatencyMs: number } {
  const path = findShortestPath(state.nodes, state.links, srcNodeId, dstNodeId);
  if (path.length < 2) return { hops: [], totalLatencyMs: 0 };

  const nodeMap = new Map(state.nodes.map((n) => [n.id, n]));
  const hops: HopProfileEntry[] = [];
  let ttl = 64;
  let totalLatencyMs = 0;

  for (let i = 0; i < path.length - 1; i++) {
    const a = nodeMap.get(path[i]);
    const b = nodeMap.get(path[i + 1]);
    if (!a || !b) continue;
    const link = state.links.find(
      (l) =>
        (l.srcNodeId === a.id && l.dstNodeId === b.id) ||
        (l.srcNodeId === b.id && l.dstNodeId === a.id)
    );
    const aPort = link ? (link.srcNodeId === a.id ? link.srcPort : link.dstPort) : 'eth0';
    const bPort = link ? (link.srcNodeId === b.id ? link.srcPort : link.dstPort) : 'eth0';
    const isL3 = b.type === 'router' || b.type === 'firewall' || b.type === 'vpn-gateway';
    if (isL3) ttl = Math.max(0, ttl - 1);
    const linkLatency = link?.latencyMs ?? 1;
    const wasmActive = Boolean(b.wasmActive && b.wasmScript);
    const wasmEvalMs = wasmActive ? Number(avgWasmEvalMs.toFixed(2)) : 0;
    totalLatencyMs += linkLatency + wasmEvalMs;

    hops.push({
      hop: i + 1,
      fromNodeId: a.id,
      fromHostname: a.hostname,
      toNodeId: b.id,
      toHostname: b.hostname,
      interfacePair: `${aPort} → ${bPort}`,
      ttl,
      natIp: isL3 ? b.ip : null,
      latencyMs: linkLatency,
      wasmActive,
      wasmEvalMs,
    });
  }

  return { hops, totalLatencyMs: Number(totalLatencyMs.toFixed(2)) };
}

export function generateNocIncidentMarkdown(
  state: NetworkSimulationState,
  avgWasmEvalMs = 0
): string {
  const posture = computePostureScore(state);
  const { topTalkers, protocolBreakdown } = computeNetFlowTopTalkers(state.packetHistory);
  const { maxEntropy, avgEntropy, anomalies } = detectEntropyAndBeaconing(state.packetHistory);
  const d3fendCoverage = collectActiveD3fendCoverage(state.nodes, state.packetHistory);
  const blockedPackets = state.packetHistory.filter((p) => p.verdict === 'blocked');

  const lines: string[] = [
    `# CyberSim NOC Incident & Security Audit Report`,
    ``,
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Topology Preset:** \`${state.presetId}\``,
    `- **Architecture Posture Score:** **${posture.score}% (Grade ${posture.grade})**`,
    `- **Traffic Totals:** Sent=${state.stats.totalSent} | Delivered=${state.stats.delivered} | Blocked=${state.stats.blocked} | XDP Drops=${state.stats.xdpDrops || 0} | Wasm Drops=${state.stats.wasmDrops || 0}`,
    `- **Payload Entropy:** Avg=${avgEntropy} bits/byte | Max=${maxEntropy} bits/byte | Avg Wasm Eval=${avgWasmEvalMs.toFixed(2)}ms`,
    ``,
    `## 1. Architecture Findings`,
    ...(posture.findings.length > 0
      ? posture.findings.map((f) => `- ${f}`)
      : ['- All perimeter, WAF, and SIEM segmentation checks passed.']),
    ``,
    `## 2. Protocol Distribution`,
    ...(protocolBreakdown.length > 0
      ? protocolBreakdown.map((p) => `- **${p.protocol}:** ${p.count} pkt(s) (${p.pct}%)`)
      : ['- No packets captured yet.']),
    ``,
    `## 3. NetFlow Top-Talkers`,
    ...(topTalkers.length > 0
      ? topTalkers.map(
          (t) => `- \`${t.srcIp}\` → \`${t.dstIp}\`: ${t.packets} pkt(s), ${t.bytes} bytes (${t.dominantProtocol})`
        )
      : ['- No active flows recorded.']),
    ``,
    `## 4. Entropy, Beaconing & SIEM Alerts`,
    ...(anomalies.length > 0
      ? anomalies.map((a) => `- [${a.mitreId}] \`${a.srcIp}\` → \`${a.dstIp}\`: ${a.reason}`)
      : ['- No entropy or C2 beacon anomalies flagged.']),
    ...(state.siemAlerts || []).slice(0, 10).map(
      (al) => `- [${al.timestamp}] **${al.severity} ${al.code}** (${al.sourceHostname}): ${al.message}`
    ),
    ``,
    `## 5. MITRE D3FEND Defensive Countermeasure Coverage`,
    ...(d3fendCoverage.length > 0
      ? d3fendCoverage.map(
          (d) =>
            `- **${d.id} · ${d.name}** (${d.tactic} | Counters: ${d.mitreAttackIds.join(', ')}) — [MITRE D3FEND](${d.url})`
        )
      : ['- No active D3FEND countermeasures enabled yet.']),
    ...(blockedPackets.length > 0
      ? [
          ``,
          `### Blocked Packet D3FEND Attribution`,
          ...blockedPackets.slice(0, 12).map((pkt) => {
            const mapped = resolveD3fendForProtocol(pkt.protocol, pkt.mitreId, pkt.blockReason);
            const badges = mapped.map((d) => `${d.id} (${d.name})`).join(', ');
            return `- Seq #${pkt.seq} \`${pkt.protocol}\` (${pkt.mitreId || 'N/A'}) → Mitigated by **${badges}**: ${pkt.blockReason || 'Blocked by policy'}`;
          }),
        ]
      : []),
    ``,
  ];
  return lines.join('\n');
}

export async function computeTopologyHash(state: NetworkSimulationState): Promise<string> {
  const canonical = JSON.stringify({
    presetId: state.presetId,
    nodes: state.nodes.map((n) => ({ id: n.id, type: n.type, ip: n.ip, cidr: n.cidr })),
    links: state.links.map((l) => ({
      id: l.id,
      srcNodeId: l.srcNodeId,
      dstNodeId: l.dstNodeId,
      tlsMode: l.tlsMode || 'classical',
    })),
  });
  return computeSha256Hex(canonical);
}

export async function generateNocIncidentMarkdownWithCustody(
  state: NetworkSimulationState,
  avgWasmEvalMs = 0,
  operatorId = 'cybersim-operator'
): Promise<{
  markdown: string;
  sha256: string;
  topologyHash: string;
  timestampUtc: string;
}> {
  const baseMd = generateNocIncidentMarkdown(state, avgWasmEvalMs);
  const sha256 = await computeSha256Hex(baseMd);
  const topologyHash = await computeTopologyHash(state);
  const timestampUtc = new Date().toISOString();

  const footer = [
    `## 6. Chain-of-Custody Verification Footer`,
    `- **Evidence SHA-256:** \`${sha256}\``,
    `- **Timestamp UTC:** \`${timestampUtc}\``,
    `- **Topology Hash:** \`${topologyHash}\``,
    `- **Operator ID:** \`${operatorId}\``,
    ``,
  ].join('\n');

  return {
    markdown: `${baseMd}\n${footer}`,
    sha256,
    topologyHash,
    timestampUtc,
  };
}

export async function downloadNocReport(
  state: NetworkSimulationState,
  avgWasmEvalMs = 0,
  filename = `cybersim-noc-report-${Date.now()}.md`,
  operatorId = 'cybersim-operator'
): Promise<{ sha256: string; topologyHash: string; filename: string; timestampUtc: string }> {
  const { markdown, sha256, topologyHash, timestampUtc } =
    await generateNocIncidentMarkdownWithCustody(state, avgWasmEvalMs, operatorId);
  const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
  return { sha256, topologyHash, filename, timestampUtc };
}

export interface CtemAttackPath {
  id: string;
  entryNodeId: string;
  crownJewelId: string;
  nodeIds: string[];
  labels: string[];
  exposedPorts: number[];
}

export interface CtemChokePoint {
  nodeId: string;
  hostname: string;
  type: string;
  eliminatedPaths: number;
  eliminatedPct: number;
  recommendation: string;
}

export interface CtemExposureAnalysis {
  exposureScore: number; // 0-100, lower is safer
  unmitigatedPaths: CtemAttackPath[];
  totalPathsEvaluated: number;
  chokePoint: CtemChokePoint | null;
  crownJewelIds: string[];
}

function isL3Gateway(node: NetworkNode): boolean {
  return (
    node.type === 'router' ||
    node.type === 'firewall' ||
    node.type === 'vpn-gateway' ||
    node.type === 'load-balancer'
  );
}

function isNodeMitigatingPath(node: NetworkNode, crownJewelType: string): boolean {
  if (node.policies.quarantineHost || node.status === 'isolated') return true;
  if (node.wasmActive || node.xdpActive) return true;
  if (node.policies.customAclRules.some((r) => r.action === 'DENY')) return true;
  if (node.policies.blockOwaspSqliXss && node.policies.enableDpi) return true;
  if (crownJewelType === 'database' && node.policies.dropExternal5432) return true;
  return false;
}

/**
 * Continuous Threat Exposure Management (CTEM) Crown-Jewel Reachability & Choke-Point Solver.
 */
export function analyzeCtemExposure(state: NetworkSimulationState): CtemExposureAnalysis {
  const nodeMap = new Map(state.nodes.map((n) => [n.id, n]));
  const entryNodes = state.nodes.filter(
    (n) => n.type === 'attacker' || n.securityZone === 'External WAN'
  );
  const crownJewels = state.nodes.filter(
    (n) => n.type === 'database' || n.type === 'iam-idp'
  );
  const crownJewelIds = crownJewels.map((j) => j.id);

  if (entryNodes.length === 0 || crownJewels.length === 0) {
    return {
      exposureScore: 0,
      unmitigatedPaths: [],
      totalPathsEvaluated: 0,
      chokePoint: null,
      crownJewelIds,
    };
  }

  // Build adjacency list over UP links & valid VLAN boundaries
  const adj = new Map<string, string[]>();
  for (const n of state.nodes) adj.set(n.id, []);
  for (const link of state.links) {
    if (link.adminUp === false || link.faultMode === 'down') continue;
    const a = nodeMap.get(link.srcNodeId);
    const b = nodeMap.get(link.dstNodeId);
    if (!a || !b) continue;
    if (!isL3Gateway(a) && !isL3Gateway(b) && a.vlan && b.vlan && a.vlan !== b.vlan) {
      continue;
    }
    adj.get(a.id)?.push(b.id);
    adj.get(b.id)?.push(a.id);
  }

  let totalPathsEvaluated = 0;
  const unmitigatedPaths: CtemAttackPath[] = [];

  for (const entry of entryNodes) {
    for (const jewel of crownJewels) {
      if (entry.id === jewel.id) continue;
      if (jewel.listeningPorts.length === 0 || jewel.policies.quarantineHost) continue;

      // DFS simple paths up to depth 8
      const stack: Array<{ current: string; path: string[] }> = [
        { current: entry.id, path: [entry.id] },
      ];
      let pairPaths = 0;

      while (stack.length > 0 && pairPaths < 24) {
        const { current, path } = stack.pop()!;
        if (current === jewel.id) {
          pairPaths += 1;
          totalPathsEvaluated += 1;
          const mitigated = path.some((nid, idx) => {
            if (idx === 0) return false;
            const n = nodeMap.get(nid);
            return n ? isNodeMitigatingPath(n, jewel.type) : false;
          });
          if (!mitigated) {
            unmitigatedPaths.push({
              id: `ctem-${entry.id}-${jewel.id}-${unmitigatedPaths.length + 1}`,
              entryNodeId: entry.id,
              crownJewelId: jewel.id,
              nodeIds: path,
              labels: path.map((id) => nodeMap.get(id)?.hostname || id),
              exposedPorts: [...jewel.listeningPorts],
            });
          }
          continue;
        }
        if (path.length >= 8) continue;
        const neighbors = adj.get(current) || [];
        for (const nextId of neighbors) {
          if (!path.includes(nextId)) {
            stack.push({ current: nextId, path: [...path, nextId] });
          }
        }
      }
    }
  }

  // Identify #1 Choke-Point Node
  const counts = new Map<string, number>();
  for (const p of unmitigatedPaths) {
    // Prefer intermediate nodes; fallback to jewel if direct link
    const candidates = p.nodeIds.length > 2 ? p.nodeIds.slice(1, -1) : p.nodeIds.slice(1);
    const seenInPath = new Set<string>();
    for (const id of candidates) {
      if (seenInPath.has(id)) continue;
      seenInPath.add(id);
      counts.set(id, (counts.get(id) || 0) + 1);
    }
  }

  let chokePoint: CtemChokePoint | null = null;
  if (counts.size > 0 && unmitigatedPaths.length > 0) {
    const priorityRank = (type: string) =>
      type === 'firewall' || type === 'waf'
        ? 3
        : type === 'router' || type === 'load-balancer'
          ? 2
          : 1;

    let bestId = '';
    let bestCount = -1;
    let bestRank = -1;
    for (const [id, count] of counts.entries()) {
      const node = nodeMap.get(id);
      const rank = node ? priorityRank(node.type) : 0;
      if (count > bestCount || (count === bestCount && rank > bestRank)) {
        bestId = id;
        bestCount = count;
        bestRank = rank;
      }
    }
    const bestNode = nodeMap.get(bestId);
    if (bestNode) {
      const eliminatedPct = Math.round((bestCount / unmitigatedPaths.length) * 100);
      chokePoint = {
        nodeId: bestNode.id,
        hostname: bestNode.hostname,
        type: bestNode.type,
        eliminatedPaths: bestCount,
        eliminatedPct,
        recommendation: XDP_ELIGIBLE_NODE_TYPES.has(bestNode.type)
          ? `Enable OWASP/DPI + DB Port Guard + XDP Fast-Path on ${bestNode.hostname}`
          : `Enable OWASP/DPI + DB Port Guard on ${bestNode.hostname}`,
      };
    }
  }

  const exposedPortCount = new Set(unmitigatedPaths.flatMap((p) => p.exposedPorts)).size;
  const exposureScore =
    unmitigatedPaths.length === 0
      ? 0
      : Math.min(100, unmitigatedPaths.length * 24 + exposedPortCount * 8);

  return {
    exposureScore,
    unmitigatedPaths,
    totalPathsEvaluated,
    chokePoint,
    crownJewelIds,
  };
}

export function applyRecommendedCtemHardening(
  state: NetworkSimulationState,
  chokePointNodeId: string
): NetworkSimulationState {
  return {
    ...state,
    nodes: state.nodes.map((n) => {
      if (n.id !== chokePointNodeId) return n;
      const enableXdp = XDP_ELIGIBLE_NODE_TYPES.has(n.type);
      return {
        ...n,
        xdpActive: enableXdp ? true : n.xdpActive,
        xdpConfig: enableXdp ? n.xdpConfig || { ...DEFAULT_XDP_CONFIG } : n.xdpConfig,
        policies: {
          ...n.policies,
          blockOwaspSqliXss: true,
          dropExternal5432: true,
          blockCloudMetadata: true,
          enableDpi: true,
        },
      };
    }),
  };
}
