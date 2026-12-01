import {
  computePostureScore,
  findShortestPath,
  NetworkPacket,
  NetworkSimulationState,
  PacketProtocol,
} from './networkEngine';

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

  const lines: string[] = [
    `# CyberSim NOC Incident & Security Audit Report`,
    ``,
    `- **Generated:** ${new Date().toISOString()}`,
    `- **Topology Preset:** \`${state.presetId}\``,
    `- **Architecture Posture Score:** **${posture.score}% (Grade ${posture.grade})**`,
    `- **Traffic Totals:** Sent=${state.stats.totalSent} | Delivered=${state.stats.delivered} | Blocked=${state.stats.blocked} | Wasm Drops=${state.stats.wasmDrops || 0}`,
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
  ];
  return lines.join('\n');
}

export function downloadNocReport(
  state: NetworkSimulationState,
  avgWasmEvalMs = 0,
  filename = `cybersim-noc-report-${Date.now()}.md`
): void {
  const md = generateNocIncidentMarkdown(state, avgWasmEvalMs);
  const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
