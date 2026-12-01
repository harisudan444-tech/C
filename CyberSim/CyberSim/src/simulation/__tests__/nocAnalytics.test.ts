import { describe, it, expect } from 'vitest';
import {
  computeNetFlowTopTalkers,
  computeShannonEntropy,
  detectEntropyAndBeaconing,
  generateNocIncidentMarkdown,
  profileHopLatency,
} from '../nocAnalytics';
import { createInitialTopology, spawnPacket, stepSimulation } from '../networkEngine';

describe('Sprint 9.5: NOC Statistical Telemetry, Entropy & Path Profiling', () => {
  it('computes Shannon entropy accurately for low-entropy vs high-entropy payloads', () => {
    const low = computeShannonEntropy('AAAAAAAAAAAAAAAAAAAA');
    const high = computeShannonEntropy('a8f9K2mP7qZ1xW4vN0bR6cT3yL5jH9dG2sE');
    expect(low).toBe(0);
    expect(high).toBeGreaterThan(4.5);
  });

  it('ranks NetFlow top-talkers by bytes/packets and computes protocol breakdown', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'SQLI' });
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'SQLI' });
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-db', protocol: 'HTTPS' });

    const { topTalkers, protocolBreakdown } = computeNetFlowTopTalkers(state.packetHistory);
    expect(topTalkers[0].dstIp).toBe('10.0.10.20');
    expect(topTalkers[0].packets).toBe(2);
    expect(topTalkers[0].dominantProtocol).toBe('SQLI');
    expect(protocolBreakdown[0].protocol).toBe('SQLI');
    expect(protocolBreakdown[0].pct).toBe(67);
  });

  it('detects high-entropy DNS tunneling and periodic C2 beacon jitter', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'DNS_TUNNEL',
      payload: 'q9w8e7r6t5y4u3i2o1p0a9s8d7f6g5h4.exfil.c2.local',
    });
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'C2_BEACON' });
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'C2_BEACON' });

    const res = detectEntropyAndBeaconing(state.packetHistory);
    expect(res.maxEntropy).toBeGreaterThan(4.2);
    expect(res.anomalies.some((a) => a.mitreId === 'T1071.004')).toBe(true);
    expect(res.anomalies.some((a) => a.mitreId === 'T1071' && a.jitterMs !== null)).toBe(true);
  });

  it('profiles hop-by-hop latency, TTL decrement, NAT, Wasm eval time, and Markdown export', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: state.nodes.map((n) =>
        n.id === 'n-waf' ? { ...n, wasmActive: true, wasmScript: 'function inspectPacket(){return {action:"ALLOW"};}' } : n
      ),
    };
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-db', protocol: 'HTTPS' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);

    const { hops, totalLatencyMs } = profileHopLatency(state, 'n-att', 'n-db', 1.5);
    expect(hops.length).toBe(5);
    expect(hops.some((h) => h.wasmActive && h.wasmEvalMs === 1.5)).toBe(true);
    expect(hops[hops.length - 1].ttl).toBeLessThan(64);
    expect(totalLatencyMs).toBeGreaterThan(0);

    const md = generateNocIncidentMarkdown(state, 1.5);
    expect(md).toContain('# CyberSim NOC Incident & Security Audit Report');
    expect(md).toContain('Architecture Posture Score');
  });
});
