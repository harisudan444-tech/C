import { describe, it, expect } from 'vitest';
import {
  analyzeCtemExposure,
  applyRecommendedCtemHardening,
  computeNetFlowTopTalkers,
  computeShannonEntropy,
  detectEntropyAndBeaconing,
  generateNocIncidentMarkdown,
  profileHopLatency,
} from '../nocAnalytics';
import {
  resolveD3fendForAclRule,
  resolveD3fendForPolicyPreset,
  resolveD3fendForProtocol,
} from '../d3fendMapping';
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

  it('resolves official MITRE D3FEND countermeasure IDs for blocked protocols, ACLs, and NOC reports', () => {
    const sqliD3 = resolveD3fendForProtocol('SQLI', 'T1190');
    expect(sqliD3.map((d) => d.id)).toEqual(['D3-NTF', 'D3-ITF']);

    const ssrfD3 = resolveD3fendForProtocol('SSRF', 'T1190');
    expect(ssrfD3.map((d) => d.id)).toContain('D3-ITF');

    const dnsD3 = resolveD3fendForProtocol('DNS_TUNNEL', 'T1071.004');
    expect(dnsD3.map((d) => d.id)).toEqual(['D3-DNSAL', 'D3-DNSDL']);

    const arpD3 = resolveD3fendForProtocol('ARP_SPOOF', 'T1557');
    expect(arpD3.map((d) => d.id)).toContain('D3-ET');

    const lateralD3 = resolveD3fendForProtocol('LATERAL_MOVE', 'T1021');
    expect(lateralD3.map((d) => d.id)).toContain('D3-BDI');

    expect(resolveD3fendForPolicyPreset('quarantineHost').map((d) => d.id)).toContain('D3-BDI');
    expect(resolveD3fendForAclRule({ protocol: 'DNS_TUNNEL', action: 'DENY' }).map((d) => d.id)).toContain('D3-DNSAL');

    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: state.nodes.map((n) =>
        n.id === 'n-waf'
          ? { ...n, policies: { ...n.policies, blockOwaspSqliXss: true, enableDpi: true } }
          : n
      ),
    };
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'SQLI' });
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'DNS_TUNNEL' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);

    const blockedSqli = state.packetHistory.find((p) => p.protocol === 'SQLI');
    expect(blockedSqli?.verdict).toBe('blocked');
    expect(blockedSqli?.d3fendIds).toContain('D3-NTF');
    expect(blockedSqli?.d3fendIds).toContain('D3-ITF');

    const md = generateNocIncidentMarkdown(state, 1.1);
    expect(md).toContain('## 5. MITRE D3FEND Defensive Countermeasure Coverage');
    expect(md).toContain('D3-NTF · Network Traffic Filtering');
    expect(md).toContain('D3-DNSAL · DNS Allowlisting');
    expect(md).toContain('Blocked Packet D3FEND Attribution');
  });

  it('identifies CTEM crown-jewel attack paths, #1 choke-point node, and reduces exposure score after hardening', () => {
    const base = createInitialTopology('enterprise-dmz');
    // Strip perimeter defenses so multi-hop attack paths to crown-jewel DB are unmitigated
    const exposedState = {
      ...base,
      nodes: base.nodes.map((n) => ({
        ...n,
        wasmActive: false,
        xdpActive: false,
        policies: {
          blockOwaspSqliXss: false,
          dropExternal5432: false,
          blockCloudMetadata: false,
          enableDpi: false,
          quarantineHost: false,
          customAclRules: [],
        },
      })),
    };

    const before = analyzeCtemExposure(exposedState);
    expect(before.unmitigatedPaths.length).toBeGreaterThan(0);
    expect(before.exposureScore).toBeGreaterThan(0);
    expect(before.chokePoint).not.toBeNull();
    expect(before.chokePoint!.eliminatedPct).toBe(100);
    expect(['n-fw', 'n-waf']).toContain(before.chokePoint!.nodeId);

    const hardenedState = applyRecommendedCtemHardening(exposedState, before.chokePoint!.nodeId);
    const after = analyzeCtemExposure(hardenedState);
    expect(after.unmitigatedPaths.length).toBe(0);
    expect(after.exposureScore).toBe(0);
    expect(after.exposureScore).toBeLessThan(before.exposureScore);
  });
});
