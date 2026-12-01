import { describe, it, expect } from 'vitest';
import {
  createHardwareNode,
  createInitialTopology,
  spawnPacket,
  stepSimulation,
} from '../networkEngine';
import {
  createInitialSoarState,
  evaluateSoarPlaybooks,
  toggleSoarPlaybook,
} from '../soarEngine';

describe('Autonomous SOAR Playbook Engine', () => {
  it('Playbook 1 isolates source host, triggers .pcap snapshot, and tracks MTTD/MTTR on C2_BEACON', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'C2_BEACON',
    });

    state = stepSimulation(state, 20);

    const attacker = state.nodes.find((n) => n.id === 'n-att')!;
    expect(attacker.status).toBe('isolated');
    expect(attacker.policies.quarantineHost).toBe(true);
    expect(state.soar?.pcapSnapshotsTriggered).toBe(1);
    expect(state.soar?.auditLog.some((e) => e.playbookId === 'c2-containment')).toBe(true);
    expect(state.soar?.avgMttdMs).toBeGreaterThan(0);
    expect(state.soar?.avgMttrMs).toBeGreaterThan(0);
  });

  it('Playbook 2 injects dynamic DENY ACL onto perimeter firewall/WAF and raises CRITICAL SIEM ticket on honeypot probe', () => {
    const base = createInitialTopology('enterprise-dmz');
    const trap = createHardwareNode('honeypot', 460, 220, { id: 'n-trap' });
    const fw = base.nodes.find((n) => n.id === 'n-fw')!;
    let state = {
      ...base,
      nodes: [...base.nodes, trap],
      links: [
        ...base.links,
        {
          id: 'l-fw-trap',
          srcNodeId: fw.id,
          srcPort: fw.interfaces[1] || 'eth1',
          dstNodeId: trap.id,
          dstPort: trap.interfaces[0] || 'decoy0',
          medium: 'ethernet' as const,
          bandwidth: '1Gbps' as const,
          latencyMs: 1,
        },
      ],
    };

    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-trap',
      protocol: 'HTTPS',
    });
    state = stepSimulation(state, 20);

    const updatedFw = state.nodes.find((n) => n.id === 'n-fw')!;
    const updatedWaf = state.nodes.find((n) => n.id === 'n-waf')!;
    expect(updatedFw.policies.customAclRules.some((r) => r.action === 'DENY' && r.srcIp === '203.0.113.50')).toBe(true);
    expect(updatedWaf.policies.customAclRules.some((r) => r.action === 'DENY' && r.srcIp === '203.0.113.50')).toBe(true);
    expect(
      state.siemAlerts?.some((a) => a.severity === 'CRITICAL' && a.code === 'SOAR_HONEYPOT_TRIPWIRE')
    ).toBe(true);
  });

  it('Playbook 3 activates eBPF/XDP rate-limiting on perimeter nodes when SYN_FLOOD exceeds 15 pps', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'SYN_FLOOD',
    });

    state = evaluateSoarPlaybooks(state, { ppsOverride: 120 });

    const waf = state.nodes.find((n) => n.id === 'n-waf')!;
    const fw = state.nodes.find((n) => n.id === 'n-fw')!;
    expect(waf.xdpActive).toBe(true);
    expect(fw.xdpActive).toBe(true);
    expect(state.soar?.auditLog.some((e) => e.playbookId === 'syn-auto-shield')).toBe(true);
  });

  it('respects playbook enable/disable toggles', () => {
    let soar = createInitialSoarState();
    soar = toggleSoarPlaybook(soar, 'c2-containment');
    expect(soar.playbooks['c2-containment']).toBe(false);

    let state = createInitialTopology('enterprise-dmz');
    state = { ...state, soar };
    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'C2_BEACON',
    });
    state = stepSimulation(state, 20);

    const attacker = state.nodes.find((n) => n.id === 'n-att')!;
    expect(attacker.status).not.toBe('isolated');
    expect(state.soar?.pcapSnapshotsTriggered).toBe(0);
  });
});
