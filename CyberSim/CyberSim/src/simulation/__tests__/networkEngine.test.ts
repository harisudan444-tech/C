import { describe, it, expect } from 'vitest';
import {
  computePostureScore,
  createHardwareNode,
  createInitialTopology,
  EQUIPMENT_CATALOG,
  findShortestPath,
  getReachableBlastRadius,
  isValidCidr,
  isValidIpv4,
  removeNodeCascade,
  runDeviceCliCommand,
  spawnPacket,
  stepSimulation,
  toggleLinkTlsMode,
  updateNodeProperties,
} from '../networkEngine';

describe('Sprint 7 & 7.5: Discrete-Event Network & Packet Simulation Engine', () => {
  it('computes shortest multi-hop path across routers, firewalls, WAF, and servers', () => {
    const state = createInitialTopology('enterprise-dmz');
    const path = findShortestPath(state.nodes, state.links, 'n-att', 'n-db');
    expect(path).toEqual(['n-att', 'n-rtr', 'n-fw', 'n-waf', 'n-web', 'n-db']);
  });

  it('delivers HTTPS packets end-to-end across multiple hops when stepped to completion', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'HTTPS',
    });
    expect(state.packets.length).toBe(1);
    expect(state.stats.totalSent).toBe(1);

    for (let i = 0; i < 6; i++) {
      state = stepSimulation(state, 20);
    }

    expect(state.packets.length).toBe(0);
    expect(state.stats.delivered).toBe(1);
    expect(state.stats.blocked).toBe(0);
    expect(state.packetHistory[0].verdict).toBe('delivered');
  });

  it('blocks SQLI packets when WAF OWASP SQLi/XSS protection is enabled', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: state.nodes.map((n) =>
        n.id === 'n-waf'
          ? { ...n, policies: { ...n.policies, blockOwaspSqliXss: true } }
          : n
      ),
    };

    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-db',
      protocol: 'SQLI',
    });

    for (let i = 0; i < 6; i++) {
      state = stepSimulation(state, 20);
    }

    expect(state.stats.blocked).toBe(1);
    expect(state.stats.delivered).toBe(0);
    expect(state.packetHistory[0].verdict).toBe('blocked');
    expect(state.packetHistory[0].blockedByNodeId).toBe('n-waf');
  });

  it('enforces live iptables DROP rules added via the interactive device CLI', () => {
    let state = createInitialTopology('enterprise-dmz');
    const cliRes = runDeviceCliCommand(
      state,
      'n-fw',
      'iptables -A INPUT -s 203.0.113.50 -j DROP'
    );
    expect(cliRes.nextState).toBeDefined();
    state = cliRes.nextState!;

    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'HTTPS',
    });

    for (let i = 0; i < 6; i++) {
      state = stepSimulation(state, 20);
    }

    expect(state.stats.blocked).toBe(1);
    expect(state.packetHistory[0].blockedByNodeId).toBe('n-fw');
  });

  it('cascades node deletion to connected links and in-flight packets', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-db',
      protocol: 'HTTPS',
    });
    expect(state.links.some((l) => l.srcNodeId === 'n-waf' || l.dstNodeId === 'n-waf')).toBe(true);
    expect(state.packets.length).toBe(1);

    state = removeNodeCascade(state, 'n-waf');
    expect(state.nodes.some((n) => n.id === 'n-waf')).toBe(false);
    expect(state.links.some((l) => l.srcNodeId === 'n-waf' || l.dstNodeId === 'n-waf')).toBe(false);
    expect(state.packets.length).toBe(0);
  });

  it('updates custom hardware properties (IP, VLAN, zone, OS, ports) and validates IPv4/CIDR', () => {
    expect(isValidIpv4('10.0.10.25')).toBe(true);
    expect(isValidIpv4('999.0.0.1')).toBe(false);
    expect(isValidCidr('10.0.10.0/24')).toBe(true);
    expect(isValidCidr('10.0.10.0/99')).toBe(false);

    let state = createInitialTopology('enterprise-dmz');
    state = updateNodeProperties(state, 'n-web', {
      hostname: 'DMZ-APP-CUSTOM',
      ip: '10.0.50.15',
      cidr: '10.0.50.0/24',
      vlan: 'VLAN 50',
      securityZone: 'DMZ',
      osFirmware: 'Ubuntu 24.04 LTS',
      listeningPorts: [443, 8443],
    });

    const updated = state.nodes.find((n) => n.id === 'n-web')!;
    expect(updated.hostname).toBe('DMZ-APP-CUSTOM');
    expect(updated.ip).toBe('10.0.50.15');
    expect(updated.vlan).toBe('VLAN 50');
    expect(updated.listeningPorts).toEqual([443, 8443]);
  });

  it('evaluates custom CIDR ACL rules (DENY with CIDR prefix)', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = updateNodeProperties(state, 'n-fw', {
      policies: {
        ...state.nodes.find((n) => n.id === 'n-fw')!.policies,
        customAclRules: [
          {
            id: 'r-cidr',
            action: 'DENY',
            srcIp: '203.0.113.0/24',
            dstPort: '443',
            protocol: 'HTTP',
            description: 'Block WAN /24 HTTP(S)',
          },
        ],
      },
    });

    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'HTTPS',
    });

    for (let i = 0; i < 6; i++) {
      state = stepSimulation(state, 20);
    }

    expect(state.stats.blocked).toBe(1);
    expect(state.packetHistory[0].blockedByNodeId).toBe('n-fw');
  });

  it('supports all 13 hardware types, honeypot DECEPTION_TRIGGERED SIEM alerts, interface RX/TX counters, and blast radius', () => {
    expect(EQUIPMENT_CATALOG.length).toBe(13);
    const lb = createHardwareNode('load-balancer', 100, 100, { id: 'n-lb' });
    const idp = createHardwareNode('iam-idp', 200, 100, { id: 'n-idp' });
    const vpn = createHardwareNode('vpn-gateway', 300, 100, { id: 'n-vpn' });
    const trap = createHardwareNode('honeypot', 400, 100, { id: 'n-trap' });
    const att = createHardwareNode('attacker', 50, 100, { id: 'n-red' });

    expect(lb.interfaces).toEqual(['vip0', 'pool0', 'pool1']);
    expect(idp.interfaces).toEqual(['eth0', 'mgmt0']);
    expect(vpn.interfaces).toEqual(['wan0', 'tunnel0']);
    expect(trap.interfaces).toEqual(['decoy0']);

    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: [att, lb, trap, idp],
      links: [
        { id: 'lx1', srcNodeId: 'n-red', srcPort: 'eth0', dstNodeId: 'n-lb', dstPort: 'vip0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 1 },
        { id: 'lx2', srcNodeId: 'n-lb', srcPort: 'pool0', dstNodeId: 'n-trap', dstPort: 'decoy0', medium: 'ethernet', bandwidth: '1Gbps', latencyMs: 1 },
        { id: 'lx3', srcNodeId: 'n-lb', srcPort: 'pool1', dstNodeId: 'n-idp', dstPort: 'eth0', medium: 'ethernet', bandwidth: '1Gbps', latencyMs: 1 },
      ],
    };

    const blast = getReachableBlastRadius(state.nodes, state.links, 'n-red');
    expect(blast.reachableNodeIds).toEqual(expect.arrayContaining(['n-lb', 'n-trap', 'n-idp']));
    expect(blast.exposedPorts).toContain(389);

    state = spawnPacket(state, {
      srcNodeId: 'n-red',
      dstNodeId: 'n-trap',
      protocol: 'C2_BEACON',
    });

    for (let i = 0; i < 6; i++) {
      state = stepSimulation(state, 20);
    }

    expect(state.siemAlerts?.some((a) => a.code === 'DECEPTION_TRIGGERED')).toBe(true);
    expect(state.interfaceStats?.['n-red:eth0']?.tx).toBeGreaterThanOrEqual(1);
    expect(state.interfaceStats?.['n-trap:decoy0']?.rx).toBeGreaterThanOrEqual(1);
  });

  it('computes Architecture Posture Score and tracks stateful NAT sessions', () => {
    let state = createInitialTopology('enterprise-dmz');
    const baseAudit = computePostureScore(state);
    expect(baseAudit.score).toBeGreaterThanOrEqual(75);

    // Add a direct WAN-to-DB link and verify penalty
    const badState = {
      ...state,
      links: [
        ...state.links,
        {
          id: 'l-bad',
          srcNodeId: 'n-att',
          srcPort: 'eth0',
          dstNodeId: 'n-db',
          dstPort: 'eth0',
          medium: 'fiber' as const,
          bandwidth: '10Gbps' as const,
          latencyMs: 1,
        },
      ],
    };
    const penalized = computePostureScore(badState);
    expect(penalized.score).toBeLessThan(baseAudit.score);
    expect(penalized.findings.some((f) => f.includes('Direct WAN-to-Vault'))).toBe(true);

    // Verify stateful NAT session tracking (ESTABLISHED)
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'HTTPS' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);
    expect(state.natSessions?.[0]?.state).toBe('ESTABLISHED');
  });

  it('supports llm-gateway guardrail blocking and Post-Quantum ML-KEM-768 link encryption', () => {
    const att = createHardwareNode('attacker', 50, 100, { id: 'n-att' });
    const rtr = createHardwareNode('router', 200, 100, { id: 'n-rtr' });
    const llm = createHardwareNode('llm-gateway', 350, 100, {
      id: 'n-llm',
      policies: {
        blockOwaspSqliXss: true,
        dropExternal5432: false,
        blockCloudMetadata: false,
        enableDpi: true,
        quarantineHost: false,
        customAclRules: [],
      },
    });
    const db = createHardwareNode('database', 500, 100, { id: 'n-db' });

    expect(llm.interfaces).toEqual(['api0', 'model0']);

    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: [att, rtr, llm, db],
      links: [
        { id: 'lq1', srcNodeId: 'n-att', srcPort: 'eth0', dstNodeId: 'n-rtr', dstPort: 'wan0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 1, tlsMode: 'classical' },
        { id: 'lq2', srcNodeId: 'n-rtr', srcPort: 'dmz0', dstNodeId: 'n-llm', dstPort: 'api0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 1 },
        { id: 'lq3', srcNodeId: 'n-llm', srcPort: 'model0', dstNodeId: 'n-db', dstPort: 'eth0', medium: 'ethernet', bandwidth: '1Gbps', latencyMs: 1 },
      ],
    };

    // 1. Classical TLS triggers PQC_VULNERABLE on QUANTUM_PROBE
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-db', protocol: 'QUANTUM_PROBE' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);
    expect(state.siemAlerts?.some((a) => a.code === 'PQC_VULNERABLE')).toBe(true);
    expect(state.packetHistory.find((p) => p.protocol === 'QUANTUM_PROBE')?.pqcStatus).toBe('PQC_VULNERABLE');

    // 2. Upgrade router links to Hybrid Post-Quantum (X25519MLKEM768)
    state = toggleLinkTlsMode(state, 'lq1');
    state = toggleLinkTlsMode(state, 'lq2');
    expect(state.links.find((l) => l.id === 'lq1')?.tlsMode).toBe('pqc-hybrid');
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-db', protocol: 'QUANTUM_PROBE' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);
    expect(state.packetHistory[0].pqcStatus).toBe('QUANTUM_SAFE');

    // 3. LLM Gateway blocks PROMPT_INJECTION and MODEL_EXFIL
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-db', protocol: 'PROMPT_INJECTION' });
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-db', protocol: 'MODEL_EXFIL' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);
    const inj = state.packetHistory.find((p) => p.protocol === 'PROMPT_INJECTION');
    const exfil = state.packetHistory.find((p) => p.protocol === 'MODEL_EXFIL');
    expect(inj?.verdict).toBe('blocked');
    expect(exfil?.verdict).toBe('blocked');
  });
});
