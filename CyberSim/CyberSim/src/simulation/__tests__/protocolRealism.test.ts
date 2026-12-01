import { describe, it, expect } from 'vitest';
import {
  createHardwareNode,
  createInitialTopology,
  findShortestPath,
  spawnPacket,
  stepSimulation,
  toggleLinkFault,
  triggerAptLateralPivot,
} from '../networkEngine';
import { buildPcapBytes } from '../pcapExporter';

describe('Sprint 9: L2–L4 Protocol Realism, APT Pivot & .pcap Export', () => {
  it('decrements TTL across L3 router/firewall hops and applies perimeter NAT translation', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'HTTPS',
    });

    for (let i = 0; i < 6; i++) {
      state = stepSimulation(state, 20);
    }

    const pkt = state.packetHistory[0];
    expect(pkt.verdict).toBe('delivered');
    expect(pkt.tcpState).toBe('ESTABLISHED');
    expect(pkt.ttl).toBeLessThan(64);
    expect(pkt.natSrcIp).toBe('10.0.1.1'); // Translated at NGFW perimeter
  });

  it('reroutes traffic around Admin DOWN links when a redundant path exists, or emits NO_ROUTE_TO_HOST', () => {
    const a = createHardwareNode('attacker', 50, 100, { id: 'n-a' });
    const r1 = createHardwareNode('router', 200, 50, { id: 'n-r1', ip: '10.0.1.1' });
    const r2 = createHardwareNode('router', 200, 200, { id: 'n-r2', ip: '10.0.2.1' });
    const web = createHardwareNode('web-server', 350, 100, { id: 'n-w', ip: '10.0.10.20' });

    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: [a, r1, r2, web],
      links: [
        { id: 'l-top-1', srcNodeId: 'n-a', srcPort: 'eth0', dstNodeId: 'n-r1', dstPort: 'wan0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 1 },
        { id: 'l-top-2', srcNodeId: 'n-r1', srcPort: 'lan0', dstNodeId: 'n-w', dstPort: 'eth0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 1 },
        { id: 'l-bot-1', srcNodeId: 'n-a', srcPort: 'eth0', dstNodeId: 'n-r2', dstPort: 'wan0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 1 },
        { id: 'l-bot-2', srcNodeId: 'n-r2', srcPort: 'lan0', dstNodeId: 'n-w', dstPort: 'eth0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 1 },
      ],
    };

    // Take primary top link DOWN -> should reroute via n-r2
    state = toggleLinkFault(state, 'l-top-1', 'down');
    const rerouted = findShortestPath(state.nodes, state.links, 'n-a', 'n-w');
    expect(rerouted).toEqual(['n-a', 'n-r2', 'n-w']);

    // Take backup link DOWN -> should record NO_ROUTE_TO_HOST
    state = toggleLinkFault(state, 'l-bot-1', 'down');
    state = spawnPacket(state, { srcNodeId: 'n-a', dstNodeId: 'n-w', protocol: 'HTTPS' });
    expect(state.packetHistory[0].verdict).toBe('blocked');
    expect(state.packetHistory[0].failureCode).toBe('NO_ROUTE_TO_HOST');
  });

  it('triggers ARP_TIMEOUT on VLAN mismatch without an L3 gateway', () => {
    const webA = createHardwareNode('web-server', 50, 100, { id: 'n-wa', vlan: 'VLAN 10' });
    const webB = createHardwareNode('web-server', 250, 100, { id: 'n-wb', vlan: 'VLAN 20', ip: '10.0.20.20' });

    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: [webA, webB],
      links: [
        { id: 'l-vlan', srcNodeId: 'n-wa', srcPort: 'eth0', dstNodeId: 'n-wb', dstPort: 'eth0', medium: 'ethernet', bandwidth: '1Gbps', latencyMs: 1 },
      ],
    };

    state = spawnPacket(state, { srcNodeId: 'n-wa', dstNodeId: 'n-wb', protocol: 'HTTPS' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);
    expect(state.packetHistory[0].verdict).toBe('blocked');
    expect(state.packetHistory[0].failureCode).toBe('ARP_TIMEOUT');
  });

  it('launches autonomous Stage 2 lateral pivot from a compromised internal host', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: state.nodes.map((n) =>
        n.id === 'n-web' ? { ...n, compromised: true, health: 40 } : n
      ),
    };

    state = triggerAptLateralPivot(state);
    expect(state.packets.length).toBeGreaterThanOrEqual(1);
    expect(state.packets.some((p) => p.srcNodeId === 'n-web' && p.dstNodeId === 'n-db')).toBe(true);
  });

  it('serializes captured frames into a valid little-endian Wireshark .pcap binary', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'SQLI' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);

    const pcap = buildPcapBytes(state.packetHistory);
    // Magic 0xa1b2c3d4 in little-endian: d4 c3 b2 a1
    expect(pcap[0]).toBe(0xd4);
    expect(pcap[1]).toBe(0xc3);
    expect(pcap[2]).toBe(0xb2);
    expect(pcap[3]).toBe(0xa1);
    // Version 2.4
    expect(pcap[4]).toBe(2);
    expect(pcap[6]).toBe(4);
    // LINKTYPE_ETHERNET = 1 at offset 20
    expect(pcap[20]).toBe(1);
    // Global header (24) + record header (16) + Ethernet/IPv4/TCP/Payload (> 54)
    expect(pcap.length).toBeGreaterThan(94);
  });
});
