import { describe, expect, it } from 'vitest';
import { getAttackTopologyPreset } from '@/data/attackTopologies';
import {
  createInitialTopology,
  NetworkSimulationState,
  spawnPacket,
} from '@/simulation/networkEngine';
import {
  createInitialTelemetry,
  getTotalExfiltratedMb,
  stepTelemetryMetrics,
} from '@/simulation/telemetryMetrics';

function buildState(attackId: string): NetworkSimulationState {
  const preset = getAttackTopologyPreset(attackId);
  const base = createInitialTopology('enterprise-dmz');
  return {
    ...base,
    nodes: preset.nodes.map((n) => ({
      ...n,
      interfaces: [...n.interfaces],
      listeningPorts: [...n.listeningPorts],
      policies: { ...n.policies, customAclRules: [...n.policies.customAclRules] },
    })),
    links: preset.links.map((l) => ({ ...l })),
    packets: [],
    packetHistory: [],
  };
}

describe('telemetryMetrics (Live Infrastructure Telemetry & Blast Radius)', () => {
  it('saturates CPU, connection pool, and latency under unmitigated SYN_FLOOD and recovers under eBPF/XDP', () => {
    const state = buildState('syn-flood');
    const att = state.nodes.find((n) => n.type === 'attacker')!;
    const target = state.nodes.find((n) => n.type === 'web-server') || state.nodes[state.nodes.length - 1];

    const floodedState = spawnPacket(state, {
      srcNodeId: att.id,
      dstNodeId: target.id,
      protocol: 'SYN_FLOOD',
      payload: 'SYN_FLOOD_BURST',
    });

    let snap = createInitialTelemetry(floodedState.nodes);
    expect(snap[target.id].cpuPercent).toBe(5);
    expect(snap[target.id].connPoolPercent).toBe(12);
    expect(snap[target.id].latencyMs).toBe(8);

    // Step twice under unmitigated flood
    snap = stepTelemetryMetrics(snap, floodedState, false);
    snap = stepTelemetryMetrics(snap, floodedState, false);
    expect(snap[target.id].cpuPercent).toBeGreaterThanOrEqual(92);
    expect(snap[target.id].connPoolPercent).toBeGreaterThanOrEqual(96);
    expect(snap[target.id].latencyMs).toBeGreaterThan(1000);

    // Enable eBPF/XDP fast-path on perimeter/target and verify recovery
    const xdpState: NetworkSimulationState = {
      ...floodedState,
      nodes: floodedState.nodes.map((n) =>
        n.type === 'firewall' || n.type === 'waf' || n.id === target.id
          ? { ...n, xdpActive: true }
          : n
      ),
    };
    snap = stepTelemetryMetrics(snap, xdpState, true);
    snap = stepTelemetryMetrics(snap, xdpState, true);
    expect(snap[target.id].cpuPercent).toBeLessThan(70);
    expect(snap[target.id].connPoolPercent).toBeLessThan(65);
  });

  it('increments crown-jewel exfiltratedMb during unmitigated breach and halts immediately on containment', () => {
    const state = buildState('sqli');
    const db = state.nodes.find((n) => n.type === 'database')!;
    const breachedState: NetworkSimulationState = {
      ...state,
      nodes: state.nodes.map((n) =>
        n.id === db.id ? { ...n, compromised: true } : n
      ),
    };

    let snap = createInitialTelemetry(breachedState.nodes);
    snap = stepTelemetryMetrics(snap, breachedState, false);
    snap = stepTelemetryMetrics(snap, breachedState, false);
    const exfilDuringBreach = getTotalExfiltratedMb(snap, breachedState.nodes);
    expect(exfilDuringBreach).toBeGreaterThan(0);

    // Contain via defenseEnabled=true -> exfiltration halts immediately
    const containedSnap = stepTelemetryMetrics(snap, breachedState, true);
    expect(getTotalExfiltratedMb(containedSnap, breachedState.nodes)).toBe(exfilDuringBreach);
  });
});
