import { describe, expect, it } from 'vitest';
import { getAttackTopologyPreset } from '@/data/attackTopologies';
import { createInitialTopology, NetworkSimulationState } from '@/simulation/networkEngine';
import {
  computeSocGrade,
  createInitialSocSession,
  generateSocEvent,
  quarantineSocSourceIp,
} from '@/simulation/socTriageEngine';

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

describe('socTriageEngine (Background Enterprise Traffic & SOC Hunt)', () => {
  it('generates classified benign enterprise noise and high-risk malicious events', () => {
    const preset = getAttackTopologyPreset('sqli');
    const state = buildState('sqli');

    const benign = generateSocEvent(state, preset, false);
    expect(benign.isMalicious).toBe(false);
    expect(benign.severity).toBe('info');
    expect(benign.riskScore).toBeLessThan(30);

    const malicious = generateSocEvent(state, preset, true);
    expect(malicious.isMalicious).toBe(true);
    expect(malicious.riskScore).toBeGreaterThanOrEqual(80);
    expect(malicious.entropyBits).toBeGreaterThan(5.5);
  });

  it('penalizes false-positive employee IP quarantine and rewards true SOAR threat quarantine', () => {
    const preset = getAttackTopologyPreset('sqli');
    const state = buildState('sqli');
    const benign = generateSocEvent(state, preset, false);
    const malicious = generateSocEvent(state, preset, true);

    let session = {
      ...createInitialSocSession(),
      active: true,
      elapsedSec: 18,
      events: [malicious, benign],
    };

    // Quarantining employee IP triggers false positive without containing
    const fpRes = quarantineSocSourceIp(session, state, benign.srcIp, 0);
    expect(fpRes.wasFalsePositive).toBe(true);
    expect(fpRes.nextSession.falsePositives).toBe(1);
    expect(fpRes.nextSession.contained).toBe(false);

    // Quarantining true attacker IP adds live DENY ACL rule & awards Grade A (due to 1 FP)
    const soarRes = quarantineSocSourceIp(
      fpRes.nextSession,
      fpRes.nextSimState,
      malicious.srcIp,
      37
    );
    expect(soarRes.wasFalsePositive).toBe(false);
    expect(soarRes.nextSession.contained).toBe(true);
    expect(soarRes.nextSession.grade).toBe('A');
    expect(soarRes.nextSession.dataSavedPercent).toBeGreaterThan(90);

    const waf = soarRes.nextSimState.nodes.find((n) => n.type === 'waf')!;
    expect(
      waf.policies.customAclRules.some(
        (r) => r.srcIp === malicious.srcIp && r.action === 'DENY'
      )
    ).toBe(true);
  });

  it('awards S grade when contained within 30s with zero false positives', () => {
    expect(computeSocGrade(14, 0)).toBe('S');
    expect(computeSocGrade(45, 0)).toBe('A');
    expect(computeSocGrade(80, 1)).toBe('B');
    expect(computeSocGrade(110, 2)).toBe('C');
  });
});
