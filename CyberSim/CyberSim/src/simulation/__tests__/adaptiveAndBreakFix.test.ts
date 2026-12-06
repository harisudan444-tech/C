import { describe, expect, it } from 'vitest';
import { getAttackTopologyPreset } from '@/data/attackTopologies';
import {
  BREAK_FIX_SCENARIOS,
  evaluateBreakFixHealth,
} from '@/data/breakFixScenarios';
import { evaluateAdaptiveAdversaryPivot } from '@/simulation/adaptiveAdversary';
import {
  createInitialTopology,
  NetworkSimulationState,
  updateNodeProperties,
} from '@/simulation/networkEngine';
import { CANONICAL_NORMALIZATION_WASM_SCRIPT } from '@/simulation/payloadMutator';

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

describe('adaptiveAdversary & breakFixScenarios', () => {
  it('pivots attacker WAN IP & switches to URL-encoded evasion on shallow ACL block, but stops under deep defense', () => {
    const state = buildState('sqli');
    const att = state.nodes.find((n) => n.type === 'attacker')!;
    const waf = state.nodes.find((n) => n.type === 'waf')!;

    const shallowBlocked = updateNodeProperties(state, waf.id, {
      policies: {
        ...waf.policies,
        customAclRules: [
          {
            id: 'acl-1',
            srcIp: att.ip,
            dstPort: '*',
            protocol: 'ANY',
            action: 'DENY',
            description: 'Shallow IP block',
          },
        ],
      },
    });

    const pivotRes = evaluateAdaptiveAdversaryPivot(shallowBlocked, false, 0);
    expect(pivotRes.pivoted).toBe(true);
    expect(pivotRes.newAttackerIp).toBe('198.51.100.77');
    expect(pivotRes.logMessage).toContain('URL-encoded');
    expect(pivotRes.nextSimState.packets.length).toBe(1);

    // Enable canonical Wasm DPI -> deep defense stops further pivots
    const deepDefended = updateNodeProperties(pivotRes.nextSimState, waf.id, {
      wasmActive: true,
      wasmScript: CANONICAL_NORMALIZATION_WASM_SCRIPT,
    });
    const noPivotRes = evaluateAdaptiveAdversaryPivot(deepDefended, false, 1);
    expect(noPivotRes.pivoted).toBe(false);
  });

  it('defines 4 Break-Fix scenarios and evaluates health transition to 100% upon remediation', () => {
    expect(BREAK_FIX_SCENARIOS.length).toBe(4);

    // 1. Expired SPIFFE mTLS
    const authState = buildState('auth-bypass');
    expect(evaluateBreakFixHealth('bf-expired-spiffe', authState).fixed).toBe(false);
    const web = authState.nodes.find((n) => n.type === 'web-server') || authState.nodes[2];
    const fixedAuth = updateNodeProperties(authState, web.id, {
      mtlsEnabled: true,
      spiffeId: 'spiffe://cybersim.local/ns/prod/sa/checkout',
    });
    expect(evaluateBreakFixHealth('bf-expired-spiffe', fixedAuth).healthPercent).toBe(100);

    // 2. Over-aggressive WAF regex
    const sqliState = buildState('sqli');
    expect(evaluateBreakFixHealth('bf-aggressive-waf', sqliState).fixed).toBe(false);
    const waf = sqliState.nodes.find((n) => n.type === 'waf')!;
    const fixedWaf = updateNodeProperties(sqliState, waf.id, {
      wasmActive: true,
      wasmScript: CANONICAL_NORMALIZATION_WASM_SCRIPT,
    });
    expect(evaluateBreakFixHealth('bf-aggressive-waf', fixedWaf).healthPercent).toBe(100);
  });
});
