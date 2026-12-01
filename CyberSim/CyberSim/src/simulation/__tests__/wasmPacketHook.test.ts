import { describe, it, expect } from 'vitest';
import {
  DEFAULT_WASM_PACKET_SCRIPT,
  evaluateNetworkWinConditions,
  evaluatePacketWithWasm,
  WASM_DPI_TEMPLATES,
} from '../wasmPacketHook';
import {
  computePostureScore,
  createHardwareNode,
  createInitialTopology,
  PROTOCOL_PRESETS,
  spawnPacket,
  stepSimulation,
} from '../networkEngine';

describe('Sprint 8: QuickJS Wasm Programmable Packet Inspection & Win Conditions', () => {
  it('evaluates DROP, ALERT, and ALLOW verdicts inside QuickJS Wasm', async () => {
    const state = createInitialTopology('enterprise-dmz');
    const waf = state.nodes.find((n) => n.id === 'n-waf')!;

    const sqliPkt = {
      srcIp: '203.0.113.50',
      dstIp: '10.0.10.20',
      srcPort: 44444,
      dstPort: 443,
      protocol: 'SQLI' as const,
      httpMethod: 'POST',
      payload: PROTOCOL_PRESETS.SQLI.payload,
      mitreId: 'T1190',
    };

    const dropVerdict = await evaluatePacketWithWasm(DEFAULT_WASM_PACKET_SCRIPT, sqliPkt, waf);
    expect(dropVerdict.action).toBe('DROP');
    expect(dropVerdict.fallback).toBe(false);

    const cleanPkt = {
      ...sqliPkt,
      protocol: 'HTTPS' as const,
      httpMethod: 'GET',
      payload: PROTOCOL_PRESETS.HTTPS.payload,
      mitreId: null,
    };
    const allowVerdict = await evaluatePacketWithWasm(DEFAULT_WASM_PACKET_SCRIPT, cleanPkt, waf);
    expect(allowVerdict.action).toBe('ALLOW');

    const dnsTpl = WASM_DPI_TEMPLATES.find((t) => t.id === 'dns-entropy')!;
    const dnsPkt = {
      ...sqliPkt,
      protocol: 'DNS_TUNNEL' as const,
      dstPort: 53,
      payload: PROTOCOL_PRESETS.DNS_TUNNEL.payload,
    };
    const alertVerdict = await evaluatePacketWithWasm(dnsTpl.code, dnsPkt, waf);
    expect(alertVerdict.action).toBe('ALERT');
  });

  it('falls back gracefully to ALLOW when Wasm script throws or exceeds timeout', async () => {
    const state = createInitialTopology('enterprise-dmz');
    const waf = state.nodes.find((n) => n.id === 'n-waf')!;
    const pkt = {
      srcIp: '203.0.113.50',
      dstIp: '10.0.10.20',
      srcPort: 40001,
      dstPort: 443,
      protocol: 'HTTPS' as const,
      httpMethod: 'GET',
      payload: 'GET / HTTP/1.1',
      mitreId: null,
    };

    const badRes = await evaluatePacketWithWasm('function inspectPacket() { while(true){} }', pkt, waf);
    expect(badRes.action).toBe('ALLOW');
    expect(badRes.fallback).toBe(true);
  });

  it('grades network-range win conditions from posture score, compromised hosts, and blocked attacks', () => {
    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: state.nodes.map((n) =>
        n.id === 'n-waf'
          ? { ...n, policies: { ...n.policies, blockOwaspSqliXss: true } }
          : n
      ),
    };

    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-db', protocol: 'SQLI' });
    for (let i = 0; i < 6; i++) state = stepSimulation(state, 20);

    const status = evaluateNetworkWinConditions(state, {
      minPostureScore: 70,
      maxCompromisedNodes: 0,
      requiredBlockedAttacks: 1,
    });
    expect(status.postureOk).toBe(true);
    expect(status.compromisedOk).toBe(true);
    expect(status.blockedOk).toBe(true);
    expect(status.passed).toBe(true);
  });

  it('executes Wasm DPI on iam-idp and honeypot nodes and awards +10% Posture Score bonus', async () => {
    const iamTpl = WASM_DPI_TEMPLATES.find((t) => t.id === 'iam-jwt-guard')!;
    const trapTpl = WASM_DPI_TEMPLATES.find((t) => t.id === 'honeypot-canary')!;

    const idp = createHardwareNode('iam-idp', 200, 100, {
      id: 'n-idp',
      wasmActive: true,
      wasmScript: iamTpl.code,
    });
    const trap = createHardwareNode('honeypot', 400, 100, {
      id: 'n-trap',
      wasmActive: true,
      wasmScript: trapTpl.code,
    });

    const jwtPkt = {
      srcIp: '203.0.113.50',
      dstIp: idp.ip,
      srcPort: 44123,
      dstPort: 443,
      protocol: 'HTTPS' as const,
      httpMethod: 'POST',
      payload: '{"alg":"none","sub":"admin"}',
      mitreId: 'T1550.001',
    };

    const iamVerdict = await evaluatePacketWithWasm(iamTpl.code, jwtPkt, idp);
    expect(iamVerdict.action).toBe('DROP');
    expect(iamVerdict.reason).toContain('IAM Guard');

    const trapVerdict = await evaluatePacketWithWasm(trapTpl.code, jwtPkt, trap);
    expect(trapVerdict.action).toBe('ALERT');
    expect(trapVerdict.reason).toContain('CANARY TRAP');

    const baseState = createInitialTopology('enterprise-dmz');
    const basePosture = computePostureScore(baseState);

    const hardenedState = {
      ...baseState,
      nodes: [
        ...baseState.nodes.map((n) =>
          n.id === 'n-waf' ? { ...n, wasmActive: true, wasmScript: iamTpl.code } : n
        ),
        idp,
      ],
    };
    const bonusPosture = computePostureScore(hardenedState);
    expect(bonusPosture.score - basePosture.score).toBe(10);
  });
});
