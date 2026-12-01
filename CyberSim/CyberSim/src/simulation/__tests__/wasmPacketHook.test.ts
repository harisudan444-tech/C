import { describe, it, expect } from 'vitest';
import {
  DEFAULT_WASM_PACKET_SCRIPT,
  DEFAULT_XDP_CONFIG,
  evaluateNetworkWinConditions,
  evaluatePacketWithWasm,
  WASM_DPI_TEMPLATES,
  xdpFilter,
} from '../wasmPacketHook';
import {
  compileSigmaToSiemRule,
  compileYaraToWasm,
  correlateSigmaAlerts,
} from '../detectionRuleCompiler';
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

  it('Stage 1 xdpFilter drops SYN_FLOOD, rate-limit bursts, and blocked CIDRs in <0.05ms', () => {
    const synVerdict = xdpFilter(
      { srcIp: '203.0.113.50', dstPort: 443, protocol: 'SYN_FLOOD', ratePps: 200 },
      DEFAULT_XDP_CONFIG
    );
    expect(synVerdict.action).toBe('XDP_DROP');
    expect(synVerdict.evalTimeMs).toBeLessThan(0.05);

    const rateVerdict = xdpFilter(
      { srcIp: '203.0.113.50', dstPort: 443, protocol: 'HTTPS', ratePps: 900 },
      { ...DEFAULT_XDP_CONFIG, rateLimitPps: 500 }
    );
    expect(rateVerdict.action).toBe('XDP_DROP');
    expect(rateVerdict.reason).toContain('rate limit');

    const cidrVerdict = xdpFilter(
      { srcIp: '203.0.113.99', dstPort: 443, protocol: 'HTTPS', ratePps: 50 },
      { ...DEFAULT_XDP_CONFIG, blockedCidrs: ['203.0.113.99/32'] }
    );
    expect(cidrVerdict.action).toBe('XDP_DROP');

    const passVerdict = xdpFilter(
      { srcIp: '198.51.100.10', dstPort: 443, protocol: 'SQLI', ratePps: 80 },
      DEFAULT_XDP_CONFIG
    );
    expect(passVerdict.action).toBe('XDP_PASS');
    expect(passVerdict.evalTimeMs).toBeLessThan(0.05);
  });

  it('drops Stage 1 SYN_FLOOD pre-handshake (XDP_DROPPED) while passing L7 SQLI to Stage 2 Wasm DPI', async () => {
    let state = createInitialTopology('enterprise-dmz');
    state = {
      ...state,
      nodes: state.nodes.map((n) =>
        n.id === 'n-waf'
          ? {
              ...n,
              xdpActive: true,
              xdpConfig: { ...DEFAULT_XDP_CONFIG },
              wasmActive: true,
              wasmScript: DEFAULT_WASM_PACKET_SCRIPT,
            }
          : n
      ),
    };

    // 1. Volumetric SYN_FLOOD is dropped at Stage 1 before TCP handshake allocation
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'SYN_FLOOD' });
    for (let i = 0; i < 4; i++) state = stepSimulation(state, 20);

    expect(state.stats.xdpDrops).toBe(1);
    expect(state.stats.wasmDrops || 0).toBe(0);
    const xdpPkt = state.packetHistory.find((p) => p.protocol === 'SYN_FLOOD')!;
    expect(xdpPkt.verdict).toBe('blocked');
    expect(xdpPkt.tcpState).toBe('XDP_DROPPED');
    expect(xdpPkt.xdpDropped).toBe(true);
    expect(state.siemAlerts?.some((a) => a.code === 'XDP_FASTPATH_DROP')).toBe(true);

    // 2. L7 SQLI passes Stage 1 XDP_PASS and is dropped by Stage 2 L7 Wasm DPI
    state = spawnPacket(state, { srcNodeId: 'n-att', dstNodeId: 'n-web', protocol: 'SQLI' });
    const sqliPkt = state.packets[state.packets.length - 1];
    const waf = state.nodes.find((n) => n.id === 'n-waf')!;
    const wv = await evaluatePacketWithWasm(DEFAULT_WASM_PACKET_SCRIPT, sqliPkt, waf);
    expect(wv.action).toBe('DROP');

    const verdicts = { [`${sqliPkt.id}:${waf.id}`]: wv };
    for (let i = 0; i < 4; i++) state = stepSimulation(state, 20, verdicts);

    expect(state.stats.xdpDrops).toBe(1);
    expect(state.stats.wasmDrops).toBe(1);
    const blockedSqli = state.packetHistory.find((p) => p.id === sqliPkt.id)!;
    expect(blockedSqli.verdict).toBe('blocked');
    expect(blockedSqli.xdpDropped).toBeUndefined();
    expect(state.siemAlerts?.some((a) => a.code === 'WASM_DPI_DROP')).toBe(true);
  });

  it('compiles YARA rules to QuickJS Wasm and correlates Sigma YAML alerts', async () => {
    const yara = compileYaraToWasm(`rule Detect_Custom_SQLi {
      strings:
        $a = "UNION SELECT" nocase
        $b = "'1'='1'"
      condition:
        any of them
    }`);
    expect(yara.ok).toBe(true);
    expect(yara.ruleName).toBe('Detect_Custom_SQLi');

    const state = createInitialTopology('enterprise-dmz');
    const waf = state.nodes.find((n) => n.id === 'n-waf')!;
    const sqliRes = await evaluatePacketWithWasm(
      yara.wasmCode,
      {
        srcIp: '203.0.113.50',
        dstIp: '10.0.10.20',
        srcPort: 44444,
        dstPort: 443,
        protocol: 'SQLI',
        httpMethod: 'POST',
        payload: "admin' OR '1'='1' --",
        mitreId: 'T1190',
      },
      waf
    );
    expect(sqliRes.action).toBe('DROP');
    expect(sqliRes.reason).toContain('YARA [Detect_Custom_SQLi]');

    const sigma = compileSigmaToSiemRule(`title: Cloud IMDSv1 SSRF
level: critical
detection:
  selection:
    protocol: SSRF
    payload|contains: 169.254.169.254
  condition: selection`);
    expect(sigma.ok).toBe(true);
    expect(sigma.level).toBe('CRITICAL');

    const withSsrf = spawnPacket(state, {
      srcNodeId: 'n-att',
      dstNodeId: 'n-web',
      protocol: 'SSRF',
    });
    const alerts = correlateSigmaAlerts([sigma], withSsrf.packetHistory);
    expect(alerts.length).toBe(1);
    expect(alerts[0].code).toBe('SIGMA_RULE_MATCH');
    expect(alerts[0].severity).toBe('CRITICAL');
  });
});
