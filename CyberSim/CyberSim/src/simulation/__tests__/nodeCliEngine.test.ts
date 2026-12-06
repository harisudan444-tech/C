import { describe, expect, it } from 'vitest';
import { getAttackTopologyPreset } from '@/data/attackTopologies';
import { createInitialTopology, NetworkSimulationState } from '@/simulation/networkEngine';
import { executeNodeCliCommand, getSuggestedCommandsForNode } from '@/simulation/nodeCliEngine';

function buildPresetSimState(attackId: string): NetworkSimulationState {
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

describe('nodeCliEngine (Interactive Live Node CLI Shell)', () => {
  it('discovers open ports via nmap -sV on unmitigated topology', () => {
    const preset = getAttackTopologyPreset('sqli');
    const state = buildPresetSimState('sqli');
    const att = state.nodes.find((n) => n.type === 'attacker')!;
    const web = state.nodes.find((n) => n.type === 'web-server')!;

    const res = executeNodeCliCommand(state, att.id, `nmap -sV ${web.ip}`, preset);
    const joined = res.outputLines.join('\n');

    expect(joined).toContain(`Nmap scan report for ${web.hostname} (${web.ip})`);
    expect(joined).toContain('open');
    expect(res.spawnedPacket).toBe(true);
    expect(res.nextState.packets.length).toBe(1);
  });

  it('returns 200 OK for unmitigated curl SQLi exploit and 403 Forbidden when WAF Wasm filter is active', () => {
    const preset = getAttackTopologyPreset('sqli');
    const state = buildPresetSimState('sqli');
    const att = state.nodes.find((n) => n.type === 'attacker')!;
    const web = state.nodes.find((n) => n.type === 'web-server')!;

    // Unmitigated
    const openRes = executeNodeCliCommand(
      state,
      att.id,
      `curl -X POST http://${web.ip}/login -d "admin' OR 1=1--"`,
      preset
    );
    expect(openRes.outputLines.join('\n')).toContain('HTTP/1.1 200 OK');
    expect(openRes.spawnedPacket).toBe(true);

    // Enable Wasm filter on WAF
    const defendedState: NetworkSimulationState = {
      ...state,
      nodes: state.nodes.map((n) =>
        n.id === preset.defense.targetNodeId
          ? { ...n, wasmActive: true, wasmScript: preset.defense.wasmScript }
          : n
      ),
    };
    const blockedRes = executeNodeCliCommand(
      defendedState,
      att.id,
      `curl -X POST http://${web.ip}/login -d "admin' OR 1=1--"`,
      preset
    );
    const blockedText = blockedRes.outputLines.join('\n');
    expect(blockedText).toContain('HTTP/1.1 403 Forbidden');
    expect(blockedText).toContain('MITRE D3-NTF');
  });

  it('mutates live ACL rules via iptables and filters subsequent attacker nmap probes', () => {
    const preset = getAttackTopologyPreset('sqli');
    const state = buildPresetSimState('sqli');
    const att = state.nodes.find((n) => n.type === 'attacker')!;
    const waf = state.nodes.find((n) => n.type === 'waf')!;
    const web = state.nodes.find((n) => n.type === 'web-server')!;

    const fwRes = executeNodeCliCommand(
      state,
      waf.id,
      `iptables -A INPUT -s ${att.ip} -j DROP`,
      preset
    );
    expect(fwRes.defenseChanged).toBe(true);
    const updatedWaf = fwRes.nextState.nodes.find((n) => n.id === waf.id)!;
    expect(updatedWaf.policies.customAclRules.some((r) => r.srcIp === att.ip && r.action === 'DENY')).toBe(
      true
    );

    const scanAfter = executeNodeCliCommand(fwRes.nextState, att.id, `nmap -sV ${web.ip}`, preset);
    expect(scanAfter.outputLines.join('\n')).toContain('filtered');
  });

  it('attaches eBPF/XDP fast-path via xdp-loader and enforces SPIFFE mTLS via spiffe-ctl', () => {
    const preset = getAttackTopologyPreset('sqli');
    const state = buildPresetSimState('sqli');
    const waf = state.nodes.find((n) => n.type === 'waf')!;
    const web = state.nodes.find((n) => n.type === 'web-server')!;

    const xdpRes = executeNodeCliCommand(state, waf.id, 'xdp-loader attach --mode fastpath', preset);
    expect(xdpRes.defenseChanged).toBe(true);
    expect(xdpRes.nextState.nodes.find((n) => n.id === waf.id)?.xdpActive).toBe(true);

    const statusRes = executeNodeCliCommand(xdpRes.nextState, waf.id, 'xdp-loader status', preset);
    expect(statusRes.outputLines.join('\n')).toContain('ACTIVE (XDP_DRV fast-path)');

    const spiffeRes = executeNodeCliCommand(xdpRes.nextState, web.id, 'spiffe-ctl enforce', preset);
    expect(spiffeRes.defenseChanged).toBe(true);
    expect(spiffeRes.nextState.nodes.find((n) => n.id === web.id)?.mtlsEnabled).toBe(true);
  });

  it('provides role-tailored suggested commands for attacker and defender nodes', () => {
    const preset = getAttackTopologyPreset('sqli');
    const state = buildPresetSimState('sqli');
    const att = state.nodes.find((n) => n.type === 'attacker')!;
    const waf = state.nodes.find((n) => n.type === 'waf')!;

    const attCmds = getSuggestedCommandsForNode(att, state, preset);
    const wafCmds = getSuggestedCommandsForNode(waf, state, preset);

    expect(attCmds.some((c) => c.startsWith('nmap'))).toBe(true);
    expect(wafCmds.some((c) => c.startsWith('iptables'))).toBe(true);
  });
});
