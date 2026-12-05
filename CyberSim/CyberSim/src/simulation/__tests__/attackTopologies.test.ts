import { describe, it, expect } from 'vitest';
import { scenarioCatalog } from '@/scenarios/catalog';
import { ATTACK_TOPOLOGY_PRESETS } from '@/data/attackTopologies';
import { D3FEND_TECHNIQUES } from '@/simulation/d3fendMapping';
import {
  createInitialTopology,
  findShortestPath,
  NetworkSimulationState,
  spawnPacket,
  stepSimulation,
} from '../networkEngine';
import { evaluatePacketWithWasm } from '../wasmPacketHook';

describe('Library-Wide Attack-Path Digital Twin Blueprints', () => {
  it('maps every scenario in scenarioCatalog to a valid ATTACK_TOPOLOGY_PRESETS entry', () => {
    for (const sc of scenarioCatalog) {
      const preset = ATTACK_TOPOLOGY_PRESETS[sc.id];
      expect(preset, `Missing topology preset for ${sc.id}`).toBeDefined();
      expect(preset.attackId).toBe(sc.id);
      expect(preset.nodes.some((n) => n.type === 'attacker')).toBe(true);
      expect(preset.killChain.length).toBe(3);

      const nodeIds = new Set(preset.nodes.map((n) => n.id));
      for (const link of preset.links) {
        expect(nodeIds.has(link.srcNodeId)).toBe(true);
        expect(nodeIds.has(link.dstNodeId)).toBe(true);
      }

      for (const stg of preset.killChain) {
        expect(nodeIds.has(stg.srcNodeId)).toBe(true);
        expect(nodeIds.has(stg.dstNodeId)).toBe(true);
        const path = findShortestPath(preset.nodes, preset.links, stg.srcNodeId, stg.dstNodeId);
        expect(path.length, `No path for ${sc.id} stage ${stg.stage}`).toBeGreaterThanOrEqual(2);
      }

      expect(nodeIds.has(preset.defense.targetNodeId)).toBe(true);
      expect(D3FEND_TECHNIQUES[preset.defense.d3fendId]).toBeDefined();
      expect(preset.defense.summary.length).toBeGreaterThan(10);
      if (preset.defense.mode === 'wasm') {
        expect(preset.defense.wasmScript).toContain('function inspectPacket');
      }

      // Verify learningGuide completeness
      expect(preset.learningGuide).toBeDefined();
      expect(preset.learningGuide.objective.trim().length).toBeGreaterThan(10);
      expect(preset.learningGuide.howToRunSteps.length).toBe(3);
      for (const step of preset.learningGuide.howToRunSteps) {
        expect(step.trim().length).toBeGreaterThan(10);
      }
      expect(preset.learningGuide.whatToObserve.length).toBeGreaterThanOrEqual(2);
      expect(preset.learningGuide.remediationTakeaway.trim().length).toBeGreaterThan(10);
    }
  });

  it('executes Stage 2 exploit as delivered when undefended and blocked when Wasm defense is enabled', async () => {
    const sqli = ATTACK_TOPOLOGY_PRESETS.sqli;
    const base = createInitialTopology('enterprise-dmz');
    let undefended: NetworkSimulationState = {
      ...base,
      nodes: sqli.nodes.map((n) => ({ ...n })),
      links: sqli.links.map((l) => ({ ...l })),
      packets: [],
      packetHistory: [],
    };
    const stg2 = sqli.killChain[1];
    undefended = spawnPacket(undefended, {
      srcNodeId: stg2.srcNodeId,
      dstNodeId: stg2.dstNodeId,
      protocol: stg2.protocol,
      payload: stg2.payload,
    });
    for (let i = 0; i < 8; i++) undefended = stepSimulation(undefended, 20);
    expect(undefended.packetHistory[0].verdict).toBe('delivered');

    const waf = sqli.nodes.find((n) => n.id === sqli.defense.targetNodeId)!;
    const verdict = await evaluatePacketWithWasm(
      sqli.defense.wasmScript!,
      undefended.packetHistory[0],
      waf
    );
    expect(verdict.action).toBe('DROP');
  });
});
