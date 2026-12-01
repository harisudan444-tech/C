import type { AclRule, NetworkNode, NetworkSimulationState, SiemAlertRecord } from './networkEngine';
import { computeShannonEntropy } from './nocAnalytics';
import { DEFAULT_XDP_CONFIG } from './wasmPacketHook';

export type SoarPlaybookId = 'c2-containment' | 'honeypot-tripwire' | 'syn-auto-shield';

export interface SoarPlaybookDefinition {
  id: SoarPlaybookId;
  name: string;
  triggerRule: string;
  actionSummary: string;
}

export interface SoarAuditEntry {
  id: string;
  timestamp: string;
  playbookId: SoarPlaybookId;
  playbookName: string;
  targetNodeId: string;
  targetHostname: string;
  triggerDetail: string;
  actionTaken: string;
  mttdMs: number;
  mttrMs: number;
}

export interface SoarState {
  playbooks: Record<SoarPlaybookId, boolean>;
  auditLog: SoarAuditEntry[];
  avgMttdMs: number;
  avgMttrMs: number;
  pcapSnapshotsTriggered: number;
  lastPcapSnapshotAt?: string;
  executedKeys: string[];
}

export const SOAR_PLAYBOOK_DEFINITIONS: SoarPlaybookDefinition[] = [
  {
    id: 'c2-containment',
    name: 'Playbook 1 — Covert Exfiltration & C2 Containment',
    triggerRule: "IF protocol === 'C2_BEACON' OR shannonEntropy > 7.2",
    actionSummary: 'Quarantine source host (status = isolated) + trigger .pcap forensic snapshot',
  },
  {
    id: 'honeypot-tripwire',
    name: 'Playbook 2 — Honeypot Deception Tripwire',
    triggerRule: "IF targetNode.type === 'honeypot'",
    actionSummary: 'Push dynamic DENY ACL for attacker IP on perimeter firewall/WAF + CRITICAL SIEM ticket',
  },
  {
    id: 'syn-auto-shield',
    name: 'Playbook 3 — Volumetric Flood Auto-Shield',
    triggerRule: "IF protocol === 'SYN_FLOOD' AND pps > 15",
    actionSummary: 'Activate eBPF/XDP rate-limiting on perimeter nodes',
  },
];

export function createInitialSoarState(): SoarState {
  return {
    playbooks: {
      'c2-containment': true,
      'honeypot-tripwire': true,
      'syn-auto-shield': true,
    },
    auditLog: [],
    avgMttdMs: 0,
    avgMttrMs: 0,
    pcapSnapshotsTriggered: 0,
    executedKeys: [],
  };
}

export function toggleSoarPlaybook(soar: SoarState | undefined, id: SoarPlaybookId): SoarState {
  const base = soar || createInitialSoarState();
  return {
    ...base,
    playbooks: {
      ...base.playbooks,
      [id]: !base.playbooks[id],
    },
  };
}

export function evaluateSoarPlaybooks(
  state: NetworkSimulationState,
  options?: { ppsOverride?: number }
): NetworkSimulationState {
  const soar = state.soar || createInitialSoarState();
  const tStart = typeof performance !== 'undefined' ? performance.now() : Date.now();

  let nextNodes: NetworkNode[] = state.nodes;
  let nodesCloned = false;
  const ensureClonedNodes = () => {
    if (!nodesCloned) {
      nextNodes = state.nodes.map((n) => ({
        ...n,
        policies: { ...n.policies, customAclRules: [...n.policies.customAclRules] },
      }));
      nodesCloned = true;
    }
  };

  const newAlerts: SiemAlertRecord[] = [];
  const newAuditEntries: SoarAuditEntry[] = [];
  const executedSet = new Set(soar.executedKeys);
  let pcapSnapshotsTriggered = soar.pcapSnapshotsTriggered;
  let lastPcapSnapshotAt = soar.lastPcapSnapshotAt;

  const recentPackets = [...state.packets, ...state.packetHistory.slice(0, 20)];
  const synFloodPackets = recentPackets.filter((p) => p.protocol === 'SYN_FLOOD');
  const estimatedSynPps = options?.ppsOverride ?? synFloodPackets.length * 25;

  // Playbook 1: Covert Exfiltration & C2 Containment
  if (soar.playbooks['c2-containment']) {
    for (const pkt of recentPackets) {
      const entropy = computeShannonEntropy(pkt.payload || '');
      if (pkt.protocol === 'C2_BEACON' || entropy > 7.2) {
        const key = `pb1:${pkt.srcNodeId}:${pkt.id}`;
        if (executedSet.has(key)) continue;
        ensureClonedNodes();
        const srcNode = nextNodes.find((n) => n.id === pkt.srcNodeId);
        if (srcNode && (srcNode.status !== 'isolated' || !srcNode.policies.quarantineHost)) {
          srcNode.status = 'isolated';
          srcNode.policies.quarantineHost = true;
        }
        executedSet.add(key);
        pcapSnapshotsTriggered += 1;
        lastPcapSnapshotAt = pkt.timestamp;
        const elapsed = Math.max(
          4,
          Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - tStart).toFixed(2))
        );
        newAuditEntries.push({
          id: `soar-pb1-${pkt.id}`,
          timestamp: pkt.timestamp,
          playbookId: 'c2-containment',
          playbookName: 'Covert Exfiltration & C2 Containment',
          targetNodeId: pkt.srcNodeId,
          targetHostname: srcNode?.hostname || pkt.srcNodeId,
          triggerDetail:
            pkt.protocol === 'C2_BEACON'
              ? `C2_BEACON detected from ${pkt.srcIp}`
              : `High-entropy payload (${entropy} b/B > 7.2)`,
          actionTaken: `Isolated ${srcNode?.hostname || pkt.srcNodeId} + captured .pcap snapshot #${pcapSnapshotsTriggered}`,
          mttdMs: Number((elapsed * 0.45).toFixed(2)),
          mttrMs: elapsed,
        });
        newAlerts.push({
          id: `soar-alert-pb1-${pkt.id}`,
          timestamp: pkt.timestamp,
          sourceNodeId: pkt.srcNodeId,
          sourceHostname: srcNode?.hostname || pkt.srcNodeId,
          severity: 'CRITICAL',
          code: 'SOAR_C2_CONTAINMENT',
          message: `SOAR Playbook 1 isolated ${srcNode?.hostname || pkt.srcNodeId} and triggered .pcap forensic snapshot`,
          pathNodeIds: pkt.pathNodeIds,
        });
      }
    }
  }

  // Playbook 2: Honeypot Deception Tripwire
  if (soar.playbooks['honeypot-tripwire']) {
    for (const pkt of recentPackets) {
      const targetNode = nextNodes.find((n) => n.id === pkt.dstNodeId);
      if (targetNode?.type === 'honeypot') {
        const key = `pb2:${pkt.srcIp}:${targetNode.id}`;
        if (executedSet.has(key)) continue;
        ensureClonedNodes();
        const perimeters = nextNodes.filter((n) => n.type === 'firewall' || n.type === 'waf');
        for (const perim of perimeters) {
          const alreadyHasRule = perim.policies.customAclRules.some(
            (r) => r.action === 'DENY' && r.srcIp === pkt.srcIp
          );
          if (!alreadyHasRule) {
            const aclRule: AclRule = {
              id: `soar-acl-${pkt.seq}-${perim.id}`,
              action: 'DENY',
              srcIp: pkt.srcIp,
              dstPort: 'ANY',
              protocol: 'ANY',
              description: `SOAR Auto-DENY ${pkt.srcIp} (Honeypot Tripwire)`,
            };
            perim.policies.customAclRules = [aclRule, ...perim.policies.customAclRules];
          }
        }
        executedSet.add(key);
        const elapsed = Math.max(
          5,
          Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - tStart).toFixed(2))
        );
        newAuditEntries.push({
          id: `soar-pb2-${pkt.id}`,
          timestamp: pkt.timestamp,
          playbookId: 'honeypot-tripwire',
          playbookName: 'Honeypot Deception Tripwire',
          targetNodeId: targetNode.id,
          targetHostname: targetNode.hostname,
          triggerDetail: `Attacker ${pkt.srcIp} touched decoy ${targetNode.hostname}`,
          actionTaken: `Pushed DENY ${pkt.srcIp} ACL to ${perimeters.length} perimeter appliance(s) + CRITICAL SIEM ticket`,
          mttdMs: Number((elapsed * 0.4).toFixed(2)),
          mttrMs: elapsed,
        });
        newAlerts.push({
          id: `soar-alert-pb2-${pkt.id}`,
          timestamp: pkt.timestamp,
          sourceNodeId: targetNode.id,
          sourceHostname: targetNode.hostname,
          severity: 'CRITICAL',
          code: 'SOAR_HONEYPOT_TRIPWIRE',
          message: `SOAR Playbook 2 raised CRITICAL ticket & pushed DENY ${pkt.srcIp} ACL onto perimeter firewall/WAF`,
          pathNodeIds: pkt.pathNodeIds,
        });
      }
    }
  }

  // Playbook 3: Volumetric Flood Auto-Shield
  if (soar.playbooks['syn-auto-shield'] && synFloodPackets.length > 0 && estimatedSynPps > 15) {
    const perimeters = nextNodes.filter(
      (n) => (n.type === 'waf' || n.type === 'firewall' || n.type === 'load-balancer') && !n.xdpActive
    );
    if (perimeters.length > 0) {
      ensureClonedNodes();
      const targetPerims = nextNodes.filter(
        (n) => (n.type === 'waf' || n.type === 'firewall' || n.type === 'load-balancer') && !n.xdpActive
      );
      for (const perim of targetPerims) {
        perim.xdpActive = true;
        perim.xdpConfig = { ...(perim.xdpConfig || DEFAULT_XDP_CONFIG), dropSynFlood: true };
      }
      const samplePkt = synFloodPackets[0];
      const elapsed = Math.max(
        3,
        Number(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - tStart).toFixed(2))
      );
      newAuditEntries.push({
        id: `soar-pb3-${samplePkt.id}`,
        timestamp: samplePkt.timestamp,
        playbookId: 'syn-auto-shield',
        playbookName: 'Volumetric Flood Auto-Shield',
        targetNodeId: targetPerims[0].id,
        targetHostname: targetPerims.map((p) => p.hostname).join(', '),
        triggerDetail: `SYN_FLOOD burst (${estimatedSynPps} pps > 15 pps)`,
        actionTaken: `Activated eBPF/XDP fast-path rate-limiting on ${targetPerims.map((p) => p.hostname).join(', ')}`,
        mttdMs: Number((elapsed * 0.35).toFixed(2)),
        mttrMs: elapsed,
      });
      newAlerts.push({
        id: `soar-alert-pb3-${samplePkt.id}`,
        timestamp: samplePkt.timestamp,
        sourceNodeId: targetPerims[0].id,
        sourceHostname: targetPerims[0].hostname,
        severity: 'HIGH',
        code: 'SOAR_XDP_AUTOSHIELD',
        message: `SOAR Playbook 3 activated eBPF/XDP rate-limiting on ${targetPerims.map((p) => p.hostname).join(', ')}`,
        pathNodeIds: samplePkt.pathNodeIds,
      });
    }
  }

  if (newAuditEntries.length === 0 && !nodesCloned && newAlerts.length === 0) {
    return state.soar ? state : { ...state, soar };
  }

  const combinedLog = [...newAuditEntries, ...soar.auditLog].slice(0, 30);
  const avgMttdMs =
    combinedLog.length > 0
      ? Number((combinedLog.reduce((s, e) => s + e.mttdMs, 0) / combinedLog.length).toFixed(2))
      : 0;
  const avgMttrMs =
    combinedLog.length > 0
      ? Number((combinedLog.reduce((s, e) => s + e.mttrMs, 0) / combinedLog.length).toFixed(2))
      : 0;

  return {
    ...state,
    nodes: nextNodes,
    siemAlerts: [...newAlerts, ...(state.siemAlerts || [])].slice(0, 30),
    soar: {
      ...soar,
      auditLog: combinedLog,
      avgMttdMs,
      avgMttrMs,
      pcapSnapshotsTriggered,
      lastPcapSnapshotAt,
      executedKeys: Array.from(executedSet).slice(-100),
    },
  };
}
