import type { AttackTopologyPreset } from '@/data/attackTopologies';
import type { NetworkNode, NetworkSimulationState } from '@/simulation/networkEngine';

export const VALIDATED_ATTACKS_STORAGE_KEY = 'cybersim.validatedAttacks';

export interface TheaterHandoffPayload {
  attackId: string;
  nodes: NetworkNode[];
  defenseEnabled: boolean;
  completedSteps: [boolean, boolean, boolean];
  baselineRunSeen: boolean;
  savedAt: string;
}

export interface BasScoreboardState {
  preventionStatus: 'BLOCKED' | 'BYPASSED' | 'PENDING';
  detectionStatus: 'ALERTED' | 'SILENT';
  lifecycleStage:
    | 'Ready for Baseline'
    | 'Baseline Run (Vulnerable)'
    | 'Mitigation Applied'
    | 'Re-Test Verified (Gap Closed)';
  isGapClosed: boolean;
}

function handoffKey(attackId: string): string {
  return `cybersim.handoff.${attackId}`;
}

export function saveTheaterHandoff(payload: TheaterHandoffPayload): void {
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.setItem(handoffKey(payload.attackId), JSON.stringify(payload));
  } catch {
    // ignore storage quota errors
  }
}

export function loadTheaterHandoff(attackId: string): TheaterHandoffPayload | null {
  try {
    if (typeof sessionStorage === 'undefined') return null;
    const raw = sessionStorage.getItem(handoffKey(attackId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as TheaterHandoffPayload;
    if (!parsed || parsed.attackId !== attackId || !Array.isArray(parsed.nodes)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function clearTheaterHandoff(attackId: string): void {
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.removeItem(handoffKey(attackId));
  } catch {
    // ignore storage errors
  }
}

export function getValidatedAttackIds(): string[] {
  try {
    if (typeof localStorage === 'undefined') return [];
    const raw = localStorage.getItem(VALIDATED_ATTACKS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

export function markAttackValidated(attackId: string): string[] {
  const existing = getValidatedAttackIds();
  if (existing.includes(attackId)) return existing;
  const next = [...existing, attackId];
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(VALIDATED_ATTACKS_STORAGE_KEY, JSON.stringify(next));
    }
  } catch {
    // ignore storage errors
  }
  return next;
}

export function isAttackValidated(attackId: string): boolean {
  return getValidatedAttackIds().includes(attackId);
}

export function hasBlockedTraffic(simState: NetworkSimulationState): boolean {
  return (
    simState.packetHistory.some((p) => p.verdict === 'blocked') ||
    simState.stats.blocked > 0 ||
    (simState.stats.wasmDrops ?? 0) > 0 ||
    (simState.stats.xdpDrops ?? 0) > 0
  );
}

export function hasDeliveredTraffic(simState: NetworkSimulationState): boolean {
  return (
    simState.packetHistory.some((p) => p.verdict === 'delivered') ||
    simState.stats.delivered > 0
  );
}

export function computeBasScoreboard(
  simState: NetworkSimulationState,
  defenseEnabled: boolean,
  baselineSeen: boolean,
  alreadyValidated: boolean
): BasScoreboardState {
  const hasBlocked = hasBlockedTraffic(simState);
  const hasDelivered = hasDeliveredTraffic(simState);

  const preventionStatus: BasScoreboardState['preventionStatus'] = hasBlocked
    ? 'BLOCKED'
    : hasDelivered
      ? 'BYPASSED'
      : 'PENDING';

  const hasAlert =
    (simState.siemAlerts?.length ?? 0) > 0 ||
    simState.stats.alerted > 0 ||
    hasBlocked;
  const detectionStatus: BasScoreboardState['detectionStatus'] = hasAlert
    ? 'ALERTED'
    : 'SILENT';

  const isGapClosed = alreadyValidated || (defenseEnabled && hasBlocked);

  let lifecycleStage: BasScoreboardState['lifecycleStage'] = 'Ready for Baseline';
  if (isGapClosed) {
    lifecycleStage = 'Re-Test Verified (Gap Closed)';
  } else if (defenseEnabled) {
    lifecycleStage = 'Mitigation Applied';
  } else if (baselineSeen || hasDelivered) {
    lifecycleStage = 'Baseline Run (Vulnerable)';
  }

  return {
    preventionStatus,
    detectionStatus,
    lifecycleStage,
    isGapClosed,
  };
}

export function buildRemediationTicketMarkdown(
  preset: AttackTopologyPreset,
  simState: NetworkSimulationState,
  defenseEnabled: boolean,
  scoreboard: BasScoreboardState
): string {
  const targetNode =
    simState.nodes.find((n) => n.id === preset.defense.targetNodeId) ||
    simState.nodes[0];

  const traversedHops =
    simState.packetHistory.length > 0
      ? simState.packetHistory
          .slice(0, 5)
          .map(
            (pkt, idx) =>
              `${idx + 1}. **${pkt.protocol}** (\`${pkt.verdict.toUpperCase()}\`) — Path: \`${pkt.pathNodeIds.join(' -> ')}\`${pkt.blockReason ? ` | Reason: ${pkt.blockReason}` : ''}`
          )
          .join('\n')
      : preset.killChain
          .map(
            (stg, idx) =>
              `${idx + 1}. **${stg.label}: ${stg.title}** (\`${stg.protocol}\`) — \`${stg.srcNodeId} -> ${stg.dstNodeId}\``
          )
          .join('\n');

  let configBlock = '';
  if (preset.defense.mode === 'wasm') {
    configBlock = `\`\`\`javascript\n// QuickJS Wasm DPI Filter deployed on ${targetNode?.hostname || preset.defense.targetHostname}\n${targetNode?.wasmScript || preset.defense.wasmScript || ''}\n\`\`\``;
  } else if (preset.defense.mode === 'xdp') {
    configBlock = `\`\`\`json\n// eBPF / XDP Fast-Path Kernel Policy on ${targetNode?.hostname || preset.defense.targetHostname}\n${JSON.stringify(targetNode?.xdpConfig || preset.defense.xdpConfig || { enabled: true }, null, 2)}\n\`\`\``;
  } else {
    configBlock = `\`\`\`yaml\n# SPIFFE / mTLS Strict Identity Policy on ${targetNode?.hostname || preset.defense.targetHostname}\nspiffeId: "${targetNode?.spiffeId || 'spiffe://cybersim.local/ns/prod/sa/workload'}"\nmtlsEnabled: true\nminTlsVersion: "1.3"\nrequireClientCert: true\n\`\`\``;
  }

  return `# Security Remediation Ticket: ${preset.title}

- **Attack ID:** \`${preset.attackId}\`
- **MITRE ATT&CK:** \`${preset.mitreId}\`
- **MITRE D3FEND Countermeasure:** \`${preset.defense.d3fendId}\` — ${preset.defense.d3fendName}
- **Target Control Node:** \`${targetNode?.hostname || preset.defense.targetHostname}\` (${targetNode?.ip || 'N/A'})
- **Generated At:** ${new Date().toISOString()}

## 1. Attack Scenario Summary
${preset.summary}

**Learning Objective:** ${preset.learningGuide.objective}

## 2. BAS Control Validation Status (Before vs. After)
| Metric | Before (Baseline) | After (Current Range State) |
| :--- | :--- | :--- |
| **Prevention Control** | \`BYPASSED\` (Unmitigated Exploit Path) | \`${scoreboard.preventionStatus}\` |
| **Detection Telemetry** | \`SILENT\` / Post-Compromise | \`${scoreboard.detectionStatus}\` |
| **Defense State** | Disabled | ${defenseEnabled ? `Enabled (${preset.defense.mode.toUpperCase()})` : 'Disabled'} |
| **Lifecycle Stage** | \`Baseline Run (Vulnerable)\` | \`${scoreboard.lifecycleStage}\` |

## 3. Traversed Network Hops
${traversedHops}

## 4. Exact Mitigation Configuration Snippet
${configBlock}

## 5. Architectural Remediation Takeaway
${preset.learningGuide.remediationTakeaway}
`;
}

export function downloadRemediationTicket(
  preset: AttackTopologyPreset,
  simState: NetworkSimulationState,
  defenseEnabled: boolean,
  scoreboard: BasScoreboardState
): void {
  const md = buildRemediationTicketMarkdown(preset, simState, defenseEnabled, scoreboard);
  const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `remediation-${preset.attackId}.md`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
