import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wand2,
} from 'lucide-react';
import { getAttackTopologyPreset } from '@/data/attackTopologies';
import { getHardwareKnowledge } from '@/data/hardwareCatalog';
import {
  createInitialTopology,
  NetworkNode,
  NetworkSimulationState,
  spawnPacket,
  stepSimulation,
  updateNodeProperties,
} from '@/simulation/networkEngine';
import {
  computeBasScoreboard,
  downloadRemediationTicket,
  hasBlockedTraffic,
  hasDeliveredTraffic,
  isAttackValidated,
  markAttackValidated,
  saveTheaterHandoff,
} from '@/simulation/basValidation';
import {
  DEFAULT_WASM_PACKET_SCRIPT,
  DEFAULT_XDP_CONFIG,
  evaluatePacketWithWasm,
  XDP_ELIGIBLE_NODE_TYPES,
} from '@/simulation/wasmPacketHook';
import { HardwareNodeSvg } from '@/components/sandbox/HardwareNodeSvg';
import { QuickNodePropertyModal } from '@/components/sandbox/QuickNodePropertyModal';
import { BasScoreboardStrip } from '@/components/sandbox/BasScoreboardStrip';
import { NodeTerminalDrawer } from '@/components/sandbox/NodeTerminalDrawer';
import { PayloadCrafterDrawer } from '@/components/sandbox/PayloadCrafterDrawer';
import { NodeTelemetryBars } from '@/components/sandbox/NodeTelemetryBars';
import {
  createInitialTelemetry,
  getTotalExfiltratedMb,
  MAX_EXFIL_MB,
  stepTelemetryMetrics,
  TelemetrySnapshot,
} from '@/simulation/telemetryMetrics';
import {
  CANONICAL_NORMALIZATION_WASM_SCRIPT,
  CraftedRequestState,
  inferCraftedProtocol,
  PayloadInspectionResult,
  WafInspectionMode,
} from '@/simulation/payloadMutator';
import {
  CARD_HEIGHT,
  CARD_WIDTH,
  computePortLinkGeometry,
  getPacketPositionOnPortPath,
} from '@/components/sandbox/topologyGeometry';

interface AttackTopologyTheaterProps {
  attackId: string;
}

function buildInitialTheaterState(attackId: string, defenseEnabled: boolean): NetworkSimulationState {
  const preset = getAttackTopologyPreset(attackId);
  const base = createInitialTopology('enterprise-dmz');
  const nodes: NetworkNode[] = preset.nodes.map((n) => {
    const cloned: NetworkNode = {
      ...n,
      interfaces: [...n.interfaces],
      listeningPorts: [...n.listeningPorts],
      policies: { ...n.policies, customAclRules: [...n.policies.customAclRules] },
    };
    if (defenseEnabled && cloned.id === preset.defense.targetNodeId) {
      if (preset.defense.mode === 'wasm' && preset.defense.wasmScript) {
        cloned.wasmActive = true;
        cloned.wasmScript = preset.defense.wasmScript;
      } else if (preset.defense.mode === 'xdp') {
        cloned.xdpActive = true;
        cloned.xdpConfig = preset.defense.xdpConfig;
      } else if (preset.defense.mode === 'mtls') {
        cloned.mtlsEnabled = true;
      }
    }
    return cloned;
  });

  return {
    ...base,
    nodes,
    links: preset.links.map((l) => ({ ...l })),
    packets: [],
    packetHistory: [],
    siemAlerts: [],
    natSessions: [],
    failoverEvents: [],
    stats: { totalSent: 0, delivered: 0, blocked: 0, alerted: 0, wasmDrops: 0, xdpDrops: 0 },
  };
}

export const AttackTopologyTheater: React.FC<AttackTopologyTheaterProps> = ({ attackId }) => {
  const navigate = useNavigate();
  const preset = useMemo(() => getAttackTopologyPreset(attackId), [attackId]);

  const [defenseEnabled, setDefenseEnabled] = useState(false);
  const [simState, setSimState] = useState<NetworkSimulationState>(() =>
    buildInitialTheaterState(attackId, false)
  );
  const [activeStageIndex, setActiveStageIndex] = useState<number>(0); // 0, 1, 2
  const [fullPlayQueue, setFullPlayQueue] = useState<number[]>([]);
  const [isAnimating, setIsAnimating] = useState(false);
  const [guideOpen, setGuideOpen] = useState(true);
  const [completedSteps, setCompletedSteps] = useState<[boolean, boolean, boolean]>([
    false,
    false,
    false,
  ]);
  const [inspectedNodeId, setInspectedNodeId] = useState<string>(preset.defense.targetNodeId);
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; nodeId: string } | null>(
    null
  );
  const [quickEditNodeId, setQuickEditNodeId] = useState<string | null>(null);
  const [shellOpen, setShellOpen] = useState(false);
  const [shellNodeId, setShellNodeId] = useState<string>(preset.nodes[0]?.id || 'n-att');
  const [crafterOpen, setCrafterOpen] = useState(false);
  const [wafMode, setWafMode] = useState<WafInspectionMode>('naive-signature');
  const [telemetry, setTelemetry] = useState<TelemetrySnapshot>(() =>
    createInitialTelemetry(simState.nodes)
  );
  const [baselineRunSeen, setBaselineRunSeen] = useState(false);
  const [alreadyValidated, setAlreadyValidated] = useState(() => isAttackValidated(attackId));
  const theaterCanvasRef = useRef<HTMLDivElement | null>(null);
  const wasmVerdictsRef = useRef<Record<string, { action: 'ALLOW' | 'DROP' | 'ALERT'; reason: string }>>({});

  useEffect(() => {
    if (!contextMenu) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setContextMenu(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [contextMenu]);

  // Reset theater when attackId changes
  useEffect(() => {
    setDefenseEnabled(false);
    setActiveStageIndex(0);
    setFullPlayQueue([]);
    setIsAnimating(false);
    setCompletedSteps([false, false, false]);
    setBaselineRunSeen(false);
    setAlreadyValidated(isAttackValidated(attackId));
    setInspectedNodeId(preset.defense.targetNodeId);
    wasmVerdictsRef.current = {};
    const initial = buildInitialTheaterState(attackId, false);
    setSimState(initial);
    setTelemetry(createInitialTelemetry(initial.nodes));
  }, [attackId, preset.defense.targetNodeId]);

  // Track BAS baseline & gap-closed validation lifecycle
  useEffect(() => {
    const hasDelivered = hasDeliveredTraffic(simState);
    const hasBlocked = hasBlockedTraffic(simState);
    if (!defenseEnabled && hasDelivered && !baselineRunSeen) {
      setBaselineRunSeen(true);
    }
    if (defenseEnabled && hasBlocked && !alreadyValidated) {
      markAttackValidated(attackId);
      setAlreadyValidated(true);
    }
  }, [simState, defenseEnabled, baselineRunSeen, alreadyValidated, attackId]);

  // Auto-check interactive learning steps based on simulation activity
  useEffect(() => {
    const hasTraffic = simState.stats.totalSent > 0 || simState.packetHistory.length > 0;
    const hasObservedCompromiseOrDelivery =
      simState.nodes.some((n) => n.compromised) ||
      simState.packetHistory.some((p) => p.verdict === 'delivered');
    const hasDefenseActive = defenseEnabled;

    if (hasTraffic || hasObservedCompromiseOrDelivery || hasDefenseActive) {
      setCompletedSteps((prev) => [
        prev[0] || hasTraffic,
        prev[1] || hasObservedCompromiseOrDelivery,
        prev[2] || hasDefenseActive,
      ]);
    }
  }, [simState.stats.totalSent, simState.packetHistory, simState.nodes, defenseEnabled]);

  // Toggle defense on target appliance
  const handleToggleDefense = () => {
    const next = !defenseEnabled;
    setDefenseEnabled(next);
    setFullPlayQueue([]);
    setIsAnimating(false);
    wasmVerdictsRef.current = {};
    setSimState(buildInitialTheaterState(attackId, next));
  };

  const handleUpgradeWafCanonical = () => {
    setDefenseEnabled(true);
    setWafMode('normalized-wasm');
    wasmVerdictsRef.current = {};
    setSimState((prev) =>
      updateNodeProperties(prev, preset.defense.targetNodeId, {
        wasmActive: true,
        wasmScript: CANONICAL_NORMALIZATION_WASM_SCRIPT,
      })
    );
  };

  const handleFireCraftedPacket = (
    req: CraftedRequestState,
    inspection: PayloadInspectionResult
  ) => {
    const src =
      simState.nodes.find((n) => n.type === 'attacker') || simState.nodes[0];
    const dst =
      simState.nodes.find((n) => n.id === preset.killChain[1]?.dstNodeId) ||
      simState.nodes[simState.nodes.length - 1];
    if (!src || !dst) return;
    const protocol = inferCraftedProtocol(req, preset);
    const wirePayload = `${req.method} ${req.endpoint} | ${req.body}`;
    wasmVerdictsRef.current = {};
    setSimState((prev) => {
      const prepared = inspection.blocked
        ? updateNodeProperties(prev, preset.defense.targetNodeId, {
            wasmActive: true,
            wasmScript: CANONICAL_NORMALIZATION_WASM_SCRIPT,
          })
        : updateNodeProperties(prev, preset.defense.targetNodeId, {
            wasmActive: false,
          });
      return spawnPacket(prepared, {
        srcNodeId: src.id,
        dstNodeId: dst.id,
        protocol,
        payload: wirePayload,
      });
    });
    setIsAnimating(true);
  };

  const handleReset = () => {
    setFullPlayQueue([]);
    setIsAnimating(false);
    wasmVerdictsRef.current = {};
    setActiveStageIndex(0);
    const next = buildInitialTheaterState(attackId, defenseEnabled);
    setSimState(next);
    setTelemetry(createInitialTelemetry(next.nodes));
  };

  const handleResetTelemetry = () => {
    setTelemetry(createInitialTelemetry(simState.nodes));
  };

  const launchStage = (stageIdx: number) => {
    const stg = preset.killChain[stageIdx];
    if (!stg) return;
    setActiveStageIndex(stageIdx);
    setSimState((prev) => {
      // For stage 3 lateral pivot, mark DMZ host compromised if defense isn't blocking stage 2
      const prepared =
        stageIdx === 2 && !defenseEnabled
          ? {
              ...prev,
              nodes: prev.nodes.map((n) =>
                n.id === stg.srcNodeId ? { ...n, compromised: true, health: 45 } : n
              ),
            }
          : prev;
      return spawnPacket(prepared, {
        srcNodeId: stg.srcNodeId,
        dstNodeId: stg.dstNodeId,
        protocol: stg.protocol,
        payload: stg.payload,
      });
    });
    setIsAnimating(true);
  };

  const handleSimulateFullPath = () => {
    wasmVerdictsRef.current = {};
    setSimState(buildInitialTheaterState(attackId, defenseEnabled));
    setActiveStageIndex(0);
    setFullPlayQueue([1, 2]);
    // Trigger stage 0 immediately after state reset
    setTimeout(() => {
      launchStage(0);
    }, 30);
  };

  // Evaluate Wasm hooks for in-flight packets
  useEffect(() => {
    if (simState.packets.length === 0) return;
    const wasmNodes = simState.nodes.filter((n) => n.wasmActive && n.wasmScript);
    if (wasmNodes.length === 0) return;
    for (const pkt of simState.packets) {
      for (const node of wasmNodes) {
        if (!pkt.pathNodeIds.includes(node.id)) continue;
        const key = `${pkt.id}:${node.id}`;
        if (wasmVerdictsRef.current[key]) continue;
        wasmVerdictsRef.current[key] = { action: 'ALLOW', reason: 'Pending Wasm' };
        void evaluatePacketWithWasm(node.wasmScript!, pkt, node).then((res) => {
          wasmVerdictsRef.current[key] = { action: res.action, reason: res.reason };
        });
      }
    }
  }, [simState.packets, simState.nodes]);

  // 60ms animation tick loop
  useEffect(() => {
    if (!isAnimating) return;
    const timer = window.setInterval(() => {
      setSimState((prev) => {
        if (prev.packets.length === 0) {
          return prev;
        }
        return stepSimulation(prev, 14, wasmVerdictsRef.current);
      });
    }, 60);
    return () => window.clearInterval(timer);
  }, [isAnimating]);

  // Advance telemetry metrics on animation & open breach ticks
  useEffect(() => {
    const hasOpenBreach =
      !defenseEnabled &&
      simState.packetHistory[0]?.verdict !== 'blocked' &&
      (simState.nodes.some((n) => n.compromised) ||
        simState.packetHistory
          .slice(0, 5)
          .some((p) => p.verdict === 'delivered' && p.protocol !== 'HTTPS'));
    if (!isAnimating && !hasOpenBreach) return;
    const t = window.setInterval(() => {
      setTelemetry((prev) => stepTelemetryMetrics(prev, simState, defenseEnabled));
    }, 350);
    return () => window.clearInterval(t);
  }, [isAnimating, simState, defenseEnabled]);

  useEffect(() => {
    if (simState.packetHistory.length > 0) {
      setTelemetry((prev) => stepTelemetryMetrics(prev, simState, defenseEnabled));
    }
  }, [simState.packetHistory.length, defenseEnabled]);

  // Advance queued stages when packets finish
  useEffect(() => {
    if (!isAnimating || simState.packets.length > 0) return;
    if (fullPlayQueue.length > 0) {
      const [nextStage, ...rest] = fullPlayQueue;
      setFullPlayQueue(rest);
      const t = window.setTimeout(() => launchStage(nextStage), 220);
      return () => window.clearTimeout(t);
    }
    setIsAnimating(false);
  }, [isAnimating, simState.packets.length, fullPlayQueue]);

  const activeStage = preset.killChain[activeStageIndex];
  const lastPacket = simState.packetHistory[0] || null;
  const totalExfilMb = useMemo(
    () => getTotalExfiltratedMb(telemetry, simState.nodes),
    [telemetry, simState.nodes]
  );
  const scoreboard = useMemo(
    () => computeBasScoreboard(simState, defenseEnabled, baselineRunSeen, alreadyValidated),
    [simState, defenseEnabled, baselineRunSeen, alreadyValidated]
  );

  return (
    <div className="rounded-2xl bg-cyber-panel border border-cyber-border p-4 space-y-3 shadow-lg">
      {/* Header & Primary Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-mono font-bold uppercase tracking-wider text-info">
              Interactive Attack-Path Digital Twin
            </span>
            <span className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border font-mono text-[10px] text-amber-300">
              {preset.mitreId}
            </span>
            <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-400/40 font-mono text-[10px] font-bold text-emerald-300">
              {preset.defense.d3fendId} · {preset.defense.d3fendName}
            </span>
            {totalExfilMb > 0 && (
              <span className="px-2 py-0.5 rounded-full bg-rose-500/20 border border-rose-400/50 font-mono text-[10px] font-bold text-rose-200 animate-pulse">
                EXFIL: {totalExfilMb.toFixed(1)} / {MAX_EXFIL_MB} MB
              </span>
            )}
          </div>
          <p className="text-[11px] text-slate-300">{preset.summary}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleSimulateFullPath}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-attacker hover:bg-attacker/90 text-white text-xs font-bold shadow-sm"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Simulate Full Attack Path</span>
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-info text-slate-200 text-xs font-semibold light-pill"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset</span>
          </button>
          <button
            type="button"
            onClick={handleResetTelemetry}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-amber-400/50 text-slate-300 text-xs font-semibold light-pill"
          >
            <span>Reset Telemetry &amp; Metrics</span>
          </button>
          <button
            type="button"
            onClick={handleToggleDefense}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-bold transition-all ${
              defenseEnabled
                ? 'bg-emerald-600 border-emerald-400 text-white'
                : 'bg-cyber-card border-emerald-400/40 text-emerald-300 hover:bg-emerald-500/15 light-pill'
            }`}
          >
            {defenseEnabled ? <ShieldCheck className="w-3.5 h-3.5" /> : <Shield className="w-3.5 h-3.5" />}
            <span>{defenseEnabled ? 'Defense Active (Click to Disable)' : 'Toggle Defense Mitigation'}</span>
          </button>
          <button
            type="button"
            onClick={() => setGuideOpen((o) => !o)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyber-card border border-info/40 text-info hover:bg-info/15 text-xs font-semibold light-pill"
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>{guideOpen ? 'Hide Guide' : 'Show Guide'}</span>
            {guideOpen ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>
          <button
            type="button"
            onClick={() => {
              if (!shellOpen) setShellNodeId(inspectedNodeId);
              setShellOpen((o) => !o);
            }}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-bold light-pill ${
              shellOpen
                ? 'bg-cyan-600 border-cyan-400 text-white'
                : 'bg-cyber-card border-cyan-400/40 text-cyan-300 hover:bg-cyan-500/15'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>Node Shell (&gt;_)</span>
          </button>
          <button
            type="button"
            onClick={() => setCrafterOpen((o) => !o)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-bold light-pill ${
              crafterOpen
                ? 'bg-purple-600 border-purple-400 text-white'
                : 'bg-cyber-card border-purple-400/40 text-purple-300 hover:bg-purple-500/15'
            }`}
          >
            <Wand2 className="w-3.5 h-3.5" />
            <span>Payload Crafter</span>
          </button>
          <button
            type="button"
            onClick={() => {
              saveTheaterHandoff({
                attackId,
                nodes: simState.nodes,
                defenseEnabled,
                completedSteps,
                baselineRunSeen,
                savedAt: new Date().toISOString(),
              });
              navigate(`/sandbox?mode=attack-range&attackId=${encodeURIComponent(attackId)}`);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info hover:bg-info/90 text-white text-xs font-bold"
          >
            <span>Open in Full Cyber Range -&gt;</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Enterprise BAS Control Validation Scoreboard + 1-Click Ticket Export */}
      <BasScoreboardStrip
        scoreboard={scoreboard}
        onExportTicket={() =>
          downloadRemediationTicket(preset, simState, defenseEnabled, scoreboard)
        }
        compact
      />

      {/* Collapsible How to Run & Learn This Attack Guide */}
      {guideOpen && (
        <div className="rounded-xl bg-cyber-card/90 border border-info/35 p-3.5 space-y-3 text-xs light-subpanel">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-bold text-white">
              <BookOpen className="w-4 h-4 text-info" />
              <span>How to Run &amp; Learn This Attack</span>
            </div>
            <span className="font-mono text-[10.5px] text-emerald-300">
              {completedSteps.filter(Boolean).length}/3 Steps Completed
            </span>
          </div>

          <div className="text-[11.5px] text-slate-200 leading-relaxed">
            <strong className="text-info font-mono uppercase text-[10.5px] mr-1.5">Objective:</strong>
            {preset.learningGuide.objective}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
            {/* Interactive 3-Step Run Checklist */}
            <div className="lg:col-span-7 space-y-1.5">
              <div className="text-[10px] font-mono uppercase text-slate-400 font-bold">
                Interactive Walkthrough Steps
              </div>
              {preset.learningGuide.howToRunSteps.map((stepText, idx) => {
                const checked = completedSteps[idx];
                return (
                  <label
                    key={idx}
                    className={`flex items-start gap-2 p-2 rounded-lg border cursor-pointer transition-colors ${
                      checked
                        ? 'bg-emerald-500/10 border-emerald-400/40 text-emerald-100'
                        : 'bg-cyber-panel/80 border-cyber-border text-slate-200 hover:border-info/40'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setCompletedSteps((prev) => {
                          const next: [boolean, boolean, boolean] = [...prev] as [
                            boolean,
                            boolean,
                            boolean,
                          ];
                          next[idx] = !next[idx];
                          return next;
                        })
                      }
                      className="mt-0.5 accent-emerald-500 shrink-0"
                    />
                    <span className="text-[11px] leading-snug">{stepText}</span>
                  </label>
                );
              })}
            </div>

            {/* What to Observe & Remediation Takeaway */}
            <div className="lg:col-span-5 space-y-2">
              <div className="p-2.5 rounded-lg bg-cyber-panel/80 border border-cyber-border space-y-1">
                <div className="text-[10px] font-mono uppercase text-amber-300 font-bold">
                  What to Observe
                </div>
                <ul className="space-y-1 text-[11px] text-slate-300 list-disc pl-4">
                  {preset.learningGuide.whatToObserve.map((obs, i) => (
                    <li key={i}>{obs}</li>
                  ))}
                </ul>
              </div>
              <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-400/35 text-[11px] text-emerald-200">
                <strong className="font-mono text-[10px] uppercase text-emerald-300 block mb-0.5">
                  Remediation Takeaway ({preset.defense.d3fendId})
                </strong>
                {preset.learningGuide.remediationTakeaway}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Step-by-Step Kill Chain Stepper */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
        {preset.killChain.map((stg, idx) => {
          const isCurrent = activeStageIndex === idx;
          return (
            <button
              key={stg.stage}
              type="button"
              onClick={() => {
                setFullPlayQueue([]);
                launchStage(idx);
              }}
              className={`text-left p-2.5 rounded-xl border transition-all ${
                isCurrent
                  ? 'bg-cyber-card border-info shadow-sm light-subpanel'
                  : 'bg-cyber-panel/70 border-cyber-border hover:border-info/50'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono font-bold">
                <span className={isCurrent ? 'text-info' : 'text-amber-300'}>{stg.label}</span>
                <span className="text-[10px] text-slate-400">{stg.protocol}</span>
              </div>
              <div className="text-xs font-bold text-white mt-0.5 truncate">{stg.title}</div>
            </button>
          );
        })}
      </div>

      {/* Stage Explanation + Live Outcome Banner */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-xl bg-cyber-card border border-cyber-border text-xs light-subpanel">
        <div className="text-slate-200">
          <strong className="text-info font-mono">{activeStage.label}:</strong> {activeStage.description}
        </div>
        {lastPacket && (
          <div className="flex items-center gap-1.5 font-mono text-[11px]">
            {lastPacket.verdict === 'blocked' ? (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-400/40 text-emerald-300 font-bold">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>BLOCKED: {lastPacket.blockReason}</span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/20 border border-rose-400/40 text-rose-300 font-bold">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>DELIVERED (TTL:{lastPacket.ttl ?? 64}{lastPacket.natSrcIp ? ` • NAT:${lastPacket.natSrcIp}` : ''})</span>
              </span>
            )}
          </div>
        )}
      </div>

      {/* Defense Explanation Strip */}
      {defenseEnabled && (
        <div className="px-3 py-2 rounded-xl bg-emerald-500/10 border border-emerald-400/40 text-xs text-emerald-200 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>
            <strong>{preset.defense.targetHostname} ({preset.defense.d3fendId}):</strong> {preset.defense.summary}
          </span>
        </div>
      )}

      {/* Interactive Topology Canvas */}
      <div
        ref={theaterCanvasRef}
        onMouseDown={() => setContextMenu(null)}
        onContextMenu={(e) => e.preventDefault()}
        className="relative w-full overflow-x-auto rounded-xl bg-cyber-canvas border border-cyber-border"
      >
        <div className="relative w-[1220px] min-w-[1220px] min-h-[400px] h-[400px]">
          <svg
            viewBox="0 0 1220 400"
            className="absolute inset-0 w-full h-full pointer-events-none"
          >
            {/* Layer 1: Zone Background Boxes */}
            <g opacity="0.9">
              <rect x="16" y="36" width="468" height="204" rx="14" fill="#ef4444" fillOpacity="0.06" stroke="#ef4444" strokeOpacity="0.28" strokeDasharray="6 4" />
              <text x="28" y="54" fill="#fca5a5" fontSize="9.5" fontFamily="monospace" fontWeight="bold">WAN (UNTRUSTED)</text>

              <rect x="498" y="36" width="468" height="204" rx="14" fill="#06b6d4" fillOpacity="0.06" stroke="#06b6d4" strokeOpacity="0.28" strokeDasharray="6 4" />
              <text x="510" y="54" fill="#67e8f9" fontSize="9.5" fontFamily="monospace" fontWeight="bold">DMZ PERIMETER</text>

              <rect x="256" y="252" width="468" height="132" rx="14" fill="#6366f1" fillOpacity="0.07" stroke="#818cf8" strokeOpacity="0.3" strokeDasharray="6 4" />
              <text x="268" y="270" fill="#a5b4fc" fontSize="9.5" fontFamily="monospace" fontWeight="bold">INTERNAL LAN &amp; TELEMETRY</text>

              <rect x="980" y="36" width="224" height="204" rx="14" fill="#a855f7" fillOpacity="0.08" stroke="#c084fc" strokeOpacity="0.32" strokeDasharray="6 4" />
              <text x="992" y="54" fill="#e9d5ff" fontSize="9.5" fontFamily="monospace" fontWeight="bold">CROWN JEWEL VAULT</text>
            </g>

            {/* Layer 2: Card-Edge Port Connections & Gap-Centered Interface Pills */}
            {simState.links.map((link) => {
              const a = simState.nodes.find((n) => n.id === link.srcNodeId);
              const b = simState.nodes.find((n) => n.id === link.dstNodeId);
              if (!a || !b) return null;
              const geom = computePortLinkGeometry(a, b);
              const strokeColor = link.medium === 'encrypted-vpn' ? '#a855f7' : '#38bdf8';
              return (
                <g key={link.id}>
                  <path
                    d={geom.pathD}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth="2.5"
                    strokeDasharray={link.medium === 'encrypted-vpn' ? '6 4' : undefined}
                    strokeOpacity="0.82"
                  />
                  <circle cx={geom.sx} cy={geom.sy} r="3.5" fill={strokeColor} stroke="#0f172a" strokeWidth="1.2" />
                  <circle cx={geom.ex} cy={geom.ey} r="3.5" fill={strokeColor} stroke="#0f172a" strokeWidth="1.2" />
                  <rect
                    x={geom.labelX - 27}
                    y={geom.labelY - 8}
                    width="54"
                    height="16"
                    rx="4"
                    fill="#0f172a"
                    fillOpacity="0.98"
                    stroke="#334155"
                    strokeWidth="1"
                  />
                  <text
                    x={geom.labelX}
                    y={geom.labelY + 3}
                    textAnchor="middle"
                    fill="#cbd5e1"
                    fontSize="7.5"
                    fontFamily="monospace"
                  >
                    {link.srcPort}↔{link.dstPort}
                  </text>
                </g>
              );
            })}

            {/* Animated Packet Dots along Perimeter-to-Perimeter Port Paths */}
            {simState.packets.map((pkt) => {
              const pos = getPacketPositionOnPortPath(simState.nodes, pkt);
              if (!pos) return null;
              const color = pkt.protocol === 'HTTPS' ? '#22c55e' : '#f43f5e';
              return (
                <g key={pkt.id} transform={`translate(${pos.x}, ${pos.y})`}>
                  <circle r="10" fill={color} fillOpacity="0.25" />
                  <circle r="5" fill={color} stroke="#ffffff" strokeWidth="1.5" />
                  <rect x="-24" y="-22" width="48" height="13" rx="3" fill="#0f172a" fillOpacity="0.98" stroke={color} />
                  <text x="0" y="-12.5" textAnchor="middle" fill="#f8fafc" fontSize="7.5" fontFamily="monospace" fontWeight="bold">
                    {pkt.protocol}
                  </text>
                </g>
              );
            })}
          </svg>

          {simState.nodes.map((node) => {
            const isDefended =
              defenseEnabled && node.id === preset.defense.targetNodeId;
            const wasBlockedHere = simState.packetHistory.some(
              (p) => p.verdict === 'blocked' && p.blockedByNodeId === node.id
            );
            return (
              <div
                key={node.id}
                onMouseEnter={() => setInspectedNodeId(node.id)}
                onClick={() => {
                  setInspectedNodeId(node.id);
                  setContextMenu(null);
                }}
                onContextMenu={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                  const rect = theaterCanvasRef.current?.getBoundingClientRect();
                  const rawX = e.clientX - (rect?.left || 0);
                  const rawY = e.clientY - (rect?.top || 0);
                  const clampedX = Math.max(8, Math.min(rawX, (rect?.width || 760) - 224));
                  const clampedY = Math.max(8, Math.min(rawY, (rect?.height || 360) - 210));
                  setInspectedNodeId(node.id);
                  setContextMenu({ x: clampedX, y: clampedY, nodeId: node.id });
                }}
                style={{ left: node.x, top: node.y, width: CARD_WIDTH, height: CARD_HEIGHT }}
                className={`topology-node-card absolute rounded-xl px-2.5 py-2 border-2 flex items-center gap-2 transition-all cursor-pointer shadow-md ${
                  node.compromised
                    ? 'border-rose-500 ring-4 ring-rose-500/30'
                    : wasBlockedHere
                      ? 'border-emerald-400 ring-4 ring-emerald-500/30'
                      : isDefended
                        ? 'border-emerald-400'
                        : 'border-cyber-border hover:border-info/60'
                }`}
              >
                <HardwareNodeSvg
                  type={node.type}
                  compromised={node.compromised}
                  blockedPulse={wasBlockedHere}
                  mtlsEnabled={node.mtlsEnabled}
                />
                <div className="min-w-0 flex-1">
                  <div className="text-[11px] font-bold text-white truncate">{node.hostname}</div>
                  <div className="text-[9.5px] font-mono text-info truncate">{node.ip}</div>
                  <div className="text-[8.5px] font-mono text-slate-400 truncate">
                    {node.securityZone}
                  </div>
                </div>
                {isDefended && (
                  <span className="absolute -top-2.5 left-1/2 -translate-x-1/2 px-1.5 py-0.2 rounded bg-emerald-600 text-white text-[8px] font-mono font-bold whitespace-nowrap">
                    {preset.defense.d3fendId} ACTIVE
                  </span>
                )}
                {node.compromised && (
                  <span className="absolute -top-2 right-1 px-1.5 py-0.2 rounded bg-rose-600 text-white text-[8px] font-mono font-bold">
                    COMPROMISED
                  </span>
                )}
                <NodeTelemetryBars nodeType={node.type} metrics={telemetry[node.id]} />
              </div>
            );
          })}
        </div>

        {/* Theater Right-Click Context Menu */}
        {contextMenu && (() => {
          const ctxNode = simState.nodes.find((n) => n.id === contextMenu.nodeId);
          if (!ctxNode) return null;
          const isPerimeter = XDP_ELIGIBLE_NODE_TYPES.has(ctxNode.type);
          const isInternal =
            ctxNode.type === 'web-server' ||
            ctxNode.type === 'database' ||
            ctxNode.type === 'iam-idp' ||
            ctxNode.type === 'llm-gateway';
          return (
            <div
              style={{ left: contextMenu.x, top: contextMenu.y }}
              onMouseDown={(e) => e.stopPropagation()}
              className="absolute z-30 w-52 rounded-xl bg-cyber-card border border-cyber-border shadow-xl py-1 text-xs"
            >
              <button
                type="button"
                onClick={() => {
                  setShellNodeId(ctxNode.id);
                  setShellOpen(true);
                  setContextMenu(null);
                }}
                className="w-full px-3 py-1.5 text-left font-bold text-cyan-300 hover:bg-cyber-panel"
              >
                Open Node Shell (&gt;_)
              </button>
              <button
                type="button"
                onClick={() => {
                  setQuickEditNodeId(ctxNode.id);
                  setContextMenu(null);
                }}
                className="w-full px-3 py-1.5 text-left font-bold text-info hover:bg-cyber-panel"
              >
                Edit Device Properties...
              </button>
              <button
                type="button"
                onClick={() => {
                  setSimState((prev) =>
                    updateNodeProperties(prev, ctxNode.id, {
                      wasmActive: !ctxNode.wasmActive,
                      wasmScript:
                        ctxNode.wasmScript ||
                        preset.defense.wasmScript ||
                        DEFAULT_WASM_PACKET_SCRIPT,
                    })
                  );
                  setContextMenu(null);
                }}
                className="w-full px-3 py-1.5 text-left text-purple-300 hover:bg-cyber-panel"
              >
                {ctxNode.wasmActive ? 'Disable Wasm Filter' : 'Toggle Defense / Wasm Filter'}
              </button>
              {isPerimeter && (
                <button
                  type="button"
                  onClick={() => {
                    setSimState((prev) =>
                      updateNodeProperties(prev, ctxNode.id, {
                        xdpActive: !ctxNode.xdpActive,
                        xdpConfig: ctxNode.xdpConfig || { ...DEFAULT_XDP_CONFIG },
                      })
                    );
                    setContextMenu(null);
                  }}
                  className="w-full px-3 py-1.5 text-left text-cyan-300 hover:bg-cyber-panel"
                >
                  {ctxNode.xdpActive ? 'Disable eBPF / XDP' : 'Toggle eBPF / XDP Fast-Path'}
                </button>
              )}
              {isInternal && (
                <button
                  type="button"
                  onClick={() => {
                    setSimState((prev) =>
                      updateNodeProperties(prev, ctxNode.id, {
                        mtlsEnabled: !ctxNode.mtlsEnabled,
                        spiffeId:
                          ctxNode.spiffeId ||
                          `spiffe://cybersim.local/ns/prod/sa/${ctxNode.type}`,
                      })
                    );
                    setContextMenu(null);
                  }}
                  className="w-full px-3 py-1.5 text-left text-emerald-300 hover:bg-cyber-panel"
                >
                  {ctxNode.mtlsEnabled ? 'Disable SPIFFE mTLS' : 'Toggle SPIFFE mTLS'}
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setSimState((prev) => ({
                    ...prev,
                    nodes: prev.nodes.map((n) =>
                      n.id === ctxNode.id
                        ? {
                            ...n,
                            policies: {
                              ...n.policies,
                              quarantineHost: !n.policies.quarantineHost,
                            },
                          }
                        : n
                    ),
                  }));
                  setContextMenu(null);
                }}
                className="w-full px-3 py-1.5 text-left text-amber-300 hover:bg-cyber-panel"
              >
                {ctxNode.policies.quarantineHost ? 'Release Quarantine' : 'Isolate / Quarantine Host'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setSimState((prev) => ({
                    ...prev,
                    nodes: prev.nodes.map((n) =>
                      n.id === ctxNode.id
                        ? {
                            ...n,
                            compromised: false,
                            health: 100,
                            status: 'online',
                            policies: { ...n.policies, quarantineHost: false },
                          }
                        : n
                    ),
                  }));
                  setContextMenu(null);
                }}
                className="w-full px-3 py-1.5 text-left text-emerald-300 hover:bg-cyber-panel"
              >
                Reset Node State
              </button>
            </div>
          );
        })()}
      </div>

      {/* Equipment Role & Purpose Inspector Card */}
      {(() => {
        const inspectedNode =
          simState.nodes.find((n) => n.id === inspectedNodeId) || simState.nodes[0];
        if (!inspectedNode) return null;
        const hw = getHardwareKnowledge(inspectedNode.type);
        return (
          <div className="rounded-xl bg-cyber-card border border-cyber-border p-3 text-xs space-y-1.5 light-subpanel">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[10px] uppercase font-bold text-info">
                  Equipment Role &amp; Purpose
                </span>
                <span className="font-bold text-white">
                  {inspectedNode.hostname} ({hw.displayName})
                </span>
              </div>
              <div className="flex items-center gap-1.5 font-mono text-[10px]">
                <span className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border text-cyan-300">
                  {hw.osiLayer}
                </span>
                <span className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border text-amber-300">
                  Zone: {inspectedNode.securityZone}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setShellNodeId(inspectedNode.id);
                    setShellOpen(true);
                  }}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-cyan-500/20 border border-cyan-400/40 text-cyan-300 font-bold"
                >
                  <Terminal className="w-3 h-3" />
                  <span>Open Node Shell (&gt;_)</span>
                </button>
              </div>
            </div>
            <p className="text-[11px] text-slate-200 leading-relaxed">
              <strong className="text-slate-100">What It Does:</strong> {hw.whatItDoes}
            </p>
            <p className="text-[11px] text-slate-300 leading-relaxed">
              <strong className="text-emerald-300">Security Purpose:</strong> {hw.securityPurpose}
            </p>
            <div className="text-[10px] font-mono text-slate-400">
              Key Ports &amp; Protocols: <span className="text-amber-200">{hw.keyPortsAndProtocols}</span>
            </div>
          </div>
        );
      })()}
      {/* Compact Live Interactive Node CLI Shell */}
      {shellOpen && (
        <NodeTerminalDrawer
          simState={simState}
          activeNodeId={shellNodeId}
          onSelectNodeId={setShellNodeId}
          preset={preset}
          onApplyCommandResult={(nextState, meta) => {
            setSimState(nextState);
            if (meta.spawnedPacket) setIsAnimating(true);
          }}
          onClose={() => setShellOpen(false)}
          compact
        />
      )}

      {/* Live Payload Crafter & WAF Evasion Lab */}
      {crafterOpen && (
        <PayloadCrafterDrawer
          preset={preset}
          defenseEnabled={defenseEnabled}
          wafMode={wafMode}
          onChangeWafMode={setWafMode}
          onUpgradeWafCanonical={handleUpgradeWafCanonical}
          onFireCraftedPacket={handleFireCraftedPacket}
          onClose={() => setCrafterOpen(false)}
        />
      )}

      {/* Quick Device Property Editor Modal */}
      {quickEditNodeId && (() => {
        const target = simState.nodes.find((n) => n.id === quickEditNodeId);
        if (!target) return null;
        return (
          <QuickNodePropertyModal
            node={target}
            onClose={() => setQuickEditNodeId(null)}
            onApply={(patch) =>
              setSimState((prev) => updateNodeProperties(prev, target.id, patch))
            }
          />
        );
      })()}
    </div>
  );
};
