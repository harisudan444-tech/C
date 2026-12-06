import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  BookmarkPlus,
  Bot,
  History,
  ArrowLeft,
  BookOpen,
  CheckCircle2,
  ChevronsLeft,
  ChevronsRight,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SkipForward,
  Sliders,
  Sparkles,
  Terminal,
  Wand2,
  Wrench,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { ATTACK_TOPOLOGY_PRESETS, getAttackTopologyPreset } from '@/data/attackTopologies';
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
  clearTheaterHandoff,
  computeBasScoreboard,
  downloadRemediationTicket,
  hasBlockedTraffic,
  hasDeliveredTraffic,
  isAttackValidated,
  loadTheaterHandoff,
  markAttackValidated,
} from '@/simulation/basValidation';
import {
  DEFAULT_WASM_PACKET_SCRIPT,
  DEFAULT_XDP_CONFIG,
  evaluatePacketWithWasm,
  XDP_ELIGIBLE_NODE_TYPES,
} from '@/simulation/wasmPacketHook';
import { HardwareNodeSvg } from './HardwareNodeSvg';
import { QuickNodePropertyModal } from './QuickNodePropertyModal';
import { BasScoreboardStrip } from './BasScoreboardStrip';
import { NodeTerminalDrawer } from './NodeTerminalDrawer';
import { PayloadCrafterDrawer } from './PayloadCrafterDrawer';
import { NodeTelemetryBars } from './NodeTelemetryBars';
import { SocIncidentDrawer } from './SocIncidentDrawer';
import {
  createInitialSocSession,
  generateSocEvent,
  quarantineSocSourceIp,
  SocHuntSessionState,
} from '@/simulation/socTriageEngine';
import { evaluateAdaptiveAdversaryPivot } from '@/simulation/adaptiveAdversary';
import {
  evaluateBreakFixHealth,
  getBreakFixScenario,
} from '@/data/breakFixScenarios';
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
} from './topologyGeometry';

interface AttackRangePanelProps {
  attackId: string;
  onSwitchToFreeform?: (attackId: string) => void;
}

function buildAttackRangeState(attackId: string, defenseEnabled: boolean): NetworkSimulationState {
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
        cloned.xdpConfig = preset.defense.xdpConfig || { ...DEFAULT_XDP_CONFIG };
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

export const AttackRangePanel: React.FC<AttackRangePanelProps> = ({
  attackId,
  onSwitchToFreeform,
}) => {
  const navigate = useNavigate();
  const location = useLocation();
  const [selectedAttackId, setSelectedAttackId] = useState(attackId);
  const preset = useMemo(() => getAttackTopologyPreset(selectedAttackId), [selectedAttackId]);

  const [defenseEnabled, setDefenseEnabled] = useState(false);
  const [simState, setSimState] = useState<NetworkSimulationState>(() =>
    buildAttackRangeState(selectedAttackId, false)
  );
  const [selectedNodeId, setSelectedNodeId] = useState<string>(preset.defense.targetNodeId);
  const [activeStageIdx, setActiveStageIdx] = useState<number>(0);
  const [fullPlayQueue, setFullPlayQueue] = useState<number[]>([]);
  const [isAnimating, setIsAnimating] = useState(false);

  // Canvas Zoom & Pan
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 30, y: 40 });
  const [isPanning, setIsPanning] = useState(false);
  const panStartRef = useRef({ clientX: 0, clientY: 0, panX: 0, panY: 0 });

  // Right Resizable Collapsible Inspector
  const [inspectorWidth, setInspectorWidth] = useState(360);
  const [inspectorCollapsed, setInspectorCollapsed] = useState(false);

  // Context menu & Quick property editor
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
  const [backgroundTrafficOn, setBackgroundTrafficOn] = useState(false);
  const [socTriageOpen, setSocTriageOpen] = useState(false);
  const [socSession, setSocSession] = useState<SocHuntSessionState>(() =>
    createInitialSocSession()
  );
  const [adaptiveAiEnabled, setAdaptiveAiEnabled] = useState(false);
  const [adaptivePivotCount, setAdaptivePivotCount] = useState(0);
  const [adaptivePivotLog, setAdaptivePivotLog] = useState<string | null>(null);

  const breakFixId = new URLSearchParams(location.search).get('breakFix');
  const breakFixScenario = useMemo(
    () => getBreakFixScenario(breakFixId),
    [breakFixId]
  );
  const breakFixHealth = useMemo(
    () =>
      breakFixScenario
        ? evaluateBreakFixHealth(breakFixScenario.id, simState)
        : null,
    [breakFixScenario, simState]
  );
  const [loadedFromHandoff, setLoadedFromHandoff] = useState(false);
  const [baselineRunSeen, setBaselineRunSeen] = useState(false);
  const [alreadyValidated, setAlreadyValidated] = useState(() => isAttackValidated(attackId));
  const [goldenSnapshot, setGoldenSnapshot] = useState<{
    nodes: NetworkNode[];
    defenseEnabled: boolean;
  } | null>(null);
  const [snapshotToast, setSnapshotToast] = useState<string | null>(null);
  const wasmVerdictsRef = useRef<
    Record<string, { action: 'ALLOW' | 'DROP' | 'ALERT'; reason: string }>
  >({});

  useEffect(() => {
    setSelectedAttackId(attackId);
  }, [attackId]);

  useEffect(() => {
    const handoff = loadTheaterHandoff(selectedAttackId);
    setActiveStageIdx(0);
    setFullPlayQueue([]);
    setIsAnimating(false);
    setContextMenu(null);
    setQuickEditNodeId(null);
    setGoldenSnapshot(null);
    setSnapshotToast(null);
    setAlreadyValidated(isAttackValidated(selectedAttackId));
    wasmVerdictsRef.current = {};

    if (handoff) {
      const base = buildAttackRangeState(selectedAttackId, handoff.defenseEnabled);
      setDefenseEnabled(handoff.defenseEnabled);
      setBaselineRunSeen(handoff.baselineRunSeen);
      setLoadedFromHandoff(true);
      const hydratedNodes = handoff.nodes.map((n) => ({
        ...n,
        interfaces: [...n.interfaces],
        listeningPorts: [...n.listeningPorts],
        policies: { ...n.policies, customAclRules: [...n.policies.customAclRules] },
      }));
      setSimState({
        ...base,
        nodes: hydratedNodes,
      });
      setTelemetry(createInitialTelemetry(hydratedNodes));
    } else {
      setDefenseEnabled(false);
      setBaselineRunSeen(false);
      setLoadedFromHandoff(false);
      const initial = buildAttackRangeState(selectedAttackId, false);
      setSimState(initial);
      setTelemetry(createInitialTelemetry(initial.nodes));
    }
    setSelectedNodeId(getAttackTopologyPreset(selectedAttackId).defense.targetNodeId);
  }, [selectedAttackId]);

  // Track BAS baseline & gap-closed validation lifecycle
  useEffect(() => {
    const hasDelivered = hasDeliveredTraffic(simState);
    const hasBlocked = hasBlockedTraffic(simState);
    if (!defenseEnabled && hasDelivered && !baselineRunSeen) {
      setBaselineRunSeen(true);
    }
    if (defenseEnabled && hasBlocked && !alreadyValidated) {
      markAttackValidated(selectedAttackId);
      setAlreadyValidated(true);
    }
  }, [
    simState,
    defenseEnabled,
    baselineRunSeen,
    alreadyValidated,
    selectedAttackId,
  ]);

  // Native non-passive wheel zoom centered on cursor
  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      e.stopPropagation();
      const rect = el.getBoundingClientRect();
      const cx = e.clientX - rect.left;
      const cy = e.clientY - rect.top;
      const factor = e.deltaY < 0 ? 1.1 : 0.9;
      setZoom((prevZoom) => {
        const nextZoom = Math.min(2, Math.max(0.4, Number((prevZoom * factor).toFixed(3))));
        const ratio = nextZoom / prevZoom;
        setPan((prevPan) => ({
          x: cx - (cx - prevPan.x) * ratio,
          y: cy - (cy - prevPan.y) * ratio,
        }));
        return nextZoom;
      });
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  useEffect(() => {
    if (!contextMenu) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setContextMenu(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [contextMenu]);

  const launchStage = (stageIdx: number) => {
    const stg = preset.killChain[stageIdx];
    if (!stg) return;
    setActiveStageIdx(stageIdx);
    setSimState((prev) => {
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

  const handleLaunchWave = () => {
    wasmVerdictsRef.current = {};
    setSimState(buildAttackRangeState(selectedAttackId, defenseEnabled));
    setActiveStageIdx(0);
    setFullPlayQueue([1, 2]);
    setTimeout(() => launchStage(0), 30);
  };

  const handleStepNext = () => {
    setFullPlayQueue([]);
    const nextIdx =
      simState.stats.totalSent === 0 ? 0 : Math.min(2, (activeStageIdx + 1) % 3);
    launchStage(nextIdx);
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

  const handleToggleAllDefenses = () => {
    const next = !defenseEnabled;
    setDefenseEnabled(next);
    setFullPlayQueue([]);
    setIsAnimating(false);
    wasmVerdictsRef.current = {};
    setSimState(buildAttackRangeState(selectedAttackId, next));
  };

  const handleReset = () => {
    setFullPlayQueue([]);
    setIsAnimating(false);
    setActiveStageIdx(0);
    wasmVerdictsRef.current = {};
    const next = buildAttackRangeState(selectedAttackId, defenseEnabled);
    setSimState(next);
    setTelemetry(createInitialTelemetry(next.nodes));
  };

  const handleResetTelemetry = () => {
    setTelemetry(createInitialTelemetry(simState.nodes));
    setSnapshotToast('Telemetry & metrics reset');
    setTimeout(() => setSnapshotToast(null), 2000);
  };

  const handleResetCleanBaseline = () => {
    clearTheaterHandoff(selectedAttackId);
    setLoadedFromHandoff(false);
    setDefenseEnabled(false);
    setFullPlayQueue([]);
    setIsAnimating(false);
    setActiveStageIdx(0);
    wasmVerdictsRef.current = {};
    setSimState(buildAttackRangeState(selectedAttackId, false));
    setSnapshotToast('Reset to clean baseline');
    setTimeout(() => setSnapshotToast(null), 2400);
  };

  const handleSaveSnapshot = () => {
    setGoldenSnapshot({
      defenseEnabled,
      nodes: simState.nodes.map((n) => ({
        ...n,
        interfaces: [...n.interfaces],
        listeningPorts: [...n.listeningPorts],
        policies: { ...n.policies, customAclRules: [...n.policies.customAclRules] },
      })),
    });
    setSnapshotToast('Lab snapshot saved');
    setTimeout(() => setSnapshotToast(null), 2400);
  };

  const handleRevertGolden = () => {
    setFullPlayQueue([]);
    setIsAnimating(false);
    setActiveStageIdx(0);
    wasmVerdictsRef.current = {};
    if (goldenSnapshot) {
      const base = buildAttackRangeState(selectedAttackId, goldenSnapshot.defenseEnabled);
      setDefenseEnabled(goldenSnapshot.defenseEnabled);
      setSimState({
        ...base,
        nodes: goldenSnapshot.nodes.map((n) => ({
          ...n,
          interfaces: [...n.interfaces],
          listeningPorts: [...n.listeningPorts],
          policies: { ...n.policies, customAclRules: [...n.policies.customAclRules] },
        })),
      });
      setSnapshotToast('Reverted to saved snapshot');
    } else {
      setDefenseEnabled(false);
      setSimState(buildAttackRangeState(selectedAttackId, false));
      setSnapshotToast('Reverted to golden baseline');
    }
    setTimeout(() => setSnapshotToast(null), 2400);
  };

  // Evaluate Wasm DPI hooks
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

  // Stream Background Enterprise Traffic & tick SOC Hunt SLA countdown
  useEffect(() => {
    if (!backgroundTrafficOn && !socTriageOpen) return;
    if (socSession.contained) return;

    const timer = window.setInterval(() => {
      setSocSession((prev) => {
        const nextElapsed = prev.elapsedSec + 1;
        const nextSla = Math.max(0, prev.slaRemainingSec - 1);
        const shouldEmit =
          prev.events.length === 0 || nextElapsed % 2 === 0;
        const newEvent = shouldEmit
          ? generateSocEvent(
              simState,
              preset,
              prev.events.length === 1 ? true : undefined
            )
          : null;
        return {
          ...prev,
          active: true,
          elapsedSec: nextElapsed,
          slaRemainingSec: nextSla,
          events: newEvent ? [newEvent, ...prev.events].slice(0, 60) : prev.events,
        };
      });
    }, 1000);

    return () => window.clearInterval(timer);
  }, [backgroundTrafficOn, socTriageOpen, socSession.contained, simState, preset]);

  const handleQuarantineSocIp = (ip: string) => {
    const res = quarantineSocSourceIp(socSession, simState, ip, totalExfilMb);
    setSocSession(res.nextSession);
    if (res.nextSimState !== simState) {
      setSimState(res.nextSimState);
      setDefenseEnabled(true);
    }
    setSnapshotToast(
      res.wasFalsePositive
        ? `False Positive: ${ip} is an employee host (-penalty)`
        : `SOAR Blocked ${ip} • Grade ${res.nextSession.grade}`
    );
    setTimeout(() => setSnapshotToast(null), 3000);
  };

  // Adaptive Adversary AI: 2s pivot after shallow IP ACL block
  useEffect(() => {
    if (!adaptiveAiEnabled) return;
    const latest = simState.packetHistory[0];
    if (!latest || latest.verdict !== 'blocked') return;

    const timer = window.setTimeout(() => {
      const res = evaluateAdaptiveAdversaryPivot(
        simState,
        defenseEnabled,
        adaptivePivotCount
      );
      if (res.pivoted) {
        setSimState(res.nextSimState);
        setAdaptivePivotCount((c) => c + 1);
        setAdaptivePivotLog(res.logMessage);
        setIsAnimating(true);
      }
    }, 2000);

    return () => window.clearTimeout(timer);
  }, [adaptiveAiEnabled, simState, defenseEnabled, adaptivePivotCount]);

  // 60ms animation ticker
  useEffect(() => {
    if (!isAnimating) return;
    const timer = window.setInterval(() => {
      setSimState((prev) => {
        if (prev.packets.length === 0) return prev;
        return stepSimulation(prev, 14, wasmVerdictsRef.current);
      });
    }, 60);
    return () => window.clearInterval(timer);
  }, [isAnimating]);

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

  const selectedNode =
    simState.nodes.find((n) => n.id === selectedNodeId) || simState.nodes[0] || null;
  const selectedHw = selectedNode ? getHardwareKnowledge(selectedNode.type) : null;
  const scoreboard = useMemo(
    () => computeBasScoreboard(simState, defenseEnabled, baselineRunSeen, alreadyValidated),
    [simState, defenseEnabled, baselineRunSeen, alreadyValidated]
  );
  const totalExfilMb = useMemo(
    () => getTotalExfiltratedMb(telemetry, simState.nodes),
    [telemetry, simState.nodes]
  );

  const step1Done = simState.stats.totalSent > 0;
  const step2Done =
    simState.nodes.some((n) => n.compromised) ||
    simState.packetHistory.some((p) => p.verdict === 'delivered');
  const step3Done = defenseEnabled;

  return (
    <div className="flex flex-col rounded-2xl bg-cyber-panel border border-cyber-border overflow-hidden shadow-xl">
      {/* 1. Top Mission Header Bar */}
      <div className="p-3.5 bg-cyber-card/85 border-b border-cyber-border flex flex-wrap items-center justify-between gap-3 light-subpanel">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => navigate('/')}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyber-panel border border-cyber-border hover:border-info text-slate-200 text-xs font-semibold light-pill"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to Attack Library</span>
            </button>
            <select
              value={selectedAttackId}
              onChange={(e) => setSelectedAttackId(e.target.value)}
              className="px-2.5 py-1 rounded-lg bg-cyber-panel border border-cyber-border text-xs font-bold text-white"
            >
              {Object.values(ATTACK_TOPOLOGY_PRESETS).map((p) => (
                <option key={p.attackId} value={p.attackId}>
                  {p.title}
                </option>
              ))}
            </select>
            <span className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border font-mono text-[10px] text-amber-300">
              {preset.mitreId}
            </span>
            <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-400/40 font-mono text-[10px] font-bold text-emerald-300">
              {preset.defense.d3fendId} · {preset.defense.d3fendName}
            </span>
            {loadedFromHandoff && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-info/15 border border-info/45 font-mono text-[10px] font-bold text-info">
                <Sparkles className="w-3 h-3" />
                <span>Loaded with your inline theater changes</span>
              </span>
            )}
            {snapshotToast && (
              <span className="px-2 py-0.5 rounded-full bg-emerald-500/20 border border-emerald-400/45 font-mono text-[10px] font-bold text-emerald-200">
                {snapshotToast}
              </span>
            )}
            {totalExfilMb > 0 && (
              <span className="px-2 py-0.5 rounded-full bg-rose-500/20 border border-rose-400/50 font-mono text-[10px] font-bold text-rose-200 animate-pulse">
                EXFIL: {totalExfilMb.toFixed(1)} / {MAX_EXFIL_MB} MB
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            type="button"
            onClick={handleLaunchWave}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-attacker hover:bg-attacker/90 text-white font-bold shadow-sm"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Launch Attack Wave</span>
          </button>
          <button
            type="button"
            onClick={handleStepNext}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-panel border border-info/40 text-info hover:bg-info/15 font-bold light-pill"
          >
            <SkipForward className="w-3.5 h-3.5" />
            <span>Step-by-Step Kill Chain</span>
          </button>
          <button
            type="button"
            onClick={handleToggleAllDefenses}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-bold ${
              defenseEnabled
                ? 'bg-emerald-600 border-emerald-400 text-white'
                : 'bg-cyber-panel border-emerald-400/40 text-emerald-300 hover:bg-emerald-500/15 light-pill'
            }`}
          >
            {defenseEnabled ? <ShieldCheck className="w-3.5 h-3.5" /> : <Shield className="w-3.5 h-3.5" />}
            <span>{defenseEnabled ? 'Defenses Active' : 'Toggle All Defenses'}</span>
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-slate-200 hover:border-info font-semibold light-pill"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Range</span>
          </button>
          <button
            type="button"
            onClick={handleResetTelemetry}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-slate-300 hover:border-amber-400/50 font-semibold light-pill"
          >
            <span>Reset Telemetry &amp; Metrics</span>
          </button>
          <button
            type="button"
            onClick={handleSaveSnapshot}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-amber-400/40 text-amber-300 hover:bg-amber-500/15 font-semibold light-pill"
            title="Bookmark current network configuration"
          >
            <BookmarkPlus className="w-3.5 h-3.5" />
            <span>Save Lab Snapshot</span>
          </button>
          <button
            type="button"
            onClick={handleRevertGolden}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-slate-200 hover:border-amber-400/50 font-semibold light-pill"
            title={goldenSnapshot ? 'Revert to saved snapshot' : 'Revert to clean golden baseline'}
          >
            <History className="w-3.5 h-3.5" />
            <span>Revert to Golden Baseline</span>
          </button>
          {loadedFromHandoff && (
            <button
              type="button"
              onClick={handleResetCleanBaseline}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-rose-400/40 text-rose-300 hover:bg-rose-500/15 font-semibold light-pill"
            >
              <span>Reset to Clean Baseline</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              if (!shellOpen && selectedNode) setShellNodeId(selectedNode.id);
              setShellOpen((o) => !o);
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-bold ${
              shellOpen
                ? 'bg-cyan-600 border-cyan-400 text-white'
                : 'bg-cyber-panel border-cyan-400/40 text-cyan-300 hover:bg-cyan-500/15 light-pill'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>Node Shell (&gt;_)</span>
          </button>
          <button
            type="button"
            onClick={() => setCrafterOpen((o) => !o)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-bold ${
              crafterOpen
                ? 'bg-purple-600 border-purple-400 text-white'
                : 'bg-cyber-panel border-purple-400/40 text-purple-300 hover:bg-purple-500/15 light-pill'
            }`}
          >
            <Wand2 className="w-3.5 h-3.5" />
            <span>Payload Crafter</span>
          </button>
          <button
            type="button"
            onClick={() => setBackgroundTrafficOn((b) => !b)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-bold ${
              backgroundTrafficOn
                ? 'bg-cyan-700 border-cyan-400 text-white'
                : 'bg-cyber-panel border-cyber-border text-slate-300 hover:border-cyan-400/50 light-pill'
            }`}
          >
            <span>Background Traffic: {backgroundTrafficOn ? 'ON' : 'OFF'}</span>
          </button>
          <button
            type="button"
            onClick={() => setSocTriageOpen((o) => !o)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-bold ${
              socTriageOpen
                ? 'bg-amber-600 border-amber-400 text-white'
                : 'bg-cyber-panel border-amber-400/40 text-amber-300 hover:bg-amber-500/15 light-pill'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            <span>SOC Incident Triage</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setAdaptiveAiEnabled((a) => !a);
              setAdaptivePivotLog(null);
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-bold ${
              adaptiveAiEnabled
                ? 'bg-rose-600 border-rose-400 text-white'
                : 'bg-cyber-panel border-rose-400/40 text-rose-300 hover:bg-rose-500/15 light-pill'
            }`}
          >
            <Bot className="w-3.5 h-3.5" />
            <span>Adaptive Adversary AI</span>
          </button>
          <button
            type="button"
            onClick={() => {
              if (onSwitchToFreeform) {
                onSwitchToFreeform(selectedAttackId);
              } else {
                navigate(`/sandbox?mode=range&attackId=${encodeURIComponent(selectedAttackId)}`);
              }
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info hover:bg-info/90 text-white font-bold"
          >
            <Wrench className="w-3.5 h-3.5" />
            <span>Switch to Freeform Builder</span>
          </button>
        </div>
      </div>

      {/* BAS Control Validation Scoreboard + 1-Click Ticket Export */}
      <div className="px-3.5 py-2 bg-cyber-panel/90 border-b border-cyber-border space-y-2">
        <BasScoreboardStrip
          scoreboard={scoreboard}
          onExportTicket={() =>
            downloadRemediationTicket(preset, simState, defenseEnabled, scoreboard)
          }
          compact
        />
        {adaptivePivotLog && (
          <div className="px-3 py-1.5 rounded-lg bg-rose-500/15 border border-rose-400/45 text-rose-200 font-mono text-[11px] flex items-center gap-2">
            <Bot className="w-3.5 h-3.5 text-rose-400 shrink-0" />
            <span>
              <strong>Red-Team Pivot:</strong> {adaptivePivotLog}
            </span>
          </div>
        )}
        {breakFixScenario && breakFixHealth && (
          <div className="px-3 py-2 rounded-lg bg-orange-500/10 border border-orange-400/40 text-xs flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5">
              <div className="font-bold text-orange-200 flex items-center gap-2">
                <Wrench className="w-3.5 h-3.5 text-orange-400" />
                <span>
                  Break-Fix ({breakFixScenario.severity}): {breakFixScenario.title}
                </span>
              </div>
              <div className="text-[11px] text-slate-300">
                {breakFixScenario.symptom} — <em className="text-cyan-300">{breakFixHealth.statusText}</em>
              </div>
            </div>
            <span
              className={`px-2.5 py-1 rounded-full font-mono text-[11px] font-bold border ${
                breakFixHealth.fixed
                  ? 'bg-emerald-500/20 border-emerald-400/50 text-emerald-200'
                  : 'bg-rose-500/20 border-rose-400/50 text-rose-200'
              }`}
            >
              Service Health: {breakFixHealth.healthPercent}%
            </span>
          </div>
        )}
      </div>

      {/* 2. Main Split Workspace: Center Topology Canvas + Right Collapsible Inspector */}
      <div className="flex flex-col lg:flex-row min-h-[540px] relative">
        {/* Center Interactive Topology Canvas */}
        <div
          ref={viewportRef}
          onPointerDown={(e) => {
            setContextMenu(null);
            if (e.button === 0 || e.button === 1) {
              setIsPanning(true);
              panStartRef.current = {
                clientX: e.clientX,
                clientY: e.clientY,
                panX: pan.x,
                panY: pan.y,
              };
            }
          }}
          onPointerMove={(e) => {
            if (!isPanning) return;
            setPan({
              x: panStartRef.current.panX + (e.clientX - panStartRef.current.clientX),
              y: panStartRef.current.panY + (e.clientY - panStartRef.current.clientY),
            });
          }}
          onPointerUp={() => setIsPanning(false)}
          onContextMenu={(e) => e.preventDefault()}
          className="relative flex-1 min-h-[420px] bg-cyber-canvas overflow-hidden cursor-grab active:cursor-grabbing select-none"
        >
          {/* Floating Zoom HUD */}
          <div className="absolute top-3 right-3 z-20 flex items-center gap-1 bg-cyber-card/90 border border-cyber-border rounded-xl px-2 py-1 text-[11px] font-mono shadow-lg">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.4, Number((z - 0.15).toFixed(2))))}
              className="p-1 text-slate-300 hover:text-white"
              title="Zoom Out"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <span className="px-1 text-slate-200">{Math.round(zoom * 100)}%</span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(2, Number((z + 0.15).toFixed(2))))}
              className="p-1 text-slate-300 hover:text-white"
              title="Zoom In"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                setPan({ x: 30, y: 40 });
              }}
              className="px-1.5 py-0.5 rounded bg-cyber-panel text-info font-bold"
            >
              Reset
            </button>
          </div>

          {inspectorCollapsed && (
            <button
              type="button"
              onClick={() => setInspectorCollapsed(false)}
              className="absolute top-3 left-3 z-20 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-cyber-card/95 border border-info/50 text-info text-xs font-bold shadow-lg"
            >
              <ChevronsLeft className="w-3.5 h-3.5" />
              <span>Open Mission Inspector</span>
            </button>
          )}

          {/* World Transform Container */}
          <div
            style={{
              transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
              transformOrigin: '0 0',
            }}
            className="absolute inset-0 pointer-events-none"
          >
            <svg width="1240" height="440" className="overflow-visible">
              {/* Zone Background Boxes */}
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

              {simState.packets.map((pkt) => {
                const pos = getPacketPositionOnPortPath(simState.nodes, pkt);
                if (!pos) return null;
                const color = pkt.protocol === 'HTTPS' ? '#22c55e' : '#f43f5e';
                return (
                  <g key={pkt.id} transform={`translate(${pos.x}, ${pos.y})`}>
                    <circle r="11" fill={color} fillOpacity="0.24" />
                    <circle r="5.5" fill={color} stroke="#ffffff" strokeWidth="1.5" />
                    <rect x="-26" y="-23" width="52" height="14" rx="3" fill="#0f172a" fillOpacity="0.98" stroke={color} />
                    <text
                      x="0"
                      y="-13"
                      textAnchor="middle"
                      fill="#f8fafc"
                      fontSize="8"
                      fontFamily="monospace"
                      fontWeight="bold"
                    >
                      {pkt.protocol}
                    </text>
                  </g>
                );
              })}
            </svg>

            {simState.nodes.map((node) => {
              const isSelected = selectedNode?.id === node.id;
              const blockedHere = simState.packetHistory.find(
                (p) => p.verdict === 'blocked' && p.blockedByNodeId === node.id
              );
              return (
                <div
                  key={node.id}
                  style={{ left: node.x, top: node.y, width: CARD_WIDTH, height: CARD_HEIGHT }}
                  onPointerDown={(e) => {
                    e.stopPropagation();
                    setContextMenu(null);
                    setSelectedNodeId(node.id);
                  }}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    const rect = viewportRef.current?.getBoundingClientRect();
                    const rawX = e.clientX - (rect?.left || 0);
                    const rawY = e.clientY - (rect?.top || 0);
                    setSelectedNodeId(node.id);
                    setContextMenu({
                      x: Math.max(8, Math.min(rawX, (rect?.width || 700) - 224)),
                      y: Math.max(8, Math.min(rawY, (rect?.height || 450) - 220)),
                      nodeId: node.id,
                    });
                  }}
                  className={`topology-node-card pointer-events-auto absolute rounded-xl px-2.5 py-2 border-2 flex items-center gap-2 cursor-pointer transition-all shadow-md ${
                    node.compromised
                      ? 'border-rose-500 ring-4 ring-rose-500/35'
                      : blockedHere
                        ? 'border-emerald-400 ring-4 ring-emerald-500/35'
                        : isSelected
                          ? 'border-info shadow-lg shadow-info/25'
                          : 'border-cyber-border hover:border-info/60'
                  }`}
                >
                  <HardwareNodeSvg
                    type={node.type}
                    compromised={node.compromised}
                    blockedPulse={Boolean(blockedHere)}
                    mtlsEnabled={node.mtlsEnabled}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] font-bold text-white truncate">{node.hostname}</div>
                    <div className="text-[9.5px] font-mono text-info truncate">{node.ip}</div>
                    <div className="text-[8.5px] font-mono text-slate-400 truncate">
                      {node.securityZone}
                    </div>
                  </div>
                  {(node.xdpActive || node.wasmActive || node.mtlsEnabled) && (
                    <span className="absolute -bottom-2.5 left-1/2 -translate-x-1/2 px-1.5 py-0.2 rounded bg-emerald-600 text-white text-[8px] font-mono font-bold whitespace-nowrap">
                      {node.xdpActive
                        ? 'XDP_SHIELD'
                        : node.mtlsEnabled
                          ? 'SPIFFE mTLS'
                          : 'WASM_BLOCK'}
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

          {/* Right-Click Context Menu */}
          {contextMenu && (() => {
            const ctxNode = simState.nodes.find((n) => n.id === contextMenu.nodeId);
            if (!ctxNode) return null;
            const isPerimeter = XDP_ELIGIBLE_NODE_TYPES.has(ctxNode.type);
            return (
              <div
                style={{ left: contextMenu.x, top: contextMenu.y }}
                onPointerDown={(e) => e.stopPropagation()}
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

        {/* Vertical Resizer Sash */}
        {!inspectorCollapsed && (
          <div
            role="separator"
            aria-orientation="vertical"
            onPointerDown={(e) => {
              e.preventDefault();
              const startX = e.clientX;
              const startW = inspectorWidth;
              const onMove = (ev: PointerEvent) => {
                setInspectorWidth(Math.min(520, Math.max(280, startW + (startX - ev.clientX))));
              };
              const onUp = () => {
                window.removeEventListener('pointermove', onMove);
                window.removeEventListener('pointerup', onUp);
              };
              window.addEventListener('pointermove', onMove);
              window.addEventListener('pointerup', onUp);
            }}
            className="hidden lg:block w-1.5 bg-cyber-border/70 hover:bg-info/70 cursor-col-resize shrink-0"
          />
        )}

        {/* 3. Right Collapsible Mission & Telemetry Inspector */}
        {!inspectorCollapsed && (
          <aside
            style={{ width: undefined }}
            className="w-full lg:w-[var(--inspector-w)] shrink-0 bg-cyber-panel border-t lg:border-t-0 lg:border-l border-cyber-border p-3.5 space-y-3.5 overflow-y-auto max-h-[600px] text-xs"
            ref={(el) => {
              if (el) el.style.setProperty('--inspector-w', `${inspectorWidth}px`);
            }}
          >
            <div className="flex items-center justify-between gap-2 pb-2 border-b border-cyber-border">
              <span className="font-bold text-white flex items-center gap-1.5">
                <BookOpen className="w-4 h-4 text-info" />
                <span>Mission &amp; Telemetry Inspector</span>
              </span>
              <button
                type="button"
                onClick={() => setInspectorCollapsed(true)}
                className="p-1 rounded bg-cyber-card border border-cyber-border text-slate-300 hover:text-white"
                title="Collapse Inspector"
              >
                <ChevronsRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Section A: How to Run & Learn Stepper */}
            <div className="p-3 rounded-xl bg-cyber-card border border-info/35 space-y-2 light-subpanel">
              <div className="font-mono text-[10px] uppercase font-bold text-info">
                How to Run &amp; Learn
              </div>
              <p className="text-[11px] text-slate-200 leading-snug">
                {preset.learningGuide.objective}
              </p>
              <div className="space-y-1">
                {preset.learningGuide.howToRunSteps.map((txt, idx) => {
                  const done = idx === 0 ? step1Done : idx === 1 ? step2Done : step3Done;
                  return (
                    <div
                      key={idx}
                      className={`flex items-start gap-2 p-1.5 rounded-lg border text-[10.5px] ${
                        done
                          ? 'bg-emerald-500/10 border-emerald-400/40 text-emerald-200'
                          : 'bg-cyber-panel border-cyber-border text-slate-300'
                      }`}
                    >
                      <CheckCircle2
                        className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${
                          done ? 'text-emerald-400' : 'text-slate-500'
                        }`}
                      />
                      <span>{txt}</span>
                    </div>
                  );
                })}
              </div>
              <div className="grid grid-cols-3 gap-1 pt-1">
                {preset.killChain.map((stg, idx) => (
                  <button
                    key={stg.stage}
                    type="button"
                    onClick={() => {
                      setFullPlayQueue([]);
                      launchStage(idx);
                    }}
                    className={`px-2 py-1 rounded-lg border font-mono text-[10px] font-bold ${
                      activeStageIdx === idx
                        ? 'bg-info text-white border-info'
                        : 'bg-cyber-panel border-cyber-border text-slate-300 hover:border-info'
                    }`}
                  >
                    {stg.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Section B: Selected Equipment Purpose & Properties */}
            {selectedNode && selectedHw && (
              <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-1.5 light-subpanel">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase font-bold text-amber-300">
                    Selected Node: {selectedNode.hostname}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setShellNodeId(selectedNode.id);
                        setShellOpen(true);
                      }}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-cyan-500/20 border border-cyan-400/40 text-cyan-300 text-[10px] font-bold"
                    >
                      <Terminal className="w-3 h-3" />
                      <span>Shell (&gt;_)</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setQuickEditNodeId(selectedNode.id)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-info/20 border border-info/40 text-info text-[10px] font-bold"
                    >
                      <Sliders className="w-3 h-3" />
                      <span>Edit</span>
                    </button>
                  </div>
                </div>
                <div className="text-[10.5px] font-mono text-cyan-300">
                  {selectedHw.osiLayer} • {selectedNode.ip} • {selectedNode.securityZone}
                </div>
                <p className="text-[11px] text-slate-200 leading-snug">{selectedHw.whatItDoes}</p>
                <p className="text-[10.5px] text-emerald-300 leading-snug">
                  <strong>Purpose:</strong> {selectedHw.securityPurpose}
                </p>
              </div>
            )}

            {/* Section C: 1-Click Mitigation Control */}
            <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-400/40 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-bold text-emerald-300">
                  1-Click Mitigation ({preset.defense.d3fendId})
                </span>
                <button
                  type="button"
                  onClick={handleToggleAllDefenses}
                  className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                    defenseEnabled
                      ? 'bg-emerald-600 text-white'
                      : 'bg-cyber-panel border border-emerald-400/50 text-emerald-300'
                  }`}
                >
                  {defenseEnabled ? 'Armed' : 'Arm Defense'}
                </button>
              </div>
              <p className="text-[10.5px] text-emerald-100 leading-snug">
                {preset.learningGuide.remediationTakeaway}
              </p>
            </div>

            {/* Section D: Live Hop-by-Hop Packet Trace */}
            <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-2 light-subpanel">
              <div className="font-mono text-[10px] uppercase font-bold text-slate-300">
                Live Hop-by-Hop Packet Trace ({simState.packetHistory.length})
              </div>
              <div className="space-y-1.5 max-h-40 overflow-y-auto font-mono text-[10px]">
                {simState.packetHistory.length === 0 ? (
                  <div className="text-slate-400">
                    Click &quot;Launch Attack Wave&quot; or &quot;Step-by-Step Kill Chain&quot; to inspect live packets.
                  </div>
                ) : (
                  simState.packetHistory.slice(0, 8).map((pkt) => (
                    <div
                      key={pkt.id}
                      className="p-2 rounded bg-cyber-panel border border-cyber-border space-y-0.5"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-bold text-white">
                          #{pkt.seq} {pkt.protocol}
                        </span>
                        <span
                          className={`px-1.5 py-0.2 rounded font-bold ${
                            pkt.verdict === 'blocked'
                              ? 'bg-emerald-500/20 text-emerald-300'
                              : 'bg-rose-500/20 text-rose-300'
                          }`}
                        >
                          {pkt.verdict === 'blocked'
                            ? pkt.xdpDropped
                              ? 'XDP_DROP'
                              : pkt.failureCode === 'MTLS_HANDSHAKE_FAILED'
                                ? 'mTLS_DENY'
                                : 'WASM_BLOCK'
                            : 'DELIVERED'}
                        </span>
                      </div>
                      <div className="text-slate-400">
                        TTL:{pkt.ttl ?? 64}
                        {pkt.natSrcIp ? ` • NAT:${pkt.natSrcIp}` : ''}
                        {pkt.blockReason ? ` • ${pkt.blockReason}` : ''}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </aside>
        )}
      </div>

      {/* Live Interactive Node CLI Shell Drawer */}
      {shellOpen && (
        <div className="p-3 bg-cyber-panel border-t border-cyber-border">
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
          />
        </div>
      )}

      {/* Live Payload Crafter & WAF Evasion Lab */}
      {crafterOpen && (
        <div className="p-3 bg-cyber-panel border-t border-cyber-border">
          <PayloadCrafterDrawer
            preset={preset}
            defenseEnabled={defenseEnabled}
            wafMode={wafMode}
            onChangeWafMode={setWafMode}
            onUpgradeWafCanonical={handleUpgradeWafCanonical}
            onFireCraftedPacket={handleFireCraftedPacket}
            onClose={() => setCrafterOpen(false)}
          />
        </div>
      )}

      {/* SOC Incident Triage & SOAR Containment Drawer */}
      {socTriageOpen && (
        <div className="p-3 bg-cyber-panel border-t border-cyber-border">
          <SocIncidentDrawer
            session={socSession}
            onQuarantineIp={handleQuarantineSocIp}
            onResetHunt={() => setSocSession(createInitialSocSession())}
            onClose={() => setSocTriageOpen(false)}
          />
        </div>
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
