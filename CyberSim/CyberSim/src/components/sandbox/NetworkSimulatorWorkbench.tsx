import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Play,
  Pause,
  SkipForward,
  Send,
  ZoomIn,
  ZoomOut,
  Maximize2,
  Grid,
  Radio,
  Shield,
  Terminal,
  Activity,
  Trash2,
  Plus,
  RotateCcw,
  Cable,
  Copy,
  ShieldAlert,
  Undo2,
  Eraser,
  ArrowUp,
  ArrowDown,
  Unlink,
  BookOpen,
  Gauge,
  Flame,
  Table2,
  Download,
  Upload,
  ChevronDown,
  ChevronUp,
  Layers,
  Cpu,
  Trophy,
  Share2,
  CheckCircle2,
  Check,
  X,
  Swords,
  BarChart3,
  ChevronsLeft,
  ChevronsRight,
  Minus,
  Square,
  Minimize2,
  LayoutGrid,
  Info,
} from 'lucide-react';
import {
  AclProtocol,
  AclRule,
  computePostureScore,
  createHardwareNode,
  createInitialTopology,
  duplicateNode,
  EQUIPMENT_CATALOG,
  EquipmentCategory,
  getReachableBlastRadius,
  HardwareType,
  isValidCidr,
  isValidIpv4,
  launchAptCampaign,
  LinkMedium,
  NetworkLink,
  NetworkNode,
  NetworkPacket,
  NetworkSimulationState,
  PacketProtocol,
  PROTOCOL_PRESETS,
  removeLink,
  removeNodeCascade,
  runDeviceCliCommand,
  SecurityZone,
  spawnPacket,
  stepSimulation,
  toggleLinkFault,
  toggleLinkTlsMode,
  TopologyPresetId,
  triggerAptLateralPivot,
  updateNodeProperties,
} from '@/simulation/networkEngine';
import { downloadPcapFile } from '@/simulation/pcapExporter';
import {
  analyzeCtemExposure,
  applyRecommendedCtemHardening,
  computeNetFlowTopTalkers,
  detectEntropyAndBeaconing,
  downloadNocReport,
  profileHopLatency,
} from '@/simulation/nocAnalytics';
import {
  DEFAULT_WASM_PACKET_SCRIPT,
  DEFAULT_XDP_CONFIG,
  evaluateNetworkWinConditions,
  evaluatePacketWithWasm,
  NetworkWinConditions,
  WASM_DPI_TEMPLATES,
  WasmPacketVerdict,
  XDP_ELIGIBLE_NODE_TYPES,
  XdpFilterConfig,
} from '@/simulation/wasmPacketHook';
import {
  D3fendTechnique,
  resolveD3fendForAclRule,
  resolveD3fendForPolicyPreset,
  resolveD3fendForProtocol,
} from '@/simulation/d3fendMapping';
import {
  createInitialSoarState,
  SOAR_PLAYBOOK_DEFINITIONS,
  SoarPlaybookId,
  toggleSoarPlaybook,
} from '@/simulation/soarEngine';
import {
  CompiledSigmaRule,
  compileSigmaToSiemRule,
  compileYaraToWasm,
  correlateSigmaAlerts,
  DETECTION_RULE_TEMPLATES,
} from '@/simulation/detectionRuleCompiler';
import { apiClient, CustomScenarioRecord } from '@/services/apiClient';
import { ATTACK_TOPOLOGY_PRESETS } from '@/data/attackTopologies';
import { getHardwareKnowledge } from '@/data/hardwareCatalog';
import { HardwareNodeSvg } from './HardwareNodeSvg';
import { GuideHighlightTarget, TopologyGuideDrawer } from './TopologyGuideDrawer';
import { QuickNodePropertyModal } from './QuickNodePropertyModal';

interface NetworkSimulatorWorkbenchProps {
  customScenarioId?: string | null;
  attackId?: string | null;
  onFullscreenChange?: (isFullscreen: boolean) => void;
}

const NODE_WIDTH = 180;
const NODE_HEIGHT = 96;
const LAYOUT_STORAGE_KEY = 'cybersim.workbench.layout.v1';

interface WorkbenchLayoutState {
  leftWidth: number;
  bottomHeight: number;
  isLeftCollapsed: boolean;
  isBottomCollapsed: boolean;
  isDrawerMaximized: boolean;
}

const DEFAULT_LAYOUT: WorkbenchLayoutState = {
  leftWidth: 260,
  bottomHeight: 260,
  isLeftCollapsed: false,
  isBottomCollapsed: false,
  isDrawerMaximized: false,
};

function loadSavedLayout(): WorkbenchLayoutState {
  try {
    const raw = localStorage.getItem(LAYOUT_STORAGE_KEY);
    if (!raw) return DEFAULT_LAYOUT;
    const parsed = JSON.parse(raw) as Partial<WorkbenchLayoutState>;
    return {
      leftWidth:
        typeof parsed.leftWidth === 'number'
          ? Math.min(420, Math.max(180, parsed.leftWidth))
          : DEFAULT_LAYOUT.leftWidth,
      bottomHeight:
        typeof parsed.bottomHeight === 'number'
          ? Math.min(600, Math.max(140, parsed.bottomHeight))
          : DEFAULT_LAYOUT.bottomHeight,
      isLeftCollapsed: Boolean(parsed.isLeftCollapsed),
      isBottomCollapsed: Boolean(parsed.isBottomCollapsed),
      isDrawerMaximized: Boolean(parsed.isDrawerMaximized),
    };
  } catch {
    return DEFAULT_LAYOUT;
  }
}

const CATEGORIES: EquipmentCategory[] = [
  'Perimeter & Routing',
  'Security Appliances',
  'Compute & Storage',
  'Threat & Telemetry',
];

const PROTOCOLS: PacketProtocol[] = [
  'HTTPS',
  'SQLI',
  'XSS',
  'SSRF',
  'C2_BEACON',
  'SYN_FLOOD',
  'DNS_TUNNEL',
  'ARP_SPOOF',
  'PROMPT_INJECTION',
  'MODEL_EXFIL',
  'QUANTUM_PROBE',
];

const ACL_PROTOCOLS: AclProtocol[] = [
  'ANY',
  'TCP',
  'UDP',
  'HTTP',
  'SQLI',
  'XSS',
  'SSRF',
  'C2_BEACON',
  'SYN_FLOOD',
  'DNS_TUNNEL',
  'ARP_SPOOF',
];

const SECURITY_ZONES: SecurityZone[] = [
  'External WAN',
  'DMZ',
  'Internal LAN',
  'Restricted Vault',
];

export const NetworkSimulatorWorkbench: React.FC<NetworkSimulatorWorkbenchProps> = ({
  customScenarioId = null,
  attackId = null,
  onFullscreenChange,
}) => {
  const [simState, setSimState] = useState<NetworkSimulationState>(() =>
    createInitialTopology('enterprise-dmz')
  );
  const [undoStack, setUndoStack] = useState<NetworkSimulationState[]>([]);
  const [confirmClear, setConfirmClear] = useState(false);

  const [isPlaying, setIsPlaying] = useState(true);
  const [speed, setSpeed] = useState<0.5 | 1 | 2>(1);
  const [autoTraffic, setAutoTraffic] = useState(false);
  const [snapToGrid, setSnapToGrid] = useState(true);

  // Viewport Pan & Zoom
  const [zoom, setZoom] = useState(0.95);
  const [pan, setPan] = useState({ x: 24, y: 24 });
  const zoomPanRef = useRef({ zoom: 0.95, pan: { x: 24, y: 24 } });
  zoomPanRef.current = { zoom, pan };

  const [isPanning, setIsPanning] = useState(false);
  const [spacePressed, setSpacePressed] = useState(false);
  const panStartRef = useRef({ x: 0, y: 0, origX: 0, origY: 0 });
  const canvasViewportRef = useRef<HTMLDivElement | null>(null);

  // Unified Pointer Dragging (Palette-to-Canvas & On-Canvas Nodes) + rAF
  const [draggingNodeId, setDraggingNodeId] = useState<string | null>(null);
  const nodeDragOffsetRef = useRef({ dx: 0, dy: 0 });
  const dragSnapshotTakenRef = useRef(false);
  const rafRef = useRef<number | null>(null);

  const [paletteDrag, setPaletteDrag] = useState<{
    type: HardwareType;
    name: string;
    startX: number;
    startY: number;
    clientX: number;
    clientY: number;
    active: boolean;
  } | null>(null);

  // Port Wiring
  const [wiringFrom, setWiringFrom] = useState<{
    nodeId: string;
    port: string;
    x: number;
    y: number;
  } | null>(null);
  const [wiringCursor, setWiringCursor] = useState<{ x: number; y: number } | null>(null);
  const [linkMedium, setLinkMedium] = useState<LinkMedium>('fiber');

  // Selection, Inline Rename, Context Menu & Drawer
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>('n-fw');
  const [selectedLinkId, setSelectedLinkId] = useState<string | null>(null);
  const [editingNodeId, setEditingNodeId] = useState<string | null>(null);
  const [editingHostname, setEditingHostname] = useState('');
  const [contextMenu, setContextMenu] = useState<{
    x: number;
    y: number;
    kind: 'node' | 'link';
    targetId: string;
  } | null>(null);

  const [selectedPacketId, setSelectedPacketId] = useState<string | null>(null);
  const [drawerTab, setDrawerTab] = useState<'sniffer' | 'config' | 'cli' | 'matrix' | 'wasm' | 'noc'>('sniffer');
  const [blockedPulseNodeId, setBlockedPulseNodeId] = useState<string | null>(null);
  const [guideOpen, setGuideOpen] = useState(false);
  const [activeD3fendCard, setActiveD3fendCard] = useState<D3fendTechnique | null>(null);

  const renderD3fendPills = (techniques: D3fendTechnique[]) => (
    <span className="inline-flex flex-wrap items-center gap-1">
      {techniques.map((t) => (
        <button
          key={t.id}
          type="button"
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setActiveD3fendCard(t);
          }}
          title={`${t.id} · ${t.name} (Click for MITRE D3FEND details)`}
          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-400/40 text-emerald-300 hover:bg-emerald-500/25 font-mono text-[9px] font-bold transition-colors"
        >
          <span>{t.id}</span>
          <span className="opacity-80">· {t.name}</span>
        </button>
      ))}
    </span>
  );
  const [highlightedSection, setHighlightedSection] = useState<GuideHighlightTarget | null>(null);
  const [showLinkTelemetry, setShowLinkTelemetry] = useState(false);
  const [showBlastRadius, setShowBlastRadius] = useState(false);
  const [showCtemOverlay, setShowCtemOverlay] = useState(false);
  const [paletteInfoType, setPaletteInfoType] = useState<HardwareType | null>(null);
  const [quickEditNodeId, setQuickEditNodeId] = useState<string | null>(null);
  const [showRuleImporter, setShowRuleImporter] = useState(false);
  const [ruleKind, setRuleKind] = useState<'yara' | 'sigma'>('yara');
  const [ruleSource, setRuleSource] = useState(DETECTION_RULE_TEMPLATES[0].source);
  const [ruleCompileMsg, setRuleCompileMsg] = useState<string | null>(null);
  const [activeSigmaRules, setActiveSigmaRules] = useState<CompiledSigmaRule[]>([]);
  const [lastForensicCustody, setLastForensicCustody] = useState<{
    kind: 'pcap' | 'noc-report';
    sha256: string;
    filename: string;
    attested: boolean;
  } | null>(null);
  const [copiedForensicSha, setCopiedForensicSha] = useState(false);

  const handleExportPcap = async () => {
    const res = await downloadPcapFile(simState.packetHistory);
    const attest = await apiClient.attestForensicEvidence({
      sha256: res.sha256,
      artifactType: 'pcap',
      filename: res.filename,
    });
    setCopiedForensicSha(false);
    setLastForensicCustody({
      kind: 'pcap',
      sha256: res.sha256,
      filename: res.filename,
      attested: Boolean(attest.attested),
    });
  };

  const handleExportNocReport = async () => {
    const res = await downloadNocReport(simState, avgWasmEvalMs);
    const attest = await apiClient.attestForensicEvidence({
      sha256: res.sha256,
      artifactType: 'noc-report',
      filename: res.filename,
      topologyHash: res.topologyHash,
    });
    setCopiedForensicSha(false);
    setLastForensicCustody({
      kind: 'noc-report',
      sha256: res.sha256,
      filename: res.filename,
      attested: Boolean(attest.attested),
    });
  };

  useEffect(() => {
    if (activeSigmaRules.length === 0 || simState.packetHistory.length === 0) return;
    const matched = correlateSigmaAlerts(
      activeSigmaRules,
      simState.packetHistory,
      simState.siemAlerts || []
    );
    if (matched.length > 0) {
      setSimState((prev) => ({
        ...prev,
        siemAlerts: [...matched, ...(prev.siemAlerts || [])].slice(0, 30),
      }));
    }
  }, [activeSigmaRules, simState.packetHistory, simState.siemAlerts]);
  const [showZoneFrames, setShowZoneFrames] = useState(true);
  const [nocStripOpen, setNocStripOpen] = useState(true);
  const [alertPulseNodeId, setAlertPulseNodeId] = useState<string | null>(null);
  const [highlightedPathIds, setHighlightedPathIds] = useState<string[]>([]);
  const [aptCampaignActive, setAptCampaignActive] = useState(false);

  // IDE Split-Pane Layout, Minimize/Maximize & Fullscreen State
  const initialLayout = useMemo(() => loadSavedLayout(), []);
  const [leftWidth, setLeftWidth] = useState(initialLayout.leftWidth);
  const [bottomHeight, setBottomHeight] = useState(initialLayout.bottomHeight);
  const [isLeftCollapsed, setIsLeftCollapsed] = useState(initialLayout.isLeftCollapsed);
  const [isBottomCollapsed, setIsBottomCollapsed] = useState(initialLayout.isBottomCollapsed);
  const [isDrawerMaximized, setIsDrawerMaximized] = useState(initialLayout.isDrawerMaximized);
  const [isFullscreen, setIsFullscreen] = useState(false);

  useEffect(() => {
    onFullscreenChange?.(isFullscreen);
  }, [isFullscreen, onFullscreenChange]);
  const [selectedLayoutPreset, setSelectedLayoutPreset] = useState<
    'default' | 'focus-canvas' | 'focus-inspector'
  >('default');
  const [layoutMenuOpen, setLayoutMenuOpen] = useState(false);
  const workbenchBodyRef = useRef<HTMLDivElement | null>(null);
  const resizerRafRef = useRef<number | null>(null);

  // Sprint 8: QuickJS Wasm Packet Script & Instructor Publishing
  const wasmVerdictsRef = useRef<
    Record<string, { action: 'ALLOW' | 'DROP' | 'ALERT'; reason: string }>
  >({});
  const wasmEvaluatingRef = useRef<Set<string>>(new Set());
  const wasmEvalStatsRef = useRef({ sumMs: 0, count: 0 });
  const [avgWasmEvalMs, setAvgWasmEvalMs] = useState(0);
  const [wasmDraftScript, setWasmDraftScript] = useState<string>(DEFAULT_WASM_PACKET_SCRIPT);
  const [wasmTestProtocol, setWasmTestProtocol] = useState<PacketProtocol>('SQLI');
  const [wasmTestResult, setWasmTestResult] = useState<WasmPacketVerdict | null>(null);
  const [publishOpen, setPublishOpen] = useState(false);
  const [pubTitle, setPubTitle] = useState('Zero-Trust DMZ Defense Challenge');
  const [pubDifficulty, setPubDifficulty] = useState<'beginner' | 'intermediate' | 'advanced'>('intermediate');
  const [pubMitre, setPubMitre] = useState('T1190');
  const [pubCwe, setPubCwe] = useState('CWE-89');
  const [pubCvss, setPubCvss] = useState(8.8);
  const [pubDesc, setPubDesc] = useState(
    'Harden the perimeter WAF/NGFW and attach Wasm DPI scripts to survive the incoming exploit wave.'
  );
  const [pubMinPosture, setPubMinPosture] = useState(80);
  const [pubMaxCompromised, setPubMaxCompromised] = useState(0);
  const [pubReqBlocked, setPubReqBlocked] = useState(2);
  const [pubStatus, setPubStatus] = useState<string | null>(null);
  const [activeChallenge, setActiveChallenge] = useState<{
    scenario: CustomScenarioRecord;
    winConditions: NetworkWinConditions;
  } | null>(null);
  const [sparkline, setSparkline] = useState<{ clean: number; malicious: number }[]>([
    { clean: 1, malicious: 0 },
    { clean: 2, malicious: 1 },
    { clean: 1, malicious: 0 },
    { clean: 2, malicious: 1 },
    { clean: 3, malicious: 1 },
    { clean: 2, malicious: 0 },
  ]);
  const [packetsPerSec, setPacketsPerSec] = useState(0);
  const prevTotalSentRef = useRef(0);
  const importFileRef = useRef<HTMLInputElement | null>(null);

  // Manual Packet Launcher
  const [pktSrcId, setPktSrcId] = useState<string>('n-att');
  const [pktDstId, setPktDstId] = useState<string>('n-db');
  const [pktProtocol, setPktProtocol] = useState<PacketProtocol>('SQLI');

  // Custom ACL Draft & Port Draft
  const [aclAction, setAclAction] = useState<'ALLOW' | 'DENY' | 'ALERT'>('DENY');
  const [aclSrcIp, setAclSrcIp] = useState('203.0.113.50/32');
  const [aclDstPort, setAclDstPort] = useState('5432');
  const [aclProto, setAclProto] = useState<AclProtocol>('ANY');
  const [newPortInput, setNewPortInput] = useState('');

  // Device CLI State
  const [cliInput, setCliInput] = useState('');
  const [cliLogsByNode, setCliLogsByNode] = useState<Record<string, string[]>>({});

  const selectedNode = useMemo(
    () => simState.nodes.find((n) => n.id === selectedNodeId) || null,
    [simState.nodes, selectedNodeId]
  );

  const selectedLink = useMemo(
    () => simState.links.find((l) => l.id === selectedLinkId) || null,
    [simState.links, selectedLinkId]
  );

  const selectedPacket = useMemo(
    () =>
      simState.packetHistory.find((p) => p.id === selectedPacketId) ||
      simState.packetHistory[0] ||
      null,
    [simState.packetHistory, selectedPacketId]
  );

  const blastRadius = useMemo(() => {
    if (!showBlastRadius || !selectedNodeId) return null;
    return getReachableBlastRadius(simState.nodes, simState.links, selectedNodeId);
  }, [showBlastRadius, selectedNodeId, simState.nodes, simState.links]);

  const ctemAnalysis = useMemo(() => {
    if (!showCtemOverlay) return null;
    return analyzeCtemExposure(simState);
  }, [showCtemOverlay, simState]);

  const ctemExposedEdgeKeys = useMemo(() => {
    const set = new Set<string>();
    if (!ctemAnalysis) return set;
    for (const p of ctemAnalysis.unmitigatedPaths) {
      for (let i = 0; i < p.nodeIds.length - 1; i++) {
        const a = p.nodeIds[i];
        const b = p.nodeIds[i + 1];
        set.add(`${a}::${b}`);
        set.add(`${b}::${a}`);
      }
    }
    return set;
  }, [ctemAnalysis]);

  const postureAudit = useMemo(() => computePostureScore(simState), [simState]);

  const nocSummary = useMemo(() => {
    const flow = computeNetFlowTopTalkers(simState.packetHistory);
    const entropy = detectEntropyAndBeaconing(simState.packetHistory);
    const pathProfile = profileHopLatency(simState, pktSrcId, pktDstId, avgWasmEvalMs || 1.2);
    return { ...flow, ...entropy, ...pathProfile };
  }, [simState, pktSrcId, pktDstId, avgWasmEvalMs]);

  const handleIsolateTopTalker = (srcIp: string) => {
    pushUndo(simState);
    const matchingNode = simState.nodes.find((n) => n.ip === srcIp);
    const fw = simState.nodes.find((n) => n.type === 'firewall' || n.type === 'router');
    if (fw) {
      setSimState((prev) =>
        updateNodeProperties(prev, fw.id, {
          policies: {
            ...fw.policies,
            customAclRules: [
              {
                id: `acl-iso-${Date.now().toString(36)}`,
                action: 'DENY',
                srcIp,
                dstPort: 'ANY',
                protocol: 'ANY',
                description: `NOC Isolate Top Talker ${srcIp}`,
              },
              ...fw.policies.customAclRules,
            ],
          },
        })
      );
    } else if (matchingNode) {
      setSimState((prev) =>
        updateNodeProperties(prev, matchingNode.id, {
          policies: { ...matchingNode.policies, quarantineHost: true },
        })
      );
    }
  };

  const winStatus = useMemo(() => {
    if (!activeChallenge) return null;
    return evaluateNetworkWinConditions(simState, activeChallenge.winConditions);
  }, [simState, activeChallenge]);

  // Load custom published 'network-range' scenario if customScenarioId is provided
  useEffect(() => {
    if (!customScenarioId) {
      setActiveChallenge(null);
      return;
    }
    void apiClient.fetchCustomScenarios().then((list) => {
      const match = list.find((s) => s.id === customScenarioId);
      if (!match || match.scenarioType !== 'network-range') return;
      const cfg = (match.configJson || {}) as Record<string, unknown>;
      const nodes = Array.isArray(cfg.nodes) ? (cfg.nodes as NetworkNode[]) : [];
      const links = Array.isArray(cfg.links) ? (cfg.links as NetworkLink[]) : [];
      const wasmScripts = (cfg.wasmScripts || {}) as Record<string, string>;
      const hydratedNodes = nodes.map((n) =>
        wasmScripts[n.id] ? { ...n, wasmScript: wasmScripts[n.id], wasmActive: true } : n
      );
      if (hydratedNodes.length > 0) {
        setSimState((prev) => ({
          ...prev,
          nodes: hydratedNodes,
          links,
          packets: [],
          packetHistory: [],
          stats: { totalSent: 0, delivered: 0, blocked: 0, alerted: 0 },
        }));
        setSelectedNodeId(hydratedNodes[0].id);
        setPktSrcId(hydratedNodes.find((n) => n.type === 'attacker')?.id || hydratedNodes[0].id);
        setPktDstId(
          hydratedNodes.find((n) => n.type === 'database')?.id ||
            hydratedNodes[hydratedNodes.length - 1].id
        );
      }
      const wc = (cfg.winConditions || {}) as Partial<NetworkWinConditions>;
      setActiveChallenge({
        scenario: match,
        winConditions: {
          minPostureScore: typeof wc.minPostureScore === 'number' ? wc.minPostureScore : 80,
          maxCompromisedNodes: typeof wc.maxCompromisedNodes === 'number' ? wc.maxCompromisedNodes : 0,
          requiredBlockedAttacks:
            typeof wc.requiredBlockedAttacks === 'number' ? wc.requiredBlockedAttacks : 2,
        },
      });
    });
  }, [customScenarioId]);

  const loadedAttackPreset = useMemo(
    () => (attackId && ATTACK_TOPOLOGY_PRESETS[attackId] ? ATTACK_TOPOLOGY_PRESETS[attackId] : null),
    [attackId]
  );

  // Auto-load attack-specific topology blueprint when ?attackId=<id> is provided
  useEffect(() => {
    if (!loadedAttackPreset || customScenarioId) return;
    const base = createInitialTopology('enterprise-dmz');
    const nodes = loadedAttackPreset.nodes.map((n) => ({
      ...n,
      interfaces: [...n.interfaces],
      listeningPorts: [...n.listeningPorts],
      policies: { ...n.policies, customAclRules: [...n.policies.customAclRules] },
    }));
    const links = loadedAttackPreset.links.map((l) => ({ ...l }));
    setSimState({
      ...base,
      nodes,
      links,
      packets: [],
      packetHistory: [],
      siemAlerts: [],
      natSessions: [],
      failoverEvents: [],
      stats: { totalSent: 0, delivered: 0, blocked: 0, alerted: 0, wasmDrops: 0, xdpDrops: 0 },
    });
    setSelectedNodeId(loadedAttackPreset.defense.targetNodeId || nodes[0]?.id || null);
    setPktSrcId(loadedAttackPreset.killChain[1].srcNodeId);
    setPktDstId(loadedAttackPreset.killChain[1].dstNodeId);
    setPktProtocol(loadedAttackPreset.killChain[1].protocol);
    if (loadedAttackPreset.defense.wasmScript) {
      setWasmDraftScript(loadedAttackPreset.defense.wasmScript);
    }
  }, [loadedAttackPreset, customScenarioId]);

  // Sync draft Wasm script when selected node changes
  useEffect(() => {
    if (selectedNode?.wasmScript) {
      setWasmDraftScript(selectedNode.wasmScript);
    }
  }, [selectedNode?.id]);

  // Live WebSocket Classroom Telemetry Ping for published network-range labs
  const rangeWsRef = useRef<WebSocket | null>(null);
  const rangeSessionIdRef = useRef<string>(`rng-${Date.now().toString(36)}`);
  useEffect(() => {
    if (!activeChallenge) {
      if (rangeWsRef.current) {
        rangeWsRef.current.close();
        rangeWsRef.current = null;
      }
      return;
    }
    const token = apiClient.getToken();
    if (!token || typeof WebSocket === 'undefined') return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws/arena?token=${encodeURIComponent(token)}`;
    try {
      const ws = new WebSocket(wsUrl);
      rangeWsRef.current = ws;
      ws.onopen = () => {
        ws.send(
          JSON.stringify({
            type: 'RANGE_TELEMETRY_PING',
            sessionId: rangeSessionIdRef.current,
            labTitle: activeChallenge.scenario.title,
            postureScore: postureAudit.score,
            compromisedCount: simState.nodes.filter((n) => n.compromised).length,
            xdpDrops: simState.stats.xdpDrops || 0,
            wasmDrops: simState.stats.wasmDrops || 0,
            mttrMs: simState.soar?.avgMttrMs || 0,
          })
        );
      };
      return () => {
        ws.close();
        rangeWsRef.current = null;
      };
    } catch {
      return;
    }
  }, [activeChallenge?.scenario.id]);

  useEffect(() => {
    const ws = rangeWsRef.current;
    if (!activeChallenge || !ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(
      JSON.stringify({
        type: 'RANGE_TELEMETRY_PING',
        sessionId: rangeSessionIdRef.current,
        labTitle: activeChallenge.scenario.title,
        postureScore: postureAudit.score,
        compromisedCount: simState.nodes.filter((n) => n.compromised).length,
        xdpDrops: simState.stats.xdpDrops || 0,
        wasmDrops: simState.stats.wasmDrops || 0,
        mttrMs: simState.soar?.avgMttrMs || 0,
      })
    );
  }, [
    activeChallenge,
    postureAudit.score,
    simState.nodes,
    simState.stats.xdpDrops,
    simState.stats.wasmDrops,
    simState.soar?.avgMttrMs,
  ]);

  // Evaluate in-flight packets against QuickJS Wasm hooks attached to nodes
  useEffect(() => {
    if (simState.packets.length === 0) return;
    const wasmNodes = simState.nodes.filter((n) => n.wasmActive && n.wasmScript);
    if (wasmNodes.length === 0) return;

    for (const pkt of simState.packets) {
      if (pkt.verdict !== 'in-flight') continue;
      for (const wNode of wasmNodes) {
        if (!pkt.pathNodeIds.includes(wNode.id)) continue;
        const key = `${pkt.id}:${wNode.id}`;
        if (wasmVerdictsRef.current[key] || wasmEvaluatingRef.current.has(key)) continue;
        wasmEvaluatingRef.current.add(key);
        void evaluatePacketWithWasm(wNode.wasmScript!, pkt, wNode).then((verdict) => {
          wasmVerdictsRef.current[key] = { action: verdict.action, reason: verdict.reason };
          wasmEvaluatingRef.current.delete(key);
          if (typeof verdict.executionTimeMs === 'number') {
            wasmEvalStatsRef.current.sumMs += verdict.executionTimeMs;
            wasmEvalStatsRef.current.count += 1;
            setAvgWasmEvalMs(wasmEvalStatsRef.current.sumMs / wasmEvalStatsRef.current.count);
          }
        });
      }
    }
  }, [simState.packets, simState.nodes]);

  const handleTestWasmScript = async () => {
    const targetNode = selectedNode || simState.nodes[0];
    if (!targetNode) return;
    const preset = PROTOCOL_PRESETS[wasmTestProtocol];
    const samplePkt: NetworkPacket = {
      id: 'sample-dry-run',
      seq: 0,
      timestamp: '00:00:00',
      srcNodeId: 'n-att',
      dstNodeId: targetNode.id,
      pathNodeIds: ['n-att', targetNode.id],
      currentHopIndex: 0,
      srcIp: '203.0.113.50',
      dstIp: targetNode.ip,
      srcPort: 44444,
      dstPort: preset.dstPort,
      protocol: wasmTestProtocol,
      httpMethod: preset.httpMethod,
      payload: preset.payload,
      mitreId: preset.mitreId,
      progress: 0,
      verdict: 'in-flight',
      hexDump: '',
    };
    const res = await evaluatePacketWithWasm(wasmDraftScript, samplePkt, targetNode);
    setWasmTestResult(res);
  };

  const handleToggleWasmOnSelectedNode = () => {
    if (!selectedNode) return;
    pushUndo(simState);
    const nextActive = !selectedNode.wasmActive;
    updateSelectedNode((n) => ({
      ...n,
      wasmScript: wasmDraftScript,
      wasmActive: nextActive,
    }));
  };

  const handleToggleXdpOnSelectedNode = () => {
    if (!selectedNode || !XDP_ELIGIBLE_NODE_TYPES.has(selectedNode.type)) return;
    pushUndo(simState);
    updateSelectedNode((n) => ({
      ...n,
      xdpActive: !n.xdpActive,
      xdpConfig: n.xdpConfig || { ...DEFAULT_XDP_CONFIG },
    }));
  };

  const handleUpdateXdpConfig = (patch: Partial<XdpFilterConfig>) => {
    if (!selectedNode) return;
    updateSelectedNode((n) => ({
      ...n,
      xdpConfig: { ...(n.xdpConfig || DEFAULT_XDP_CONFIG), ...patch },
    }));
  };

  const handleLaunchAttackWave = () => {
    const src = simState.nodes.find((n) => n.type === 'attacker') || simState.nodes[0];
    const dst =
      simState.nodes.find((n) => n.type === 'database') ||
      simState.nodes.find((n) => n.type === 'web-server') ||
      simState.nodes[simState.nodes.length - 1];
    if (!src || !dst || src.id === dst.id) return;
    const wave: PacketProtocol[] = ['SQLI', 'SSRF', 'DNS_TUNNEL', 'C2_BEACON'];
    setSimState((prev) => {
      let cur = prev;
      for (const proto of wave) {
        cur = spawnPacket(cur, { srcNodeId: src.id, dstNodeId: dst.id, protocol: proto });
      }
      return cur;
    });
  };

  const handlePublishTopology = async (e: React.FormEvent) => {
    e.preventDefault();
    const wasmScripts: Record<string, string> = {};
    for (const n of simState.nodes) {
      if (n.wasmActive && n.wasmScript) {
        wasmScripts[n.id] = n.wasmScript;
      }
    }
    const res = await apiClient.createCustomScenario({
      title: pubTitle,
      category: 'network',
      difficulty: pubDifficulty,
      mitreId: pubMitre,
      cweId: pubCwe,
      description: pubDesc,
      scenarioType: 'network-range',
      solutionHint: `Achieve posture >= ${pubMinPosture}%, keep compromised hosts <= ${pubMaxCompromised}, and block >= ${pubReqBlocked} attacks.`,
      configJson: {
        cvssScore: Number(pubCvss),
        cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
        nodes: simState.nodes,
        links: simState.links,
        wasmScripts,
        attackWaves: ['SQLI', 'SSRF', 'DNS_TUNNEL', 'C2_BEACON'],
        winConditions: {
          minPostureScore: Number(pubMinPosture),
          maxCompromisedNodes: Number(pubMaxCompromised),
          requiredBlockedAttacks: Number(pubReqBlocked),
        },
      },
    });
    setPubStatus(res.message);
    if (res.success) {
      setTimeout(() => {
        setPublishOpen(false);
        setPubStatus(null);
      }, 1500);
    }
  };

  // 1s NOC Telemetry Sparkline & Packets/sec Sampler
  useEffect(() => {
    const timer = setInterval(() => {
      const sentNow = simState.stats.totalSent;
      const pps = Math.max(0, sentNow - prevTotalSentRef.current);
      prevTotalSentRef.current = sentNow;
      setPacketsPerSec(pps);
      const recent = simState.packetHistory.slice(0, 8);
      const clean = recent.filter((p) => p.protocol === 'HTTPS').length;
      const malicious = recent.filter((p) => p.protocol !== 'HTTPS').length;
      setSparkline((prev) => [...prev.slice(-11), { clean, malicious }]);
    }, 1000);
    return () => clearInterval(timer);
  }, [simState.stats.totalSent, simState.packetHistory]);

  const handleExportTopology = () => {
    const payload = JSON.stringify(
      {
        version: 'cybersim-topology-v1',
        exportedAt: new Date().toISOString(),
        presetId: simState.presetId,
        nodes: simState.nodes,
        links: simState.links,
      },
      null,
      2
    );
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybersim-topology-${simState.presetId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImportTopology = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result || '{}'));
        if (Array.isArray(parsed.nodes) && Array.isArray(parsed.links)) {
          pushUndo(simState);
          setSimState((prev) => ({
            ...prev,
            presetId: parsed.presetId || prev.presetId,
            nodes: parsed.nodes,
            links: parsed.links,
            packets: [],
          }));
          setSelectedNodeId(parsed.nodes[0]?.id || null);
        }
      } catch {
        // ignore invalid JSON
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleFocusSiemAlert = (sourceNodeId: string, pathNodeIds?: string[], code?: string) => {
    setSelectedNodeId(sourceNodeId);
    setAlertPulseNodeId(sourceNodeId);
    setHighlightedPathIds(pathNodeIds || []);
    const target = simState.nodes.find((n) => n.id === sourceNodeId);
    if (code?.startsWith('WASM_DPI') || target?.wasmActive) {
      setDrawerTab('wasm');
    }
    setTimeout(() => {
      setAlertPulseNodeId(null);
      setHighlightedPathIds([]);
    }, 3000);
  };

  const handleHighlightTarget = useCallback((target: GuideHighlightTarget) => {
    if (target === 'drawer-config') setDrawerTab('config');
    if (target === 'drawer-sniffer') setDrawerTab('sniffer');
    setHighlightedSection(target);
    setTimeout(() => setHighlightedSection(null), 2200);
  }, []);

  const pushUndo = useCallback((snapshot: NetworkSimulationState) => {
    setUndoStack((prev) => [snapshot, ...prev].slice(0, 30));
  }, []);

  const handleUndo = useCallback(() => {
    setUndoStack((prev) => {
      if (prev.length === 0) return prev;
      const [latest, ...rest] = prev;
      setSimState(latest);
      return rest;
    });
  }, []);

  useEffect(() => {
    try {
      const payload: WorkbenchLayoutState = {
        leftWidth,
        bottomHeight,
        isLeftCollapsed,
        isBottomCollapsed,
        isDrawerMaximized,
      };
      localStorage.setItem(LAYOUT_STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // ignore storage quota errors
    }
  }, [leftWidth, bottomHeight, isLeftCollapsed, isBottomCollapsed, isDrawerMaximized]);

  const applyLayoutPreset = (preset: 'default' | 'focus-canvas' | 'focus-inspector' | 'reset') => {
    if (preset === 'focus-canvas') {
      setIsLeftCollapsed(true);
      setIsBottomCollapsed(true);
      setIsDrawerMaximized(false);
      setSelectedLayoutPreset('focus-canvas');
    } else if (preset === 'focus-inspector') {
      setIsLeftCollapsed(true);
      setIsBottomCollapsed(false);
      setIsDrawerMaximized(true);
      setSelectedLayoutPreset('focus-inspector');
    } else {
      setLeftWidth(DEFAULT_LAYOUT.leftWidth);
      setBottomHeight(DEFAULT_LAYOUT.bottomHeight);
      setIsLeftCollapsed(false);
      setIsBottomCollapsed(false);
      setIsDrawerMaximized(false);
      setSelectedLayoutPreset('default');
    }
    setLayoutMenuOpen(false);
  };

  const snapVal = useCallback(
    (v: number) => (snapToGrid ? Math.round(v / 20) * 20 : Math.round(v)),
    [snapToGrid]
  );

  const screenToWorld = useCallback((clientX: number, clientY: number) => {
    const rect = canvasViewportRef.current?.getBoundingClientRect();
    const { zoom: z, pan: p } = zoomPanRef.current;
    if (!rect) return { x: 100, y: 100 };
    return {
      x: (clientX - rect.left - p.x) / z,
      y: (clientY - rect.top - p.y) / z,
    };
  }, []);

  // Native non-passive wheel listener on canvasViewportRef so outer page never scrolls
  useEffect(() => {
    const el = canvasViewportRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      e.stopPropagation();
      const rect = el.getBoundingClientRect();
      const mouseX = e.clientX - rect.left;
      const mouseY = e.clientY - rect.top;
      const { zoom: curZoom, pan: curPan } = zoomPanRef.current;
      const worldX = (mouseX - curPan.x) / curZoom;
      const worldY = (mouseY - curPan.y) / curZoom;
      const delta = e.deltaY > 0 ? -0.1 : 0.1;
      const nextZoom = Math.min(2.0, Math.max(0.4, Number((curZoom + delta).toFixed(2))));
      setZoom(nextZoom);
      setPan({
        x: mouseX - worldX * nextZoom,
        y: mouseY - worldY * nextZoom,
      });
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  // Keyboard Shortcuts: Spacebar Pan, Delete/Backspace Removal, Ctrl+Z Undo
  useEffect(() => {
    const isTyping = () => {
      const tag = document.activeElement?.tagName;
      return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.code === 'Space' && !isTyping()) {
        e.preventDefault();
        setSpacePressed(true);
      }
      if (e.key === 'Escape') {
        setIsFullscreen(false);
        setContextMenu(null);
      }
      if (e.shiftKey && e.key.toLowerCase() === 'f' && !isTyping()) {
        e.preventDefault();
        setIsFullscreen((f) => !f);
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z' && !isTyping()) {
        e.preventDefault();
        handleUndo();
      }
      if ((e.key === 'Delete' || e.key === 'Backspace') && !isTyping()) {
        if (selectedLinkId) {
          e.preventDefault();
          pushUndo(simState);
          setSimState((prev) => removeLink(prev, selectedLinkId));
          setSelectedLinkId(null);
        } else if (selectedNodeId) {
          e.preventDefault();
          pushUndo(simState);
          setSimState((prev) => removeNodeCascade(prev, selectedNodeId));
          setSelectedNodeId(null);
        }
      }
    };

    const onKeyUp = (e: KeyboardEvent) => {
      if (e.code === 'Space') setSpacePressed(false);
    };

    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('keyup', onKeyUp);
    };
  }, [selectedLinkId, selectedNodeId, simState, handleUndo, pushUndo]);

  // Simulation Ticker
  useEffect(() => {
    if (!isPlaying) return;
    const timer = setInterval(() => {
      setSimState((prev) => {
        if (prev.packets.length === 0) return prev;
        const next = stepSimulation(prev, 3.2 * speed, wasmVerdictsRef.current);
        const newlyBlocked = next.packetHistory.find(
          (p) =>
            p.verdict === 'blocked' &&
            prev.packetHistory.find((old) => old.id === p.id)?.verdict === 'in-flight'
        );
        if (newlyBlocked?.blockedByNodeId) {
          setBlockedPulseNodeId(newlyBlocked.blockedByNodeId);
          setTimeout(() => setBlockedPulseNodeId(null), 650);
        }
        return next;
      });
    }, 60);
    return () => clearInterval(timer);
  }, [isPlaying, speed]);

  // Stage 2 Autonomous Lateral Pivot when APT Campaign is active and an internal host is compromised
  useEffect(() => {
    if (!aptCampaignActive || !isPlaying) return;
    const timer = setInterval(() => {
      setSimState((prev) => triggerAptLateralPivot(prev));
    }, 3200);
    return () => clearInterval(timer);
  }, [aptCampaignActive, isPlaying]);

  // Auto-Traffic Generator
  useEffect(() => {
    if (!autoTraffic || !isPlaying) return;
    const timer = setInterval(() => {
      setSimState((prev) => {
        const src = prev.nodes.find((n) => n.type === 'attacker') || prev.nodes[0];
        const targets = prev.nodes.filter(
          (n) => n.type === 'web-server' || n.type === 'database'
        );
        if (!src || targets.length === 0) return prev;
        const dst = targets[Math.floor(Math.random() * targets.length)];
        const pool: PacketProtocol[] = [
          'HTTPS',
          'HTTPS',
          'SQLI',
          'XSS',
          'SSRF',
          'C2_BEACON',
          'DNS_TUNNEL',
        ];
        const proto = pool[Math.floor(Math.random() * pool.length)];
        return spawnPacket(prev, { srcNodeId: src.id, dstNodeId: dst.id, protocol: proto });
      });
    }, 1800 / speed);
    return () => clearInterval(timer);
  }, [autoTraffic, isPlaying, speed]);

  // Auto-place helper
  const handleAutoPlaceEquipment = useCallback(
    (eqType: HardwareType) => {
      pushUndo(simState);
      const count = simState.nodes.length;
      const col = count % 4;
      const row = Math.floor(count / 4);
      const nx = snapVal(80 + col * 220);
      const ny = snapVal(80 + row * 140);
      const newNode = createHardwareNode(eqType, nx, ny);
      setSimState((prev) => ({ ...prev, nodes: [...prev.nodes, newNode] }));
      setSelectedNodeId(newNode.id);
      setSelectedLinkId(null);
    },
    [simState, pushUndo, snapVal]
  );

  // Unified Global Pointer Move / Up (60fps rAF for node drag, pan, palette drag, and wiring)
  useEffect(() => {
    const handleMove = (e: PointerEvent) => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      rafRef.current = requestAnimationFrame(() => {
        if (isPanning) {
          setPan({
            x: panStartRef.current.origX + (e.clientX - panStartRef.current.x),
            y: panStartRef.current.origY + (e.clientY - panStartRef.current.y),
          });
        } else if (draggingNodeId) {
          if (!dragSnapshotTakenRef.current) {
            dragSnapshotTakenRef.current = true;
            setUndoStack((prev) => [simState, ...prev].slice(0, 30));
          }
          const w = screenToWorld(e.clientX, e.clientY);
          const nx = snapVal(w.x - nodeDragOffsetRef.current.dx);
          const ny = snapVal(w.y - nodeDragOffsetRef.current.dy);
          setSimState((prev) => ({
            ...prev,
            nodes: prev.nodes.map((n) => (n.id === draggingNodeId ? { ...n, x: nx, y: ny } : n)),
          }));
        } else if (wiringFrom) {
          setWiringCursor(screenToWorld(e.clientX, e.clientY));
        } else if (paletteDrag) {
          const dist = Math.hypot(e.clientX - paletteDrag.startX, e.clientY - paletteDrag.startY);
          setPaletteDrag((prev) =>
            prev
              ? {
                  ...prev,
                  clientX: e.clientX,
                  clientY: e.clientY,
                  active: prev.active || dist > 6,
                }
              : null
          );
        }
      });
    };

    const handleUp = (e: PointerEvent) => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      if (paletteDrag) {
        if (!paletteDrag.active) {
          handleAutoPlaceEquipment(paletteDrag.type);
        } else {
          const rect = canvasViewportRef.current?.getBoundingClientRect();
          if (
            rect &&
            e.clientX >= rect.left &&
            e.clientX <= rect.right &&
            e.clientY >= rect.top &&
            e.clientY <= rect.bottom
          ) {
            const w = screenToWorld(e.clientX, e.clientY);
            const nx = snapVal(w.x - NODE_WIDTH / 2);
            const ny = snapVal(w.y - NODE_HEIGHT / 2);
            pushUndo(simState);
            const newNode = createHardwareNode(paletteDrag.type, nx, ny);
            setSimState((prev) => ({ ...prev, nodes: [...prev.nodes, newNode] }));
            setSelectedNodeId(newNode.id);
            setSelectedLinkId(null);
          }
        }
        setPaletteDrag(null);
      }

      setIsPanning(false);
      setDraggingNodeId(null);
      dragSnapshotTakenRef.current = false;
      setWiringFrom(null);
      setWiringCursor(null);
    };

    if (isPanning || draggingNodeId || wiringFrom || paletteDrag) {
      window.addEventListener('pointermove', handleMove);
      window.addEventListener('pointerup', handleUp);
    }
    return () => {
      window.removeEventListener('pointermove', handleMove);
      window.removeEventListener('pointerup', handleUp);
    };
  }, [
    isPanning,
    draggingNodeId,
    wiringFrom,
    paletteDrag,
    screenToWorld,
    snapVal,
    simState,
    pushUndo,
    handleAutoPlaceEquipment,
  ]);

  const handleCompleteWire = (dstNodeId: string, dstPort: string) => {
    if (!wiringFrom || wiringFrom.nodeId === dstNodeId) return;
    const exists = simState.links.some(
      (l) =>
        (l.srcNodeId === wiringFrom.nodeId && l.dstNodeId === dstNodeId) ||
        (l.srcNodeId === dstNodeId && l.dstNodeId === wiringFrom.nodeId)
    );
    if (exists) return;
    pushUndo(simState);
    const newLink: NetworkLink = {
      id: `link-${Date.now().toString(36)}`,
      srcNodeId: wiringFrom.nodeId,
      srcPort: wiringFrom.port,
      dstNodeId,
      dstPort,
      medium: linkMedium,
      bandwidth: linkMedium === 'ethernet' ? '1Gbps' : '10Gbps',
      latencyMs: linkMedium === 'fiber' ? 1 : 3,
    };
    setSimState((prev) => ({ ...prev, links: [...prev.links, newLink] }));
    setWiringFrom(null);
    setWiringCursor(null);
  };

  const handlePresetChange = (presetId: TopologyPresetId) => {
    pushUndo(simState);
    const next = createInitialTopology(presetId);
    setSimState(next);
    setSelectedNodeId(next.nodes[0]?.id || null);
    setSelectedLinkId(null);
    setPktSrcId(next.nodes.find((n) => n.type === 'attacker')?.id || next.nodes[0]?.id || '');
    setPktDstId(
      next.nodes.find((n) => n.type === 'database')?.id ||
        next.nodes[next.nodes.length - 1]?.id ||
        ''
    );
  };

  const handleFitView = () => {
    if (simState.nodes.length === 0 || !canvasViewportRef.current) {
      setZoom(1);
      setPan({ x: 24, y: 24 });
      return;
    }
    const rect = canvasViewportRef.current.getBoundingClientRect();
    const minX = Math.min(...simState.nodes.map((n) => n.x));
    const minY = Math.min(...simState.nodes.map((n) => n.y));
    const maxX = Math.max(...simState.nodes.map((n) => n.x + NODE_WIDTH));
    const maxY = Math.max(...simState.nodes.map((n) => n.y + NODE_HEIGHT));
    const contentW = Math.max(200, maxX - minX + 80);
    const contentH = Math.max(160, maxY - minY + 80);
    const nextZoom = Math.min(
      1.3,
      Math.max(0.4, Number(Math.min(rect.width / contentW, rect.height / contentH).toFixed(2)))
    );
    setZoom(nextZoom);
    setPan({
      x: (rect.width - (maxX - minX) * nextZoom) / 2 - minX * nextZoom,
      y: (rect.height - (maxY - minY) * nextZoom) / 2 - minY * nextZoom,
    });
  };

  const handleDeleteNode = (nodeId: string) => {
    pushUndo(simState);
    setSimState((prev) => removeNodeCascade(prev, nodeId));
    if (selectedNodeId === nodeId) setSelectedNodeId(null);
    setContextMenu(null);
  };

  const handleDuplicateNode = (nodeId: string) => {
    pushUndo(simState);
    const { nextState, newNode } = duplicateNode(simState, nodeId);
    setSimState(nextState);
    if (newNode) setSelectedNodeId(newNode.id);
    setContextMenu(null);
  };

  const handleToggleQuarantine = (nodeId: string) => {
    const target = simState.nodes.find((n) => n.id === nodeId);
    if (!target) return;
    pushUndo(simState);
    setSimState((prev) =>
      updateNodeProperties(prev, nodeId, {
        policies: { ...target.policies, quarantineHost: !target.policies.quarantineHost },
      })
    );
    setContextMenu(null);
  };

  const handleDeleteLink = (linkId: string) => {
    pushUndo(simState);
    setSimState((prev) => removeLink(prev, linkId));
    if (selectedLinkId === linkId) setSelectedLinkId(null);
    setContextMenu(null);
  };

  const handleClearCanvas = () => {
    if (!confirmClear) {
      setConfirmClear(true);
      setTimeout(() => setConfirmClear(false), 3000);
      return;
    }
    pushUndo(simState);
    setSimState((prev) => ({ ...prev, nodes: [], links: [], packets: [] }));
    setSelectedNodeId(null);
    setSelectedLinkId(null);
    setConfirmClear(false);
  };

  const handleSendManualPacket = () => {
    setSimState((prev) =>
      spawnPacket(prev, {
        srcNodeId: pktSrcId,
        dstNodeId: pktDstId,
        protocol: pktProtocol,
      })
    );
  };

  const handleCliSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedNode || !cliInput.trim()) return;
    const cmd = cliInput.trim();
    setCliInput('');
    if (cmd.toLowerCase() === 'clear') {
      setCliLogsByNode((prev) => ({ ...prev, [selectedNode.id]: [] }));
      return;
    }
    const res = runDeviceCliCommand(simState, selectedNode.id, cmd);
    if (res.nextState) setSimState(res.nextState);
    setCliLogsByNode((prev) => ({
      ...prev,
      [selectedNode.id]: [
        ...(prev[selectedNode.id] || [`${selectedNode.hostname}> type 'help' for commands`]),
        `$ ${cmd}`,
        ...res.output,
      ].slice(-60),
    }));
  };

  const updateSelectedNode = (updater: (n: NetworkNode) => NetworkNode) => {
    if (!selectedNode) return;
    setSimState((prev) => ({
      ...prev,
      nodes: prev.nodes.map((n) => (n.id === selectedNode.id ? updater(n) : n)),
    }));
  };

  const moveAclRule = (idx: number, dir: -1 | 1) => {
    if (!selectedNode) return;
    const rules = [...selectedNode.policies.customAclRules];
    const targetIdx = idx + dir;
    if (targetIdx < 0 || targetIdx >= rules.length) return;
    [rules[idx], rules[targetIdx]] = [rules[targetIdx], rules[idx]];
    updateSelectedNode((n) => ({
      ...n,
      policies: { ...n.policies, customAclRules: rules },
    }));
  };

  const nodeCenter = (n: NetworkNode) => ({
    x: n.x + NODE_WIDTH / 2,
    y: n.y + NODE_HEIGHT / 2,
  });

  const getPacketPosition = (pkt: NetworkPacket) => {
    const totalHops = Math.max(1, pkt.pathNodeIds.length - 1);
    const scaled = (pkt.progress / 100) * totalHops;
    const idx = Math.min(totalHops - 1, Math.floor(scaled));
    const localT = scaled - idx;
    const a = simState.nodes.find((n) => n.id === pkt.pathNodeIds[idx]);
    const b = simState.nodes.find((n) => n.id === pkt.pathNodeIds[idx + 1]);
    if (!a || !b) return null;
    const ca = nodeCenter(a);
    const cb = nodeCenter(b);
    return {
      x: ca.x + (cb.x - ca.x) * localT,
      y: ca.y + (cb.y - ca.y) * localT,
    };
  };

  // Palette Drag Placement Silhouette in Canvas World Coordinates
  const paletteSilhouette = useMemo(() => {
    if (!paletteDrag?.active || !canvasViewportRef.current) return null;
    const rect = canvasViewportRef.current.getBoundingClientRect();
    if (
      paletteDrag.clientX < rect.left ||
      paletteDrag.clientX > rect.right ||
      paletteDrag.clientY < rect.top ||
      paletteDrag.clientY > rect.bottom
    ) {
      return null;
    }
    const w = screenToWorld(paletteDrag.clientX, paletteDrag.clientY);
    return {
      x: snapVal(w.x - NODE_WIDTH / 2),
      y: snapVal(w.y - NODE_HEIGHT / 2),
      type: paletteDrag.type,
      name: paletteDrag.name,
    };
  }, [paletteDrag, screenToWorld, snapVal]);

  return (
    <div
      style={isFullscreen ? { backgroundColor: 'var(--bg-canvas, #070b14)' } : undefined}
      className={
        isFullscreen
          ? 'fixed inset-0 z-50 w-screen h-screen bg-cyber-canvas p-3 flex flex-col gap-2.5 overflow-hidden'
          : 'space-y-4'
      }
    >
      <TopologyGuideDrawer
        isOpen={guideOpen}
        onClose={() => setGuideOpen(false)}
        onPlaceEquipment={(eqType) => {
          handleAutoPlaceEquipment(eqType);
        }}
        onHighlightTarget={handleHighlightTarget}
      />

      {/* Top Toolbar */}
      <div
        className={`relative z-30 shrink-0 p-3 rounded-xl bg-cyber-panel border flex flex-wrap items-center justify-between gap-2.5 transition-all ${
          highlightedSection === 'controls'
            ? 'border-cyan-400 ring-2 ring-cyan-400/40'
            : 'border-cyber-border'
        }`}
      >
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={simState.presetId}
            onChange={(e) => handlePresetChange(e.target.value as TopologyPresetId)}
            className="px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-xs font-semibold text-white"
          >
            <option value="enterprise-dmz">Enterprise DMZ &amp; 3-Tier Web Stack</option>
            <option value="zero-trust-cloud">Zero-Trust Microsegmented Cloud</option>
            <option value="corporate-lan">Corporate LAN &amp; Lateral Pivot Lab</option>
          </select>

          <button
            type="button"
            onClick={() => setIsPlaying((p) => !p)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold text-white ${
              isPlaying ? 'bg-amber-600 hover:bg-amber-500' : 'bg-defender hover:bg-defender/90'
            }`}
          >
            {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isPlaying ? 'Pause' : 'Play'}</span>
          </button>

          <button
            type="button"
            onClick={() => setSimState((prev) => stepSimulation(prev, 25))}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-xs font-semibold text-slate-200 hover:border-info light-pill"
          >
            <SkipForward className="w-3.5 h-3.5" />
            <span>Step</span>
          </button>

          <div className="flex items-center rounded-lg bg-cyber-card border border-cyber-border p-0.5 text-[11px] font-mono">
            {([0.5, 1, 2] as const).map((sp) => (
              <button
                key={sp}
                type="button"
                onClick={() => setSpeed(sp)}
                className={`px-2 py-1 rounded ${
                  speed === sp ? 'bg-info text-white light-pill-active' : 'text-slate-300'
                }`}
              >
                {sp}x
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setAutoTraffic((a) => !a)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-semibold ${
              autoTraffic
                ? 'bg-emerald-500/20 border-emerald-400/50 text-emerald-300'
                : 'bg-cyber-card border-cyber-border text-slate-300 light-pill'
            }`}
          >
            <Radio className={`w-3.5 h-3.5 ${autoTraffic ? 'animate-pulse' : ''}`} />
            <span>Auto-Traffic</span>
          </button>

          <button
            type="button"
            onClick={handleUndo}
            disabled={undoStack.length === 0}
            title="Undo Last Action (Ctrl+Z)"
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-xs font-semibold text-slate-200 hover:border-info disabled:opacity-40 light-pill"
          >
            <Undo2 className="w-3.5 h-3.5" />
            <span>Undo</span>
          </button>

          <button
            type="button"
            onClick={handleClearCanvas}
            className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border text-xs font-semibold ${
              confirmClear
                ? 'bg-attacker text-white border-attacker'
                : 'bg-cyber-card border-cyber-border text-rose-300 hover:border-attacker light-pill'
            }`}
          >
            <Eraser className="w-3.5 h-3.5" />
            <span>{confirmClear ? 'Confirm Clear?' : 'Clear'}</span>
          </button>
        </div>

        {/* Telemetry Counters + Reset */}
        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
          <span className="px-2 py-1 rounded bg-cyber-card border border-cyber-border text-slate-300">
            Sent: <strong className="text-white">{simState.stats.totalSent}</strong>
          </span>
          <span className="px-2 py-1 rounded bg-cyber-card border border-cyber-border text-emerald-300">
            Delivered: <strong>{simState.stats.delivered}</strong>
          </span>
          <span className="px-2 py-1 rounded bg-cyber-card border border-cyber-border text-cyan-300">
            Blocked: <strong>{simState.stats.blocked}</strong>
          </span>
          <span className="px-2 py-1 rounded bg-cyber-card border border-cyber-border text-rose-300">
            Impacts: <strong>{simState.stats.alerted}</strong>
          </span>
          <button
            type="button"
            onClick={() => handlePresetChange(simState.presetId)}
            title="Reset Preset Topology"
            className="p-1.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-300 hover:text-white light-pill"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={handleExportTopology}
            title="Export Topology JSON"
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-200 hover:border-info font-sans text-xs font-semibold light-pill"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </button>
          <input
            ref={importFileRef}
            type="file"
            accept="application/json,.json"
            onChange={handleImportTopology}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => importFileRef.current?.click()}
            title="Import Topology JSON"
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-200 hover:border-info font-sans text-xs font-semibold light-pill"
          >
            <Upload className="w-3.5 h-3.5" />
            <span>Import</span>
          </button>
          <button
            type="button"
            onClick={() => setPublishOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-defender text-white hover:bg-defender/90 font-sans font-bold text-xs transition-all"
          >
            <Share2 className="w-3.5 h-3.5" />
            <span>Publish Lab</span>
          </button>
          <div className="relative">
            <button
              type="button"
              aria-label="Layout Presets"
              onClick={() => setLayoutMenuOpen((o) => !o)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-info text-xs font-sans font-semibold text-slate-200 light-pill"
            >
              <LayoutGrid className="w-3.5 h-3.5 text-info" />
              <span>
                Layout:{' '}
                {selectedLayoutPreset === 'focus-canvas'
                  ? 'Focus Canvas'
                  : selectedLayoutPreset === 'focus-inspector'
                    ? 'Focus Inspector'
                    : 'Default Split'}
              </span>
              <Check className="w-3 h-3 text-emerald-400" />
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
            </button>

            {layoutMenuOpen && (
              <div
                onMouseLeave={() => setLayoutMenuOpen(false)}
                className="absolute right-0 mt-1.5 w-56 rounded-xl bg-[#0b1120] border border-slate-700 shadow-2xl z-40 p-1.5 space-y-1"
              >
                {(
                  [
                    { id: 'default', label: 'Default Split', desc: 'Palette + Canvas + Drawer' },
                    { id: 'focus-canvas', label: 'Focus Canvas', desc: 'Collapse side & bottom panels' },
                    { id: 'focus-inspector', label: 'Focus Inspector', desc: 'Expand 6-tab engineering drawer' },
                    { id: 'reset', label: 'Reset Layout', desc: 'Restore default panel sizes' },
                  ] as const
                ).map((item) => {
                  const isActive =
                    item.id !== 'reset' && selectedLayoutPreset === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => applyLayoutPreset(item.id)}
                      className={`w-full px-2.5 py-1.5 rounded-lg text-left flex items-center justify-between gap-2 transition-colors border ${
                        isActive
                          ? 'bg-info/15 border-info/50 text-white'
                          : 'bg-transparent border-transparent text-slate-300 hover:bg-slate-800/90 hover:text-white'
                      }`}
                    >
                      <div>
                        <div className="text-xs font-bold">{item.label}</div>
                        <div className="text-[10px] text-slate-400">{item.desc}</div>
                      </div>
                      {isActive && <Check className="w-3.5 h-3.5 text-info shrink-0" />}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
          {isFullscreen && (isLeftCollapsed || isBottomCollapsed) && (
            <button
              type="button"
              onClick={() => applyLayoutPreset('default')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-emerald-600/20 border border-emerald-400/50 text-emerald-200 hover:bg-emerald-600/30 font-sans font-bold text-xs"
            >
              <span>Restore Panels</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setIsFullscreen((f) => !f)}
            title={isFullscreen ? 'Exit Fullscreen (Esc)' : 'Maximize Workspace (Shift+F)'}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-sans font-bold text-xs transition-all ${
              isFullscreen
                ? 'bg-amber-600 text-white border-amber-400'
                : 'bg-cyber-card border-cyber-border text-slate-200 hover:border-info light-pill'
            }`}
          >
            {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
            <span>{isFullscreen ? 'Restore / Exit Maximize' : 'Maximize Workspace'}</span>
          </button>
          <button
            type="button"
            onClick={() => setGuideOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info/15 border border-info/40 text-info hover:bg-info/25 font-sans font-bold text-xs transition-all"
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>Range Guide &amp; Hardware Docs</span>
          </button>
        </div>
      </div>

      {/* Publish Topology as Cyber Range Lab Modal */}
      {publishOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
          <form
            onSubmit={handlePublishTopology}
            className="w-full max-w-lg rounded-2xl bg-cyber-panel border border-cyber-border p-5 space-y-3 shadow-2xl text-xs"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Share2 className="w-4 h-4 text-defender" />
                <span>Publish Topology as Cyber Range Lab</span>
              </h3>
              <button
                type="button"
                onClick={() => setPublishOpen(false)}
                className="p-1 text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div>
              <label className="block text-slate-300 mb-1">Lab Title</label>
              <input
                type="text"
                required
                value={pubTitle}
                onChange={(e) => setPubTitle(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white"
              />
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              <div>
                <label className="block text-slate-300 mb-1">Difficulty</label>
                <select
                  value={pubDifficulty}
                  onChange={(e) => setPubDifficulty(e.target.value as typeof pubDifficulty)}
                  className="w-full px-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white"
                >
                  <option value="beginner">Beginner</option>
                  <option value="intermediate">Intermediate</option>
                  <option value="advanced">Advanced</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-300 mb-1">MITRE</label>
                <input
                  type="text"
                  value={pubMitre}
                  onChange={(e) => setPubMitre(e.target.value)}
                  className="w-full px-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-300 mb-1">CWE</label>
                <input
                  type="text"
                  value={pubCwe}
                  onChange={(e) => setPubCwe(e.target.value)}
                  className="w-full px-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-slate-300 mb-1">CVSS</label>
                <input
                  type="number"
                  min={0}
                  max={10}
                  step={0.1}
                  value={pubCvss}
                  onChange={(e) => setPubCvss(Number(e.target.value))}
                  className="w-full px-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-slate-300 mb-1">Mission Description</label>
              <textarea
                rows={2}
                required
                value={pubDesc}
                onChange={(e) => setPubDesc(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-[10px] font-mono text-slate-400 mb-1">
                  Min Posture %
                </label>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={pubMinPosture}
                  onChange={(e) => setPubMinPosture(Number(e.target.value))}
                  className="w-full px-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-[10px] font-mono text-slate-400 mb-1">
                  Max Compromised
                </label>
                <input
                  type="number"
                  min={0}
                  max={10}
                  value={pubMaxCompromised}
                  onChange={(e) => setPubMaxCompromised(Number(e.target.value))}
                  className="w-full px-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-[10px] font-mono text-slate-400 mb-1">
                  Req. Blocked
                </label>
                <input
                  type="number"
                  min={0}
                  max={50}
                  value={pubReqBlocked}
                  onChange={(e) => setPubReqBlocked(Number(e.target.value))}
                  className="w-full px-2 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
                />
              </div>
            </div>
            {pubStatus && (
              <div className="p-2 rounded bg-info/15 border border-info/40 text-info font-mono">
                {pubStatus}
              </div>
            )}
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={() => setPublishOpen(false)}
                className="px-3 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-300"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 rounded-lg bg-defender text-white font-bold"
              >
                Publish Network Range Lab
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Loaded Attack Blueprint Banner (?attackId=<id>) */}
      {loadedAttackPreset && !activeChallenge && (
        <div className="p-3 rounded-xl bg-cyber-panel border border-amber-400/45 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2 font-bold text-white">
              <Swords className="w-4 h-4 text-attacker" />
              <span>Attack Blueprint Loaded: {loadedAttackPreset.title}</span>
              <span className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border font-mono text-[10px] text-amber-300">
                {loadedAttackPreset.mitreId}
              </span>
              <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-400/40 font-mono text-[10px] text-emerald-300">
                {loadedAttackPreset.defense.d3fendId} · {loadedAttackPreset.defense.d3fendName}
              </span>
            </div>
            <p className="text-[11px] text-slate-300">{loadedAttackPreset.summary}</p>
          </div>
          <button
            type="button"
            onClick={handleLaunchAttackWave}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-attacker hover:bg-attacker/90 text-white font-bold"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Run Attack Wave</span>
          </button>
        </div>
      )}

      {/* Active Network Range Challenge Objective & Win-Condition HUD */}
      {activeChallenge && winStatus && (
        <div className="p-3.5 rounded-xl bg-cyber-panel border border-info/50 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="space-y-1">
            <div className="flex items-center gap-2 font-bold text-white">
              <Trophy className={`w-4 h-4 ${winStatus.passed ? 'text-emerald-400' : 'text-amber-300'}`} />
              <span>Challenge: {activeChallenge.scenario.title}</span>
              {winStatus.passed && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-400/40 text-emerald-300 text-[10px] font-mono">
                  <CheckCircle2 className="w-3 h-3" />
                  <span>OBJECTIVES PASSED (+150 XP)</span>
                </span>
              )}
            </div>
            <div className="flex flex-wrap gap-2 font-mono text-[11px]">
              <span className={winStatus.postureOk ? 'text-emerald-300' : 'text-amber-300'}>
                Posture: {winStatus.postureScore}% / {activeChallenge.winConditions.minPostureScore}%
              </span>
              <span className={winStatus.compromisedOk ? 'text-emerald-300' : 'text-rose-300'}>
                Compromised: {winStatus.compromisedCount} / max {activeChallenge.winConditions.maxCompromisedNodes}
              </span>
              <span className={winStatus.blockedOk ? 'text-emerald-300' : 'text-amber-300'}>
                Blocked Attacks: {winStatus.blockedCount} / {activeChallenge.winConditions.requiredBlockedAttacks}
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={handleLaunchAttackWave}
            className="px-3 py-1.5 rounded-lg bg-attacker text-white font-bold hover:bg-attacker/90"
          >
            Launch Attack Wave (4 PDUs)
          </button>
        </div>
      )}

      {/* Collapsible Live NOC Telemetry Strip & Architecture Posture Score */}
      <div className="shrink-0 rounded-xl bg-cyber-panel border border-cyber-border overflow-hidden">
        <button
          type="button"
          onClick={() => setNocStripOpen((o) => !o)}
          className="w-full px-4 py-2 bg-cyber-card/70 flex flex-wrap items-center justify-between gap-2 text-xs"
        >
          <div className="flex flex-wrap items-center gap-3 font-mono">
            <span className="font-bold text-info">NOC LIVE TELEMETRY</span>
            <span className="text-slate-300">
              Throughput: <strong className="text-white">{packetsPerSec} pkt/s</strong>
            </span>
            <span className="text-cyan-300">
              Blocked Exploits: <strong>{simState.stats.blocked}</strong>
            </span>
            <span className="text-amber-300">
              XDP Fast-Path Drops: <strong>{simState.stats.xdpDrops || 0}</strong>
            </span>
            <span className="text-purple-300">
              L7 Wasm DPI Drops: <strong>{simState.stats.wasmDrops || 0}</strong>
            </span>
            <span className="text-slate-300">
              Avg Wasm Eval: <strong className="text-white">{avgWasmEvalMs.toFixed(1)}ms</strong>
            </span>
            <span
              className={`px-2 py-0.5 rounded border font-bold ${
                postureAudit.score >= 85
                  ? 'bg-emerald-500/20 border-emerald-400/40 text-emerald-300'
                  : postureAudit.score >= 60
                    ? 'bg-amber-500/20 border-amber-400/40 text-amber-300'
                    : 'bg-rose-500/20 border-rose-400/40 text-rose-300'
              }`}
            >
              Architecture Posture: {postureAudit.score}% ({postureAudit.grade})
            </span>
          </div>
          <span className="text-slate-400">
            {nocStripOpen ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
          </span>
        </button>

        {nocStripOpen && (
          <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-4 border-t border-cyber-border/70 text-xs">
            <div className="flex items-center gap-3">
              <div className="text-[10px] font-mono text-slate-400">
                <div>Clean vs. Malicious Sparkline</div>
                <div className="flex items-center gap-2 mt-0.5">
                  <span className="text-emerald-400">● Clean</span>
                  <span className="text-rose-400">● Malicious</span>
                </div>
              </div>
              <svg viewBox="0 0 180 36" className="w-44 h-9 bg-cyber-card rounded-lg border border-cyber-border p-1">
                <polyline
                  fill="none"
                  stroke="#34d399"
                  strokeWidth="2"
                  points={sparkline
                    .map((pt, i) => `${i * 15},${30 - Math.min(26, pt.clean * 4)}`)
                    .join(' ')}
                />
                <polyline
                  fill="none"
                  stroke="#fb7185"
                  strokeWidth="2"
                  points={sparkline
                    .map((pt, i) => `${i * 15},${30 - Math.min(26, pt.malicious * 4)}`)
                    .join(' ')}
                />
              </svg>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
              {postureAudit.findings.length === 0 ? (
                <span className="text-emerald-300">
                  All perimeter, WAF, and SIEM segmentation checks passed.
                </span>
              ) : (
                postureAudit.findings.slice(0, 2).map((f, i) => (
                  <span
                    key={i}
                    className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-400/30 text-amber-300"
                  >
                    {f}
                  </span>
                ))
              )}
            </div>
          </div>
        )}
      </div>

      {/* Packet Injection Bar */}
      <div className="p-2.5 rounded-xl bg-cyber-panel border border-cyber-border flex flex-wrap items-center gap-2 text-xs">
        <span className="font-mono font-bold text-info text-[11px] px-1">PDU INJECTOR:</span>
        <select
          value={pktSrcId}
          onChange={(e) => setPktSrcId(e.target.value)}
          className="px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-[11px]"
        >
          {simState.nodes.map((n) => (
            <option key={n.id} value={n.id}>
              Src: {n.hostname} ({n.ip})
            </option>
          ))}
        </select>
        <span className="text-slate-400">→</span>
        <select
          value={pktDstId}
          onChange={(e) => setPktDstId(e.target.value)}
          className="px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-[11px]"
        >
          {simState.nodes.map((n) => (
            <option key={n.id} value={n.id}>
              Dst: {n.hostname} ({n.ip})
            </option>
          ))}
        </select>
        <select
          value={pktProtocol}
          onChange={(e) => setPktProtocol(e.target.value as PacketProtocol)}
          className="px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border text-amber-300 font-mono text-[11px]"
        >
          {PROTOCOLS.map((pr) => (
            <option key={pr} value={pr}>
              {pr} (:{PROTOCOL_PRESETS[pr].dstPort})
            </option>
          ))}
        </select>
        <button
          type="button"
          onClick={handleSendManualPacket}
          disabled={simState.nodes.length < 2}
          className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-attacker text-white font-bold hover:bg-attacker/90 disabled:opacity-40"
        >
          <Send className="w-3.5 h-3.5" />
          <span>Send Packet</span>
        </button>

        <button
          type="button"
          onClick={() => {
            setAptCampaignActive((active) => {
              const next = !active;
              if (next) setSimState((prev) => launchAptCampaign(prev));
              return next;
            });
          }}
          disabled={simState.nodes.length < 2}
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-lg border font-bold text-xs transition-all ${
            aptCampaignActive
              ? 'bg-rose-600 text-white border-rose-400 animate-pulse'
              : 'bg-cyber-card border-rose-500/40 text-rose-300 hover:bg-rose-500/20'
          }`}
        >
          <Swords className="w-3.5 h-3.5" />
          <span>{aptCampaignActive ? 'APT Lateral Pivot Active' : 'Launch Multi-Stage APT Campaign'}</span>
        </button>

        <div className="ml-auto flex items-center gap-1.5 text-[11px]">
          <Cable className="w-3.5 h-3.5 text-info" />
          <span className="text-slate-400 font-mono">Cable:</span>
          <select
            value={linkMedium}
            onChange={(e) => setLinkMedium(e.target.value as LinkMedium)}
            className="px-2 py-1 rounded bg-cyber-card border border-cyber-border text-white font-mono text-[11px]"
          >
            <option value="fiber">Fiber (10G)</option>
            <option value="ethernet">Ethernet (1G)</option>
            <option value="encrypted-vpn">IPsec VPN</option>
          </select>
        </div>
      </div>

      {/* Main Workbench: Resizable 3-Pane Split Layout */}
      <div
        ref={workbenchBodyRef}
        className={`flex flex-col min-h-0 ${isFullscreen ? 'flex-1 h-full' : 'h-[820px]'}`}
      >
        {/* Top Row: Left Hardware Palette + Vertical Sash + Center Topology Canvas */}
        <div className="flex-1 min-h-0 flex flex-row min-w-0">
          {/* Left Palette (Collapsible 40px Docked Strip OR Resizable Sidebar) */}
          {isLeftCollapsed ? (
            <div className="w-[40px] shrink-0 rounded-xl bg-cyber-panel border border-cyber-border flex flex-col items-center py-2 gap-2 overflow-y-auto select-none">
              <button
                type="button"
                onClick={() => setIsLeftCollapsed(false)}
                title="Expand Hardware Palette"
                className="p-1.5 rounded-lg bg-cyber-card border border-cyber-border text-info hover:text-white"
              >
                <ChevronsRight className="w-3.5 h-3.5" />
              </button>
              <div className="w-6 h-px bg-cyber-border" />
              {EQUIPMENT_CATALOG.map((item) => (
                <button
                  key={item.type}
                  type="button"
                  onClick={() => handleAutoPlaceEquipment(item.type)}
                  title={`Quick-Place ${item.name}`}
                  className="w-7 h-7 rounded-lg bg-cyber-card border border-cyber-border hover:border-info flex items-center justify-center text-[9px] font-mono font-bold text-slate-200 light-pill"
                >
                  {item.type.slice(0, 2).toUpperCase()}
                </button>
              ))}
            </div>
          ) : (
            <div
              style={{ width: leftWidth }}
              className={`shrink-0 p-3 rounded-xl bg-cyber-panel border space-y-3 h-full overflow-y-auto select-none ${
                highlightedSection === 'palette'
                  ? 'border-cyan-400 ring-2 ring-cyan-400/40'
                  : 'border-cyber-border'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="text-[11px] font-mono font-bold uppercase tracking-wider text-info truncate">
                  Hardware Equipment Palette
                </div>
                <button
                  type="button"
                  onClick={() => setIsLeftCollapsed(true)}
                  title="Minimize Palette"
                  className="p-1 rounded bg-cyber-card border border-cyber-border text-slate-300 hover:text-white"
                >
                  <ChevronsLeft className="w-3.5 h-3.5" />
                </button>
              </div>
              <p className="text-[11px] text-slate-400 leading-snug">
                Drag onto canvas for exact placement, or click to auto-place. Drag port pills to wire cables.
              </p>

              {CATEGORIES.map((cat) => (
                <div key={cat} className="space-y-1.5">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 border-b border-cyber-border/70 pb-1">
                    {cat}
                  </div>
                  <div className="space-y-1.5">
                    {EQUIPMENT_CATALOG.filter((item) => item.category === cat).map((item) => {
                      const hw = getHardwareKnowledge(item.type);
                      const showInfo = paletteInfoType === item.type;
                      return (
                        <div key={item.type} className="space-y-1">
                          <div
                            onPointerDown={(e) => {
                              if (e.button !== 0) return;
                              e.preventDefault();
                              setPaletteDrag({
                                type: item.type,
                                name: item.name,
                                startX: e.clientX,
                                startY: e.clientY,
                                clientX: e.clientX,
                                clientY: e.clientY,
                                active: false,
                              });
                            }}
                            className="p-2 rounded-lg bg-cyber-card border border-cyber-border hover:border-info cursor-grab active:cursor-grabbing flex items-center gap-2 transition-all light-subpanel"
                          >
                            <HardwareNodeSvg type={item.type} />
                            <div className="min-w-0 flex-1">
                              <div className="text-xs font-bold text-white truncate">{item.name}</div>
                              <div className="text-[9.5px] text-slate-400 truncate">
                                {hw.oneLineSubtitle}
                              </div>
                            </div>
                            <button
                              type="button"
                              aria-label={`Info about ${item.name}`}
                              onPointerDown={(e) => e.stopPropagation()}
                              onClick={(e) => {
                                e.stopPropagation();
                                setPaletteInfoType((cur) => (cur === item.type ? null : item.type));
                              }}
                              className={`p-1 rounded hover:bg-info/20 shrink-0 ${
                                showInfo ? 'text-info' : 'text-slate-400 hover:text-info'
                              }`}
                            >
                              <Info className="w-3.5 h-3.5" />
                            </button>
                          </div>
                          {showInfo && (
                            <div className="p-2.5 rounded-lg bg-cyber-panel border border-info/40 text-[10.5px] space-y-1 shadow-md">
                              <div className="font-mono font-bold text-info">
                                {hw.osiLayer} • {item.model}
                              </div>
                              <div className="text-slate-200 leading-snug">
                                <strong>What It Does:</strong> {hw.whatItDoes}
                              </div>
                              <div className="text-emerald-300 leading-snug">
                                <strong>Security Purpose:</strong> {hw.securityPurpose}
                              </div>
                              <div className="font-mono text-[9.5px] text-amber-300">
                                {hw.keyPortsAndProtocols}
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Vertical Left-Palette Width Resizer Sash */}
          {!isLeftCollapsed && (
            <div
              role="separator"
              aria-orientation="vertical"
              onPointerDown={(e) => {
                e.preventDefault();
                const startX = e.clientX;
                const startW = leftWidth;
                try {
                  e.currentTarget.setPointerCapture(e.pointerId);
                } catch {
                  // ignore
                }
                const onMove = (ev: PointerEvent) => {
                  if (resizerRafRef.current) cancelAnimationFrame(resizerRafRef.current);
                  resizerRafRef.current = requestAnimationFrame(() => {
                    const nextW = Math.min(380, Math.max(200, startW + (ev.clientX - startX)));
                    setLeftWidth(nextW);
                  });
                };
                const onUp = () => {
                  window.removeEventListener('pointermove', onMove);
                  window.removeEventListener('pointerup', onUp);
                };
                window.addEventListener('pointermove', onMove);
                window.addEventListener('pointerup', onUp);
              }}
              className="w-2 shrink-0 cursor-col-resize flex items-center justify-center group"
              title="Drag to resize Equipment Palette"
            >
              <div className="w-0.5 h-12 rounded-full bg-cyber-border group-hover:bg-info transition-colors" />
            </div>
          )}

          {/* Center Interactive Canvas */}
          <div
            className={`flex-1 min-w-0 min-h-0 h-full relative z-10 rounded-xl bg-cyber-panel border overflow-hidden ${
              highlightedSection === 'canvas'
                ? 'border-cyan-400 ring-2 ring-cyan-400/40'
                : 'border-cyber-border'
            }`}
          >
          {/* Floating Canvas HUD Pill */}
          <div className="absolute top-3 right-3 z-20 flex items-center gap-1 bg-cyber-card/95 backdrop-blur px-2.5 py-1 rounded-xl border border-cyber-border text-[11px] font-mono shadow-lg">
            <button
              type="button"
              onClick={() => setSnapToGrid((s) => !s)}
              className={`px-2 py-0.5 rounded-md ${
                snapToGrid ? 'bg-info text-white' : 'text-slate-300 hover:text-white'
              }`}
              title="Toggle 20px Snap-to-Grid"
            >
              <Grid className="w-3.5 h-3.5 inline mr-1" />
              20px
            </button>
            <div className="h-3.5 w-px bg-cyber-border mx-0.5" />
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.4, Number((z - 0.15).toFixed(2))))}
              className="p-1 text-slate-300 hover:text-white"
              title="Zoom Out"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                setPan({ x: 24, y: 24 });
              }}
              className="px-1.5 py-0.5 rounded text-slate-200 hover:bg-cyber-panel"
              title="Reset to 100%"
            >
              {Math.round(zoom * 100)}%
            </button>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(2.0, Number((z + 0.15).toFixed(2))))}
              className="p-1 text-slate-300 hover:text-white"
              title="Zoom In"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleFitView}
              className="p-1 text-slate-300 hover:text-white"
              title="Fit to Screen"
            >
              <Maximize2 className="w-3.5 h-3.5" />
            </button>
            <div className="h-3.5 w-px bg-cyber-border mx-0.5" />
            <button
              type="button"
              onClick={() => setShowLinkTelemetry((v) => !v)}
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md ${
                showLinkTelemetry ? 'bg-cyan-500/25 text-cyan-200 border border-cyan-400/50' : 'text-slate-300 hover:text-white'
              }`}
              title="Toggle Link Load & Latency Overlay"
            >
              <Gauge className="w-3.5 h-3.5" />
              <span>Links</span>
            </button>
            <button
              type="button"
              onClick={() => setShowBlastRadius((v) => !v)}
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md ${
                showBlastRadius ? 'bg-amber-500/25 text-amber-200 border border-amber-400/50' : 'text-slate-300 hover:text-white'
              }`}
              title="Toggle Blast-Radius & Exposure Analyzer"
            >
              <Flame className="w-3.5 h-3.5" />
              <span>Blast</span>
            </button>
            <button
              type="button"
              onClick={() => setShowCtemOverlay((v) => !v)}
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md ${
                showCtemOverlay ? 'bg-rose-500/25 text-rose-200 border border-rose-400/50' : 'text-slate-300 hover:text-white'
              }`}
              title="Toggle CTEM Attack-Path & Choke-Point Overlay"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              <span>CTEM</span>
            </button>
            <button
              type="button"
              onClick={() => setShowZoneFrames((v) => !v)}
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md ${
                showZoneFrames ? 'bg-indigo-500/25 text-indigo-200 border border-indigo-400/50' : 'text-slate-300 hover:text-white'
              }`}
              title="Toggle Security Zone Grouping Frames"
            >
              <Layers className="w-3.5 h-3.5" />
              <span>Zones</span>
            </button>
          </div>

          {/* Blast-Radius Summary Banner */}
          {showBlastRadius && blastRadius && selectedNode && (
            <div className="absolute bottom-3 left-3 z-20 max-w-md px-3 py-2 rounded-xl bg-cyber-card/95 border border-amber-400/50 text-[11px] font-mono shadow-lg space-y-0.5">
              <div className="font-bold text-amber-300 flex items-center gap-1.5">
                <Flame className="w-3.5 h-3.5" />
                <span>Blast-Radius from {selectedNode.hostname}</span>
              </div>
              <div className="text-slate-200">
                Reachable Nodes: <strong>{blastRadius.reachableNodeIds.length}</strong> | Exposed Ports:{' '}
                <span className="text-rose-300">
                  {blastRadius.exposedPorts.length > 0 ? blastRadius.exposedPorts.join(', ') : 'None'}
                </span>
              </div>
            </div>
          )}

          {/* CTEM Exposure & Choke-Point Banner */}
          {showCtemOverlay && ctemAnalysis && (
            <div className="absolute bottom-3 right-3 z-20 max-w-md px-3.5 py-2.5 rounded-xl bg-cyber-card/95 border border-rose-400/60 text-[11px] font-mono shadow-lg space-y-1.5">
              <div className="flex items-center justify-between gap-3">
                <span className="font-bold text-rose-300 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>CTEM Exposure Score: {ctemAnalysis.exposureScore}/100</span>
                </span>
                <span className="text-amber-300">
                  {ctemAnalysis.unmitigatedPaths.length} Unmitigated Path(s)
                </span>
              </div>
              {ctemAnalysis.chokePoint ? (
                <div className="space-y-1">
                  <div className="text-slate-200">
                    #1 Choke Point: <strong className="text-amber-300">{ctemAnalysis.chokePoint.hostname}</strong>{' '}
                    (eliminates {ctemAnalysis.chokePoint.eliminatedPct}% of attack paths)
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      pushUndo(simState);
                      setSimState((prev) =>
                        applyRecommendedCtemHardening(prev, ctemAnalysis.chokePoint!.nodeId)
                      );
                    }}
                    className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-[10px]"
                  >
                    Apply Recommended Hardening
                  </button>
                </div>
              ) : (
                <div className="text-emerald-300">
                  All crown-jewel attack paths are mitigated.
                </div>
              )}
            </div>
          )}

          {/* Selected Link Disconnect & Fault Injection Pill */}
          {selectedLink && (
            <div className="absolute top-3 left-3 z-20 flex flex-wrap items-center gap-2 bg-cyber-card/95 px-3 py-1.5 rounded-xl border border-cyan-400/50 text-xs font-mono shadow-lg">
              <span className="text-cyan-300">
                Link: {selectedLink.srcPort} ↔ {selectedLink.dstPort} ({selectedLink.faultMode && selectedLink.faultMode !== 'none' ? selectedLink.faultMode.toUpperCase() : selectedLink.medium})
              </span>
              {(() => {
                const aNode = simState.nodes.find((n) => n.id === selectedLink.srcNodeId);
                const bNode = simState.nodes.find((n) => n.id === selectedLink.dstNodeId);
                const pqcEligible =
                  (aNode && (aNode.type === 'vpn-gateway' || aNode.type === 'load-balancer' || aNode.type === 'router')) ||
                  (bNode && (bNode.type === 'vpn-gateway' || bNode.type === 'load-balancer' || bNode.type === 'router'));
                if (!pqcEligible) return null;
                const isPqc = selectedLink.tlsMode === 'pqc-hybrid';
                return (
                  <button
                    type="button"
                    onClick={() => setSimState((prev) => toggleLinkTlsMode(prev, selectedLink.id))}
                    className={`px-2 py-0.5 rounded border text-[11px] font-bold ${
                      isPqc
                        ? 'bg-emerald-600/90 border-emerald-400 text-white'
                        : 'bg-cyber-panel border-amber-400/50 text-amber-200 hover:border-emerald-400'
                    }`}
                    title="Toggle TLS 1.3 Key Exchange Mode"
                  >
                    {isPqc ? 'QUANTUM-SAFE (X25519MLKEM768)' : 'Classical TLS (RSA/ECDH) → Upgrade PQC'}
                  </button>
                );
              })()}
              <button
                type="button"
                onClick={() =>
                  setSimState((prev) =>
                    toggleLinkFault(
                      prev,
                      selectedLink.id,
                      selectedLink.faultMode === 'down' ? 'none' : 'down'
                    )
                  )
                }
                className="px-2 py-0.5 rounded bg-cyber-panel border border-amber-400/40 text-amber-300 text-[11px] font-bold"
              >
                {selectedLink.faultMode === 'down' ? 'Set Admin UP' : 'Set Admin DOWN'}
              </button>
              <button
                type="button"
                onClick={() =>
                  setSimState((prev) =>
                    toggleLinkFault(
                      prev,
                      selectedLink.id,
                      selectedLink.faultMode === 'packet-loss' ? 'none' : 'packet-loss'
                    )
                  )
                }
                className="px-2 py-0.5 rounded bg-cyber-panel border border-rose-400/40 text-rose-300 text-[11px] font-bold"
              >
                {selectedLink.faultMode === 'packet-loss' ? 'Clear Loss' : 'Inject Loss'}
              </button>
              <button
                type="button"
                onClick={() => handleDeleteLink(selectedLink.id)}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-attacker text-white text-[11px] font-bold"
              >
                <Unlink className="w-3 h-3" />
                <span>Disconnect</span>
              </button>
            </div>
          )}

          <div
            ref={canvasViewportRef}
            onPointerDown={(e) => {
              setContextMenu(null);
              const isMiddle = e.button === 1;
              const isEmptyBg = e.target === e.currentTarget && e.button === 0;
              if (isMiddle || spacePressed || isEmptyBg) {
                if (isMiddle) e.preventDefault();
                if (isEmptyBg && !spacePressed) {
                  setSelectedNodeId(null);
                  setSelectedLinkId(null);
                }
                setIsPanning(true);
                panStartRef.current = {
                  x: e.clientX,
                  y: e.clientY,
                  origX: pan.x,
                  origY: pan.y,
                };
              }
            }}
            onContextMenu={(e) => e.preventDefault()}
            className={`w-full h-full relative select-none ${
              spacePressed || isPanning ? 'cursor-grabbing' : 'cursor-grab'
            }`}
            style={{
              backgroundImage:
                'radial-gradient(circle, rgba(148,163,184,0.22) 1px, transparent 1px)',
              backgroundSize: `${20 * zoom}px ${20 * zoom}px`,
              backgroundPosition: `${pan.x}px ${pan.y}px`,
            }}
          >
            {/* Transformed World Layer */}
            <div
              style={{
                transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                transformOrigin: '0 0',
              }}
              className="absolute inset-0 pointer-events-none"
            >
              {/* Security Zone Grouping Frames */}
              {showZoneFrames &&
                (['External WAN', 'DMZ', 'Internal LAN', 'Restricted Vault'] as const).map((zone) => {
                  const zoneNodes = simState.nodes.filter(
                    (n) => (n.securityZone || 'DMZ') === zone
                  );
                  if (zoneNodes.length === 0) return null;
                  const minX = Math.min(...zoneNodes.map((n) => n.x)) - 22;
                  const minY = Math.min(...zoneNodes.map((n) => n.y)) - 28;
                  const maxX = Math.max(...zoneNodes.map((n) => n.x + NODE_WIDTH)) + 22;
                  const maxY = Math.max(...zoneNodes.map((n) => n.y + NODE_HEIGHT)) + 20;
                  const zoneStyle =
                    zone === 'External WAN'
                      ? 'border-rose-500/35 bg-rose-500/5 text-rose-300'
                      : zone === 'DMZ'
                        ? 'border-amber-500/35 bg-amber-500/5 text-amber-300'
                        : zone === 'Restricted Vault'
                          ? 'border-purple-500/35 bg-purple-500/5 text-purple-300'
                          : 'border-cyan-500/35 bg-cyan-500/5 text-cyan-300';
                  return (
                    <div
                      key={zone}
                      style={{
                        left: minX,
                        top: minY,
                        width: maxX - minX,
                        height: maxY - minY,
                      }}
                      className={`absolute rounded-2xl border border-dashed pointer-events-none ${zoneStyle}`}
                    >
                      <span className="px-2 py-0.5 text-[9px] font-mono font-bold uppercase tracking-wider">
                        {zone}
                      </span>
                    </div>
                  );
                })}

              {/* SVG Links & Animated Packets */}
              <svg className="overflow-visible w-[2400px] h-[1600px] pointer-events-none">
                {simState.links.map((link) => {
                  const s = simState.nodes.find((n) => n.id === link.srcNodeId);
                  const d = simState.nodes.find((n) => n.id === link.dstNodeId);
                  if (!s || !d) return null;
                  const cs = nodeCenter(s);
                  const cd = nodeCenter(d);
                  const isLinkSelected = link.id === selectedLinkId;
                  const isAlertPath =
                    highlightedPathIds.includes(link.srcNodeId) &&
                    highlightedPathIds.includes(link.dstNodeId);
                  const isCtemAttackLink =
                    showCtemOverlay &&
                    ctemExposedEdgeKeys.has(`${link.srcNodeId}::${link.dstNodeId}`);
                  const isFaultDown = link.adminUp === false || link.faultMode === 'down';
                  const isFaultDegraded =
                    link.faultMode === 'packet-loss' || link.faultMode === 'high-latency';
                  const stroke = isFaultDown
                    ? '#ef4444'
                    : isCtemAttackLink
                      ? '#f59e0b'
                      : isFaultDegraded
                        ? '#f59e0b'
                        : isAlertPath
                          ? '#f43f5e'
                          : isLinkSelected
                            ? '#22d3ee'
                            : link.medium === 'fiber'
                              ? '#38bdf8'
                              : link.medium === 'encrypted-vpn'
                                ? '#a855f7'
                                : '#64748b';
                  const mx = (cs.x + cd.x) / 2;
                  const my = (cs.y + cd.y) / 2;
                  const pathD = `M ${cs.x} ${cs.y} C ${mx} ${cs.y}, ${mx} ${cd.y}, ${cd.x} ${cd.y}`;

                  return (
                    <g key={link.id} className="pointer-events-auto cursor-pointer">
                      {/* Wide invisible hit target for easy clicking / right-clicking */}
                      <path
                        d={pathD}
                        fill="none"
                        stroke="transparent"
                        strokeWidth="14"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedLinkId(link.id);
                          setSelectedNodeId(null);
                        }}
                        onContextMenu={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          const rect = canvasViewportRef.current?.getBoundingClientRect();
                          setSelectedLinkId(link.id);
                          setContextMenu({
                            x: e.clientX - (rect?.left || 0),
                            y: e.clientY - (rect?.top || 0),
                            kind: 'link',
                            targetId: link.id,
                          });
                        }}
                      />
                      <path
                        d={pathD}
                        fill="none"
                        stroke={stroke}
                        strokeWidth={isCtemAttackLink ? 4 : isLinkSelected ? 4 : 2.5}
                        strokeDasharray={
                          isCtemAttackLink ? '8 4' : link.medium === 'encrypted-vpn' ? '6 4' : undefined
                        }
                        strokeOpacity={isCtemAttackLink || isLinkSelected ? 1 : 0.78}
                        className={`pointer-events-none ${isCtemAttackLink ? 'animate-pulse' : ''}`}
                      />
                      <rect
                        x={mx - 36}
                        y={my - 9}
                        width="72"
                        height="18"
                        rx="4"
                        fill="#0f172a"
                        stroke={stroke}
                        strokeOpacity="0.7"
                        className="pointer-events-none"
                      />
                      <text
                        x={mx}
                        y={my + 3}
                        textAnchor="middle"
                        fill="#cbd5e1"
                        fontSize="8.5"
                        fontFamily="monospace"
                        className="pointer-events-none"
                      >
                        {link.srcPort}↔{link.dstPort}
                      </text>
                      {link.tlsMode === 'pqc-hybrid' && (
                        <g className="pointer-events-none">
                          <rect
                            x={mx - 42}
                            y={my - 25}
                            width="84"
                            height="13"
                            rx="4"
                            fill="#064e3b"
                            stroke="#34d399"
                            strokeWidth="1"
                          />
                          <text
                            x={mx}
                            y={my - 16}
                            textAnchor="middle"
                            fill="#a7f3d0"
                            fontSize="7.5"
                            fontFamily="monospace"
                            fontWeight="bold"
                          >
                            QUANTUM-SAFE
                          </text>
                        </g>
                      )}
                      {showLinkTelemetry && (() => {
                        const ls = simState.linkStats?.[link.id];
                        const mbps = ls?.mbps ?? 0;
                        const dropped = ls?.dropped ?? 0;
                        return (
                          <g className="pointer-events-none">
                            <rect
                              x={mx - 48}
                              y={my + 11}
                              width="96"
                              height="15"
                              rx="4"
                              fill="#020617"
                              stroke={dropped > 0 ? '#f43f5e' : '#06b6d4'}
                              strokeOpacity="0.8"
                            />
                            <text
                              x={mx}
                              y={my + 21}
                              textAnchor="middle"
                              fill={dropped > 0 ? '#fda4af' : '#67e8f9'}
                              fontSize="8"
                              fontFamily="monospace"
                            >
                              {mbps}Mbps • {link.latencyMs}ms{dropped > 0 ? ` • ${dropped}drop` : ''}
                            </text>
                          </g>
                        );
                      })()}
                    </g>
                  );
                })}

                {/* Live Cable Drag Preview */}
                {wiringFrom && wiringCursor && (
                  <line
                    x1={wiringFrom.x}
                    y1={wiringFrom.y}
                    x2={wiringCursor.x}
                    y2={wiringCursor.y}
                    stroke="#22d3ee"
                    strokeWidth="2.5"
                    strokeDasharray="5 4"
                  />
                )}

                {/* Animated In-Flight Packets */}
                {simState.packets.map((pkt) => {
                  const pos = getPacketPosition(pkt);
                  if (!pos) return null;
                  const isBenign = pkt.protocol === 'HTTPS';
                  const color = isBenign ? '#22c55e' : '#f43f5e';
                  return (
                    <g key={pkt.id} transform={`translate(${pos.x}, ${pos.y})`}>
                      {pkt.rerouted && (
                        <circle
                          r="15"
                          fill="none"
                          stroke="#f59e0b"
                          strokeWidth="1.8"
                          strokeDasharray="3 2"
                          className="animate-spin"
                        />
                      )}
                      <circle r="11" fill={color} fillOpacity="0.22" />
                      <circle r="5.5" fill={color} stroke="#ffffff" strokeWidth="1.5" />
                      <rect x="-24" y="-23" width="48" height="14" rx="3" fill="#0f172a" stroke={color} />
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

              {/* Palette Drop Placement Silhouette */}
              {paletteSilhouette && (
                <div
                  style={{
                    left: paletteSilhouette.x,
                    top: paletteSilhouette.y,
                    width: NODE_WIDTH,
                    height: NODE_HEIGHT,
                  }}
                  className="absolute rounded-xl border-2 border-dashed border-cyan-400 bg-cyan-500/15 flex flex-col items-center justify-center p-2 pointer-events-none"
                >
                  <div className="text-[11px] font-bold text-cyan-200 truncate">
                    {paletteSilhouette.name}
                  </div>
                  <div className="text-[9px] font-mono text-cyan-300">
                    ({Math.round(paletteSilhouette.x)}, {Math.round(paletteSilhouette.y)})
                  </div>
                </div>
              )}

              {/* Hardware Nodes */}
              {simState.nodes.map((node) => {
                const isSelected = node.id === selectedNode?.id;
                const isAlertHighlighted =
                  alertPulseNodeId === node.id || highlightedPathIds.includes(node.id);
                const isBlastTarget = Boolean(
                  showBlastRadius && blastRadius?.reachableNodeIds.includes(node.id)
                );
                const isCtemChokePoint = Boolean(
                  showCtemOverlay && ctemAnalysis?.chokePoint?.nodeId === node.id
                );
                const activeTraffic = simState.packets.some((p) => p.pathNodeIds.includes(node.id));
                const center = nodeCenter(node);

                return (
                  <div
                    key={node.id}
                    style={{ left: node.x, top: node.y, width: NODE_WIDTH, height: NODE_HEIGHT }}
                    onPointerDown={(e) => {
                      if (spacePressed || e.button === 1) return;
                      e.stopPropagation();
                      setContextMenu(null);
                      setSelectedNodeId(node.id);
                      setSelectedLinkId(null);
                      if (e.button === 0 && editingNodeId !== node.id) {
                        try {
                          e.currentTarget.setPointerCapture(e.pointerId);
                        } catch {
                          // ignore in synthetic tests
                        }
                        const w = screenToWorld(e.clientX, e.clientY);
                        nodeDragOffsetRef.current = { dx: w.x - node.x, dy: w.y - node.y };
                        dragSnapshotTakenRef.current = false;
                        setDraggingNodeId(node.id);
                      }
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      const rect = canvasViewportRef.current?.getBoundingClientRect();
                      const rawX = e.clientX - (rect?.left || 0);
                      const rawY = e.clientY - (rect?.top || 0);
                      const clampedX = Math.max(8, Math.min(rawX, (rect?.width || 800) - 230));
                      const clampedY = Math.max(8, Math.min(rawY, (rect?.height || 500) - 270));
                      setSelectedNodeId(node.id);
                      setContextMenu({
                        x: clampedX,
                        y: clampedY,
                        kind: 'node',
                        targetId: node.id,
                      });
                    }}
                    className={`pointer-events-auto group absolute rounded-xl p-2 bg-cyber-card/95 border-2 transition-shadow cursor-move flex flex-col justify-between ${
                      isCtemChokePoint
                        ? 'border-rose-500 ring-4 ring-rose-500/50 animate-pulse shadow-lg shadow-rose-500/30'
                        : isAlertHighlighted
                          ? 'border-rose-400 ring-4 ring-rose-500/40 animate-pulse'
                          : isSelected
                            ? 'border-info shadow-lg shadow-info/25'
                            : isBlastTarget
                              ? 'border-amber-400 ring-2 ring-amber-400/50 shadow-lg shadow-amber-500/20'
                              : node.policies.quarantineHost
                                ? 'border-amber-400 opacity-80'
                                : node.compromised
                                  ? 'border-attacker'
                                  : 'border-cyber-border hover:border-info/60'
                    }`}
                  >
                    {/* CTEM #1 Choke-Point Target Badge */}
                    {isCtemChokePoint && ctemAnalysis?.chokePoint && (
                      <div
                        className="absolute -top-7 left-0 z-20 flex items-center gap-1 bg-rose-600 text-white rounded-lg px-1.5 py-0.5 shadow-lg text-[9px] font-mono font-bold whitespace-nowrap"
                        onPointerDown={(e) => e.stopPropagation()}
                      >
                        <span>CHOKE POINT ({ctemAnalysis.chokePoint.eliminatedPct}%)</span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            pushUndo(simState);
                            setSimState((prev) =>
                              applyRecommendedCtemHardening(prev, node.id)
                            );
                          }}
                          className="px-1.5 py-0.2 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold"
                        >
                          Apply Recommended Hardening
                        </button>
                      </div>
                    )}
                    {/* Floating Quick-Action Bar on Selected/Hovered Node */}
                    <div
                      className={`absolute -top-7 right-0 flex items-center gap-1 bg-cyber-card border border-cyber-border rounded-lg px-1.5 py-0.5 shadow-md transition-opacity ${
                        isSelected ? 'opacity-100' : 'opacity-0 group-hover:opacity-100'
                      }`}
                    >
                      <button
                        type="button"
                        title="Duplicate Node"
                        onPointerDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDuplicateNode(node.id);
                        }}
                        className="p-0.5 text-slate-300 hover:text-info"
                      >
                        <Copy className="w-3 h-3" />
                      </button>
                      <button
                        type="button"
                        title={node.policies.quarantineHost ? 'Release Quarantine' : 'Isolate / Quarantine'}
                        onPointerDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleToggleQuarantine(node.id);
                        }}
                        className={`p-0.5 ${
                          node.policies.quarantineHost ? 'text-amber-400' : 'text-slate-300 hover:text-amber-300'
                        }`}
                      >
                        <ShieldAlert className="w-3 h-3" />
                      </button>
                      <button
                        type="button"
                        title="Delete Node (Del)"
                        onPointerDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDeleteNode(node.id);
                        }}
                        className="p-0.5 text-slate-300 hover:text-rose-400"
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>
                    </div>

                    <div className="flex items-center gap-2">
                      <HardwareNodeSvg
                        type={node.type}
                        activeTraffic={activeTraffic}
                        blockedPulse={blockedPulseNodeId === node.id}
                        compromised={node.compromised}
                        mtlsEnabled={node.mtlsEnabled}
                      />
                      <div className="min-w-0 flex-1">
                        {editingNodeId === node.id ? (
                          <input
                            type="text"
                            autoFocus
                            value={editingHostname}
                            onPointerDown={(e) => e.stopPropagation()}
                            onChange={(e) => setEditingHostname(e.target.value)}
                            onBlur={() => {
                              if (editingHostname.trim()) {
                                setSimState((prev) =>
                                  updateNodeProperties(prev, node.id, {
                                    hostname: editingHostname.trim(),
                                  })
                                );
                              }
                              setEditingNodeId(null);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') (e.target as HTMLInputElement).blur();
                              if (e.key === 'Escape') setEditingNodeId(null);
                            }}
                            className="w-full px-1 py-0.5 rounded bg-cyber-panel border border-info text-[11px] font-bold text-white"
                          />
                        ) : (
                          <div
                            onDoubleClick={(e) => {
                              e.stopPropagation();
                              setEditingNodeId(node.id);
                              setEditingHostname(node.hostname);
                            }}
                            title="Double-click to rename"
                            className="text-[11px] font-bold text-white truncate cursor-text"
                          >
                            {node.hostname}
                          </div>
                        )}
                        <div className="text-[9.5px] font-mono text-info truncate">{node.ip}</div>
                        <div className="mt-1 h-1 w-full rounded-full bg-slate-800 overflow-hidden">
                          <div
                            className={`h-full ${
                              node.health > 70
                                ? 'bg-emerald-400'
                                : node.health > 40
                                  ? 'bg-amber-400'
                                  : 'bg-rose-500'
                            }`}
                            style={{ width: `${node.health}%` }}
                          />
                        </div>
                      </div>
                    </div>

                    {/* Stage 1 XDP FAST-PATH, Stage 2 WASM DPI ACTIVE, SPIFFE mTLS & HA badges */}
                    {(node.xdpActive || node.wasmActive || node.mtlsEnabled || (node.haGroupId && node.haRole)) && (
                      <div className="absolute -bottom-2.5 left-1/2 -translate-x-1/2 flex items-center gap-1 whitespace-nowrap">
                        {node.haGroupId && node.haRole && (
                          <span
                            className={`inline-flex items-center gap-0.5 px-1.5 py-0.2 rounded border text-[8px] font-mono font-bold tracking-wider shadow ${
                              node.haRole === 'ACTIVE'
                                ? 'bg-emerald-600/95 border-emerald-300 text-white'
                                : 'bg-amber-600/95 border-amber-300 text-white'
                            }`}
                          >
                            HA-{node.haRole}
                          </span>
                        )}
                        {node.mtlsEnabled && (
                          <span className="inline-flex items-center gap-0.5 px-1.5 py-0.2 rounded bg-emerald-700/95 border border-emerald-300/70 text-emerald-100 text-[8px] font-mono font-bold tracking-wider shadow">
                            SPIFFE mTLS
                          </span>
                        )}
                        {node.xdpActive && (
                          <span className="inline-flex items-center gap-0.5 px-1.5 py-0.2 rounded bg-cyan-600/95 border border-amber-300/70 text-amber-200 text-[8px] font-mono font-bold tracking-wider shadow">
                            <Shield className="w-2.5 h-2.5 text-amber-300" />
                            XDP FAST-PATH
                          </span>
                        )}
                        {node.wasmActive && (
                          <span className="px-1.5 py-0.2 rounded bg-purple-600 text-white text-[8px] font-mono font-bold tracking-wider shadow">
                            WASM DPI ACTIVE
                          </span>
                        )}
                      </div>
                    )}

                    {/* Interactive Port Handles */}
                    <div className="flex items-center justify-center gap-1 pt-1">
                      {node.interfaces.slice(0, 4).map((portName) => (
                        <button
                          key={portName}
                          type="button"
                          title={`Drag or drop cable on ${portName}`}
                          onPointerDown={(e) => {
                            e.stopPropagation();
                            setWiringFrom({
                              nodeId: node.id,
                              port: portName,
                              x: center.x,
                              y: center.y,
                            });
                            setWiringCursor(center);
                          }}
                          onPointerUp={(e) => {
                            if (wiringFrom && wiringFrom.nodeId !== node.id) {
                              e.stopPropagation();
                              handleCompleteWire(node.id, portName);
                            }
                          }}
                          className="px-1.5 py-0.5 rounded bg-cyber-panel border border-cyber-border hover:border-cyan-400 text-[8.5px] font-mono text-slate-300"
                        >
                          {portName}
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Right-Click Context Menu */}
            {contextMenu && (
              <div
                style={{ left: contextMenu.x, top: contextMenu.y }}
                onPointerDown={(e) => e.stopPropagation()}
                className="absolute z-30 w-56 rounded-xl bg-cyber-card border border-cyber-border shadow-xl py-1 text-xs"
              >
                {contextMenu.kind === 'node' ? (
                  (() => {
                    const ctxNode = simState.nodes.find((x) => x.id === contextMenu.targetId);
                    const isPerimeter =
                      ctxNode && XDP_ELIGIBLE_NODE_TYPES.has(ctxNode.type);
                    const isInternalWorkload =
                      ctxNode &&
                      (ctxNode.type === 'web-server' ||
                        ctxNode.type === 'database' ||
                        ctxNode.type === 'iam-idp' ||
                        ctxNode.type === 'llm-gateway');
                    return (
                      <>
                        <button
                          type="button"
                          onClick={() => {
                            setQuickEditNodeId(contextMenu.targetId);
                            setContextMenu(null);
                          }}
                          className="w-full px-3 py-1.5 text-left font-bold text-info hover:bg-cyber-panel"
                        >
                          Edit Device Properties...
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            if (ctxNode) {
                              pushUndo(simState);
                              setSimState((prev) =>
                                updateNodeProperties(prev, ctxNode.id, {
                                  wasmActive: !ctxNode.wasmActive,
                                  wasmScript: ctxNode.wasmScript || DEFAULT_WASM_PACKET_SCRIPT,
                                })
                              );
                            }
                            setContextMenu(null);
                          }}
                          className="w-full px-3 py-1.5 text-left text-purple-300 hover:bg-cyber-panel"
                        >
                          {ctxNode?.wasmActive
                            ? 'Disable Defense / Wasm Filter'
                            : 'Enable Defense / Wasm Filter'}
                        </button>
                        {isPerimeter && (
                          <button
                            type="button"
                            onClick={() => {
                              if (ctxNode) {
                                pushUndo(simState);
                                setSimState((prev) =>
                                  updateNodeProperties(prev, ctxNode.id, {
                                    xdpActive: !ctxNode.xdpActive,
                                    xdpConfig: ctxNode.xdpConfig || { ...DEFAULT_XDP_CONFIG },
                                  })
                                );
                              }
                              setContextMenu(null);
                            }}
                            className="w-full px-3 py-1.5 text-left text-cyan-300 hover:bg-cyber-panel"
                          >
                            {ctxNode?.xdpActive
                              ? 'Disable eBPF / XDP Fast-Path'
                              : 'Enable eBPF / XDP Fast-Path'}
                          </button>
                        )}
                        {isInternalWorkload && (
                          <button
                            type="button"
                            onClick={() => {
                              if (ctxNode) {
                                pushUndo(simState);
                                setSimState((prev) =>
                                  updateNodeProperties(prev, ctxNode.id, {
                                    mtlsEnabled: !ctxNode.mtlsEnabled,
                                    spiffeId:
                                      ctxNode.spiffeId ||
                                      `spiffe://cybersim.local/ns/prod/sa/${ctxNode.type}`,
                                  })
                                );
                              }
                              setContextMenu(null);
                            }}
                            className="w-full px-3 py-1.5 text-left text-emerald-300 hover:bg-cyber-panel"
                          >
                            {ctxNode?.mtlsEnabled ? 'Disable SPIFFE mTLS' : 'Enable SPIFFE mTLS'}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => handleToggleQuarantine(contextMenu.targetId)}
                          className="w-full px-3 py-1.5 text-left text-amber-300 hover:bg-cyber-panel"
                        >
                          {ctxNode?.policies.quarantineHost
                            ? 'Release Quarantine'
                            : 'Isolate / Quarantine Host'}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            if (ctxNode) {
                              pushUndo(simState);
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
                            }
                            setContextMenu(null);
                          }}
                          className="w-full px-3 py-1.5 text-left text-emerald-300 hover:bg-cyber-panel"
                        >
                          Reset Node State
                        </button>
                        <div className="my-1 border-t border-cyber-border/60" />
                        <button
                          type="button"
                          onClick={() => {
                            if (ctxNode) {
                              setEditingNodeId(ctxNode.id);
                              setEditingHostname(ctxNode.hostname);
                            }
                            setContextMenu(null);
                          }}
                          className="w-full px-3 py-1.5 text-left text-slate-200 hover:bg-cyber-panel"
                        >
                          Rename Device
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDuplicateNode(contextMenu.targetId)}
                          className="w-full px-3 py-1.5 text-left text-slate-200 hover:bg-cyber-panel"
                        >
                          Duplicate Node
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteNode(contextMenu.targetId)}
                          className="w-full px-3 py-1.5 text-left text-rose-400 hover:bg-cyber-panel"
                        >
                          Delete Node
                        </button>
                      </>
                    );
                  })()
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={() => {
                        const lk = simState.links.find((l) => l.id === contextMenu.targetId);
                        setSimState((prev) =>
                          toggleLinkFault(
                            prev,
                            contextMenu.targetId,
                            lk?.faultMode === 'down' ? 'none' : 'down'
                          )
                        );
                        setContextMenu(null);
                      }}
                      className="w-full px-3 py-1.5 text-left text-amber-300 hover:bg-cyber-panel"
                    >
                      Toggle Admin UP / DOWN
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        const lk = simState.links.find((l) => l.id === contextMenu.targetId);
                        setSimState((prev) =>
                          toggleLinkFault(
                            prev,
                            contextMenu.targetId,
                            lk?.faultMode === 'high-latency' ? 'none' : 'high-latency'
                          )
                        );
                        setContextMenu(null);
                      }}
                      className="w-full px-3 py-1.5 text-left text-slate-200 hover:bg-cyber-panel"
                    >
                      Toggle High Latency (180ms)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        const lk = simState.links.find((l) => l.id === contextMenu.targetId);
                        setSimState((prev) =>
                          toggleLinkFault(
                            prev,
                            contextMenu.targetId,
                            lk?.faultMode === 'packet-loss' ? 'none' : 'packet-loss'
                          )
                        );
                        setContextMenu(null);
                      }}
                      className="w-full px-3 py-1.5 text-left text-amber-200 hover:bg-cyber-panel"
                    >
                      Toggle Packet Loss
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteLink(contextMenu.targetId)}
                      className="w-full px-3 py-1.5 text-left text-rose-400 hover:bg-cyber-panel"
                    >
                      Disconnect Cable
                    </button>
                  </>
                )}
              </div>
            )}
          </div>

          {/* Mini-Map Overlay */}
          <div className="absolute bottom-3 right-3 z-20 w-36 h-24 rounded-lg bg-cyber-card/90 border border-cyber-border p-1.5 pointer-events-none">
            <div className="text-[8px] font-mono text-slate-400 uppercase mb-0.5">Topology Map</div>
            <svg viewBox="0 0 1100 450" className="w-full h-16">
              {simState.links.map((l) => {
                const s = simState.nodes.find((n) => n.id === l.srcNodeId);
                const d = simState.nodes.find((n) => n.id === l.dstNodeId);
                if (!s || !d) return null;
                return (
                  <line
                    key={l.id}
                    x1={s.x + 80}
                    y1={s.y + 40}
                    x2={d.x + 80}
                    y2={d.y + 40}
                    stroke="#38bdf8"
                    strokeWidth="6"
                    strokeOpacity="0.45"
                  />
                );
              })}
              {simState.nodes.map((n) => (
                <rect
                  key={n.id}
                  x={n.x}
                  y={n.y}
                  width="65"
                  height="38"
                  rx="8"
                  fill={n.id === selectedNode?.id ? '#38bdf8' : n.compromised ? '#f43f5e' : '#94a3b8'}
                />
              ))}
            </svg>
          </div>
        </div>
        </div>

        {/* Horizontal Bottom-Drawer Height Resizer Sash */}
        {!isBottomCollapsed && (
          <div
            role="separator"
            aria-orientation="horizontal"
            onDoubleClick={() => {
              setIsDrawerMaximized(false);
              setBottomHeight((h) => (h <= 230 ? 460 : 200));
            }}
            onPointerDown={(e) => {
              e.preventDefault();
              setIsDrawerMaximized(false);
              const startY = e.clientY;
              const startH = bottomHeight;
              const containerH = workbenchBodyRef.current?.getBoundingClientRect().height || 820;
              const maxH = Math.max(220, Math.floor(containerH * 0.65));
              try {
                e.currentTarget.setPointerCapture(e.pointerId);
              } catch {
                // ignore
              }
              const onMove = (ev: PointerEvent) => {
                if (resizerRafRef.current) cancelAnimationFrame(resizerRafRef.current);
                resizerRafRef.current = requestAnimationFrame(() => {
                  const nextH = Math.min(maxH, Math.max(140, startH + (startY - ev.clientY)));
                  setBottomHeight(nextH);
                });
              };
              const onUp = () => {
                window.removeEventListener('pointermove', onMove);
                window.removeEventListener('pointerup', onUp);
              };
              window.addEventListener('pointermove', onMove);
              window.addEventListener('pointerup', onUp);
            }}
            className="h-2 shrink-0 cursor-row-resize flex items-center justify-center group"
            title="Drag to resize Inspector Drawer (Double-click to snap 200px / 460px)"
          >
            <div className="h-0.5 w-16 rounded-full bg-cyber-border group-hover:bg-info transition-colors" />
          </div>
        )}

        {/* Bottom Packet Tracer-Style 6-Tab Drawer */}
        <div
          style={{
            height: isBottomCollapsed ? 36 : isDrawerMaximized ? '75%' : bottomHeight,
          }}
          className={`shrink-0 rounded-xl bg-cyber-panel border overflow-hidden flex flex-col transition-colors ${
            isBottomCollapsed ? 'mt-1.5' : ''
          } ${
            highlightedSection === 'drawer-config' || highlightedSection === 'drawer-sniffer'
              ? 'border-cyan-400 ring-2 ring-cyan-400/40'
              : 'border-cyber-border'
          }`}
        >
        <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 bg-cyber-card border-b border-cyber-border shrink-0 min-h-[36px]">
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              type="button"
              onClick={() => {
                setDrawerTab('sniffer');
                setIsBottomCollapsed(false);
              }}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-bold ${
                drawerTab === 'sniffer'
                  ? 'bg-info text-white light-pill-active'
                  : 'text-slate-300 hover:text-white light-pill'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Live PDU &amp; Packet Sniffer ({simState.packetHistory.length})</span>
            </button>
            <button
              type="button"
              onClick={() => setDrawerTab('config')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-bold ${
                drawerTab === 'config'
                  ? 'bg-info text-white light-pill-active'
                  : 'text-slate-300 hover:text-white light-pill'
              }`}
            >
              <Shield className="w-3.5 h-3.5" />
              <span>Appliance Config &amp; Properties</span>
            </button>
            <button
              type="button"
              onClick={() => setDrawerTab('cli')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-bold ${
                drawerTab === 'cli'
                  ? 'bg-info text-white light-pill-active'
                  : 'text-slate-300 hover:text-white light-pill'
              }`}
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>Device CLI ({selectedNode?.hostname || 'none'})</span>
            </button>
            <button
              type="button"
              onClick={() => setDrawerTab('matrix')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-bold ${
                drawerTab === 'matrix'
                  ? 'bg-info text-white light-pill-active'
                  : 'text-slate-300 hover:text-white light-pill'
              }`}
            >
              <Table2 className="w-3.5 h-3.5" />
              <span>Interface &amp; Link Matrix</span>
            </button>
            <button
              type="button"
              onClick={() => setDrawerTab('wasm')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-bold ${
                drawerTab === 'wasm'
                  ? 'bg-purple-600 text-white'
                  : 'text-slate-300 hover:text-white light-pill'
              }`}
            >
              <Cpu className="w-3.5 h-3.5" />
              <span>Wasm Packet Script</span>
            </button>
            <button
              type="button"
              onClick={() => setDrawerTab('noc')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-bold ${
                drawerTab === 'noc'
                  ? 'bg-info text-white light-pill-active'
                  : 'text-slate-300 hover:text-white light-pill'
              }`}
            >
              <BarChart3 className="w-3.5 h-3.5" />
              <span>NOC Analytics &amp; Path Trace</span>
            </button>
          </div>

          {/* Drawer Window Controls: Status Badge + Minimize / Restore / Maximize */}
          <div className="flex items-center gap-1.5 text-[10px] font-mono">
            {isBottomCollapsed && (
              <span className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border text-slate-300">
                Pkts: {simState.packetHistory.length} • Alerts: {(simState.siemAlerts || []).length}
              </span>
            )}
            <button
              type="button"
              onClick={() => {
                setIsBottomCollapsed(true);
                setIsDrawerMaximized(false);
              }}
              title="Minimize Drawer (36px)"
              className="p-1 rounded bg-cyber-panel border border-cyber-border text-slate-300 hover:text-white"
            >
              <Minus className="w-3 h-3" />
            </button>
            <button
              type="button"
              onClick={() => {
                setIsBottomCollapsed(false);
                setIsDrawerMaximized(false);
              }}
              title="Restore Drawer Height"
              className="p-1 rounded bg-cyber-panel border border-cyber-border text-slate-300 hover:text-white"
            >
              <Copy className="w-3 h-3" />
            </button>
            <button
              type="button"
              onClick={() => {
                setIsBottomCollapsed(false);
                setIsDrawerMaximized((m) => !m);
              }}
              title="Maximize Drawer (75%)"
              className={`p-1 rounded border ${
                isDrawerMaximized
                  ? 'bg-info text-white border-info'
                  : 'bg-cyber-panel border-cyber-border text-slate-300 hover:text-white'
              }`}
            >
              <Square className="w-3 h-3" />
            </button>
          </div>
        </div>

        {!isBottomCollapsed && (
          <div className="p-4 flex-1 min-h-0 overflow-y-auto">
          {/* TAB 1: WIRESHARK PDU SNIFFER */}
          {drawerTab === 'sniffer' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-7 max-h-60 overflow-y-auto border border-cyber-border rounded-lg">
                <table className="w-full text-left text-[11px] font-mono">
                  <thead className="bg-cyber-card text-slate-400 sticky top-0">
                    <tr>
                      <th className="p-2">#</th>
                      <th className="p-2">Time</th>
                      <th className="p-2">Source</th>
                      <th className="p-2">Destination</th>
                      <th className="p-2">Proto</th>
                      <th className="p-2">Verdict</th>
                    </tr>
                  </thead>
                  <tbody>
                    {simState.packetHistory.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="p-4 text-center text-slate-400">
                          Click &quot;Send Packet&quot; or enable &quot;Auto-Traffic&quot; to capture live frames.
                        </td>
                      </tr>
                    ) : (
                      simState.packetHistory.map((pkt) => (
                        <tr
                          key={pkt.id}
                          onClick={() => setSelectedPacketId(pkt.id)}
                          className={`border-t border-cyber-border/50 cursor-pointer hover:bg-cyber-card/70 ${
                            selectedPacket?.id === pkt.id ? 'bg-info/15' : ''
                          }`}
                        >
                          <td className="p-2 text-slate-400">{pkt.seq}</td>
                          <td className="p-2 text-slate-300">{pkt.timestamp}</td>
                          <td className="p-2 text-slate-200">{pkt.srcIp}</td>
                          <td className="p-2 text-slate-200">
                            {pkt.dstIp}:{pkt.dstPort}
                          </td>
                          <td className="p-2 font-bold text-amber-300">{pkt.protocol}</td>
                          <td className="p-2">
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${
                                pkt.verdict === 'blocked'
                                  ? 'bg-cyan-500/20 text-cyan-300'
                                  : pkt.verdict === 'delivered'
                                    ? pkt.protocol === 'HTTPS'
                                      ? 'bg-emerald-500/20 text-emerald-300'
                                      : 'bg-rose-500/20 text-rose-300'
                                    : 'bg-amber-500/20 text-amber-300'
                              }`}
                            >
                              {pkt.verdict}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              <div className="lg:col-span-5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-bold text-white font-mono">
                    Decoded L2–L7 Frame Inspector
                  </div>
                  <button
                    type="button"
                    disabled={simState.packetHistory.length === 0}
                    onClick={() => void handleExportPcap()}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-info/20 border border-info/40 text-info hover:bg-info/30 text-[11px] font-mono font-bold disabled:opacity-40"
                  >
                    <Download className="w-3 h-3" />
                    <span>Export .pcap</span>
                  </button>
                </div>
                {selectedPacket ? (
                  <div className="p-3 rounded-lg terminal-surface text-[11px] font-mono space-y-1.5 max-h-52 overflow-y-auto">
                    <div className="text-cyan-300">
                      Pre-NAT: {selectedPacket.srcIp}:{selectedPacket.srcPort} → {selectedPacket.dstIp}:
                      {selectedPacket.dstPort} ({selectedPacket.httpMethod})
                    </div>
                    {selectedPacket.natSrcIp && (
                      <div className="text-amber-300">
                        Post-NAT: {selectedPacket.natSrcIp}:{selectedPacket.srcPort} →{' '}
                        {selectedPacket.natDstIp || selectedPacket.dstIp}:{selectedPacket.dstPort}
                      </div>
                    )}
                    <div className="text-slate-300">
                      TTL: {selectedPacket.ttl ?? 64} | TCP State:{' '}
                      {selectedPacket.tcpState || 'STATELESS'}
                      {selectedPacket.failureCode ? ` | Fault: ${selectedPacket.failureCode}` : ''}
                    </div>
                    {(selectedPacket.spiffePeerId || selectedPacket.mtlsVerified || selectedPacket.failureCode === 'MTLS_HANDSHAKE_FAILED') && (
                      <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                        {selectedPacket.spiffePeerId && (
                          <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-400/40 text-emerald-300">
                            SPIFFE SVID: {selectedPacket.spiffePeerId}
                          </span>
                        )}
                        {selectedPacket.mtlsVerified && (
                          <span className="px-2 py-0.5 rounded bg-emerald-600/30 border border-emerald-400/50 text-emerald-200 font-bold">
                            mTLS Verified
                          </span>
                        )}
                        {selectedPacket.failureCode === 'MTLS_HANDSHAKE_FAILED' && (
                          <span className="px-2 py-0.5 rounded bg-rose-500/20 border border-rose-400/50 text-rose-300 font-bold">
                            MTLS_HANDSHAKE_FAILED
                          </span>
                        )}
                      </div>
                    )}
                    {selectedPacket.pqcStatus && (
                      <div
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-bold text-[10px] ${
                          selectedPacket.pqcStatus === 'QUANTUM_SAFE'
                            ? 'bg-emerald-500/20 border border-emerald-400/50 text-emerald-300'
                            : 'bg-rose-500/20 border border-rose-400/50 text-rose-300'
                        }`}
                      >
                        {selectedPacket.pqcStatus === 'QUANTUM_SAFE'
                          ? 'QUANTUM-SAFE (X25519 + ML-KEM-768)'
                          : 'PQC_VULNERABLE: Classical TLS (Harvest Now, Decrypt Later Risk)'}
                      </div>
                    )}
                    {selectedPacket.blockReason && (
                      <div className="space-y-1">
                        <div className="text-emerald-300">Policy: {selectedPacket.blockReason}</div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-[10px] text-slate-400">MITRE D3FEND:</span>
                          {renderD3fendPills(
                            resolveD3fendForProtocol(
                              selectedPacket.protocol,
                              selectedPacket.mitreId,
                              selectedPacket.blockReason
                            )
                          )}
                        </div>
                      </div>
                    )}
                    <div className="text-slate-300 whitespace-pre-wrap">{selectedPacket.payload}</div>
                    <pre className="text-[10px] text-slate-400 pt-1 border-t border-slate-700 overflow-x-auto">
                      {selectedPacket.hexDump}
                    </pre>
                  </div>
                ) : (
                  <div className="p-4 rounded-lg terminal-surface text-xs font-mono text-slate-400">
                    Select any captured frame to inspect its decoded headers and hex dump.
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 2: FULL APPLIANCE CONFIG & PROPERTIES */}
          {drawerTab === 'config' && !selectedNode && (
            <div className="p-6 text-center text-xs text-slate-400 font-mono">
              Select any hardware node on the canvas to customize its identity, addressing, ports, and firewall ACLs.
            </div>
          )}

          {drawerTab === 'config' && selectedNode && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
              {/* Left: Identity, Addressing, Hardware/OS Specs */}
              <div className="lg:col-span-6 space-y-3">
                {(() => {
                  const hw = getHardwareKnowledge(selectedNode.type);
                  return (
                    <div className="p-2.5 rounded-lg bg-cyber-card border border-info/40 space-y-1 light-subpanel">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[10px] uppercase font-bold text-info">
                          Equipment Role &amp; Purpose — {hw.displayName}
                        </span>
                        <span className="font-mono text-[10px] text-cyan-300">{hw.osiLayer}</span>
                      </div>
                      <div className="text-[11px] text-slate-200 leading-snug">
                        <strong>What It Does:</strong> {hw.whatItDoes}
                      </div>
                      <div className="text-[11px] text-emerald-300 leading-snug">
                        <strong>Security Purpose:</strong> {hw.securityPurpose}
                      </div>
                      <div className="font-mono text-[10px] text-amber-300">
                        {hw.keyPortsAndProtocols}
                      </div>
                    </div>
                  );
                })()}
                <div className="flex items-center justify-between">
                  <span className="font-bold text-white">Identity, Addressing &amp; Hardware Specs</span>
                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      onClick={() => handleDuplicateNode(selectedNode.id)}
                      className="inline-flex items-center gap-1 text-info hover:underline text-[11px]"
                    >
                      <Copy className="w-3.5 h-3.5" />
                      <span>Duplicate</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteNode(selectedNode.id)}
                      className="inline-flex items-center gap-1 text-rose-400 hover:underline text-[11px]"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Delete Node</span>
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                  <div>
                    <label className="block text-[10px] font-mono text-slate-400 mb-1">
                      Hostname / Label
                    </label>
                    <input
                      type="text"
                      value={selectedNode.hostname}
                      onChange={(e) =>
                        updateSelectedNode((n) => ({ ...n, hostname: e.target.value }))
                      }
                      className="w-full px-2.5 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                    />
                  </div>
                  <div>
                    <label className="flex items-center justify-between text-[10px] font-mono text-slate-400 mb-1">
                      <span>IPv4 Address</span>
                      <span
                        className={
                          isValidIpv4(selectedNode.ip) ? 'text-emerald-400' : 'text-rose-400'
                        }
                      >
                        {isValidIpv4(selectedNode.ip) ? 'OK' : 'Invalid'}
                      </span>
                    </label>
                    <input
                      type="text"
                      value={selectedNode.ip}
                      onChange={(e) => updateSelectedNode((n) => ({ ...n, ip: e.target.value }))}
                      className="w-full px-2.5 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                    />
                  </div>
                  <div>
                    <label className="flex items-center justify-between text-[10px] font-mono text-slate-400 mb-1">
                      <span>Subnet / CIDR</span>
                      <span
                        className={
                          isValidCidr(selectedNode.cidr) ? 'text-emerald-400' : 'text-rose-400'
                        }
                      >
                        {isValidCidr(selectedNode.cidr) ? 'OK' : 'Invalid'}
                      </span>
                    </label>
                    <input
                      type="text"
                      value={selectedNode.cidr}
                      onChange={(e) => updateSelectedNode((n) => ({ ...n, cidr: e.target.value }))}
                      className="w-full px-2.5 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <div>
                    <label className="block text-[10px] font-mono text-slate-400 mb-1">VLAN ID</label>
                    <input
                      type="text"
                      value={selectedNode.vlan || ''}
                      placeholder="e.g. VLAN 20"
                      onChange={(e) => updateSelectedNode((n) => ({ ...n, vlan: e.target.value }))}
                      className="w-full px-2.5 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-[10px] font-mono text-slate-400 mb-1">
                      Security Zone
                    </label>
                    <select
                      value={selectedNode.securityZone || 'DMZ'}
                      onChange={(e) =>
                        updateSelectedNode((n) => ({
                          ...n,
                          securityZone: e.target.value as SecurityZone,
                        }))
                      }
                      className="w-full px-2.5 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                    >
                      {SECURITY_ZONES.map((z) => (
                        <option key={z} value={z}>
                          {z}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="block text-[10px] font-mono text-slate-400 mb-1">
                      OS / Firmware
                    </label>
                    <input
                      type="text"
                      value={selectedNode.osFirmware || ''}
                      onChange={(e) =>
                        updateSelectedNode((n) => ({ ...n, osFirmware: e.target.value }))
                      }
                      className="w-full px-2.5 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                    />
                  </div>
                </div>

                {/* SPIFFE / mTLS Zero-Trust Workload Identity */}
                <div className="p-2.5 rounded-lg bg-cyber-card border border-emerald-500/40 space-y-2 light-subpanel">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[10px] font-mono uppercase font-bold text-emerald-300">
                      SPIFFE / mTLS Zero-Trust Workload Identity
                    </span>
                    <label className="inline-flex items-center gap-1.5 text-[11px] font-mono text-slate-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(selectedNode.mtlsEnabled)}
                        onChange={(e) =>
                          updateSelectedNode((n) => ({
                            ...n,
                            mtlsEnabled: e.target.checked,
                            spiffeId:
                              n.spiffeId ||
                              `spiffe://cybersim.local/ns/prod/sa/${n.type}`,
                          }))
                        }
                      />
                      <span>Enforce mTLS</span>
                    </label>
                  </div>
                  <input
                    type="text"
                    value={selectedNode.spiffeId || ''}
                    placeholder="spiffe://cybersim.local/ns/prod/sa/workload"
                    onChange={(e) =>
                      updateSelectedNode((n) => ({ ...n, spiffeId: e.target.value }))
                    }
                    className="w-full px-2.5 py-1 rounded bg-cyber-panel border border-cyber-border text-emerald-200 font-mono text-[11px]"
                  />
                </div>

                {(selectedNode.type === 'router' || selectedNode.type === 'firewall') && (
                  <div className="p-2.5 rounded-lg bg-cyber-card border border-amber-500/40 space-y-2 light-subpanel">
                    <div className="text-[10px] font-mono uppercase font-bold text-amber-300">
                      VRRP High Availability Peer Pairing
                    </div>
                    <div className="grid grid-cols-3 gap-2 text-[11px] font-mono">
                      <input
                        type="text"
                        value={selectedNode.haGroupId || ''}
                        placeholder="HA Group (e.g. vrrp-1)"
                        onChange={(e) =>
                          updateSelectedNode((n) => ({
                            ...n,
                            haGroupId: e.target.value.trim() || undefined,
                            haRole: n.haRole || 'ACTIVE',
                          }))
                        }
                        className="px-2 py-1 rounded bg-cyber-panel border border-cyber-border text-white"
                      />
                      <select
                        value={selectedNode.haRole || 'ACTIVE'}
                        onChange={(e) =>
                          updateSelectedNode((n) => ({
                            ...n,
                            haRole: e.target.value as 'ACTIVE' | 'STANDBY',
                          }))
                        }
                        className="px-2 py-1 rounded bg-cyber-panel border border-cyber-border text-amber-300"
                      >
                        <option value="ACTIVE">HA-ACTIVE</option>
                        <option value="STANDBY">HA-STANDBY</option>
                      </select>
                      <input
                        type="text"
                        value={selectedNode.haVip || ''}
                        placeholder="VIP (e.g. 10.0.1.254)"
                        onChange={(e) =>
                          updateSelectedNode((n) => ({
                            ...n,
                            haVip: e.target.value.trim() || undefined,
                          }))
                        }
                        className="px-2 py-1 rounded bg-cyber-panel border border-cyber-border text-cyan-200"
                      />
                    </div>
                  </div>
                )}

                {/* Listening Ports & Health Slider */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-2.5 rounded-lg bg-cyber-card border border-cyber-border light-subpanel">
                  <div className="space-y-1.5">
                    <div className="text-[10px] font-mono uppercase text-slate-400">
                      Open Listening Ports
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {selectedNode.listeningPorts.map((port) => (
                        <span
                          key={port}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border font-mono text-[10px] text-amber-300"
                        >
                          :{port}
                          <button
                            type="button"
                            onClick={() =>
                              updateSelectedNode((n) => ({
                                ...n,
                                listeningPorts: n.listeningPorts.filter((p) => p !== port),
                              }))
                            }
                            className="text-rose-400 hover:text-rose-300"
                          >
                            ×
                          </button>
                        </span>
                      ))}
                    </div>
                    <div className="flex gap-1">
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={newPortInput}
                        onChange={(e) => setNewPortInput(e.target.value)}
                        placeholder="Add port (e.g. 8443)"
                        className="w-28 px-2 py-1 rounded bg-cyber-panel border border-cyber-border text-[10px] font-mono text-white"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          const pNum = Number(newPortInput);
                          if (!Number.isInteger(pNum) || pNum < 1 || pNum > 65535) return;
                          if (!selectedNode.listeningPorts.includes(pNum)) {
                            updateSelectedNode((n) => ({
                              ...n,
                              listeningPorts: [...n.listeningPorts, pNum],
                            }));
                          }
                          setNewPortInput('');
                        }}
                        className="px-2 py-1 rounded bg-info text-white text-[10px] font-bold"
                      >
                        Add
                      </button>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-[10px] font-mono">
                      <span className="uppercase text-slate-400">Integrity / Health</span>
                      <span className="font-bold text-emerald-300">{selectedNode.health}%</span>
                    </div>
                    <input
                      type="range"
                      min={0}
                      max={100}
                      value={selectedNode.health}
                      onChange={(e) => {
                        const hp = Number(e.target.value);
                        updateSelectedNode((n) => ({
                          ...n,
                          health: hp,
                          compromised: hp <= 65,
                        }));
                      }}
                      className="w-full accent-cyan-400"
                    />
                  </div>
                </div>
              </div>

              {/* Right: Security Presets + Custom ACL Rule Builder */}
              <div className="lg:col-span-6 space-y-3">
                <div className="font-bold text-white">Security Policy Presets</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                  {(
                    [
                      ['blockOwaspSqliXss', 'Block OWASP SQLi / XSS'],
                      ['dropExternal5432', 'Drop External :5432 (DB)'],
                      ['blockCloudMetadata', 'Block IMDSv1 (169.254.169.254)'],
                      ['enableDpi', 'Enable DPI (C2/DNS/ARP/SYN)'],
                      ['quarantineHost', 'Quarantine Host (Drop All)'],
                    ] as const
                  ).map(([key, label]) => (
                    <label
                      key={key}
                      className="flex flex-col gap-1 p-2 rounded-lg bg-cyber-card border border-cyber-border cursor-pointer light-subpanel"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-200 text-[11px]">{label}</span>
                        <input
                          type="checkbox"
                          checked={selectedNode.policies[key]}
                          onChange={(e) =>
                            updateSelectedNode((n) => ({
                              ...n,
                              policies: { ...n.policies, [key]: e.target.checked },
                            }))
                          }
                        />
                      </div>
                      {selectedNode.policies[key] && (
                        <div>{renderD3fendPills(resolveD3fendForPolicyPreset(key))}</div>
                      )}
                    </label>
                  ))}
                </div>

                <div className="font-bold text-white pt-1">Custom Firewall ACL Rule Builder</div>
                <div className="flex flex-wrap gap-1.5">
                  <select
                    value={aclAction}
                    onChange={(e) => setAclAction(e.target.value as 'ALLOW' | 'DENY' | 'ALERT')}
                    className="px-2 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                  >
                    <option value="DENY">DENY</option>
                    <option value="ALLOW">ALLOW</option>
                    <option value="ALERT">ALERT</option>
                  </select>
                  <input
                    type="text"
                    value={aclSrcIp}
                    onChange={(e) => setAclSrcIp(e.target.value)}
                    placeholder="Src CIDR (203.0.113.0/24)"
                    className="w-36 px-2.5 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                  />
                  <input
                    type="text"
                    value={aclDstPort}
                    onChange={(e) => setAclDstPort(e.target.value)}
                    placeholder="Port or ANY"
                    className="w-20 px-2.5 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                  />
                  <select
                    value={aclProto}
                    onChange={(e) => setAclProto(e.target.value as AclProtocol)}
                    className="px-2 py-1.5 rounded bg-cyber-card border border-cyber-border text-white font-mono"
                  >
                    {ACL_PROTOCOLS.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    onClick={() => {
                      const rule: AclRule = {
                        id: `acl-${Date.now().toString(36)}`,
                        action: aclAction,
                        srcIp: aclSrcIp.trim() || '*',
                        dstPort: aclDstPort.trim() || 'ANY',
                        protocol: aclProto,
                        description: `${aclAction} ${aclSrcIp || '*'} -> :${aclDstPort || 'ANY'} (${aclProto})`,
                      };
                      updateSelectedNode((n) => ({
                        ...n,
                        policies: {
                          ...n.policies,
                          customAclRules: [...n.policies.customAclRules, rule],
                        },
                      }));
                    }}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-info text-white font-bold"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Add ACL</span>
                  </button>
                </div>

                <div className="space-y-1.5 max-h-36 overflow-y-auto">
                  {selectedNode.policies.customAclRules.length === 0 ? (
                    <div className="p-2.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-400 font-mono">
                      No custom ACL rules configured on {selectedNode.hostname}.
                    </div>
                  ) : (
                    selectedNode.policies.customAclRules.map((r, idx) => (
                      <div
                        key={r.id}
                        className="flex items-center justify-between gap-2 p-2 rounded-lg bg-cyber-card border border-cyber-border font-mono text-[11px]"
                      >
                        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                          <span className="text-slate-200 truncate">
                            #{idx + 1} {r.description}
                          </span>
                          {r.action !== 'ALLOW' && renderD3fendPills(resolveD3fendForAclRule(r))}
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            onClick={() => moveAclRule(idx, -1)}
                            disabled={idx === 0}
                            className="p-0.5 text-slate-300 hover:text-white disabled:opacity-30"
                            title="Move Up"
                          >
                            <ArrowUp className="w-3 h-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() => moveAclRule(idx, 1)}
                            disabled={idx === selectedNode.policies.customAclRules.length - 1}
                            className="p-0.5 text-slate-300 hover:text-white disabled:opacity-30"
                            title="Move Down"
                          >
                            <ArrowDown className="w-3 h-3" />
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              updateSelectedNode((n) => ({
                                ...n,
                                policies: {
                                  ...n.policies,
                                  customAclRules: n.policies.customAclRules.filter(
                                    (x) => x.id !== r.id
                                  ),
                                },
                              }))
                            }
                            className="text-rose-400 hover:underline ml-1"
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: INTERACTIVE DEVICE CLI TERMINAL */}
          {drawerTab === 'cli' && selectedNode && (
            <div className="space-y-2">
              <div className="p-3 rounded-lg terminal-surface font-mono text-xs h-48 overflow-y-auto space-y-1">
                {(
                  cliLogsByNode[selectedNode.id] || [
                    `${selectedNode.hostname} (${selectedNode.ip}) — Interactive Console`,
                    `Type 'help' for ping, traceroute, nmap, show firewall rules, iptables, tcpdump`,
                  ]
                ).map((line, i) => (
                  <div key={i} className="whitespace-pre-wrap text-slate-200">
                    {line}
                  </div>
                ))}
              </div>
              <form onSubmit={handleCliSubmit} className="flex gap-2">
                <input
                  type="text"
                  value={cliInput}
                  onChange={(e) => setCliInput(e.target.value)}
                  placeholder={`root@${selectedNode.hostname}:~# ping 10.0.20.50 | show firewall rules | iptables -A INPUT -s 203.0.113.50 -j DROP`}
                  className="flex-1 px-3 py-2 rounded-lg terminal-surface border border-cyber-border text-xs font-mono"
                />
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-info text-white text-xs font-bold"
                >
                  Run
                </button>
              </form>
            </div>
          )}

          {/* TAB 4: INTERFACE & LINK MATRIX + STATEFUL NAT SESSIONS */}
          {drawerTab === 'matrix' && (
            <div className="space-y-4">
              {(simState.siemAlerts || []).length > 0 && (
                <div className="p-2.5 rounded-lg bg-rose-500/15 border border-rose-400/40 text-xs font-mono space-y-1.5">
                  <div className="font-bold text-rose-300">
                    Live Deception &amp; SIEM Alerts ({simState.siemAlerts!.length}) — Click an alert to highlight node &amp; path
                  </div>
                  {simState.siemAlerts!.slice(0, 4).map((al) => (
                    <button
                      key={al.id}
                      type="button"
                      onClick={() => handleFocusSiemAlert(al.sourceNodeId, al.pathNodeIds, al.code)}
                      className="w-full text-left px-2 py-1 rounded bg-cyber-panel/80 hover:bg-rose-500/20 text-[11px] text-rose-200 transition-colors"
                    >
                      [{al.timestamp}] {al.severity} {al.code}: {al.message}
                    </button>
                  ))}
                </div>
              )}

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                <div className="lg:col-span-7 max-h-60 overflow-y-auto border border-cyber-border rounded-lg">
                  <table className="w-full text-left text-[11px] font-mono">
                    <thead className="bg-cyber-card text-slate-400 sticky top-0">
                      <tr>
                        <th className="p-2">Node</th>
                        <th className="p-2">Interface</th>
                        <th className="p-2">State</th>
                        <th className="p-2">VLAN</th>
                        <th className="p-2">RX</th>
                        <th className="p-2">TX</th>
                        <th className="p-2">Drop</th>
                      </tr>
                    </thead>
                    <tbody>
                      {simState.nodes.flatMap((n) =>
                        n.interfaces.map((iface) => {
                          const isConnected = simState.links.some(
                            (l) =>
                              (l.srcNodeId === n.id && l.srcPort === iface) ||
                              (l.dstNodeId === n.id && l.dstPort === iface)
                          );
                          const st = simState.interfaceStats?.[`${n.id}:${iface}`] || {
                            rx: 0,
                            tx: 0,
                            dropped: 0,
                          };
                          return (
                            <tr
                              key={`${n.id}:${iface}`}
                              className="border-t border-cyber-border/50 hover:bg-cyber-card/60"
                            >
                              <td className="p-2 font-bold text-white">{n.hostname}</td>
                              <td className="p-2 text-info">{iface}</td>
                              <td className="p-2">
                                <span
                                  className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                    isConnected && !n.policies.quarantineHost
                                      ? 'bg-emerald-500/20 text-emerald-300'
                                      : 'bg-slate-700/60 text-slate-400'
                                  }`}
                                >
                                  {isConnected && !n.policies.quarantineHost ? 'UP' : 'DOWN'}
                                </span>
                              </td>
                              <td className="p-2 text-slate-300">{n.vlan || '—'}</td>
                              <td className="p-2 text-emerald-300">{st.rx}</td>
                              <td className="p-2 text-cyan-300">{st.tx}</td>
                              <td className="p-2 text-rose-300">{st.dropped}</td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>

                {/* Stateful Session & NAT Table */}
                <div className="lg:col-span-5 max-h-60 overflow-y-auto border border-cyber-border rounded-lg">
                  <table className="w-full text-left text-[11px] font-mono">
                    <thead className="bg-cyber-card text-slate-400 sticky top-0">
                      <tr>
                        <th className="p-2">Src IP:Port</th>
                        <th className="p-2">NAT IP</th>
                        <th className="p-2">Dst IP:Port</th>
                        <th className="p-2">State</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(simState.natSessions || []).length === 0 ? (
                        <tr>
                          <td colSpan={4} className="p-4 text-center text-slate-400">
                            No active NAT/stateful sessions recorded yet.
                          </td>
                        </tr>
                      ) : (
                        (simState.natSessions || []).map((sess) => (
                          <tr
                            key={sess.id}
                            className="border-t border-cyber-border/50 hover:bg-cyber-card/60"
                          >
                            <td className="p-2 text-slate-200">{sess.srcIpPort}</td>
                            <td className="p-2 text-amber-300">{sess.natIp}</td>
                            <td className="p-2 text-slate-200">{sess.dstIpPort}</td>
                            <td className="p-2">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                  sess.state === 'ESTABLISHED'
                                    ? 'bg-emerald-500/20 text-emerald-300'
                                    : 'bg-rose-500/20 text-rose-300'
                                }`}
                              >
                                {sess.state}
                              </span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* VRRP & Dynamic Failover Events */}
              <div className="border border-cyber-border rounded-lg overflow-hidden">
                <div className="px-3 py-1.5 bg-cyber-card border-b border-cyber-border font-mono font-bold text-[11px] text-amber-300">
                  VRRP &amp; Dynamic Routing Failover Events ({(simState.failoverEvents || []).length})
                </div>
                <div className="p-2 space-y-1 max-h-28 overflow-y-auto font-mono text-[10.5px]">
                  {(simState.failoverEvents || []).length === 0 ? (
                    <div className="text-slate-400 p-1">
                      No failover or VRRP promotions recorded yet. Set a primary link Admin DOWN or isolate an HA-ACTIVE node to trigger automatic failover.
                    </div>
                  ) : (
                    (simState.failoverEvents || []).map((ev) => (
                      <div
                        key={ev.id}
                        className="flex items-center justify-between gap-2 px-2 py-1 rounded bg-amber-500/10 border border-amber-400/30"
                      >
                        <span className="font-bold text-amber-300">[{ev.timestamp}] {ev.event}</span>
                        <span className="text-slate-200 truncate">{ev.detail}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 5: TWO-STAGE eBPF/XDP + QUICKJS WASM PACKET SCRIPT */}
          {drawerTab === 'wasm' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
              <div className="lg:col-span-7 space-y-2.5">
                {/* Stage 1: eBPF / XDP Fast-Path Filter */}
                <div className="p-2.5 rounded-xl bg-cyber-card border border-cyan-500/40 space-y-2 light-subpanel">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold text-cyan-300 flex items-center gap-1.5">
                      <Shield className="w-4 h-4 text-amber-300" />
                      <span>
                        Stage 1: eBPF / XDP Fast-Path Filter (&lt;0.05ms Pre-Handshake)
                      </span>
                    </span>
                    {selectedNode && XDP_ELIGIBLE_NODE_TYPES.has(selectedNode.type) ? (
                      <button
                        type="button"
                        onClick={handleToggleXdpOnSelectedNode}
                        className={`px-2.5 py-1 rounded-lg font-bold text-[11px] border ${
                          selectedNode.xdpActive
                            ? 'bg-cyan-600 text-white border-amber-300'
                            : 'bg-cyber-panel border-cyber-border text-slate-200 hover:border-cyan-400 light-pill'
                        }`}
                      >
                        {selectedNode.xdpActive ? 'XDP FAST-PATH ACTIVE' : 'Enable XDP Fast-Path'}
                      </button>
                    ) : (
                      <span className="text-[10px] font-mono text-slate-400">
                        Select waf, firewall, or load-balancer
                      </span>
                    )}
                  </div>
                  {selectedNode && XDP_ELIGIBLE_NODE_TYPES.has(selectedNode.type) && (
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
                      <label className="space-y-0.5">
                        <span className="text-[10px] font-mono text-slate-400 uppercase">
                          Rate-Limit Threshold (pps)
                        </span>
                        <input
                          type="number"
                          min={50}
                          max={100000}
                          value={(selectedNode.xdpConfig || DEFAULT_XDP_CONFIG).rateLimitPps}
                          onChange={(e) =>
                            handleUpdateXdpConfig({
                              rateLimitPps: Math.max(50, Number(e.target.value) || 500),
                            })
                          }
                          className="w-full px-2 py-1 rounded bg-cyber-panel border border-cyber-border font-mono text-amber-200"
                        />
                      </label>
                      <label className="space-y-0.5">
                        <span className="text-[10px] font-mono text-slate-400 uppercase">
                          Blocked Source CIDRs
                        </span>
                        <input
                          type="text"
                          value={(selectedNode.xdpConfig || DEFAULT_XDP_CONFIG).blockedCidrs.join(', ')}
                          onChange={(e) =>
                            handleUpdateXdpConfig({
                              blockedCidrs: e.target.value
                                .split(',')
                                .map((s) => s.trim())
                                .filter(Boolean),
                            })
                          }
                          className="w-full px-2 py-1 rounded bg-cyber-panel border border-cyber-border font-mono text-cyan-200"
                        />
                      </label>
                      <label className="flex items-center justify-between px-2.5 py-1.5 rounded bg-cyber-panel border border-cyber-border cursor-pointer self-end">
                        <span className="text-slate-200 text-[10px] font-mono">
                          Drop SYN_FLOOD Pre-SYN
                        </span>
                        <input
                          type="checkbox"
                          checked={(selectedNode.xdpConfig || DEFAULT_XDP_CONFIG).dropSynFlood}
                          onChange={(e) =>
                            handleUpdateXdpConfig({ dropSynFlood: e.target.checked })
                          }
                        />
                      </label>
                    </div>
                  )}
                </div>

                {/* Stage 2: User-Space L7 QuickJS Wasm DPI + YARA/Sigma Transpiler */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-bold text-white flex items-center gap-1.5">
                    <Cpu className="w-4 h-4 text-purple-400" />
                    <span>Stage 2: L7 QuickJS Wasm DPI ({selectedNode?.hostname || 'No node selected'})</span>
                  </span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setShowRuleImporter((v) => !v)}
                      className={`px-2.5 py-1 rounded-lg font-bold text-[11px] border ${
                        showRuleImporter
                          ? 'bg-amber-600 text-white border-amber-400'
                          : 'bg-cyber-card border-cyber-border text-amber-300 hover:border-amber-400 light-pill'
                      }`}
                    >
                      {showRuleImporter ? 'Hide YARA / Sigma' : 'Import YARA / Sigma Rule'}
                    </button>
                    {selectedNode && (
                      <button
                        type="button"
                        onClick={handleToggleWasmOnSelectedNode}
                        className={`px-3 py-1 rounded-lg font-bold text-[11px] border ${
                          selectedNode.wasmActive
                            ? 'bg-purple-600 text-white border-purple-400'
                            : 'bg-cyber-card border-cyber-border text-slate-200 hover:border-purple-400 light-pill'
                        }`}
                      >
                        {selectedNode.wasmActive ? 'WASM DPI ACTIVE (Click to Disable)' : 'Activate on Selected Node'}
                      </button>
                    )}
                  </div>
                </div>

                {showRuleImporter && (
                  <div className="p-2.5 rounded-xl bg-cyber-card border border-amber-500/40 space-y-2 light-subpanel">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setRuleKind('yara');
                            setRuleSource(DETECTION_RULE_TEMPLATES[0].source);
                            setRuleCompileMsg(null);
                          }}
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                            ruleKind === 'yara'
                              ? 'bg-amber-600 text-white'
                              : 'bg-cyber-panel text-slate-300'
                          }`}
                        >
                          YARA Rule
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setRuleKind('sigma');
                            setRuleSource(
                              DETECTION_RULE_TEMPLATES.find((t) => t.kind === 'sigma')!.source
                            );
                            setRuleCompileMsg(null);
                          }}
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                            ruleKind === 'sigma'
                              ? 'bg-amber-600 text-white'
                              : 'bg-cyber-panel text-slate-300'
                          }`}
                        >
                          Sigma YAML
                        </button>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          if (ruleKind === 'yara') {
                            const compiled = compileYaraToWasm(ruleSource);
                            if (!compiled.ok) {
                              setRuleCompileMsg(`Error: ${compiled.error}`);
                              return;
                            }
                            setWasmDraftScript(compiled.wasmCode);
                            if (selectedNode) {
                              pushUndo(simState);
                              updateSelectedNode((n) => ({
                                ...n,
                                wasmScript: compiled.wasmCode,
                                wasmActive: true,
                              }));
                            }
                            setRuleCompileMsg(
                              `Compiled YARA [${compiled.ruleName}] (${compiled.strings.length} pattern(s)) & deployed to ${selectedNode?.hostname || 'draft editor'}.`
                            );
                          } else {
                            const compiled = compileSigmaToSiemRule(ruleSource);
                            if (!compiled.ok) {
                              setRuleCompileMsg(`Error: ${compiled.error}`);
                              return;
                            }
                            setActiveSigmaRules((prev) => [
                              compiled,
                              ...prev.filter((r) => r.id !== compiled.id),
                            ]);
                            setWasmDraftScript(compiled.wasmCode);
                            if (selectedNode) {
                              pushUndo(simState);
                              updateSelectedNode((n) => ({
                                ...n,
                                wasmScript: compiled.wasmCode,
                                wasmActive: true,
                              }));
                            }
                            setRuleCompileMsg(
                              `Compiled Sigma [${compiled.title}] (${compiled.level}) & deployed to SIEM + ${selectedNode?.hostname || 'draft editor'}.`
                            );
                          }
                        }}
                        className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-[10px]"
                      >
                        Compile &amp; Deploy to Node
                      </button>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {DETECTION_RULE_TEMPLATES.map((tpl) => (
                        <button
                          key={tpl.id}
                          type="button"
                          onClick={() => {
                            setRuleKind(tpl.kind);
                            setRuleSource(tpl.source);
                            setRuleCompileMsg(null);
                          }}
                          className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border text-[10px] font-mono text-amber-200 hover:border-amber-400"
                        >
                          {tpl.label}
                        </button>
                      ))}
                    </div>
                    <textarea
                      rows={5}
                      value={ruleSource}
                      onChange={(e) => setRuleSource(e.target.value)}
                      className="w-full p-2.5 rounded-lg code-surface border border-cyber-border font-mono text-[10.5px]"
                    />
                    {ruleCompileMsg && (
                      <div
                        className={`text-[10.5px] font-mono ${
                          ruleCompileMsg.startsWith('Error:') ? 'text-rose-300' : 'text-emerald-300'
                        }`}
                      >
                        {ruleCompileMsg}
                      </div>
                    )}
                  </div>
                )}

                <div className="flex flex-wrap gap-1.5">
                  {WASM_DPI_TEMPLATES.map((tpl) => (
                    <button
                      key={tpl.id}
                      type="button"
                      onClick={() => setWasmDraftScript(tpl.code)}
                      className="px-2 py-1 rounded bg-cyber-card border border-cyber-border hover:border-purple-400 text-[10px] font-mono text-slate-200 light-pill"
                    >
                      {tpl.label}
                    </button>
                  ))}
                </div>

                <textarea
                  rows={8}
                  value={wasmDraftScript}
                  onChange={(e) => setWasmDraftScript(e.target.value)}
                  className="w-full p-3 rounded-lg code-surface border border-cyber-border font-mono text-[11px]"
                />
              </div>

              <div className="lg:col-span-5 space-y-3">
                <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-2.5 light-subpanel">
                  <div className="font-bold text-white">Dry-Run Test in Isolated Wasm VM</div>
                  <div className="flex gap-2">
                    <select
                      value={wasmTestProtocol}
                      onChange={(e) => setWasmTestProtocol(e.target.value as PacketProtocol)}
                      className="flex-1 px-2.5 py-1.5 rounded bg-cyber-panel border border-cyber-border text-amber-300 font-mono"
                    >
                      {PROTOCOLS.map((pr) => (
                        <option key={pr} value={pr}>
                          Sample {pr} PDU
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={handleTestWasmScript}
                      className="px-3 py-1.5 rounded-lg bg-purple-600 text-white font-bold hover:bg-purple-500"
                    >
                      Test Script on Sample PDU
                    </button>
                  </div>

                  {wasmTestResult && (
                    <div className="p-3 rounded-lg terminal-surface font-mono text-[11px] space-y-1">
                      <div>
                        Verdict:{' '}
                        <strong
                          className={
                            wasmTestResult.action === 'DROP'
                              ? 'text-rose-400'
                              : wasmTestResult.action === 'ALERT'
                                ? 'text-amber-300'
                                : 'text-emerald-400'
                          }
                        >
                          {wasmTestResult.action}
                        </strong>
                        {wasmTestResult.fallback && ' (fallback)'}
                      </div>
                      <div className="text-slate-300">Reason: {wasmTestResult.reason}</div>
                      {wasmTestResult.executionTimeMs !== undefined && (
                        <div className="text-slate-400 text-[10px]">
                          Wasm Time: {wasmTestResult.executionTimeMs.toFixed(2)}ms | Heap:{' '}
                          {wasmTestResult.memoryUsedBytes ?? 0} B
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 6: NOC ANALYTICS & PATH TRACE */}
          {drawerTab === 'noc' && (
            <div className="space-y-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-3 font-mono">
                  <span className="font-bold text-white">NetFlow &amp; Entropy Telemetry</span>
                  <span className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border text-cyan-300">
                    Avg Entropy: {nocSummary.avgEntropy} b/B
                  </span>
                  <span className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border text-amber-300">
                    Max Entropy: {nocSummary.maxEntropy} b/B
                  </span>
                  <span className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border text-emerald-300">
                    Path Latency: {nocSummary.totalLatencyMs} ms ({nocSummary.hops.length} hops)
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void handleExportNocReport()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info text-white font-bold hover:bg-info/90"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export NOC Incident &amp; Audit Report (.md)</span>
                </button>
              </div>

              {/* Protocol Distribution Bar */}
              {nocSummary.protocolBreakdown.length > 0 && (
                <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-2 light-subpanel">
                  <div className="text-[11px] font-mono font-bold text-slate-300">
                    Protocol Distribution
                  </div>
                  <div className="flex flex-wrap gap-2 font-mono text-[11px]">
                    {nocSummary.protocolBreakdown.map((pb) => (
                      <span
                        key={pb.protocol}
                        className="px-2.5 py-1 rounded bg-cyber-panel border border-cyber-border text-slate-200"
                      >
                        <strong className="text-amber-300">{pb.protocol}</strong>: {pb.count} ({pb.pct}%)
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                {/* NetFlow Top-Talkers */}
                <div className="lg:col-span-5 border border-cyber-border rounded-lg overflow-hidden">
                  <div className="px-3 py-2 bg-cyber-card border-b border-cyber-border font-bold text-white font-mono text-[11px]">
                    NetFlow Top-Talkers
                  </div>
                  <div className="max-h-48 overflow-y-auto">
                    <table className="w-full text-left text-[11px] font-mono">
                      <thead className="bg-cyber-card/60 text-slate-400">
                        <tr>
                          <th className="p-2">Flow</th>
                          <th className="p-2">Pkts / Bytes</th>
                          <th className="p-2">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {nocSummary.topTalkers.length === 0 ? (
                          <tr>
                            <td colSpan={3} className="p-4 text-center text-slate-400">
                              Send packets or run Auto-Traffic to populate NetFlow rankings.
                            </td>
                          </tr>
                        ) : (
                          nocSummary.topTalkers.map((t, i) => (
                            <tr key={i} className="border-t border-cyber-border/50">
                              <td className="p-2 text-slate-200">
                                {t.srcIp} → {t.dstIp}
                                <div className="text-[10px] text-amber-300">{t.dominantProtocol}</div>
                              </td>
                              <td className="p-2 text-cyan-300">
                                {t.packets} / {t.bytes}B
                              </td>
                              <td className="p-2">
                                <button
                                  type="button"
                                  onClick={() => handleIsolateTopTalker(t.srcIp)}
                                  className="px-2 py-0.5 rounded bg-attacker text-white text-[10px] font-bold"
                                >
                                  Isolate Top Talker
                                </button>
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Entropy & C2 Beacon Anomalies */}
                <div className="lg:col-span-3 border border-cyber-border rounded-lg overflow-hidden">
                  <div className="px-3 py-2 bg-cyber-card border-b border-cyber-border font-bold text-white font-mono text-[11px]">
                    Entropy &amp; C2 Jitter Alerts
                  </div>
                  <div className="p-2.5 space-y-2 max-h-48 overflow-y-auto font-mono text-[11px]">
                    {nocSummary.anomalies.length === 0 ? (
                      <div className="text-slate-400">No high-entropy or C2 jitter anomalies.</div>
                    ) : (
                      nocSummary.anomalies.map((an) => (
                        <div
                          key={an.id}
                          className="p-2 rounded bg-rose-500/10 border border-rose-400/30 space-y-0.5"
                        >
                          <div className="text-rose-300 font-bold">
                            [{an.mitreId}] {an.protocol}
                          </div>
                          <div className="text-slate-200 text-[10px]">{an.reason}</div>
                        </div>
                      ))
                    )}
                  </div>
                </div>

                {/* Hop-by-Hop Path Waterfall */}
                <div className="lg:col-span-4 border border-cyber-border rounded-lg overflow-hidden">
                  <div className="px-3 py-2 bg-cyber-card border-b border-cyber-border font-bold text-white font-mono text-[11px]">
                    Hop-by-Hop Path Waterfall
                  </div>
                  <div className="p-2.5 space-y-1.5 max-h-48 overflow-y-auto font-mono text-[10.5px]">
                    {nocSummary.hops.length === 0 ? (
                      <div className="text-slate-400">No active path between selected Src &amp; Dst.</div>
                    ) : (
                      nocSummary.hops.map((h) => (
                        <div
                          key={h.hop}
                          className="p-2 rounded bg-cyber-card border border-cyber-border flex items-center justify-between gap-2 light-subpanel"
                        >
                          <div className="min-w-0">
                            <div className="font-bold text-white truncate">
                              #{h.hop} {h.fromHostname} → {h.toHostname}
                            </div>
                            <div className="text-slate-400">
                              {h.interfacePair} • TTL:{h.ttl}
                              {h.natIp ? ` • NAT:${h.natIp}` : ''}
                            </div>
                          </div>
                          <div className="text-right shrink-0">
                            <div className="text-cyan-300">{h.latencyMs}ms</div>
                            {h.wasmActive && (
                              <div className="text-purple-300">+{h.wasmEvalMs}ms Wasm</div>
                            )}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>

              {/* Autonomous SOAR Playbooks Control Card */}
              {(() => {
                const soarState = simState.soar || createInitialSoarState();
                return (
                  <div className="p-3 rounded-xl bg-cyber-card border border-indigo-500/40 space-y-3 light-subpanel">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-mono">
                        <ShieldAlert className="w-4 h-4 text-indigo-400" />
                        <span className="font-bold text-white">Autonomous SOAR Playbooks</span>
                        <span className="px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-400/40 text-cyan-300 text-[10px]">
                          MTTD: {soarState.avgMttdMs.toFixed(1)}ms
                        </span>
                        <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-400/40 text-emerald-300 text-[10px]">
                          MTTR: {soarState.avgMttrMs.toFixed(1)}ms
                        </span>
                        <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-400/40 text-amber-300 text-[10px]">
                          .pcap Snapshots: {soarState.pcapSnapshotsTriggered}
                        </span>
                      </div>
                      {soarState.pcapSnapshotsTriggered > 0 && (
                        <button
                          type="button"
                          onClick={() => void handleExportPcap()}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-600/90 hover:bg-amber-500 text-white text-[10px] font-bold"
                        >
                          <Download className="w-3 h-3" />
                          <span>Download Forensic .pcap</span>
                        </button>
                      )}
                    </div>

                    <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
                      {/* Playbook Toggles */}
                      <div className="lg:col-span-6 space-y-1.5">
                        {SOAR_PLAYBOOK_DEFINITIONS.map((pb) => {
                          const enabled = soarState.playbooks[pb.id as SoarPlaybookId];
                          return (
                            <label
                              key={pb.id}
                              className="flex items-start justify-between gap-2 p-2 rounded-lg bg-cyber-panel border border-cyber-border cursor-pointer"
                            >
                              <div className="space-y-0.5 min-w-0">
                                <div className="font-bold text-slate-100 text-[11px]">{pb.name}</div>
                                <div className="font-mono text-[10px] text-cyan-300">{pb.triggerRule}</div>
                                <div className="text-[10px] text-slate-400">{pb.actionSummary}</div>
                              </div>
                              <input
                                type="checkbox"
                                checked={enabled}
                                onChange={() =>
                                  setSimState((prev) => ({
                                    ...prev,
                                    soar: toggleSoarPlaybook(prev.soar, pb.id),
                                  }))
                                }
                                className="mt-1 shrink-0"
                              />
                            </label>
                          );
                        })}
                      </div>

                      {/* Live Execution Audit Log */}
                      <div className="lg:col-span-6 border border-cyber-border rounded-lg bg-cyber-panel overflow-hidden">
                        <div className="px-3 py-1.5 bg-cyber-card/70 border-b border-cyber-border font-mono font-bold text-[10.5px] text-indigo-300">
                          Live SOAR Execution Audit Log ({soarState.auditLog.length})
                        </div>
                        <div className="p-2 space-y-1.5 max-h-44 overflow-y-auto font-mono text-[10.5px]">
                          {soarState.auditLog.length === 0 ? (
                            <div className="text-slate-400 p-2">
                              No SOAR playbooks triggered yet. Launch C2_BEACON, Honeypot probe, or SYN_FLOOD to observe autonomous containment.
                            </div>
                          ) : (
                            soarState.auditLog.map((entry) => (
                              <div
                                key={entry.id}
                                className="p-2 rounded bg-indigo-500/10 border border-indigo-400/30 space-y-0.5"
                              >
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-bold text-indigo-300 truncate">
                                    [{entry.timestamp}] {entry.playbookName}
                                  </span>
                                  <span className="text-emerald-300 shrink-0">
                                    MTTD {entry.mttdMs}ms / MTTR {entry.mttrMs}ms
                                  </span>
                                </div>
                                <div className="text-amber-300 text-[10px]">{entry.triggerDetail}</div>
                                <div className="text-slate-200 text-[10px]">{entry.actionTaken}</div>
                              </div>
                            ))
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })()}
            </div>
          )}
          </div>
        )}
      </div>
      </div>

      {/* Floating Palette Cursor Ghost */}
      {paletteDrag?.active && (
        <div
          style={{ left: paletteDrag.clientX + 12, top: paletteDrag.clientY + 12 }}
          className="fixed z-50 pointer-events-none px-3 py-1.5 rounded-lg bg-cyber-card/90 border border-cyan-400 text-xs font-bold text-cyan-200 shadow-lg"
        >
          + {paletteDrag.name}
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
            onApply={(patch) => {
              pushUndo(simState);
              setSimState((prev) => updateNodeProperties(prev, target.id, patch));
            }}
          />
        );
      })()}

      {/* Chain-of-Custody SHA-256 Forensic Toast */}
      {lastForensicCustody && (
        <div className="fixed bottom-4 right-4 z-50 max-w-md p-3 rounded-xl bg-cyber-panel border border-emerald-400/60 shadow-2xl text-[11px] font-mono space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="font-bold text-emerald-300 flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>
                Chain-of-Custody ({lastForensicCustody.kind.toUpperCase()})
                {lastForensicCustody.attested ? ' • Ledger Attested' : ''}
              </span>
            </span>
            <button
              type="button"
              onClick={() => setLastForensicCustody(null)}
              className="text-slate-400 hover:text-white"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="text-slate-300 truncate">{lastForensicCustody.filename}</div>
          <div className="flex items-center gap-2">
            <code className="px-2 py-1 rounded bg-cyber-card border border-cyber-border text-cyan-300 truncate flex-1">
              SHA-256: {lastForensicCustody.sha256}
            </code>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard?.writeText(lastForensicCustody.sha256);
                setCopiedForensicSha(true);
              }}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-600 hover:bg-emerald-500 text-white font-bold shrink-0"
            >
              <Copy className="w-3 h-3" />
              <span>{copiedForensicSha ? 'Copied' : 'Copy SHA-256'}</span>
            </button>
          </div>
        </div>
      )}

      {/* MITRE D3FEND Countermeasure Detail Modal */}
      {activeD3fendCard && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4"
          onClick={() => setActiveD3fendCard(null)}
        >
          <div
            className="w-full max-w-md rounded-2xl bg-cyber-panel border border-emerald-400/50 p-5 space-y-3 shadow-2xl text-xs"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="px-2 py-0.5 rounded-full bg-emerald-500/20 border border-emerald-400/40 text-emerald-300 font-mono font-bold">
                  {activeD3fendCard.id}
                </span>
                <h3 className="text-sm font-bold text-white">{activeD3fendCard.name}</h3>
              </div>
              <button
                type="button"
                onClick={() => setActiveD3fendCard(null)}
                className="p-1 text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="text-[11px] font-mono text-cyan-300">
              Tactic: {activeD3fendCard.tactic} | Counters MITRE ATT&amp;CK:{' '}
              {activeD3fendCard.mitreAttackIds.join(', ')}
            </div>
            <p className="text-slate-300 leading-relaxed">{activeD3fendCard.description}</p>
            <div className="flex items-center justify-end gap-2 pt-1">
              <a
                href={activeD3fendCard.url}
                target="_blank"
                rel="noreferrer"
                className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold"
              >
                Open MITRE D3FEND Reference ↗
              </a>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
