import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Swords,
  Shield,
  Bot,
  Copy,
  Check,
  Zap,
  Clock,
  Users,
  AlertTriangle,
  ShieldCheck,
  Trophy,
  Share2,
  LogOut,
  Eye,
  Terminal,
  Crosshair,
} from 'lucide-react';
import { apiClient } from '@/services/apiClient';
import {
  ArenaNodeId,
  ArenaScenarioId,
  ArenaSocketClient,
  ArenaState,
  ArenaTeam,
  BotDifficulty,
  BotStyle,
} from '@/services/arenaSocket';
import { useUIStore } from '@/store/useUIStore';
import { AICopilotDrawer } from '@/components/AICopilotDrawer';
import { getCvssBadgeMeta } from '@/data/scenarioTemplates';

const SCENARIO_OPTIONS: { id: ArenaScenarioId; title: string; summary: string; isCustom?: boolean }[] = [
  {
    id: 'web-gateway-siege',
    title: 'Web Gateway Siege',
    summary: 'SQLi, XSS & Credential Stuffing vs. WAF, Parameterized Patch & Rate-Limit',
  },
  {
    id: 'internal-network-breach',
    title: 'Internal Network Breach',
    summary: 'ARP Spoofing, SYN Flood & Lateral Pivot vs. VLAN Segmentation & SYN Cookies',
  },
  {
    id: 'crypto-api-assault',
    title: 'Crypto API Assault',
    summary: 'JWT Alg-None Forgery & Replay vs. Strict RS256 & Secret Rotation',
  },
];

const RED_DECK = [
  { id: 'recon_scan', label: 'Recon Scan', cost: 15, mitre: 'T1046' },
  { id: 'craft_exploit', label: 'Craft Exploit Payload', cost: 30, mitre: 'T1190' },
  { id: 'escalate_privileges', label: 'Escalate Privileges', cost: 40, mitre: 'T1068' },
  { id: 'exfiltrate_data', label: 'Exfiltrate Data', cost: 50, mitre: 'T1041' },
];

const BLUE_DECK = [
  { id: 'deploy_waf', label: 'Deploy WAF Rule', cost: 25 },
  { id: 'enable_rate_limit', label: 'Enable Rate-Limiter', cost: 20 },
  { id: 'block_ip', label: 'Block Attacker IP', cost: 30 },
  { id: 'patch_endpoint', label: 'Patch Vulnerable Endpoint', cost: 40 },
  { id: 'rotate_secrets', label: 'Rotate Secrets', cost: 30 },
];

export const LiveArena: React.FC = () => {
  const [searchParams] = useSearchParams();
  const socketRef = useRef<ArenaSocketClient | null>(null);
  const reducedMotion = useUIStore((s) => s.reducedMotion);

  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [customArenaScenarios, setCustomArenaScenarios] = useState<
    { id: ArenaScenarioId; title: string; summary: string; isCustom?: boolean }[]
  >([]);
  const [selectedScenario, setSelectedScenario] = useState<ArenaScenarioId>(
    searchParams.get('scenario') || 'web-gateway-siege'
  );
  const [selectedTeam, setSelectedTeam] = useState<ArenaTeam>('red');
  const [botDifficulty, setBotDifficulty] = useState<BotDifficulty>('analyst');
  const [botStyle, setBotStyle] = useState<BotStyle>('blitz');
  const [joinCode, setJoinCode] = useState('');
  const [arenaState, setArenaState] = useState<ArenaState | null>(null);
  const [selectedTargetNode, setSelectedTargetNode] = useState<ArenaNodeId>('edge-waf');
  const [overchargeInput, setOverchargeInput] = useState('');
  const [blueRuleInput, setBlueRuleInput] = useState('');
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedReplay, setCopiedReplay] = useState(false);
  const [copilotOpen, setCopilotOpen] = useState(false);

  const token = apiClient.getToken();

  useEffect(() => {
    const paramScenario = searchParams.get('scenario');
    if (paramScenario) {
      setSelectedScenario(paramScenario);
    }
  }, [searchParams]);

  useEffect(() => {
    if (!token) return;
    void apiClient.fetchCustomScenarios().then((scenarios) => {
      const arenaCustoms = scenarios
        .filter((cs) => cs.scenarioType === 'arena-battle')
        .map((cs) => ({
          id: cs.id,
          title: cs.title,
          summary: `${cs.category.toUpperCase()} • ${cs.description}`,
          isCustom: true,
        }));
      setCustomArenaScenarios(arenaCustoms);
    });
  }, [token]);

  useEffect(() => {
    if (!token) return;
    const client = new ArenaSocketClient();
    socketRef.current = client;

    client.connect(token, {
      onState: (state) => {
        setError(null);
        setArenaState(state);
      },
      onError: (msg) => setError(msg),
      onStatus: (ok) => setConnected(ok),
    });

    return () => {
      client.disconnect();
    };
  }, [token]);

  const handleCopyCode = () => {
    if (!arenaState?.roomId) return;
    navigator.clipboard.writeText(arenaState.roomId).catch(() => {});
    setCopiedCode(true);
    setTimeout(() => setCopiedCode(false), 2000);
  };

  const handleShareReplay = () => {
    if (!arenaState?.replayId) return;
    const url = `${window.location.origin}/lab/${arenaState.scenarioId}?replay=${encodeURIComponent(
      arenaState.replayId
    )}`;
    navigator.clipboard.writeText(url).catch(() => {});
    setCopiedReplay(true);
    setTimeout(() => setCopiedReplay(false), 2500);
  };

  const formatTime = (sec: number) => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  };

  if (!token) {
    return (
      <div className="p-6 rounded-2xl bg-cyber-panel border border-cyber-border text-center space-y-3">
        <Swords className="w-8 h-8 text-info mx-auto" />
        <h2 className="text-base font-bold text-white">Sign In Required for Live Multiplayer Arena</h2>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Use the <strong>Sign In</strong> button in the top navigation bar to authenticate via JWT and join real-time Red vs. Blue rooms or Solo Bot sparring.
        </p>
      </div>
    );
  }

  // Lobby View
  if (!arenaState) {
    return (
      <div className="space-y-6">
        <div className="p-5 rounded-2xl bg-cyber-panel border border-cyber-border space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <Swords className="w-4 h-4 text-attacker" />
                <span>Live Red vs. Blue Cyber Range Lobby</span>
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Create a multiplayer room, spectate an active match, or launch Solo vs. AI Bot with selectable difficulty &amp; persona.
              </p>
            </div>
            <span
              className={`px-2.5 py-1 rounded-full text-[11px] font-mono border ${
                connected
                  ? 'bg-defender/15 text-defender border-defender/40'
                  : 'bg-amber-500/15 text-amber-300 border-amber-400/40'
              }`}
            >
              {connected ? 'WS::CONNECTED' : 'WS::CONNECTING'}
            </span>
          </div>

          {error && (
            <div className="p-2.5 rounded-lg bg-attacker/10 border border-attacker/30 text-xs text-red-300 font-mono">
              {error}
            </div>
          )}

          {/* Scenario Picker */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {[...SCENARIO_OPTIONS, ...customArenaScenarios].map((sc) => (
              <button
                key={sc.id}
                type="button"
                onClick={() => setSelectedScenario(sc.id)}
                className={`p-3.5 rounded-xl border text-left transition-all ${
                  selectedScenario === sc.id
                    ? 'bg-info/15 border-info text-white light-pill-active'
                    : 'bg-cyber-card border-cyber-border text-slate-300 hover:border-info/50 light-pill'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-bold">{sc.title}</div>
                  {'isCustom' in sc && sc.isCustom && (
                    <span className="text-[9px] font-mono uppercase px-1.5 py-0.5 rounded bg-cyan-500/20 border border-cyan-400/40 text-cyan-300">
                      CUSTOM
                    </span>
                  )}
                </div>
                <div className="text-[11px] opacity-80 mt-1 leading-relaxed line-clamp-2">{sc.summary}</div>
              </button>
            ))}
          </div>

          {/* Team Picker + Bot Settings + Join/Spectate */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
            <div className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-3 light-subpanel">
              <div className="text-xs font-mono font-bold text-slate-300">1. Team &amp; AI Bot Setup</div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedTeam('red')}
                  className={`py-2 px-3 rounded-lg border text-xs font-bold flex items-center justify-center gap-1.5 ${
                    selectedTeam === 'red'
                      ? 'bg-attacker text-white border-attacker'
                      : 'bg-cyber-panel border-cyber-border text-slate-300 light-pill'
                  }`}
                >
                  <Swords className="w-3.5 h-3.5" />
                  <span>Red Team (Attack)</span>
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedTeam('blue')}
                  className={`py-2 px-3 rounded-lg border text-xs font-bold flex items-center justify-center gap-1.5 ${
                    selectedTeam === 'blue'
                      ? 'bg-info text-white border-info light-pill-active'
                      : 'bg-cyber-panel border-cyber-border text-slate-300 light-pill'
                  }`}
                >
                  <Shield className="w-3.5 h-3.5" />
                  <span>Blue Team (Defend)</span>
                </button>
              </div>

              <div className="grid grid-cols-2 gap-2 text-xs">
                <div>
                  <label className="block text-[10px] font-mono text-slate-400 mb-1">Bot Difficulty</label>
                  <select
                    value={botDifficulty}
                    onChange={(e) => setBotDifficulty(e.target.value as BotDifficulty)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-xs text-white"
                  >
                    <option value="trainee">Trainee (6s + Telegraph)</option>
                    <option value="analyst">Analyst (4s Adaptive)</option>
                    <option value="apt">APT (2.5s Combo Chain)</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[10px] font-mono text-slate-400 mb-1">Bot Persona</label>
                  <select
                    value={botStyle}
                    onChange={(e) => setBotStyle(e.target.value as BotStyle)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-xs text-white"
                  >
                    <option value="blitz">Blitz (Aggressive)</option>
                    <option value="stealth">Stealth (Measured)</option>
                    <option value="fortress">Fortress (Defensive)</option>
                  </select>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => socketRef.current?.createRoom(selectedScenario, selectedTeam)}
                  disabled={!connected}
                  className="flex-1 flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-info text-white text-xs font-bold hover:bg-info/90 disabled:opacity-40"
                >
                  <Users className="w-3.5 h-3.5" />
                  <span>Create Room</span>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    socketRef.current?.startSoloBot(selectedScenario, selectedTeam, botDifficulty, botStyle)
                  }
                  disabled={!connected}
                  className="flex-1 flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-defender text-white text-xs font-bold hover:bg-defender/90 disabled:opacity-40"
                >
                  <Bot className="w-3.5 h-3.5" />
                  <span>Solo vs. AI Bot</span>
                </button>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-3 light-subpanel">
              <div className="text-xs font-mono font-bold text-slate-300">2. Join or Spectate Room</div>
              <input
                type="text"
                value={joinCode}
                onChange={(e) => setJoinCode(e.target.value.toUpperCase())}
                placeholder="Enter Room Code (e.g. CYB-492)"
                className="w-full px-3 py-2 rounded-lg bg-cyber-panel border border-cyber-border text-xs text-white font-mono focus:border-info outline-none"
              />
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => socketRef.current?.joinRoom(joinCode)}
                  disabled={!connected || joinCode.trim().length < 4}
                  className="flex-1 px-4 py-2 rounded-lg bg-info text-white text-xs font-bold hover:bg-info/90 disabled:opacity-40"
                >
                  Join as Player
                </button>
                <button
                  type="button"
                  onClick={() => socketRef.current?.joinSpectator(joinCode)}
                  disabled={!connected || joinCode.trim().length < 4}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-lg bg-cyber-panel border border-cyber-border text-xs font-bold text-slate-200 hover:border-info disabled:opacity-40 light-btn-secondary"
                >
                  <Eye className="w-3.5 h-3.5 text-info" />
                  <span>Spectate</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  const isSpectator = arenaState.yourTeam === 'spectator';
  const myEnergy = arenaState.yourTeam === 'red' ? arenaState.redEnergy : arenaState.blueEnergy;
  const deck =
    arenaState.yourTeam === 'red'
      ? arenaState.customRedDeck && arenaState.customRedDeck.length > 0
        ? arenaState.customRedDeck
        : RED_DECK
      : arenaState.customBlueDeck && arenaState.customBlueDeck.length > 0
      ? arenaState.customBlueDeck
      : BLUE_DECK;
  const latestEvent = arenaState.eventFeed[0];
  const hitCount = arenaState.killChain.filter((k) => k.outcome === 'hit').length;
  const blockCount = arenaState.killChain.filter((k) => k.outcome === 'blocked').length;

  return (
    <div className="space-y-4">
      <AICopilotDrawer
        isOpen={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        context={{
          mode: arenaState.yourTeam === 'red' ? 'attack' : 'defend',
          scenarioId: arenaState.scenarioId,
          scenarioTitle: `Arena Review: ${arenaState.scenarioTitle}`,
          userInput: arenaState.killChain.map((k) => `${k.phase}:${k.mitre}:${k.outcome}`).join(', '),
          simulationResult: {
            winner: arenaState.winner,
            systemIntegrity: arenaState.systemIntegrity,
            redScore: arenaState.redScore,
            blueScore: arenaState.blueScore,
          },
        }}
      />

      {/* Top Scoreboard & System Integrity HUD */}
      <div className="p-4 rounded-2xl bg-cyber-panel border border-cyber-border space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span className="px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border font-mono text-xs font-bold text-info">
              {arenaState.roomId}
            </span>
            <button
              type="button"
              onClick={handleCopyCode}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border text-[11px] font-mono text-slate-300 hover:text-white light-btn-secondary"
            >
              {copiedCode ? <Check className="w-3 h-3 text-defender" /> : <Copy className="w-3 h-3" />}
              <span>{copiedCode ? 'Copied' : 'Copy Code'}</span>
            </button>
            <span className="text-xs font-bold text-white">{arenaState.scenarioTitle}</span>
            {typeof arenaState.cvssScore === 'number' && (() => {
              const cvss = getCvssBadgeMeta(arenaState.cvssScore);
              return (
                <span
                  title={arenaState.cvssVector || undefined}
                  className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border ${cvss.className}`}
                >
                  CVSS {arenaState.cvssScore.toFixed(1)} {cvss.label}
                </span>
              );
            })()}
            {isSpectator && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-purple-500/15 border border-purple-400/40 text-purple-300 text-[10px] font-mono font-bold">
                <Eye className="w-3 h-3" />
                <span>SPECTATOR :: LIVE FEED</span>
              </span>
            )}
          </div>

          <div className="flex items-center gap-3">
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border font-mono text-xs text-amber-300">
              <Clock className="w-3.5 h-3.5" />
              <span>{formatTime(arenaState.timeRemainingSec)}</span>
            </div>
            <button
              type="button"
              onClick={() => {
                socketRef.current?.leaveRoom(arenaState.roomId);
                setArenaState(null);
              }}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border text-xs text-slate-300 hover:text-white light-btn-secondary"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Leave</span>
            </button>
          </div>
        </div>

        {/* Score & Integrity Row */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-center">
          <div className="p-2.5 rounded-xl bg-attacker/10 border border-attacker/30 flex items-center justify-between">
            <span className="text-xs font-mono font-bold text-attacker">
              RED ({arenaState.players.red || 'Waiting...'})
            </span>
            <span className="text-lg font-mono font-extrabold text-white">{arenaState.redScore}</span>
          </div>

          <div className="space-y-1">
            <div className="flex justify-between text-[11px] font-mono">
              <span className="text-slate-400">SYSTEM INTEGRITY</span>
              <span className="font-bold text-white">{arenaState.systemIntegrity}%</span>
            </div>
            <div className="w-full h-3 rounded-full bg-cyber-card border border-cyber-border overflow-hidden">
              <div
                className={`h-full transition-all duration-300 ${
                  arenaState.systemIntegrity > 60
                    ? 'bg-defender'
                    : arenaState.systemIntegrity > 30
                    ? 'bg-amber-400'
                    : 'bg-attacker'
                }`}
                style={{ width: `${arenaState.systemIntegrity}%` }}
              />
            </div>
          </div>

          <div className="p-2.5 rounded-xl bg-info/10 border border-info/30 flex items-center justify-between">
            <span className="text-xs font-mono font-bold text-info">
              BLUE ({arenaState.players.blue || 'Waiting...'})
            </span>
            <span className="text-lg font-mono font-extrabold text-white">{arenaState.blueScore}</span>
          </div>
        </div>

        {/* Interactive 4-Node Attack Surface & Topology Map */}
        <div className="p-3 rounded-xl border border-cyber-border code-surface space-y-2">
          <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
            <span>LIVE CYBER RANGE TOPOLOGY (EDGE → AUTH → APP → VAULT)</span>
            {arenaState.telegraphedTarget && (
              <span className="text-amber-300 font-bold">
                BOT TELEGRAPH: Targeting {arenaState.telegraphedTarget}
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            {arenaState.nodes.map((node, idx) => {
              const isTargeted = arenaState.yourTeam === 'red' && selectedTargetNode === node.id;
              const isTelegraphed = arenaState.telegraphedTarget === node.id;
              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => {
                    if (arenaState.yourTeam === 'red') setSelectedTargetNode(node.id);
                  }}
                  className={`p-2.5 rounded-xl border text-left transition-all relative ${
                    node.status === 'compromised'
                      ? 'bg-red-950/50 border-red-500/70'
                      : node.status === 'degraded'
                      ? 'bg-amber-950/40 border-amber-400/60'
                      : 'bg-slate-900/80 border-sky-500/35'
                  } ${isTargeted ? 'ring-2 ring-rose-400' : ''} ${
                    isTelegraphed && !reducedMotion ? 'animate-pulse ring-2 ring-amber-400' : ''
                  }`}
                >
                  <div className="flex items-center justify-between text-[10px] font-mono">
                    <span className="text-slate-400">0{idx + 1}</span>
                    <span
                      className={`font-bold ${
                        node.status === 'compromised'
                          ? 'text-red-400'
                          : node.status === 'degraded'
                          ? 'text-amber-300'
                          : 'text-emerald-400'
                      }`}
                    >
                      {node.health}%
                    </span>
                  </div>
                  <div className="text-xs font-bold text-white mt-0.5 flex items-center justify-between">
                    <span>{node.label}</span>
                    {isTargeted && <Crosshair className="w-3.5 h-3.5 text-rose-400" />}
                  </div>
                  <div className="w-full h-1.5 rounded-full bg-slate-800 mt-1.5 overflow-hidden">
                    <div
                      className={`h-full ${
                        node.status === 'compromised'
                          ? 'bg-red-500'
                          : node.status === 'degraded'
                          ? 'bg-amber-400'
                          : 'bg-emerald-400'
                      }`}
                      style={{ width: `${node.health}%` }}
                    />
                  </div>
                  {node.shields.length > 0 && (
                    <div className="flex flex-wrap gap-1 mt-1.5">
                      {node.shields.map((sh) => (
                        <span
                          key={sh}
                          className="px-1.5 py-0.2 rounded bg-emerald-500/20 border border-emerald-400/40 text-[9px] font-mono text-emerald-300"
                        >
                          {sh}
                        </span>
                      ))}
                    </div>
                  )}
                </button>
              );
            })}
          </div>

          <svg viewBox="0 0 600 22" className="w-full h-5" aria-hidden="true">
            <line
              x1="40"
              y1="11"
              x2="560"
              y2="11"
              stroke={latestEvent?.blocked ? '#10b981' : latestEvent?.team === 'red' ? '#ef4444' : '#0ea5e9'}
              strokeWidth="2"
              strokeDasharray={reducedMotion ? undefined : '6 4'}
            />
            {!reducedMotion && arenaState.status === 'active' && (
              <circle r="4" fill={latestEvent?.blocked ? '#10b981' : '#ef4444'}>
                <animateMotion
                  dur="1.4s"
                  repeatCount="indefinite"
                  path={latestEvent?.blocked ? 'M 40 11 L 220 11' : 'M 40 11 L 560 11'}
                />
              </circle>
            )}
          </svg>
        </div>
      </div>

      {/* Blue Team Time-Sensitive SIEM Alert Toasts */}
      {arenaState.yourTeam === 'blue' && arenaState.siemAlerts.length > 0 && (
        <div className="space-y-2">
          {arenaState.siemAlerts.map((alert) => (
            <div
              key={alert.id}
              className="p-3 rounded-xl bg-attacker/15 border border-attacker/40 flex flex-wrap items-center justify-between gap-2 text-xs"
            >
              <div className="flex items-center gap-2 font-mono">
                <AlertTriangle className="w-4 h-4 text-attacker shrink-0" />
                <span className="font-bold text-white">{alert.label}</span>
                <span className="px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-[10px] text-amber-300">
                  {alert.cve} • {alert.mitre}
                </span>
              </div>
              <button
                type="button"
                onClick={() => socketRef.current?.triageAlert(arenaState.roomId, alert.id)}
                className="px-3 py-1 rounded-lg bg-defender text-white text-xs font-bold hover:bg-defender/90"
              >
                Triage &amp; Isolate (+15 pts, +5% HP)
              </button>
            </div>
          ))}
        </div>
      )}

      {error && (
        <div className="p-2.5 rounded-lg bg-attacker/10 border border-attacker/30 text-xs text-red-300 font-mono">
          {error}
        </div>
      )}

      {/* Split-Screen Action Deck & Live Event Stream */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-white uppercase tracking-wider">
              {isSpectator
                ? 'Spectator View (Read-Only)'
                : arenaState.yourTeam === 'red'
                ? 'Red Team Attack Deck'
                : 'Blue Team Defense Deck'}
            </span>
            {!isSpectator && (
              <span className="inline-flex items-center gap-1 text-xs font-mono text-amber-300">
                <Zap className="w-3.5 h-3.5" />
                <span>Energy: {myEnergy}/100</span>
              </span>
            )}
          </div>

          {/* Tactical Overcharge / Rule Drop Mini-Terminal */}
          {!isSpectator && arenaState.yourTeam === 'red' && (
            <div className="p-2.5 rounded-lg bg-cyber-card border border-cyber-border space-y-1.5 light-subpanel">
              <div className="flex items-center gap-1.5 text-[10px] font-mono text-amber-300 font-bold">
                <Terminal className="w-3.5 h-3.5" />
                <span>TACTICAL OVERCHARGE (1.5x Multiplier)</span>
              </div>
              <input
                type="text"
                value={overchargeInput}
                onChange={(e) => setOverchargeInput(e.target.value)}
                placeholder="Vector: ' UNION SELECT, alg:none, SYN --flood"
                className="w-full px-2.5 py-1.5 rounded bg-cyber-panel border border-cyber-border text-[11px] font-mono text-white"
              />
            </div>
          )}

          {!isSpectator && arenaState.yourTeam === 'blue' && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!blueRuleInput.trim()) return;
                socketRef.current?.triageAlert(arenaState.roomId, undefined, blueRuleInput.trim());
                setBlueRuleInput('');
              }}
              className="p-2.5 rounded-lg bg-cyber-card border border-cyber-border space-y-1.5 light-subpanel"
            >
              <div className="flex items-center gap-1.5 text-[10px] font-mono text-info font-bold">
                <Terminal className="w-3.5 h-3.5" />
                <span>SIEM QUICK-RULE (DROP IP, BLOCK /api/login, ENFORCE RS256)</span>
              </div>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={blueRuleInput}
                  onChange={(e) => setBlueRuleInput(e.target.value)}
                  placeholder="Type rule & press Enter..."
                  className="flex-1 px-2.5 py-1.5 rounded bg-cyber-panel border border-cyber-border text-[11px] font-mono text-white"
                />
                <button
                  type="submit"
                  className="px-2.5 py-1 rounded bg-info text-white text-[11px] font-bold"
                >
                  Apply
                </button>
              </div>
            </form>
          )}

          {!isSpectator && (
            <div className="space-y-2">
              {deck.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  disabled={arenaState.status !== 'active' || myEnergy < item.cost}
                  onClick={() =>
                    socketRef.current?.sendAction(
                      arenaState.roomId,
                      item.id,
                      arenaState.yourTeam === 'red'
                        ? {
                            targetNode: selectedTargetNode,
                            overchargePayload: overchargeInput.trim() || undefined,
                          }
                        : undefined
                    )
                  }
                  className="w-full p-2.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-info flex items-center justify-between text-xs disabled:opacity-40 transition-all light-btn-secondary"
                >
                  <span className="font-semibold">{item.label}</span>
                  <span className="font-mono text-[11px] text-amber-300">-{item.cost} Energy</span>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-7 p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-2">
          <div className="text-xs font-bold text-white uppercase tracking-wider">
            Live SOC Event &amp; Packet Stream
          </div>
          <div className="h-72 overflow-y-auto space-y-1.5 pr-1 font-mono text-[11px]">
            {arenaState.eventFeed.map((ev) => (
              <div
                key={ev.id}
                className={`p-2 rounded-lg border flex items-center justify-between gap-2 ${
                  ev.blocked
                    ? 'bg-defender/10 border-defender/30 text-emerald-300'
                    : ev.team === 'red'
                    ? 'bg-attacker/10 border-attacker/30 text-red-300'
                    : ev.team === 'blue'
                    ? 'bg-info/10 border-info/30 text-sky-300'
                    : 'bg-cyber-card border-cyber-border text-slate-300'
                }`}
              >
                <span className="flex items-center gap-1.5">
                  {ev.blocked ? (
                    <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  )}
                  <span>{ev.label}</span>
                </span>
                {ev.mitre && (
                  <span className="px-1.5 py-0.5 rounded bg-cyber-panel border border-cyber-border text-[9px] shrink-0">
                    {ev.mitre}
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Post-Match After-Action Report (AAR) with MITRE Kill-Chain */}
      {arenaState.status === 'finished' && (
        <div className="p-5 rounded-2xl bg-cyber-panel border-2 border-info/50 space-y-4 shadow-2xl">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Trophy className="w-5 h-5 text-amber-300" />
              <h3 className="text-base font-bold text-white">
                After-Action Report —{' '}
                {arenaState.winner === 'red' ? 'Red Team Victory' : 'Blue Team Victory'}
              </h3>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setCopilotOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-card border border-info/40 text-info text-xs font-bold hover:bg-info/15 light-btn-secondary"
              >
                <Bot className="w-3.5 h-3.5" />
                <span>Ask AI Co-Pilot to Review Match</span>
              </button>
              {arenaState.replayId && (
                <button
                  type="button"
                  onClick={handleShareReplay}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info text-white text-xs font-bold hover:bg-info/90"
                >
                  <Share2 className="w-3.5 h-3.5" />
                  <span>{copiedReplay ? 'Replay Link Copied!' : 'Share Match Replay'}</span>
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 text-xs font-mono">
            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border light-subpanel">
              <div className="text-slate-400">Critical Hits</div>
              <div className="text-attacker font-bold text-base">{hitCount}</div>
            </div>
            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border light-subpanel">
              <div className="text-slate-400">Blocked Attacks</div>
              <div className="text-defender font-bold text-base">{blockCount}</div>
            </div>
            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border light-subpanel">
              <div className="text-slate-400">Final Integrity</div>
              <div className="text-info font-bold text-base">{arenaState.systemIntegrity}%</div>
            </div>
          </div>

          {arenaState.killChain.length > 0 && (
            <div className="rounded-xl border border-cyber-border overflow-hidden">
              <div className="px-3 py-2 bg-cyber-card border-b border-cyber-border text-[11px] font-mono font-bold text-slate-300 light-subpanel">
                MITRE ATT&amp;CK Kill-Chain Breakdown ({arenaState.killChain.length} Phases)
              </div>
              <div className="divide-y divide-cyber-border/60 max-h-48 overflow-y-auto text-xs font-mono">
                {arenaState.killChain.map((entry) => (
                  <div key={entry.id} className="px-3 py-2 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-info font-bold">{entry.mitre}</span>
                      <span className="text-slate-400">[{entry.phase}]</span>
                      <span className="text-white">{entry.action}</span>
                      <span className="text-slate-500">→ {entry.targetNode}</span>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                        entry.outcome === 'blocked'
                          ? 'bg-defender/15 text-defender'
                          : 'bg-attacker/15 text-attacker'
                      }`}
                    >
                      {entry.outcome}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
