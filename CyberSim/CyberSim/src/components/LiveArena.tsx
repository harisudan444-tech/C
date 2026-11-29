import React, { useEffect, useRef, useState } from 'react';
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
} from 'lucide-react';
import { apiClient } from '@/services/apiClient';
import {
  ArenaScenarioId,
  ArenaSocketClient,
  ArenaState,
  ArenaTeam,
} from '@/services/arenaSocket';
import { useUIStore } from '@/store/useUIStore';

const SCENARIO_OPTIONS: { id: ArenaScenarioId; title: string; summary: string }[] = [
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
  const socketRef = useRef<ArenaSocketClient | null>(null);
  const reducedMotion = useUIStore((s) => s.reducedMotion);

  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedScenario, setSelectedScenario] = useState<ArenaScenarioId>('web-gateway-siege');
  const [selectedTeam, setSelectedTeam] = useState<ArenaTeam>('red');
  const [joinCode, setJoinCode] = useState('');
  const [arenaState, setArenaState] = useState<ArenaState | null>(null);
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedReplay, setCopiedReplay] = useState(false);

  const token = apiClient.getToken();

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
                Create a multiplayer room, join by 6-character code, or launch instant Solo vs. AI Bot sparring.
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
            {SCENARIO_OPTIONS.map((sc) => (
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
                <div className="text-xs font-bold">{sc.title}</div>
                <div className="text-[11px] opacity-80 mt-1 leading-relaxed">{sc.summary}</div>
              </button>
            ))}
          </div>

          {/* Team Picker + Actions */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
            <div className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-3 light-subpanel">
              <div className="text-xs font-mono font-bold text-slate-300">1. Choose Your Team</div>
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
                  onClick={() => socketRef.current?.startSoloBot(selectedScenario, selectedTeam)}
                  disabled={!connected}
                  className="flex-1 flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-defender text-white text-xs font-bold hover:bg-defender/90 disabled:opacity-40"
                >
                  <Bot className="w-3.5 h-3.5" />
                  <span>Launch Solo vs. AI Bot</span>
                </button>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-3 light-subpanel">
              <div className="text-xs font-mono font-bold text-slate-300">2. Join Existing Room</div>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={joinCode}
                  onChange={(e) => setJoinCode(e.target.value.toUpperCase())}
                  placeholder="Enter Room Code (e.g. CYB-492)"
                  className="flex-1 px-3 py-2 rounded-lg bg-cyber-panel border border-cyber-border text-xs text-white font-mono focus:border-info outline-none"
                />
                <button
                  type="button"
                  onClick={() => socketRef.current?.joinRoom(joinCode)}
                  disabled={!connected || joinCode.trim().length < 4}
                  className="px-4 py-2 rounded-lg bg-info text-white text-xs font-bold hover:bg-info/90 disabled:opacity-40"
                >
                  Join Room
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  const myEnergy = arenaState.yourTeam === 'red' ? arenaState.redEnergy : arenaState.blueEnergy;
  const deck = arenaState.yourTeam === 'red' ? RED_DECK : BLUE_DECK;
  const latestEvent = arenaState.eventFeed[0];
  const hitCount = arenaState.eventFeed.filter((e) => e.team === 'red' && !e.blocked).length;
  const blockCount = arenaState.eventFeed.filter((e) => e.blocked).length;
  const mitreUsed = Array.from(
    new Set(arenaState.eventFeed.map((e) => e.mitre).filter(Boolean) as string[])
  );

  return (
    <div className="space-y-4">
      {/* Top Scoreboard & System Integrity HUD */}
      <div className="p-4 rounded-2xl bg-cyber-panel border border-cyber-border space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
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

        {/* Animated SVG Packet-Beam Visualizer */}
        <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border code-surface">
          <svg viewBox="0 0 600 64" className="w-full h-14" aria-hidden="true">
            <rect x="14" y="14" width="110" height="36" rx="8" fill="rgba(239,68,68,0.18)" stroke="#ef4444" />
            <text x="69" y="36" textAnchor="middle" fill="#fca5a5" fontSize="11" fontFamily="monospace" fontWeight="bold">
              RED TEAM
            </text>

            <rect x="245" y="14" width="110" height="36" rx="8" fill="rgba(16,185,129,0.18)" stroke="#10b981" />
            <text x="300" y="36" textAnchor="middle" fill="#6ee7b7" fontSize="11" fontFamily="monospace" fontWeight="bold">
              SHIELD ({arenaState.activeMitigations.length})
            </text>

            <rect x="476" y="14" width="110" height="36" rx="8" fill="rgba(14,165,233,0.18)" stroke="#0ea5e9" />
            <text x="531" y="36" textAnchor="middle" fill="#7dd3fc" fontSize="11" fontFamily="monospace" fontWeight="bold">
              TARGET CORE
            </text>

            <line
              x1="124"
              y1="32"
              x2="245"
              y2="32"
              stroke={latestEvent?.team === 'red' ? '#ef4444' : '#334155'}
              strokeWidth="2.5"
              strokeDasharray={reducedMotion ? undefined : '6 4'}
            />
            <line
              x1="355"
              y1="32"
              x2="476"
              y2="32"
              stroke={latestEvent?.blocked ? '#10b981' : '#0ea5e9'}
              strokeWidth="2.5"
              strokeDasharray={reducedMotion ? undefined : '6 4'}
            />
            {!reducedMotion && arenaState.status === 'active' && (
              <circle r="4.5" fill={latestEvent?.blocked ? '#10b981' : '#ef4444'}>
                <animateMotion
                  dur="1.4s"
                  repeatCount="indefinite"
                  path={latestEvent?.blocked ? 'M 124 32 L 245 32' : 'M 124 32 L 476 32'}
                />
              </circle>
            )}
          </svg>
        </div>
      </div>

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
              {arenaState.yourTeam === 'red' ? 'Red Team Attack Deck' : 'Blue Team Defense Deck'}
            </span>
            <span className="inline-flex items-center gap-1 text-xs font-mono text-amber-300">
              <Zap className="w-3.5 h-3.5" />
              <span>Energy: {myEnergy}/100</span>
            </span>
          </div>

          <div className="space-y-2">
            {deck.map((item) => (
              <button
                key={item.id}
                type="button"
                disabled={arenaState.status !== 'active' || myEnergy < item.cost}
                onClick={() => socketRef.current?.sendAction(arenaState.roomId, item.id)}
                className="w-full p-2.5 rounded-lg bg-cyber-card border border-cyber-border hover:border-info flex items-center justify-between text-xs disabled:opacity-40 transition-all light-btn-secondary"
              >
                <span className="font-semibold">{item.label}</span>
                <span className="font-mono text-[11px] text-amber-300">-{item.cost} Energy</span>
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-2">
          <div className="text-xs font-bold text-white uppercase tracking-wider">
            Live SOC Event &amp; Packet Stream
          </div>
          <div className="h-64 overflow-y-auto space-y-1.5 pr-1 font-mono text-[11px]">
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

      {/* Post-Match After-Action Report (AAR) */}
      {arenaState.status === 'finished' && (
        <div className="p-5 rounded-2xl bg-cyber-panel border-2 border-info/50 space-y-3 shadow-2xl">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Trophy className="w-5 h-5 text-amber-300" />
              <h3 className="text-base font-bold text-white">
                After-Action Report —{' '}
                {arenaState.winner === 'red' ? 'Red Team Victory' : 'Blue Team Victory'}
              </h3>
            </div>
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
              <div className="text-slate-400">MITRE Techniques</div>
              <div className="text-info font-bold text-xs mt-1">
                {mitreUsed.length > 0 ? mitreUsed.join(', ') : 'None'}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
