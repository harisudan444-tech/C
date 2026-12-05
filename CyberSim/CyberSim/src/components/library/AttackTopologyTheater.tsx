import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle2,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { getAttackTopologyPreset } from '@/data/attackTopologies';
import {
  createInitialTopology,
  NetworkNode,
  NetworkPacket,
  NetworkSimulationState,
  spawnPacket,
  stepSimulation,
} from '@/simulation/networkEngine';
import { evaluatePacketWithWasm } from '@/simulation/wasmPacketHook';
import { HardwareNodeSvg } from '@/components/sandbox/HardwareNodeSvg';

interface AttackTopologyTheaterProps {
  attackId: string;
}

const NODE_W = 148;
const NODE_H = 74;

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
  const wasmVerdictsRef = useRef<Record<string, { action: 'ALLOW' | 'DROP' | 'ALERT'; reason: string }>>({});

  // Reset theater when attackId changes
  useEffect(() => {
    setDefenseEnabled(false);
    setActiveStageIndex(0);
    setFullPlayQueue([]);
    setIsAnimating(false);
    wasmVerdictsRef.current = {};
    setSimState(buildInitialTheaterState(attackId, false));
  }, [attackId]);

  // Toggle defense on target appliance
  const handleToggleDefense = () => {
    const next = !defenseEnabled;
    setDefenseEnabled(next);
    setFullPlayQueue([]);
    setIsAnimating(false);
    wasmVerdictsRef.current = {};
    setSimState(buildInitialTheaterState(attackId, next));
  };

  const handleReset = () => {
    setFullPlayQueue([]);
    setIsAnimating(false);
    wasmVerdictsRef.current = {};
    setActiveStageIndex(0);
    setSimState(buildInitialTheaterState(attackId, defenseEnabled));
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

  const nodeCenter = (n: NetworkNode) => ({
    x: n.x + NODE_W / 2,
    y: n.y + NODE_H / 2,
  });

  const getPacketPos = (pkt: NetworkPacket) => {
    if (pkt.pathNodeIds.length < 2) return null;
    const totalSegs = pkt.pathNodeIds.length - 1;
    const scaled = (pkt.progress / 100) * totalSegs;
    const idx = Math.min(totalSegs - 1, Math.floor(scaled));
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
            onClick={() => navigate(`/sandbox?attackId=${encodeURIComponent(attackId)}`)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info hover:bg-info/90 text-white text-xs font-bold"
          >
            <span>Open in Full Cyber Range Workbench</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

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
      <div className="relative w-full overflow-x-auto rounded-xl bg-cyber-canvas border border-cyber-border">
        <div className="relative min-w-[920px] h-[370px]">
          <svg className="absolute inset-0 w-full h-full pointer-events-none">
            {simState.links.map((link) => {
              const a = simState.nodes.find((n) => n.id === link.srcNodeId);
              const b = simState.nodes.find((n) => n.id === link.dstNodeId);
              if (!a || !b) return null;
              const ca = nodeCenter(a);
              const cb = nodeCenter(b);
              const mx = (ca.x + cb.x) / 2;
              const my = (ca.y + cb.y) / 2;
              const d = `M ${ca.x} ${ca.y} C ${mx} ${ca.y}, ${mx} ${cb.y}, ${cb.x} ${cb.y}`;
              return (
                <g key={link.id}>
                  <path
                    d={d}
                    fill="none"
                    stroke={link.medium === 'encrypted-vpn' ? '#a855f7' : '#38bdf8'}
                    strokeWidth="2.5"
                    strokeDasharray={link.medium === 'encrypted-vpn' ? '6 4' : undefined}
                    strokeOpacity="0.7"
                  />
                  <rect x={mx - 28} y={my - 8} width="56" height="16" rx="4" fill="#0f172a" stroke="#334155" />
                  <text x={mx} y={my + 3} textAnchor="middle" fill="#cbd5e1" fontSize="8" fontFamily="monospace">
                    {link.srcPort}↔{link.dstPort}
                  </text>
                </g>
              );
            })}

            {simState.packets.map((pkt) => {
              const pos = getPacketPos(pkt);
              if (!pos) return null;
              const color = pkt.protocol === 'HTTPS' ? '#22c55e' : '#f43f5e';
              return (
                <g key={pkt.id} transform={`translate(${pos.x}, ${pos.y})`}>
                  <circle r="10" fill={color} fillOpacity="0.25" />
                  <circle r="5" fill={color} stroke="#ffffff" strokeWidth="1.5" />
                  <rect x="-24" y="-22" width="48" height="13" rx="3" fill="#0f172a" stroke={color} />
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
                style={{ left: node.x, top: node.y, width: NODE_W, height: NODE_H }}
                className={`absolute rounded-xl p-2 bg-cyber-card/95 border-2 flex items-center gap-2 transition-all ${
                  node.compromised
                    ? 'border-rose-500 ring-4 ring-rose-500/30'
                    : wasBlockedHere
                      ? 'border-emerald-400 ring-4 ring-emerald-500/30'
                      : isDefended
                        ? 'border-emerald-400'
                        : 'border-cyber-border'
                }`}
              >
                <HardwareNodeSvg
                  type={node.type}
                  compromised={node.compromised}
                  blockedPulse={wasBlockedHere}
                  mtlsEnabled={node.mtlsEnabled}
                />
                <div className="min-w-0 flex-1">
                  <div className="text-[10.5px] font-bold text-white truncate">{node.hostname}</div>
                  <div className="text-[9px] font-mono text-info truncate">{node.ip}</div>
                  <div className="text-[8.5px] font-mono text-slate-400 truncate">
                    {node.securityZone}
                  </div>
                </div>
                {isDefended && (
                  <span className="absolute -bottom-2 left-1/2 -translate-x-1/2 px-1.5 py-0.2 rounded bg-emerald-600 text-white text-[8px] font-mono font-bold whitespace-nowrap">
                    {preset.defense.d3fendId} ACTIVE
                  </span>
                )}
                {node.compromised && (
                  <span className="absolute -top-2 right-1 px-1.5 py-0.2 rounded bg-rose-600 text-white text-[8px] font-mono font-bold">
                    COMPROMISED
                  </span>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
