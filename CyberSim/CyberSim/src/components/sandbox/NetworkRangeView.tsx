import React, { useState, useMemo, useCallback } from 'react';
import ReactFlow, {
  Background,
  Controls,
  Node,
  Edge,
  applyNodeChanges,
  applyEdgeChanges,
  addEdge,
  Connection,
  NodeChange,
  EdgeChange,
} from 'reactflow';
import 'reactflow/dist/style.css';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Laptop,
  Server,
  Database,
  Radio,
  Network as NetworkIcon,
  Play,
  RotateCcw,
  Plus,
  Trash2,
  Activity,
  Layers,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-react';
import {
  RangeNodeData,
  RangeAclRule,
  RangeAttackType,
  RangeSimulationResult,
  defaultAclRules,
  rangePresets,
  runRangeSimulation,
} from '@/simulators/rangeSim';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  Legend,
} from 'recharts';

// Custom device node component
const RangeDeviceNode = ({ data }: { data: RangeNodeData }) => {
  const { label, role, ip, type, status } = data;

  const iconMap: Record<string, React.ComponentType<{ className?: string }>> = {
    attacker: Laptop,
    client: Laptop,
    switch: Radio,
    router: NetworkIcon,
    firewall: Shield,
    dns: Database,
    web: Server,
    db: Database,
  };

  const Icon = iconMap[type] || Server;

  let borderColor = 'border-cyber-border';
  let bgColor = 'bg-cyber-panel';
  let iconColor = 'text-info';

  if (status === 'compromised') {
    borderColor = 'border-attacker shadow-[0_0_12px_rgba(239,68,68,0.5)]';
    bgColor = 'bg-red-950/30';
    iconColor = 'text-attacker';
  } else if (status === 'protected') {
    borderColor = 'border-defender shadow-[0_0_12px_rgba(16,185,129,0.4)]';
    bgColor = 'bg-emerald-950/30';
    iconColor = 'text-defender';
  }

  return (
    <div
      className={`px-3 py-2 rounded-xl border-2 ${borderColor} ${bgColor} min-w-[130px] font-mono select-none shadow-md`}
    >
      <div className="flex items-center gap-2">
        <div className={`p-1.5 rounded-lg bg-black/40 ${iconColor}`}>
          <Icon className="w-4 h-4" />
        </div>
        <div className="truncate">
          <div className="text-[11px] font-bold text-white truncate">{label}</div>
          <div className="text-[9px] text-slate-400 uppercase tracking-wider">{role}</div>
        </div>
      </div>
      <div className="mt-1 pt-1 border-t border-cyber-border/60 text-[9px] text-slate-400 flex items-center justify-between">
        <span>{ip}</span>
        {status === 'protected' && <ShieldCheck className="w-3 h-3 text-defender" />}
        {status === 'compromised' && <span className="w-2 h-2 rounded-full bg-attacker animate-ping" />}
      </div>
    </div>
  );
};

const nodeTypes = {
  device: RangeDeviceNode,
};

export const NetworkRangeView: React.FC = () => {
  // Convert enterprise preset into ReactFlow nodes
  const initialNodes: Node<RangeNodeData>[] = rangePresets.enterprise.nodes.map((n, idx) => ({
    id: n.id,
    type: 'device',
    position: { x: 40 + (idx % 4) * 190, y: 30 + Math.floor(idx / 4) * 140 },
    data: n,
  }));

  const initialEdges: Edge[] = rangePresets.enterprise.edges.map((e) => ({
    ...e,
    animated: true,
    style: { stroke: '#0ea5e9', strokeWidth: 2 },
  }));

  const [nodes, setNodes] = useState<Node<RangeNodeData>[]>(initialNodes);
  const [edges, setEdges] = useState<Edge[]>(initialEdges);
  const [aclRules, setAclRules] = useState<RangeAclRule[]>([...defaultAclRules]);

  // Attack execution state
  const [sourceNodeId, setSourceNodeId] = useState<string>('att-1');
  const [targetNodeId, setTargetNodeId] = useState<string>('web-1');
  const [attackType, setAttackType] = useState<RangeAttackType>('syn-flood');
  const [simResult, setSimResult] = useState<RangeSimulationResult | null>(null);

  // New rule form
  const [newAction, setNewAction] = useState<'ALLOW' | 'DENY'>('DENY');
  const [newSrcIp, setNewSrcIp] = useState('*');
  const [newDstPort, setNewDstPort] = useState('80');
  const [newProto, setNewProto] = useState<'TCP' | 'UDP' | 'ICMP' | 'ANY'>('TCP');
  const [newDesc, setNewDesc] = useState('');

  const onNodesChange = useCallback(
    (changes: NodeChange[]) => setNodes((nds) => applyNodeChanges(changes, nds)),
    []
  );

  const onEdgesChange = useCallback(
    (changes: EdgeChange[]) => setEdges((eds) => applyEdgeChanges(changes, eds)),
    []
  );

  const onConnect = useCallback(
    (params: Connection) =>
      setEdges((eds) => addEdge({ ...params, animated: true, style: { stroke: '#0ea5e9', strokeWidth: 2 } }, eds)),
    []
  );

  const handleLoadPreset = (presetKey: 'enterprise' | 'flat') => {
    const preset = rangePresets[presetKey];
    const newNds: Node<RangeNodeData>[] = preset.nodes.map((n, idx) => ({
      id: n.id,
      type: 'device',
      position: { x: 40 + (idx % 3) * 220, y: 30 + Math.floor(idx / 3) * 150 },
      data: n,
    }));
    const newEds: Edge[] = preset.edges.map((e) => ({
      ...e,
      animated: true,
      style: { stroke: '#0ea5e9', strokeWidth: 2 },
    }));
    setNodes(newNds);
    setEdges(newEds);
    setSimResult(null);
  };

  const handleAddNode = (type: RangeNodeData['type']) => {
    const id = `${type}-${Date.now().toString(36)}`;
    const ipSuffix = Math.floor(Math.random() * 200 + 10);
    const newNode: Node<RangeNodeData> = {
      id,
      type: 'device',
      position: { x: 100 + Math.random() * 150, y: 80 + Math.random() * 150 },
      data: {
        id,
        label: `Custom ${type.toUpperCase()}`,
        role: `User Node (${type})`,
        ip: `192.168.1.${ipSuffix}`,
        type,
        status: 'normal',
      },
    };
    setNodes((prev) => [...prev, newNode]);
  };

  const handleLaunchAttack = () => {
    const src = nodes.find((n) => n.id === sourceNodeId)?.data;
    const tgt = nodes.find((n) => n.id === targetNodeId)?.data;
    if (!src || !tgt) return;

    const res = runRangeSimulation(src, tgt, attackType, aclRules);
    setSimResult(res);

    // Update node statuses in canvas
    setNodes((prev) =>
      prev.map((n) => {
        if (n.id === src.id) {
          return { ...n, data: { ...n.data, status: 'compromised' } };
        }
        if (n.id === tgt.id) {
          return { ...n, data: { ...n.data, status: res.blocked ? 'protected' : 'compromised' } };
        }
        if (n.id === 'fw-1') {
          return { ...n, data: { ...n.data, status: 'protected' } };
        }
        return { ...n, data: { ...n.data, status: 'normal' } };
      })
    );

    // Update edge styling
    setEdges((prev) =>
      prev.map((e) => ({
        ...e,
        style: {
          stroke: res.blocked ? '#10b981' : '#ef4444',
          strokeWidth: 2.5,
        },
      }))
    );
  };

  const handleAddAclRule = (e: React.FormEvent) => {
    e.preventDefault();
    const rule: RangeAclRule = {
      id: `rule-${Date.now()}`,
      action: newAction,
      srcIp: newSrcIp.trim() || '*',
      dstPort: newDstPort.trim() || '*',
      protocol: newProto,
      description: newDesc.trim() || `${newAction} ${newSrcIp}:${newDstPort} (${newProto})`,
    };
    setAclRules((prev) => [...prev, rule]);
    setNewDesc('');
  };

  const handleDeleteAclRule = (id: string) => {
    setAclRules((prev) => prev.filter((r) => r.id !== id));
  };

  return (
    <div className="space-y-6 select-text">
      {/* Simulation Launcher & Preset Control Bar */}
      <div className="rounded-xl border border-cyber-border bg-cyber-panel p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-4 shadow-md font-mono text-xs">
        {/* Source, Target, Attack selection */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Attacker Source:</span>
            <select
              value={sourceNodeId}
              onChange={(e) => setSourceNodeId(e.target.value)}
              className="bg-cyber-card border border-cyber-border px-2 py-1 rounded text-white font-mono text-xs outline-none"
            >
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.data.label} ({n.data.ip})
                </option>
              ))}
            </select>
          </div>

          <div className="text-slate-600 hidden sm:block">➔</div>

          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Target Host:</span>
            <select
              value={targetNodeId}
              onChange={(e) => setTargetNodeId(e.target.value)}
              className="bg-cyber-card border border-cyber-border px-2 py-1 rounded text-white font-mono text-xs outline-none"
            >
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.data.label} ({n.data.ip})
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <span className="text-slate-400">Vector:</span>
            <select
              value={attackType}
              onChange={(e) => setAttackType(e.target.value as RangeAttackType)}
              className="bg-cyber-card border border-cyber-border px-2 py-1 rounded text-white font-mono text-xs outline-none"
            >
              <option value="syn-flood">TCP SYN Flood (DoS)</option>
              <option value="port-scan">TCP Port Scan (Recon)</option>
              <option value="brute-force">SSH Brute Force</option>
              <option value="sqli">HTTP SQL Injection</option>
              <option value="arp-spoof">ARP Cache Poisoning</option>
            </select>
          </div>

          <button
            onClick={handleLaunchAttack}
            className="flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-attacker text-white hover:bg-attacker/90 font-bold transition-all shadow-md shrink-0"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>Launch Attack Simulation</span>
          </button>
        </div>

        {/* Presets and Add Nodes */}
        <div className="flex items-center gap-2">
          <span className="text-slate-500">Presets:</span>
          <button
            onClick={() => handleLoadPreset('enterprise')}
            className="px-2 py-1 rounded bg-cyber-card hover:bg-cyber-canvas border border-cyber-border text-slate-300 hover:text-white"
          >
            Enterprise DMZ
          </button>
          <button
            onClick={() => handleLoadPreset('flat')}
            className="px-2 py-1 rounded bg-cyber-card hover:bg-cyber-canvas border border-cyber-border text-slate-300 hover:text-white"
          >
            Flat SOHO
          </button>

          <span className="text-slate-600">|</span>

          <button
            onClick={() => handleAddNode('web')}
            className="flex items-center gap-1 px-2 py-1 rounded bg-info/10 border border-info/30 text-info hover:bg-info/20"
          >
            <Plus className="w-3 h-3" />
            <span>Add Host</span>
          </button>
        </div>
      </div>

      {/* Simulation Outcome Banner */}
      {simResult && (
        <div
          className={`p-3 rounded-xl border flex items-center justify-between gap-3 font-mono text-xs animate-fade-in ${
            simResult.blocked
              ? 'bg-emerald-950/30 border-defender/50 text-emerald-200'
              : 'bg-red-950/30 border-attacker/50 text-red-200'
          }`}
        >
          <div className="flex items-center gap-2">
            {simResult.blocked ? (
              <ShieldCheck className="w-5 h-5 text-defender shrink-0" />
            ) : (
              <AlertTriangle className="w-5 h-5 text-attacker shrink-0" />
            )}
            <div>
              <div className="font-bold">
                {simResult.blocked
                  ? 'ATTACK BLOCKED BY FIREWALL PERIMETER ACL RULE'
                  : 'ATTACK TRAFFIC ROUTED SUCCESSFULLY — TARGET COMPROMISED'}
              </div>
              <div className="text-[11px] opacity-80 mt-0.5">
                {simResult.logs[simResult.logs.length - 1]}
              </div>
            </div>
          </div>
          <span className="font-bold text-[11px] shrink-0">
            {simResult.blocked
              ? `Neutralized (100% Dropped)`
              : `Throughput: ${simResult.packetsSent} pps`}
          </span>
        </div>
      )}

      {/* Canvas & Telemetry Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left 8 Cols: Interactive React Flow Cyber Range Canvas */}
        <div className="lg:col-span-8 rounded-xl border border-cyber-border bg-slate-950 h-[480px] relative overflow-hidden shadow-2xl">
          <div className="absolute top-2 left-3 z-10 bg-cyber-panel/90 backdrop-blur-md px-3 py-1 rounded-lg border border-cyber-border font-mono text-xs flex items-center gap-2">
            <Layers className="w-3.5 h-3.5 text-info" />
            <span className="text-white font-bold">Interactive Topology Range</span>
            <span className="text-slate-500">| Drag nodes or connect links</span>
          </div>

          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onConnect={onConnect}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.2 }}
          >
            <Background color="#232d3f" gap={20} size={1} />
            <Controls className="bg-cyber-panel border-cyber-border fill-slate-300" />
          </ReactFlow>
        </div>

        {/* Right 4 Cols: Live Telemetry Metrics */}
        <div className="lg:col-span-4 rounded-xl border border-cyber-border bg-cyber-panel p-4 flex flex-col h-[480px]">
          <div className="flex items-center justify-between pb-2 border-b border-cyber-border shrink-0">
            <div className="flex items-center gap-1.5 font-mono text-xs font-bold uppercase text-info">
              <Activity className="w-4 h-4 text-info" />
              <span>Range Telemetry Stream</span>
            </div>
            <span className="text-[10px] font-mono text-slate-500">Live Velocity</span>
          </div>

          <div className="flex-1 w-full min-h-0 pt-3">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={
                  simResult?.metricsData || [
                    { time: '14:00', throughput: 12, latency: 1.2, dropped: 0 },
                    { time: '14:01', throughput: 45, latency: 2.1, dropped: 0 },
                    { time: '14:02', throughput: 30, latency: 1.8, dropped: 0 },
                  ]
                }
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#232d3f" />
                <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 10 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#131924',
                    border: '1px solid #232d3f',
                    borderRadius: '8px',
                    fontSize: '11px',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="throughput"
                  stroke="#0ea5e9"
                  fill="#0ea5e9"
                  fillOpacity={0.2}
                  name="Packets/sec"
                />
                <Area
                  type="monotone"
                  dataKey="dropped"
                  stroke="#ef4444"
                  fill="#ef4444"
                  fillOpacity={0.3}
                  name="ACL Drops"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          {/* Event Logs list */}
          <div className="h-32 border-t border-cyber-border mt-2 pt-2 overflow-y-auto font-mono text-[11px] space-y-1 text-slate-400">
            {(simResult?.logs || ['Awaiting attack launch...']).map((log, i) => (
              <div key={i} className="truncate">
                {log}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Interactive Firewall ACL Rule Manager */}
      <div className="rounded-xl border border-cyber-border bg-cyber-panel p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-cyber-border pb-3">
          <div>
            <h3 className="font-bold text-white text-sm flex items-center gap-2">
              <Shield className="w-4 h-4 text-defender" />
              <span>Firewall Access Control List (ACL) Rules</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Rules are evaluated top-down. Packets matching a DENY rule are dropped at the perimeter before reaching internal nodes.
            </p>
          </div>
          <span className="text-xs font-mono font-bold text-defender bg-defender/10 px-2.5 py-1 rounded-lg border border-defender/30 self-start sm:self-auto">
            {aclRules.length} Active Rules
          </span>
        </div>

        {/* Add Rule Form */}
        <form
          onSubmit={handleAddAclRule}
          className="grid grid-cols-1 sm:grid-cols-6 gap-2 p-3 rounded-lg bg-cyber-card border border-cyber-border font-mono text-xs"
        >
          <div>
            <label className="block text-[10px] text-slate-400 mb-1">Action</label>
            <select
              value={newAction}
              onChange={(e) => setNewAction(e.target.value as any)}
              className="w-full bg-cyber-panel border border-cyber-border p-1.5 rounded text-white outline-none"
            >
              <option value="DENY">DENY (Drop)</option>
              <option value="ALLOW">ALLOW (Pass)</option>
            </select>
          </div>

          <div>
            <label className="block text-[10px] text-slate-400 mb-1">Source IP (* = Any)</label>
            <input
              type="text"
              value={newSrcIp}
              onChange={(e) => setNewSrcIp(e.target.value)}
              placeholder="*"
              className="w-full bg-cyber-panel border border-cyber-border p-1.5 rounded text-white outline-none"
            />
          </div>

          <div>
            <label className="block text-[10px] text-slate-400 mb-1">Dest Port (* = Any)</label>
            <input
              type="text"
              value={newDstPort}
              onChange={(e) => setNewDstPort(e.target.value)}
              placeholder="80, 22, *"
              className="w-full bg-cyber-panel border border-cyber-border p-1.5 rounded text-white outline-none"
            />
          </div>

          <div>
            <label className="block text-[10px] text-slate-400 mb-1">Protocol</label>
            <select
              value={newProto}
              onChange={(e) => setNewProto(e.target.value as any)}
              className="w-full bg-cyber-panel border border-cyber-border p-1.5 rounded text-white outline-none"
            >
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
              <option value="ANY">ANY</option>
            </select>
          </div>

          <div className="sm:col-span-2 flex items-end gap-2">
            <div className="flex-1">
              <label className="block text-[10px] text-slate-400 mb-1">Rule Policy Description</label>
              <input
                type="text"
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                placeholder="e.g. Block external SQLi probes"
                className="w-full bg-cyber-panel border border-cyber-border p-1.5 rounded text-white outline-none"
              />
            </div>
            <button
              type="submit"
              className="px-3 py-1.5 rounded bg-info hover:bg-info/90 text-white font-bold flex items-center gap-1 shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Rule</span>
            </button>
          </div>
        </form>

        {/* Rules Table */}
        <div className="border border-cyber-border rounded-lg overflow-x-auto bg-cyber-canvas">
          <table className="w-full text-xs text-left font-mono">
            <thead className="bg-cyber-card text-slate-400 border-b border-cyber-border text-[10px] uppercase">
              <tr>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2">Source IP</th>
                <th className="px-3 py-2">Dest Port</th>
                <th className="px-3 py-2">Protocol</th>
                <th className="px-3 py-2">Description</th>
                <th className="px-3 py-2 text-right">Delete</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border/60">
              {aclRules.map((r) => (
                <tr key={r.id} className="hover:bg-cyber-panel/60">
                  <td className="px-3 py-2">
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        r.action === 'ALLOW'
                          ? 'bg-defender/10 text-defender border border-defender/30'
                          : 'bg-attacker/10 text-attacker border border-attacker/30'
                      }`}
                    >
                      {r.action}
                    </span>
                  </td>
                  <td className="px-3 py-2 text-slate-200">{r.srcIp}</td>
                  <td className="px-3 py-2 text-slate-200">{r.dstPort}</td>
                  <td className="px-3 py-2 text-slate-200">{r.protocol}</td>
                  <td className="px-3 py-2 text-slate-400">{r.description || '-'}</td>
                  <td className="px-3 py-2 text-right">
                    <button
                      onClick={() => handleDeleteAclRule(r.id)}
                      className="p-1 rounded hover:bg-red-950/40 text-slate-500 hover:text-attacker transition-colors"
                      title="Delete ACL Rule"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
