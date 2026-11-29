import React from 'react';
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
import { Activity, ShieldAlert, Wifi, Server } from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';

export const MetricsChart: React.FC = () => {
  const { simulationResult, defenses, currentStep } = useLabStore();

  const isAttacking = simulationResult?.success;
  const isProtected = Object.values(defenses).some(Boolean);

  // Generate dynamic metric history based on current simulation step and outcome
  const chartData = [
    { time: '00:00', throughput: 15, latency: 2, dropped: 0 },
    { time: '00:01', throughput: 45, latency: 4, dropped: 0 },
    {
      time: '00:02',
      throughput: isAttacking ? 650 : isProtected ? 80 : 35,
      latency: isAttacking ? 85 : isProtected ? 5 : 4,
      dropped: isProtected ? 24 : 0,
    },
    {
      time: '00:03',
      throughput: isAttacking ? 1200 : isProtected ? 120 : 50,
      latency: isAttacking ? 450 : isProtected ? 6 : 5,
      dropped: isProtected ? 85 : isAttacking ? 12 : 0,
    },
    {
      time: '00:04',
      throughput: isAttacking ? 1450 : isProtected ? 90 : 40,
      latency: isAttacking ? 820 : isProtected ? 5 : 3,
      dropped: isProtected ? 140 : isAttacking ? 35 : 0,
    },
  ];

  return (
    <div className="h-full flex flex-col bg-cyber-canvas p-3 rounded-lg border border-cyber-border font-mono text-xs overflow-y-auto">
      <div className="flex items-center justify-between pb-2 mb-3 border-b border-cyber-border shrink-0">
        <div className="flex items-center gap-2 text-info font-bold text-[11px] uppercase tracking-wider">
          <Activity className="w-3.5 h-3.5 text-info" />
          <span>Real-Time Network Telemetry & Traffic Velocity</span>
        </div>
        <div className="flex items-center gap-2 text-[10px]">
          <span className="flex items-center gap-1 text-slate-400">
            <Wifi className="w-3 h-3 text-info" />
            <span>Step {currentStep}</span>
          </span>
          {isAttacking ? (
            <span className="px-2 py-0.5 rounded bg-attacker/20 border border-attacker/40 text-attacker font-bold">
              High Traffic Anomaly
            </span>
          ) : isProtected ? (
            <span className="px-2 py-0.5 rounded bg-defender/20 border border-defender/40 text-defender font-bold">
              Ingress Filtered
            </span>
          ) : (
            <span className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border text-slate-400">
              Normal Baseline
            </span>
          )}
        </div>
      </div>

      {/* KPI Stat Cards */}
      <div className="grid grid-cols-3 gap-2 mb-3 shrink-0">
        <div className="p-2.5 rounded bg-cyber-panel border border-cyber-border">
          <div className="text-[10px] text-slate-500 uppercase">Throughput</div>
          <div className={`text-sm font-bold font-mono mt-0.5 ${isAttacking ? 'text-attacker' : 'text-info'}`}>
            {isAttacking ? '1,450 pkts/s' : isProtected ? '90 pkts/s' : '40 pkts/s'}
          </div>
        </div>
        <div className="p-2.5 rounded bg-cyber-panel border border-cyber-border">
          <div className="text-[10px] text-slate-500 uppercase">Network Latency</div>
          <div className={`text-sm font-bold font-mono mt-0.5 ${isAttacking ? 'text-attacker' : 'text-slate-200'}`}>
            {isAttacking ? '820 ms (Congested)' : '3 ms'}
          </div>
        </div>
        <div className="p-2.5 rounded bg-cyber-panel border border-cyber-border">
          <div className="text-[10px] text-slate-500 uppercase">Packets Dropped</div>
          <div className={`text-sm font-bold font-mono mt-0.5 ${isProtected ? 'text-defender' : 'text-slate-400'}`}>
            {isProtected ? '140 pkts' : '0 pkts'}
          </div>
        </div>
      </div>

      {/* Interactive Recharts Graph */}
      <div className="flex-1 min-h-[160px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={chartData} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
            <defs>
              <linearGradient id="throughputGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor={isAttacking ? '#ef4444' : '#0ea5e9'} stopOpacity={0.4} />
                <stop offset="95%" stopColor={isAttacking ? '#ef4444' : '#0ea5e9'} stopOpacity={0.0} />
              </linearGradient>
              <linearGradient id="droppedGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#10b981" stopOpacity={0.4} />
                <stop offset="95%" stopColor="#10b981" stopOpacity={0.0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#232d3f" />
            <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 10 }} />
            <YAxis stroke="#64748b" tick={{ fontSize: 10 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: '#131924',
                borderColor: '#232d3f',
                borderRadius: '8px',
                fontSize: '11px',
                fontFamily: 'monospace',
              }}
            />
            <Legend wrapperStyle={{ fontSize: '10px', paddingTop: '4px' }} />
            <Area
              type="monotone"
              dataKey="throughput"
              name="Throughput (pkts/s)"
              stroke={isAttacking ? '#ef4444' : '#0ea5e9'}
              fillOpacity={1}
              fill="url(#throughputGrad)"
            />
            <Area
              type="monotone"
              dataKey="dropped"
              name="Dropped Packets"
              stroke="#10b981"
              fillOpacity={1}
              fill="url(#droppedGrad)"
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
};
