import React from 'react';
import {
  CROWN_JEWEL_NODE_TYPES,
  MAX_EXFIL_MB,
  NodeTelemetryMetrics,
} from '@/simulation/telemetryMetrics';
import type { HardwareType } from '@/simulation/networkEngine';

interface NodeTelemetryBarsProps {
  nodeType: HardwareType;
  metrics?: NodeTelemetryMetrics;
}

function barColor(pct: number): string {
  if (pct > 85) return 'bg-rose-500 animate-pulse';
  if (pct >= 60) return 'bg-amber-400';
  return 'bg-emerald-400';
}

export const NodeTelemetryBars: React.FC<NodeTelemetryBarsProps> = ({
  nodeType,
  metrics,
}) => {
  if (!metrics) return null;
  const isCrownJewel = CROWN_JEWEL_NODE_TYPES.has(nodeType);

  return (
    <>
      {/* Crown-Jewel Data Exfiltration Meter above node */}
      {isCrownJewel && metrics.exfiltratedMb > 0 && (
        <span className="absolute -top-3.5 left-1/2 -translate-x-1/2 px-1.5 py-0.5 rounded bg-rose-950 border border-rose-400 text-rose-200 text-[8px] font-mono font-bold whitespace-nowrap shadow-md">
          EXFIL: {metrics.exfiltratedMb.toFixed(1)} / {MAX_EXFIL_MB} MB
        </span>
      )}

      {/* Compact CPU & CONN Micro-Telemetry Bars along bottom edge */}
      <div
        className="absolute bottom-0.5 left-2 right-2 flex items-center gap-1.5 pointer-events-none"
        title={`CPU ${metrics.cpuPercent}% • CONN ${metrics.connPoolPercent}% • RTT ${metrics.latencyMs}ms`}
      >
        <div className="flex-1 flex items-center gap-1">
          <span className="text-[7px] font-mono text-slate-400">CPU</span>
          <div className="flex-1 h-1 rounded-full bg-slate-800 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-200 ${barColor(
                metrics.cpuPercent
              )}`}
              style={{ width: `${Math.min(100, metrics.cpuPercent)}%` }}
            />
          </div>
        </div>
        <div className="flex-1 flex items-center gap-1">
          <span className="text-[7px] font-mono text-slate-400">CONN</span>
          <div className="flex-1 h-1 rounded-full bg-slate-800 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-200 ${barColor(
                metrics.connPoolPercent
              )}`}
              style={{ width: `${Math.min(100, metrics.connPoolPercent)}%` }}
            />
          </div>
        </div>
      </div>
    </>
  );
};
