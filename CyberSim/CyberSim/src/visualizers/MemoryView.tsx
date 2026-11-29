import React from 'react';
import { Cpu, ShieldCheck, AlertOctagon, ArrowUp, ArrowDown, Lock } from 'lucide-react';
import { MemoryCell } from '@/engine/types';
import { useLabStore } from '@/store/useLabStore';

interface MemoryViewProps {
  cells?: MemoryCell[];
}

export const MemoryView: React.FC<MemoryViewProps> = ({ cells: propCells }) => {
  const { events, defenses, simulationResult } = useLabStore();

  // Extract memory cells from latest memory VizEvent if available
  let storeCells: MemoryCell[] | null = null;
  for (let i = events.length - 1; i >= 0; i--) {
    if (events[i].type === 'memory') {
      storeCells = (events[i] as any).cells;
      break;
    }
  }

  const defaultCells: MemoryCell[] = [
    { address: '0x7fffffffe430', label: 'saved_rip (Return Address)', value: '0x004011d6 <vulnerable_fn+45>', compromised: false },
    { address: '0x7fffffffe428', label: 'saved_ebp (Frame Pointer)', value: '0x7fffffffe460', compromised: false },
    { address: '0x7fffffffe420', label: 'stack_canary [GUARD]', value: '0xdeadbeef1337cafe', compromised: false },
    { address: '0x7fffffffe400', label: 'buffer[0..31] (Local Array)', value: "'AAAAAAAAAAAAAAAA' (16B)", compromised: false },
  ];

  const cells = propCells || storeCells || defaultCells;
  const isCanaryActive = !!defenses['stack-canary'];
  const isBoundsActive = !!defenses['bounds-checking'];
  const isAslrActive = !!defenses['aslr'];
  const isDefended = isCanaryActive || isBoundsActive || isAslrActive;
  const isBreached = simulationResult?.success;

  return (
    <div className="h-full flex flex-col bg-cyber-canvas p-3 rounded-xl border border-cyber-border font-mono text-xs overflow-hidden select-text">
      {/* Header */}
      <div className="flex items-center justify-between pb-2 mb-2 border-b border-cyber-border shrink-0">
        <div className="flex items-center gap-2">
          <Cpu className="w-4 h-4 text-info" />
          <span className="text-white font-bold text-xs uppercase tracking-wider">
            Call Stack Frame Layout
          </span>
        </div>

        <div className="flex items-center gap-1.5 text-[10px]">
          {isDefended ? (
            <span className="flex items-center gap-1 text-defender px-2 py-0.5 rounded bg-defender/10 border border-defender/30 font-bold">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>STACK HARDENED</span>
            </span>
          ) : isBreached ? (
            <span className="flex items-center gap-1 text-attacker px-2 py-0.5 rounded bg-attacker/10 border border-attacker/30 font-bold">
              <AlertOctagon className="w-3.5 h-3.5 animate-pulse" />
              <span>CONTROL FLOW HIJACKED</span>
            </span>
          ) : (
            <span className="text-slate-500 font-mono">x86_64 Calling Convention</span>
          )}
        </div>
      </div>

      {/* Explanatory Legend / Arrow indicators */}
      <div className="flex items-center justify-between px-2 py-1 bg-cyber-panel/60 border border-cyber-border/40 rounded-lg text-[10px] text-slate-400 mb-2 shrink-0">
        <div className="flex items-center gap-1">
          <ArrowDown className="w-3 h-3 text-info" />
          <span>Call stack grows toward Low Memory</span>
        </div>
        <div className="flex items-center gap-1">
          <ArrowUp className="w-3 h-3 text-attacker" />
          <span>Buffer overwrite advances toward RIP</span>
        </div>
      </div>

      {/* Stack Cells List (Rendered high address to low address) */}
      <div className="space-y-2 flex-1 overflow-y-auto pr-1">
        {cells.map((cell, idx) => {
          let borderStyle = 'border-cyber-border bg-cyber-panel';
          let badge = null;

          if (cell.compromised) {
            borderStyle = 'border-attacker/60 bg-attacker/20 shadow-[0_0_12px_rgba(239,68,68,0.3)]';
            badge = (
              <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-attacker/30 text-red-300 border border-attacker/50">
                OVERWRITTEN
              </span>
            );
          } else if (cell.label?.includes('canary') && isCanaryActive) {
            borderStyle = 'border-defender/60 bg-defender/15';
            badge = (
              <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-defender/30 text-emerald-300 border border-defender/50 flex items-center gap-1">
                <Lock className="w-2.5 h-2.5" />
                <span>CANARY ARMED</span>
              </span>
            );
          }

          return (
            <div
              key={idx}
              className={`p-2.5 rounded-lg border transition-all ${borderStyle} flex flex-col gap-1`}
            >
              <div className="flex items-center justify-between text-[11px]">
                <div className="flex items-center gap-2">
                  <span className="text-slate-500 font-mono text-[10px]">{cell.address}</span>
                  <span className="text-white font-bold">{cell.label}</span>
                </div>
                {badge}
              </div>

              <div className="pt-1 flex items-center justify-between border-t border-cyber-border/40 text-xs">
                <span className="text-slate-400 text-[10px]">Value in RAM:</span>
                <span
                  className={`font-mono font-bold truncate max-w-[240px] ${
                    cell.compromised ? 'text-red-300' : 'text-cyan-300'
                  }`}
                  title={cell.value}
                >
                  {cell.value}
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
