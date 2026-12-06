import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Terminal, X, Play, Sparkles } from 'lucide-react';
import type { AttackTopologyPreset } from '@/data/attackTopologies';
import type { NetworkSimulationState } from '@/simulation/networkEngine';
import {
  executeNodeCliCommand,
  getSuggestedCommandsForNode,
} from '@/simulation/nodeCliEngine';

interface TerminalLine {
  id: string;
  kind: 'prompt' | 'output' | 'system';
  text: string;
}

interface NodeTerminalDrawerProps {
  simState: NetworkSimulationState;
  activeNodeId: string;
  onSelectNodeId: (nodeId: string) => void;
  preset?: AttackTopologyPreset;
  onApplyCommandResult: (
    nextState: NetworkSimulationState,
    meta: { spawnedPacket?: boolean; defenseChanged?: boolean }
  ) => void;
  onClose?: () => void;
  compact?: boolean;
}

export const NodeTerminalDrawer: React.FC<NodeTerminalDrawerProps> = ({
  simState,
  activeNodeId,
  onSelectNodeId,
  preset,
  onApplyCommandResult,
  onClose,
  compact = false,
}) => {
  const activeNode =
    simState.nodes.find((n) => n.id === activeNodeId) || simState.nodes[0];

  const [input, setInput] = useState('');
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const [lines, setLines] = useState<TerminalLine[]>([
    {
      id: 'init-1',
      kind: 'system',
      text: 'CyberSim Live Node Shell ready. Type "help" or click a suggested command below.',
    },
  ]);

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [lines]);

  const suggestedCommands = useMemo(() => {
    if (!activeNode) return [];
    return getSuggestedCommandsForNode(activeNode, simState, preset);
  }, [activeNode, simState, preset]);

  const runCommand = (raw: string) => {
    if (!activeNode) return;
    const cmdText = raw.trim();
    if (!cmdText) return;

    const result = executeNodeCliCommand(simState, activeNode.id, cmdText, preset);

    if (result.clearTerminal) {
      setLines([]);
      setInput('');
      return;
    }

    const ts = Date.now().toString(36);
    const promptLine: TerminalLine = {
      id: `p-${ts}`,
      kind: 'prompt',
      text: `root@${activeNode.hostname}:~# ${cmdText}`,
    };
    const outLines: TerminalLine[] = result.outputLines.map((txt, idx) => ({
      id: `o-${ts}-${idx}`,
      kind: 'output',
      text: txt,
    }));

    setLines((prev) => [...prev.slice(-120), promptLine, ...outLines]);
    setHistory((prev) => [cmdText, ...prev.slice(0, 39)]);
    setHistoryIdx(-1);
    setInput('');

    if (result.nextState !== simState || result.spawnedPacket || result.defenseChanged) {
      onApplyCommandResult(result.nextState, {
        spawnedPacket: result.spawnedPacket,
        defenseChanged: result.defenseChanged,
      });
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      runCommand(input);
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (history.length === 0) return;
      const nextIdx = Math.min(history.length - 1, historyIdx + 1);
      setHistoryIdx(nextIdx);
      setInput(history[nextIdx]);
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyIdx <= 0) {
        setHistoryIdx(-1);
        setInput('');
      } else {
        const nextIdx = historyIdx - 1;
        setHistoryIdx(nextIdx);
        setInput(history[nextIdx]);
      }
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      const parts = input.split(/\s+/);
      const last = parts[parts.length - 1] || '';
      if (!last) return;
      const match = simState.nodes.find(
        (n) =>
          n.ip.startsWith(last) ||
          n.hostname.toLowerCase().startsWith(last.toLowerCase())
      );
      if (match) {
        parts[parts.length - 1] = match.ip.startsWith(last) ? match.ip : match.hostname;
        setInput(parts.join(' '));
      }
    }
  };

  if (!activeNode) return null;

  return (
    <div className="terminal-surface rounded-xl bg-[#070b14] border border-cyan-500/35 overflow-hidden shadow-xl flex flex-col">
      {/* Top Bar: Title + Node Selector Pills */}
      <div className="px-3 py-2 bg-[#0d1424] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1.5 text-[11px] font-mono font-bold text-cyan-300 mr-1">
            <Terminal className="w-3.5 h-3.5" />
            <span>Live Node CLI</span>
          </span>
          {simState.nodes.map((node) => {
            const selected = node.id === activeNode.id;
            const isAtt = node.type === 'attacker';
            return (
              <button
                key={node.id}
                type="button"
                onClick={() => {
                  onSelectNodeId(node.id);
                  inputRef.current?.focus();
                }}
                className={`px-2 py-0.5 rounded-md font-mono text-[10px] border transition-colors ${
                  selected
                    ? isAtt
                      ? 'bg-rose-500/20 border-rose-400 text-rose-200 font-bold'
                      : 'bg-cyan-500/20 border-cyan-400 text-cyan-200 font-bold'
                    : 'bg-slate-900/90 border-slate-700 text-slate-400 hover:text-slate-200 hover:border-slate-500'
                }`}
              >
                {node.hostname} [{node.type}]
              </button>
            );
          })}
        </div>

        {onClose && (
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded bg-slate-900 border border-slate-700 text-slate-400 hover:text-white"
            title="Close Node Shell"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </div>

      {/* 1-Click Suggested Command Chips */}
      <div className="px-3 py-1.5 bg-[#090f1d] border-b border-slate-800/80 flex flex-wrap items-center gap-1.5">
        <span className="inline-flex items-center gap-1 text-[9.5px] font-mono uppercase text-slate-400 mr-1">
          <Sparkles className="w-3 h-3 text-amber-400" />
          <span>Suggested:</span>
        </span>
        {suggestedCommands.map((cmd) => (
          <button
            key={cmd}
            type="button"
            onClick={() => runCommand(cmd)}
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 border border-slate-700 hover:border-cyan-400/60 text-cyan-200 font-mono text-[10px] transition-colors"
            title="Click to run command"
          >
            <Play className="w-2.5 h-2.5 text-cyan-400" />
            <span>{cmd}</span>
          </button>
        ))}
      </div>

      {/* Terminal Output */}
      <div
        ref={scrollRef}
        onClick={() => inputRef.current?.focus()}
        className={`p-3 font-mono text-[11px] leading-relaxed overflow-y-auto space-y-0.5 cursor-text ${
          compact ? 'h-44' : 'h-56'
        }`}
      >
        {lines.map((line) => (
          <div
            key={line.id}
            className={
              line.kind === 'prompt'
                ? 'text-emerald-300 font-bold pt-1'
                : line.kind === 'system'
                  ? 'text-cyan-400/90 italic'
                  : line.text.includes('403 Forbidden') ||
                      line.text.includes('BLOCKED') ||
                      line.text.includes('filtered') ||
                      line.text.includes('100% packet loss')
                    ? 'text-amber-300 whitespace-pre-wrap'
                    : line.text.includes('200 OK') || line.text.includes('[OK]')
                      ? 'text-emerald-300 whitespace-pre-wrap'
                      : 'text-slate-200 whitespace-pre-wrap'
            }
          >
            {line.text}
          </div>
        ))}
      </div>

      {/* Command Input Prompt */}
      <div className="px-3 py-2 bg-[#0b1120] border-t border-slate-800 flex items-center gap-2 font-mono text-[11.5px]">
        <span className="text-emerald-400 font-bold shrink-0">
          root@{activeNode.hostname}:~#
        </span>
        <input
          ref={inputRef}
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Type nmap, curl, dig, ping, iptables, xdp-loader, spiffe-ctl, tcpdump... (Tab to complete IP)"
          className="flex-1 bg-transparent text-slate-100 placeholder:text-slate-500 focus:outline-none"
        />
      </div>
    </div>
  );
};
