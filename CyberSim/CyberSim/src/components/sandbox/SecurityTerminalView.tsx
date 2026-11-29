import React, { useState, useRef, useEffect } from 'react';
import {
  Terminal as TerminalIcon,
  Shield,
  Crosshair,
  ShieldCheck,
  RotateCcw,
  Trash2,
  HelpCircle,
  Activity,
  Layers,
} from 'lucide-react';
import {
  TerminalNetState,
  initialTerminalNetState,
  executeTerminalCommand,
} from '@/simulators/terminalSim';

interface TerminalLine {
  id: string;
  role: 'attacker' | 'defender';
  command?: string;
  output: string;
  timestamp: string;
}

export const SecurityTerminalView: React.FC = () => {
  const [role, setRole] = useState<'attacker' | 'defender'>('attacker');
  const [netState, setNetState] = useState<TerminalNetState>(initialTerminalNetState);

  // Command history per role
  const [inputVal, setInputVal] = useState('');
  const [historyIndex, setHistoryIndex] = useState<number>(-1);
  const [cmdHistory, setCmdHistory] = useState<Record<'attacker' | 'defender', string[]>>({
    attacker: ['nmap -sV 192.168.1.50', 'curl http://192.168.1.50/'],
    defender: ['ufw status', 'netstat -tulnp'],
  });

  // Terminal scroll lines
  const [lines, setLines] = useState<TerminalLine[]>([
    {
      id: 'init-1',
      role: 'attacker',
      output: `CyberSim Interactive Security Terminal v1.0
Type 'help' for available offensive tools or switch to 'defender@firewall' to configure perimeter rules.`,
      timestamp: '14:00',
    },
  ]);

  const terminalEndRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [lines]);

  const handleRunCommand = (cmdToRun?: string) => {
    const command = (cmdToRun !== undefined ? cmdToRun : inputVal).trim();
    if (!command) return;

    if (command.toLowerCase() === 'clear') {
      setLines([]);
      setInputVal('');
      setHistoryIndex(-1);
      return;
    }

    // Execute command against shared virtual network state
    const { output, newState } = executeTerminalCommand(role, command, netState);
    setNetState(newState);

    const now = new Date().toISOString().slice(11, 19);
    setLines((prev) => [
      ...prev,
      {
        id: `line-${Date.now()}-${Math.random()}`,
        role,
        command,
        output,
        timestamp: now,
      },
    ]);

    // Save into history
    setCmdHistory((prev) => ({
      ...prev,
      [role]: [...prev[role].filter((c) => c !== command), command],
    }));

    setInputVal('');
    setHistoryIndex(-1);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    const currentHist = cmdHistory[role];
    if (e.key === 'Enter') {
      e.preventDefault();
      handleRunCommand();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (currentHist.length === 0) return;
      const nextIdx = historyIndex === -1 ? currentHist.length - 1 : Math.max(0, historyIndex - 1);
      setHistoryIndex(nextIdx);
      setInputVal(currentHist[nextIdx]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (currentHist.length === 0 || historyIndex === -1) return;
      const nextIdx = historyIndex + 1;
      if (nextIdx >= currentHist.length) {
        setHistoryIndex(-1);
        setInputVal('');
      } else {
        setHistoryIndex(nextIdx);
        setInputVal(currentHist[nextIdx]);
      }
    }
  };

  const handleResetNetwork = () => {
    setNetState(initialTerminalNetState);
    setLines((prev) => [
      ...prev,
      {
        id: `reset-${Date.now()}`,
        role,
        output: '[RESET] Shared virtual network state restored: all ports open, IP bans cleared.',
        timestamp: new Date().toISOString().slice(11, 19),
      },
    ]);
  };

  const attackerQuickCmds = [
    'nmap -sV 192.168.1.50',
    "curl http://192.168.1.50/login?user=admin'--",
    'hydra -l admin -P wordlist 192.168.1.50',
    'ping 192.168.1.50',
    'ifconfig',
  ];

  const defenderQuickCmds = [
    'ufw status',
    'ufw deny 80',
    'ufw deny 22',
    'fail2ban-client status',
    'fail2ban-client set sshd banip 192.168.1.100',
    'tail /var/log/auth.log',
  ];

  return (
    <div className="space-y-4 select-text">
      {/* Top Shared Virtual Subnet Status HUD */}
      <div className="rounded-xl border border-cyber-border bg-cyber-panel p-4 flex flex-col md:flex-row md:items-center justify-between gap-4 font-mono text-xs shadow-md">
        <div className="flex flex-wrap items-center gap-4">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-attacker animate-pulse" />
            <span className="text-slate-400">Attacker Host:</span>
            <span className="font-bold text-white">{netState.attackerIp}</span>
          </div>

          <div className="text-slate-600 hidden sm:block">➔</div>

          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-defender" />
            <span className="text-slate-400">Gateway / Firewall:</span>
            <span className="font-bold text-white">{netState.gatewayIp}</span>
          </div>

          <div className="text-slate-600 hidden sm:block">➔</div>

          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-info" />
            <span className="text-slate-400">Target Server:</span>
            <span className="font-bold text-white">{netState.targetIp}</span>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 bg-cyber-card px-2.5 py-1 rounded-lg border border-cyber-border text-[11px]">
            <span className="text-slate-400">Denied Ports:</span>
            {netState.blockedPorts.length > 0 ? (
              <span className="font-bold text-attacker">[{netState.blockedPorts.join(', ')}]</span>
            ) : (
              <span className="text-slate-500">None</span>
            )}
          </div>

          <div className="flex items-center gap-2 bg-cyber-card px-2.5 py-1 rounded-lg border border-cyber-border text-[11px]">
            <span className="text-slate-400">Banned IPs:</span>
            {netState.bannedIps.length > 0 ? (
              <span className="font-bold text-attacker">{netState.bannedIps.join(', ')}</span>
            ) : (
              <span className="text-defender font-bold">0 Active Bans</span>
            )}
          </div>

          <button
            onClick={handleResetNetwork}
            className="flex items-center gap-1 px-2.5 py-1 rounded bg-cyber-card hover:bg-cyber-canvas border border-cyber-border text-slate-300 hover:text-white transition-all text-[11px]"
            title="Reset virtual network and firewall rules"
          >
            <RotateCcw className="w-3.5 h-3.5 text-slate-400" />
            <span>Reset Net</span>
          </button>
        </div>
      </div>

      {/* Terminal Container */}
      <div className="rounded-xl border border-cyber-border bg-slate-950 shadow-2xl overflow-hidden flex flex-col h-[540px]">
        {/* Terminal Tab Bar */}
        <div className="bg-cyber-card px-4 py-2 border-b border-cyber-border flex items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                setRole('attacker');
                inputRef.current?.focus();
              }}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-mono font-bold transition-all ${
                role === 'attacker'
                  ? 'bg-attacker/20 text-attacker border border-attacker/50 shadow-sm'
                  : 'text-slate-400 hover:text-white hover:bg-cyber-panel'
              }`}
            >
              <Crosshair className="w-3.5 h-3.5" />
              <span>attacker@cybersim:~$ (Red Team)</span>
            </button>

            <button
              onClick={() => {
                setRole('defender');
                inputRef.current?.focus();
              }}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-mono font-bold transition-all ${
                role === 'defender'
                  ? 'bg-defender/20 text-defender border border-defender/50 shadow-sm'
                  : 'text-slate-400 hover:text-white hover:bg-cyber-panel'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>defender@firewall:~$ (Blue Team)</span>
            </button>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setLines([])}
              className="p-1.5 rounded hover:bg-cyber-panel text-slate-400 hover:text-white transition-colors"
              title="Clear terminal screen"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Quick Command Bar */}
        <div className="bg-cyber-panel/60 px-4 py-1.5 border-b border-cyber-border flex items-center gap-2 overflow-x-auto text-[11px] font-mono">
          <span className="text-slate-500 shrink-0">Quick Run:</span>
          {(role === 'attacker' ? attackerQuickCmds : defenderQuickCmds).map((c) => (
            <button
              key={c}
              onClick={() => handleRunCommand(c)}
              className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border hover:border-info text-slate-300 hover:text-white transition-colors shrink-0"
            >
              {c}
            </button>
          ))}
        </div>

        {/* Terminal Body */}
        <div
          onClick={() => inputRef.current?.focus()}
          className="flex-1 p-4 font-mono text-xs overflow-y-auto space-y-3 cursor-text text-slate-200 leading-relaxed"
        >
          {lines.map((l) => (
            <div key={l.id} className="space-y-1">
              {l.command && (
                <div className="flex items-center gap-2">
                  <span
                    className={`font-bold ${
                      l.role === 'attacker' ? 'text-attacker' : 'text-defender'
                    }`}
                  >
                    {l.role === 'attacker' ? 'attacker@cybersim:~$' : 'defender@firewall:~$'}
                  </span>
                  <span className="text-white font-semibold">{l.command}</span>
                  <span className="text-[10px] text-slate-600 ml-auto">{l.timestamp}</span>
                </div>
              )}
              <pre className="text-slate-300 whitespace-pre-wrap font-mono pl-3 border-l-2 border-cyber-border/40">
                {l.output}
              </pre>
            </div>
          ))}
          <div ref={terminalEndRef} />
        </div>

        {/* Terminal Command Input Prompt */}
        <div className="p-3 bg-cyber-card/80 border-t border-cyber-border flex items-center gap-2 font-mono text-xs">
          <span
            className={`font-bold shrink-0 ${
              role === 'attacker' ? 'text-attacker' : 'text-defender'
            }`}
          >
            {role === 'attacker' ? 'attacker@cybersim:~$' : 'defender@firewall:~$'}
          </span>
          <input
            ref={inputRef}
            type="text"
            value={inputVal}
            onChange={(e) => setInputVal(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder={
              role === 'attacker'
                ? "Type offensive command (e.g. nmap -sV 192.168.1.50) or 'help'..."
                : "Type defensive command (e.g. ufw deny 80, netstat) or 'help'..."
            }
            className="flex-1 bg-transparent text-white outline-none placeholder-slate-600 font-mono"
            autoFocus
          />
          <button
            onClick={() => handleRunCommand()}
            className="px-3 py-1 rounded bg-info/20 text-info hover:bg-info/30 border border-info/40 font-bold transition-all shrink-0 text-xs"
          >
            Execute
          </button>
        </div>
      </div>
    </div>
  );
};
