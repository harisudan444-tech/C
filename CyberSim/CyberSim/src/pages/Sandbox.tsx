import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  Globe,
  Terminal,
  Shield,
  ShieldAlert,
  Layers,
  Sparkles,
  Info,
  Lock,
  Bot,
  Cpu,
  Swords,
} from 'lucide-react';
import { CorpPortalView } from '@/components/sandbox/CorpPortalView';
import { SecurityTerminalView } from '@/components/sandbox/SecurityTerminalView';
import { NetworkSimulatorWorkbench } from '@/components/sandbox/NetworkSimulatorWorkbench';
import { AttackRangePanel } from '@/components/sandbox/AttackRangePanel';
import { WasmSandboxRunner } from '@/components/sandbox/WasmSandboxRunner';
import { AICopilotDrawer } from '@/components/AICopilotDrawer';
import { ATTACK_TOPOLOGY_PRESETS } from '@/data/attackTopologies';

type SandboxMode = 'corpportal' | 'terminal' | 'range' | 'attack-range' | 'wasm';

export const Sandbox: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const customParam = searchParams.get('custom');
  const modeParam = searchParams.get('mode');
  const attackIdParam = searchParams.get('attackId');
  const hasValidAttackId = Boolean(attackIdParam && ATTACK_TOPOLOGY_PRESETS[attackIdParam]);
  const resolvedInitialMode: SandboxMode =
    modeParam === 'attack-range'
      ? 'attack-range'
      : modeParam === 'range'
        ? 'range'
        : hasValidAttackId
          ? 'attack-range'
          : customParam
            ? 'wasm'
            : 'corpportal';
  const [activeMode, setActiveMode] = useState<SandboxMode>(resolvedInitialMode);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [isWorkbenchMaximized, setIsWorkbenchMaximized] = useState(false);

  useEffect(() => {
    if (modeParam === 'attack-range') {
      setActiveMode('attack-range');
    } else if (modeParam === 'range') {
      setActiveMode('range');
    } else if (hasValidAttackId) {
      setActiveMode('attack-range');
    } else if (customParam) {
      setActiveMode('wasm');
    }
  }, [customParam, modeParam, hasValidAttackId]);

  return (
    <div className="max-w-7xl mx-auto px-4 md:px-8 py-6 w-full min-h-screen flex flex-col gap-5 pb-14 select-text">
      <AICopilotDrawer
        isOpen={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        context={{
          mode: 'sandbox',
          scenarioId: `sandbox-${activeMode}`,
          scenarioTitle:
            activeMode === 'corpportal'
              ? 'CorpPortal Web Pentest Sandbox'
              : activeMode === 'terminal'
              ? 'Dual Red/Blue CLI Terminal'
              : 'Free-Build Network Cyber Range',
        }}
      />
      {/* Header */}
      <div className="shrink-0 flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-3 border-b border-cyber-border">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-bold uppercase tracking-wider text-info mb-1">
            <Sparkles className="w-4 h-4 text-info" />
            <span>Open Security Practice Ground</span>
          </div>
          <h1 className="text-2xl md:text-3xl font-bold text-white tracking-tight">
            Open Practice Sandbox
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">
            Free-form cybersecurity testing range. Craft custom exploit payloads, toggle live application security middleware, run dual Red/Blue CLI terminals, or construct custom network topologies with firewall ACLs.
          </p>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => setCopilotOpen(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-info/15 border border-info/40 hover:bg-info/25 text-info text-xs font-semibold transition-all"
          >
            <Bot className="w-3.5 h-3.5" />
            <span>Ask AI Co-Pilot</span>
          </button>

          <div className="flex items-center gap-2 font-mono text-[11px] text-defender bg-defender/10 px-3 py-1.5 rounded-full border border-defender/30">
            <span className="w-1.5 h-1.5 rounded-full bg-defender animate-pulse" />
            <span>Unconstrained Local Sandbox</span>
          </div>
        </div>
      </div>

      {/* Mode Switcher Tabs */}
      <div className="shrink-0 flex flex-wrap items-center gap-2 bg-cyber-panel/80 p-1.5 rounded-xl border border-cyber-border font-sans text-xs light-subpanel">
        <button
          onClick={() => setActiveMode('corpportal')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg font-bold transition-all ${
            activeMode === 'corpportal'
              ? 'bg-info text-white shadow-md light-pill-active'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card light-pill'
          }`}
        >
          <Globe className="w-4 h-4" />
          <span>1. Web App Pentest ("CorpPortal" + Live SQLite)</span>
        </button>

        <button
          onClick={() => setActiveMode('terminal')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg font-bold transition-all ${
            activeMode === 'terminal'
              ? 'bg-info text-white shadow-md light-pill-active'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card light-pill'
          }`}
        >
          <Terminal className="w-4 h-4" />
          <span>2. Dual Red / Blue CLI Terminal (attacker & defender)</span>
        </button>

        <button
          onClick={() => setActiveMode('range')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg font-bold transition-all ${
            activeMode === 'range'
              ? 'bg-info text-white shadow-md light-pill-active'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card light-pill'
          }`}
        >
          <Shield className="w-4 h-4" />
          <span>3. Visual Network Cyber Range Workbench</span>
        </button>

        <button
          onClick={() => setActiveMode('attack-range')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg font-bold transition-all ${
            activeMode === 'attack-range'
              ? 'bg-attacker text-white shadow-md light-pill-active'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card light-pill'
          }`}
        >
          <Swords className="w-4 h-4" />
          <span>4. Attack Range Theater</span>
        </button>

        <button
          onClick={() => setActiveMode('wasm')}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg font-bold transition-all ${
            activeMode === 'wasm'
              ? 'bg-info text-white shadow-md light-pill-active'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card light-pill'
          }`}
        >
          <Cpu className="w-4 h-4" />
          <span>5. QuickJS Wasm Exploit &amp; Patch VM</span>
        </button>
      </div>

      {/* Mode Body */}
      <div className="code-surface rounded-2xl border border-cyber-border p-2">
        {activeMode === 'corpportal' && <CorpPortalView />}
        {activeMode === 'terminal' && <SecurityTerminalView />}
        {activeMode === 'range' && (
          <NetworkSimulatorWorkbench
            customScenarioId={customParam}
            attackId={attackIdParam}
            onFullscreenChange={setIsWorkbenchMaximized}
          />
        )}
        {activeMode === 'attack-range' && (
          <AttackRangePanel
            attackId={attackIdParam && ATTACK_TOPOLOGY_PRESETS[attackIdParam] ? attackIdParam : 'sqli'}
            onSwitchToFreeform={(id) =>
              navigate(`/sandbox?mode=range&attackId=${encodeURIComponent(id)}`)
            }
          />
        )}
        {activeMode === 'wasm' && <WasmSandboxRunner />}
      </div>

      {/* Viewport-pinned Ethical Simulation Notice via document.body Portal */}
      {!isWorkbenchMaximized &&
        typeof document !== 'undefined' &&
        createPortal(
          <footer className="fixed bottom-0 left-0 right-0 z-30 border-t border-edge-subtle bg-surface-elevated hud-glass py-2 px-4 md:px-8 text-xs text-content-secondary select-none">
            <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11px]">
                <ShieldAlert className="w-3.5 h-3.5 text-suspicious shrink-0" />
                <span>
                  <strong>Ethical Simulation Notice:</strong> All exercises, network models, and databases run exclusively within simulated client-side sandboxes. Zero external traffic is generated.
                </span>
              </div>
              <div className="flex items-center gap-3 text-slate-500 font-mono text-[11px]">
                <span>CyberSim v0.1.0-alpha</span>
                <span>•</span>
                <span>MIT License</span>
                <span>•</span>
                <Link to="/case-studies" className="hover:text-info">Case Studies</Link>
              </div>
            </div>
          </footer>,
          document.body
        )}
    </div>
  );
};
