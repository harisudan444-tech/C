import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import Editor from '@monaco-editor/react';
import {
  ShieldCheck,
  Code,
  FileText,
  AlertTriangle,
  Play,
  RotateCcw,
  CheckCircle2,
  XCircle,
  Search,
  Filter,
  Check,
  HelpCircle,
  Activity,
  Layers,
  ArrowRight,
  ShieldAlert,
  Lightbulb,
  Bot,
  Swords,
  Cpu,
} from 'lucide-react';
import { AICopilotDrawer } from '@/components/AICopilotDrawer';
import { LiveArena } from '@/components/LiveArena';
import { WasmSandboxRunner } from '@/components/sandbox/WasmSandboxRunner';
import {
  patchChallenges,
  validateSqlPatch,
  validateXssPatch,
  validatePathTraversalPatch,
  PatchValidationResult,
} from '@/engine/patchValidator';
import { logAnalysisLabs, LogAnalysisLab, LogEntry } from '@/data/logAnalysisData';
import { irScenarios, IRScenario } from '@/data/irScenarioData';
import { useProgressStore } from '@/store/useProgressStore';

export const Defender: React.FC = () => {
  const [searchParams] = useSearchParams();
  const initialTab = searchParams.get('tab');
  const validTabs = ['patch', 'soc', 'ir', 'arena', 'wasm'] as const;
  const resolvedInitialTab = validTabs.includes(initialTab as (typeof validTabs)[number])
    ? (initialTab as (typeof validTabs)[number])
    : 'patch';
  const [activeModule, setActiveModule] = useState<'patch' | 'soc' | 'ir' | 'arena' | 'wasm'>(resolvedInitialTab);
  const [copilotOpen, setCopilotOpen] = useState(false);

  useEffect(() => {
    const tab = searchParams.get('tab');
    if (tab && validTabs.includes(tab as (typeof validTabs)[number])) {
      setActiveModule(tab as (typeof validTabs)[number]);
    }
  }, [searchParams]);

  // Module 1: Patch State
  const [selectedPatchIndex, setSelectedPatchIndex] = useState(0);
  const activeChallenge = patchChallenges[selectedPatchIndex];
  const [code, setCode] = useState(activeChallenge.initialCode);
  const [patchResult, setPatchResult] = useState<PatchValidationResult | null>(null);
  const [showHints, setShowHints] = useState(false);

  // Module 2: SOC Log State
  const [selectedLogLabIndex, setSelectedLogLabIndex] = useState(0);
  const activeLogLab = logAnalysisLabs[selectedLogLabIndex];
  const [logFilterQuery, setLogFilterQuery] = useState('');
  const [logLevelFilter, setLogLevelFilter] = useState<'ALL' | 'INFO' | 'WARN' | 'ALERT'>('ALL');
  const [logAnswers, setLogAnswers] = useState<Record<string, number>>({});
  const [logSubmitted, setLogSubmitted] = useState(false);

  // Module 3: IR Containment State
  const [selectedIRIndex, setSelectedIRIndex] = useState(0);
  const activeIR = irScenarios[selectedIRIndex];
  const [irStepIndex, setIrStepIndex] = useState(0);
  const [irSelections, setIrSelections] = useState<Record<number, string>>({});
  const [irFeedback, setIrFeedback] = useState<string | null>(null);
  const [irContainmentPct, setIrContainmentPct] = useState(0);

  // Progress store
  const {
    completedPatches,
    completedLogLabs,
    completedIRScenarios,
    markPatchCompleted,
    markLogLabCompleted,
    markIRScenarioCompleted,
  } = useProgressStore();

  // Reset code when challenge changes
  const handleSelectChallenge = (idx: number) => {
    setSelectedPatchIndex(idx);
    setCode(patchChallenges[idx].initialCode);
    setPatchResult(null);
    setShowHints(false);
  };

  // Run patch validation
  const handleVerifyPatch = () => {
    let result: PatchValidationResult;
    if (activeChallenge.id === 'patch-sqli') {
      result = validateSqlPatch(code);
    } else if (activeChallenge.id === 'patch-xss') {
      result = validateXssPatch(code);
    } else {
      result = validatePathTraversalPatch(code);
    }

    setPatchResult(result);
    if (result.passed) {
      markPatchCompleted(activeChallenge.id);
    }
  };

  // Filter logs
  const filteredLogs = activeLogLab.logs.filter((log) => {
    if (logLevelFilter !== 'ALL' && log.level !== logLevelFilter) return false;
    if (logFilterQuery.trim()) {
      const q = logFilterQuery.toLowerCase();
      const matchIp = log.ip.toLowerCase().includes(q);
      const matchMsg = log.message.toLowerCase().includes(q);
      const matchSource = log.source.toLowerCase().includes(q);
      const matchEndpoint = log.endpoint?.toLowerCase().includes(q);
      if (!matchIp && !matchMsg && !matchSource && !matchEndpoint) return false;
    }
    return true;
  });

  // Submit SOC answers
  const handleSubmitLogQuiz = () => {
    setLogSubmitted(true);
    const allCorrect = activeLogLab.questions.every(
      (q) => logAnswers[q.id] === q.correctAnswerIndex
    );
    if (allCorrect) {
      markLogLabCompleted(activeLogLab.id);
    }
  };

  // Handle IR Step Selection
  const handleSelectIROption = (optionId: string, isCorrect: boolean, feedback: string) => {
    setIrSelections((prev) => ({ ...prev, [irStepIndex]: optionId }));
    setIrFeedback(feedback);

    if (isCorrect) {
      const nextPct = Math.round(((irStepIndex + 1) / activeIR.steps.length) * 100);
      setIrContainmentPct(nextPct);

      if (irStepIndex + 1 < activeIR.steps.length) {
        setTimeout(() => {
          setIrStepIndex((prev) => prev + 1);
          setIrFeedback(null);
        }, 1200);
      } else {
        markIRScenarioCompleted(activeIR.id);
      }
    }
  };

  const handleResetIR = () => {
    setIrStepIndex(0);
    setIrSelections({});
    setIrFeedback(null);
    setIrContainmentPct(0);
  };

  return (
    <div className="max-w-7xl mx-auto px-4 md:px-8 py-6 w-full space-y-6">
      <AICopilotDrawer
        isOpen={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        context={{
          mode: activeModule === 'patch' ? 'patch' : activeModule === 'soc' ? 'triage' : 'defend',
          scenarioId:
            activeModule === 'patch'
              ? activeChallenge.id
              : activeModule === 'soc'
              ? activeLogLab.id
              : activeIR.id,
          scenarioTitle:
            activeModule === 'patch'
              ? activeChallenge.title
              : activeModule === 'soc'
              ? activeLogLab.title
              : activeIR.title,
          userCode: activeModule === 'patch' ? code : undefined,
          simulationResult: activeModule === 'patch' ? patchResult : { irContainmentPct },
        }}
      />
      {/* Top Banner & Module Switcher Tabs */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-cyber-border">
        <div>
          <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-defender/10 border border-defender/30 text-defender text-xs font-mono font-semibold mb-1.5">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>BLUE TEAM DEFENDER ARENA</span>
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">
            Security Engineering & Incident Response Labs
          </h1>
          <p className="text-xs text-slate-400">
            Practice hands-on code remediation in Monaco, triage raw SOC telemetry logs, and execute incident containment.
          </p>
        </div>

        {/* 3 Module Switcher Tabs + AI Co-Pilot */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setCopilotOpen(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-info/15 border border-info/40 hover:bg-info/25 text-info text-xs font-semibold transition-all"
          >
            <Bot className="w-3.5 h-3.5" />
            <span>Ask AI Co-Pilot</span>
          </button>

          <div className="flex items-center gap-1 bg-cyber-panel p-1 rounded-xl border border-cyber-border shrink-0 light-subpanel">
          <button
            onClick={() => setActiveModule('patch')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              activeModule === 'patch'
                ? 'bg-defender text-black font-bold shadow-sm'
                : 'text-slate-400 hover:text-white light-pill'
            }`}
          >
            <Code className="w-3.5 h-3.5" />
            <span>Patch-the-Code ({completedPatches.length}/{patchChallenges.length})</span>
          </button>

          <button
            onClick={() => setActiveModule('soc')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              activeModule === 'soc'
                ? 'bg-info text-black font-bold shadow-sm light-pill-active'
                : 'text-slate-400 hover:text-white light-pill'
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            <span>SOC Log Analysis ({completedLogLabs.length}/{logAnalysisLabs.length})</span>
          </button>

          <button
            onClick={() => setActiveModule('ir')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              activeModule === 'ir'
                ? 'bg-purple-400 text-black font-bold shadow-sm light-pill-active'
                : 'text-slate-400 hover:text-white light-pill'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            <span>IR Containment ({completedIRScenarios.length}/{irScenarios.length})</span>
          </button>

          <button
            onClick={() => setActiveModule('arena')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              activeModule === 'arena'
                ? 'bg-attacker text-white font-bold shadow-sm'
                : 'text-slate-400 hover:text-white light-pill'
            }`}
          >
            <Swords className="w-3.5 h-3.5" />
            <span>Live Multiplayer Arena</span>
          </button>

          <button
            onClick={() => setActiveModule('wasm')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
              activeModule === 'wasm'
                ? 'bg-info text-white font-bold shadow-sm light-pill-active'
                : 'text-slate-400 hover:text-white light-pill'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>Wasm Sandbox Verifier</span>
          </button>
          </div>
        </div>
      </div>

      {/* MODULE 4: LIVE MULTIPLAYER ARENA */}
      {activeModule === 'arena' && <LiveArena />}

      {/* MODULE 5: QUICKJS WASM EXPLOIT & PATCH VERIFIER */}
      {activeModule === 'wasm' && <WasmSandboxRunner />}

      {/* MODULE 1: PATCH-THE-CODE CHALLENGES */}
      {activeModule === 'patch' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 min-h-[620px]">
          {/* Left Column: Challenge Selector & Guidance */}
          <div className="lg:col-span-4 space-y-4 flex flex-col justify-between">
            <div className="space-y-4">
              {/* Challenge Selector */}
              <div className="space-y-1.5">
                <span className="text-xs text-slate-400 font-mono">Select Remediation Challenge:</span>
                <div className="space-y-1.5">
                  {patchChallenges.map((ch, idx) => {
                    const isDone = completedPatches.includes(ch.id);
                    const isSelected = selectedPatchIndex === idx;

                    return (
                      <button
                        key={ch.id}
                        onClick={() => handleSelectChallenge(idx)}
                        className={`w-full text-left p-2.5 rounded-xl border text-xs transition-all flex items-center justify-between ${
                          isSelected
                            ? 'bg-defender/15 border-defender text-white font-bold shadow-sm'
                            : 'bg-cyber-panel border-cyber-border text-slate-300 hover:border-slate-500'
                        }`}
                      >
                        <div className="flex items-center gap-2 truncate">
                          <span className="font-mono text-[10px] text-slate-500">#{idx + 1}</span>
                          <span className="truncate">{ch.title}</span>
                        </div>
                        {isDone && <CheckCircle2 className="w-4 h-4 text-defender shrink-0 ml-1" />}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Challenge Details Card */}
              <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono uppercase text-info font-bold px-2 py-0.5 rounded bg-info/10 border border-info/30">
                    {activeChallenge.owasp}
                  </span>
                  <span className="text-[10px] font-mono text-amber-400">
                    {activeChallenge.cwe}
                  </span>
                </div>

                <h3 className="text-sm font-bold text-white">{activeChallenge.title}</h3>
                <p className="text-xs text-slate-300 leading-relaxed font-sans">
                  {activeChallenge.description}
                </p>

                <div className="p-2.5 rounded-lg bg-cyber-card border border-info/30 text-xs text-cyan-200 space-y-1">
                  <div className="font-bold flex items-center gap-1.5 text-info">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Objective:</span>
                  </div>
                  <p className="text-[11px] leading-relaxed text-slate-300">{activeChallenge.objective}</p>
                </div>

                {/* Hints Toggle */}
                <div>
                  <button
                    onClick={() => setShowHints(!showHints)}
                    className="flex items-center gap-1 text-xs text-slate-400 hover:text-white transition-colors"
                  >
                    <Lightbulb className="w-3.5 h-3.5 text-amber-400" />
                    <span>{showHints ? 'Hide Hints' : 'View Remediation Hints'}</span>
                  </button>

                  {showHints && (
                    <div className="mt-2 space-y-1.5 p-2.5 rounded-lg bg-cyber-card border border-amber-500/30 text-[11px] text-slate-300">
                      {activeChallenge.hints.map((h, hIdx) => (
                        <div key={hIdx} className="leading-relaxed">
                          • {h}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Validation Test Results Drawer */}
            {patchResult && (
              <div
                className={`p-4 rounded-xl border space-y-3 animate-in fade-in slide-in-from-bottom-2 ${
                  patchResult.passed
                    ? 'bg-defender/10 border-defender/40'
                    : 'bg-attacker/10 border-attacker/40'
                }`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    {patchResult.passed ? (
                      <CheckCircle2 className="w-4 h-4 text-defender" />
                    ) : (
                      <XCircle className="w-4 h-4 text-attacker" />
                    )}
                    <span className="font-bold text-xs text-white">
                      Exploit Verification Suite: {patchResult.score}%
                    </span>
                  </div>
                  <span
                    className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded ${
                      patchResult.passed
                        ? 'bg-defender text-black'
                        : 'bg-attacker text-white'
                    }`}
                  >
                    {patchResult.passed ? 'ALL CHECKS PASSED' : 'VULNERABLE'}
                  </span>
                </div>

                <div className="space-y-1.5">
                  {patchResult.testCases.map((tc, tcIdx) => (
                    <div
                      key={tcIdx}
                      className="p-2 rounded bg-black/40 border border-cyber-border text-[11px] flex items-center justify-between"
                    >
                      <div className="truncate mr-2">
                        <span className="text-white font-medium">{tc.name}</span>
                        <div className="text-[10px] text-slate-400 truncate">{tc.actual}</div>
                      </div>
                      <span className={tc.passed ? 'text-defender font-bold' : 'text-attacker font-bold'}>
                        {tc.passed ? '✓ PASS' : '✗ FAIL'}
                      </span>
                    </div>
                  ))}
                </div>

                <p className="text-[11px] text-slate-300 leading-relaxed font-sans">
                  {patchResult.summary}
                </p>
              </div>
            )}
          </div>

          {/* Right Column: Live Monaco Editor */}
          <div className="lg:col-span-8 bg-cyber-panel border border-cyber-border rounded-xl flex flex-col overflow-hidden shadow-2xl">
            {/* Editor Action Bar */}
            <div className="flex items-center justify-between px-4 py-2 border-b border-cyber-border bg-cyber-card shrink-0">
              <div className="flex items-center gap-2 text-xs font-mono text-slate-300">
                <Code className="w-4 h-4 text-info" />
                <span className="text-white font-bold">handler.js (Interactive Sandbox)</span>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => {
                    setCode(activeChallenge.initialCode);
                    setPatchResult(null);
                  }}
                  className="flex items-center gap-1 px-2.5 py-1 rounded-md text-xs text-slate-400 hover:text-white border border-cyber-border hover:bg-cyber-panel transition-all"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>Reset Code</span>
                </button>

                <button
                  onClick={() => setCode(activeChallenge.solutionCode)}
                  className="px-2.5 py-1 rounded-md text-xs text-slate-400 hover:text-cyan-300 border border-cyber-border hover:bg-cyber-panel transition-all"
                >
                  Load Solution
                </button>

                <button
                  onClick={handleVerifyPatch}
                  className="flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-defender hover:bg-emerald-400 text-black text-xs font-bold transition-all shadow-md"
                >
                  <Play className="w-3.5 h-3.5 fill-black" />
                  <span>Verify Patch Against Exploit Suite</span>
                </button>
              </div>
            </div>

            {/* Monaco Code Editor */}
            <div className="flex-1 min-h-[460px]">
              <Editor
                height="100%"
                language={activeChallenge.language}
                theme="vs-dark"
                value={code}
                onChange={(val) => setCode(val || '')}
                options={{
                  fontSize: 12,
                  fontFamily: 'monospace',
                  minimap: { enabled: false },
                  scrollBeyondLastLine: false,
                  lineNumbers: 'on',
                  automaticLayout: true,
                }}
              />
            </div>
          </div>
        </div>
      )}

      {/* MODULE 2: SOC LOG ANALYSIS LABS */}
      {activeModule === 'soc' && (
        <div className="space-y-5">
          {/* Lab Switcher & Info */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4 rounded-xl bg-cyber-panel border border-cyber-border">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="text-[10px] font-mono uppercase text-info font-bold px-2 py-0.5 rounded bg-info/10 border border-info/30">
                  {activeLogLab.category}
                </span>
                <span className="text-sm font-bold text-white">{activeLogLab.title}</span>
              </div>
              <p className="text-xs text-slate-300">{activeLogLab.scenarioContext}</p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <span className="text-xs text-slate-400 font-mono">Select Lab:</span>
              <select
                value={selectedLogLabIndex}
                onChange={(e) => {
                  setSelectedLogLabIndex(Number(e.target.value));
                  setLogAnswers({});
                  setLogSubmitted(false);
                }}
                className="bg-cyber-card border border-cyber-border rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-info"
              >
                {logAnalysisLabs.map((lab, idx) => (
                  <option key={lab.id} value={idx}>
                    #{idx + 1}: {lab.title}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Interactive Log Table & Filter Bar */}
          <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2 border-b border-cyber-border">
              <div className="relative flex-1 max-w-md">
                <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={logFilterQuery}
                  onChange={(e) => setLogFilterQuery(e.target.value)}
                  placeholder="Filter logs by IP, message, status, or source..."
                  className="w-full bg-cyber-canvas border border-cyber-border rounded-lg pl-9 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-info"
                />
              </div>

              {/* Severity Filter Pills */}
              <div className="flex items-center gap-1.5">
                {(['ALL', 'INFO', 'WARN', 'ALERT'] as const).map((lvl) => (
                  <button
                    key={lvl}
                    onClick={() => setLogLevelFilter(lvl)}
                    className={`px-2.5 py-1 rounded-md text-[10px] font-mono font-bold transition-all border ${
                      logLevelFilter === lvl
                        ? lvl === 'ALERT'
                          ? 'bg-attacker/20 text-attacker border-attacker'
                          : lvl === 'WARN'
                          ? 'bg-amber-500/20 text-amber-400 border-amber-500'
                          : 'bg-info/20 text-info border-info'
                        : 'border-cyber-border text-slate-400 hover:text-white'
                    }`}
                  >
                    {lvl}
                  </button>
                ))}
              </div>
            </div>

            {/* Log Stream Terminal Table */}
            <div className="max-h-72 overflow-y-auto space-y-1 font-mono text-[11px] pr-1">
              {filteredLogs.map((log, idx) => (
                <div
                  key={idx}
                  className={`p-2 rounded border flex flex-col sm:flex-row sm:items-center justify-between gap-2 ${
                    log.level === 'ALERT'
                      ? 'bg-red-950/20 border-attacker/40 text-red-200'
                      : log.level === 'WARN'
                      ? 'bg-amber-950/20 border-amber-500/30 text-amber-200'
                      : 'bg-cyber-canvas border-cyber-border/60 text-slate-300'
                  }`}
                >
                  <div className="flex items-center gap-3 shrink-0">
                    <span className="text-slate-500 text-[10px]">{log.timestamp}</span>
                    <span
                      className={`px-1.5 py-0.2 rounded text-[9px] font-bold ${
                        log.level === 'ALERT'
                          ? 'bg-attacker/30 text-attacker'
                          : log.level === 'WARN'
                          ? 'bg-amber-500/30 text-amber-300'
                          : 'bg-info/20 text-info'
                      }`}
                    >
                      {log.level}
                    </span>
                    <span className="text-slate-400">[{log.source}]</span>
                    <span className="font-bold text-white">{log.ip}</span>
                  </div>

                  <div className="truncate text-right">
                    {log.endpoint && (
                      <span className="mr-2 text-info">{log.method} {log.endpoint} ({log.status})</span>
                    )}
                    <span className="text-slate-300">{log.message}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Investigation Questions & Scoring */}
          <div className="p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-cyber-border">
              <h3 className="font-bold text-sm text-white flex items-center gap-2">
                <HelpCircle className="w-4 h-4 text-info" />
                <span>SOC Analyst Incident Triage Questions</span>
              </h3>
              {logSubmitted && (
                <span className="text-xs font-mono font-bold text-defender">
                  Analysis Recorded in Progress Store
                </span>
              )}
            </div>

            <div className="space-y-4">
              {activeLogLab.questions.map((q, qIdx) => {
                const selected = logAnswers[q.id];
                const isCorrect = selected === q.correctAnswerIndex;

                return (
                  <div key={q.id} className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-2">
                    <div className="text-xs font-bold text-white">
                      Q{qIdx + 1}: {q.prompt}
                    </div>

                    <div className="space-y-1.5">
                      {q.options.map((opt, optIdx) => {
                        let style = 'bg-cyber-panel border-cyber-border text-slate-300';
                        if (logSubmitted) {
                          if (optIdx === q.correctAnswerIndex) {
                            style = 'bg-defender/20 border-defender text-emerald-300 font-bold';
                          } else if (optIdx === selected) {
                            style = 'bg-attacker/20 border-attacker text-red-300';
                          }
                        } else if (selected === optIdx) {
                          style = 'bg-info/20 border-info text-cyan-200 font-medium';
                        }

                        return (
                          <button
                            key={optIdx}
                            onClick={() => !logSubmitted && setLogAnswers((prev) => ({ ...prev, [q.id]: optIdx }))}
                            className={`w-full text-left px-3 py-2 rounded-lg border text-xs transition-all flex items-center justify-between ${style}`}
                          >
                            <span>{opt}</span>
                            {logSubmitted && optIdx === q.correctAnswerIndex && (
                              <CheckCircle2 className="w-4 h-4 text-defender" />
                            )}
                          </button>
                        );
                      })}
                    </div>

                    {logSubmitted && (
                      <div className={`p-2.5 rounded-lg text-xs leading-relaxed ${isCorrect ? 'text-emerald-300 bg-defender/10' : 'text-red-300 bg-attacker/10'}`}>
                        {q.explanation}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <button
              onClick={handleSubmitLogQuiz}
              disabled={Object.keys(logAnswers).length < activeLogLab.questions.length || logSubmitted}
              className="px-4 py-2 bg-info hover:bg-cyan-600 disabled:opacity-40 text-white font-bold text-xs rounded-lg transition-all"
            >
              {logSubmitted ? 'Triage Completed' : 'Submit SOC Investigation Assessment'}
            </button>
          </div>
        </div>
      )}

      {/* MODULE 3: INCIDENT RESPONSE (IR) CONTAINMENT SCENARIOS */}
      {activeModule === 'ir' && (
        <div className="space-y-5">
          {/* Scenario Info Bar */}
          <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <span className="text-[10px] font-mono uppercase text-purple-400 font-bold px-2 py-0.5 rounded bg-purple-500/10 border border-purple-500/30">
                  {activeIR.framework}
                </span>
                <span className="text-sm font-bold text-white">{activeIR.title}</span>
              </div>
              <p className="text-xs text-slate-300">{activeIR.initialState.description}</p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <select
                value={selectedIRIndex}
                onChange={(e) => {
                  setSelectedIRIndex(Number(e.target.value));
                  handleResetIR();
                }}
                className="bg-cyber-card border border-cyber-border rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-info"
              >
                {irScenarios.map((sc, idx) => (
                  <option key={sc.id} value={idx}>
                    #{idx + 1}: {sc.title}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Containment Telemetry HUD */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-1">
              <div className="text-xs text-slate-400 font-mono">Containment Progress</div>
              <div className="text-2xl font-bold font-mono text-white">
                <span className="text-defender">{irContainmentPct}%</span>
              </div>
              <div className="w-full bg-cyber-canvas h-1.5 rounded-full overflow-hidden">
                <div
                  className="bg-defender h-full transition-all duration-500"
                  style={{ width: `${irContainmentPct}%` }}
                />
              </div>
            </div>

            <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-1">
              <div className="text-xs text-slate-400 font-mono">Network Threat Level</div>
              <div className={`text-xl font-bold font-mono ${irContainmentPct === 100 ? 'text-defender' : 'text-attacker animate-pulse'}`}>
                {irContainmentPct === 100 ? 'CONTAINED & CLEAN' : activeIR.threatLevel}
              </div>
              <div className="text-[11px] text-slate-400">
                Phase {Math.min(irStepIndex + 1, activeIR.steps.length)} of {activeIR.steps.length}
              </div>
            </div>

            <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-1">
              <div className="text-xs text-slate-400 font-mono">Affected Assets</div>
              <div className="text-xs text-slate-300 font-mono">
                {activeIR.initialState.affectedHosts.join(' • ')}
              </div>
              <button
                onClick={handleResetIR}
                className="text-[11px] text-info hover:text-cyan-300 flex items-center gap-1 pt-1"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Restart IR Scenario</span>
              </button>
            </div>
          </div>

          {/* Current IR Step Decision Board */}
          {irStepIndex < activeIR.steps.length ? (
            <div className="p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-4 shadow-xl">
              <div className="space-y-1 pb-3 border-b border-cyber-border">
                <span className="text-[10px] font-mono text-info uppercase font-bold tracking-wider">
                  NIST Incident Response Protocol • Step {irStepIndex + 1}
                </span>
                <h3 className="text-base font-bold text-white">
                  {activeIR.steps[irStepIndex].phaseName}
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed font-sans">
                  {activeIR.steps[irStepIndex].description}
                </p>
              </div>

              {/* Action Choices */}
              <div className="space-y-3">
                {activeIR.steps[irStepIndex].options.map((opt) => (
                  <button
                    key={opt.id}
                    onClick={() => handleSelectIROption(opt.id, opt.isCorrectOrder, opt.feedback)}
                    className="w-full text-left p-3.5 rounded-xl bg-cyber-card border border-cyber-border hover:border-info hover:shadow-lg transition-all space-y-1 group"
                  >
                    <div className="flex items-center justify-between text-xs font-bold text-white group-hover:text-info">
                      <span>{opt.action}</span>
                      <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-1 transition-transform" />
                    </div>
                    <p className="text-[11px] text-slate-400 font-sans">{opt.impact}</p>
                  </button>
                ))}
              </div>

              {/* Step Feedback Banner */}
              {irFeedback && (
                <div className="p-3 rounded-xl bg-cyber-card border border-info/40 text-xs text-cyan-200 leading-relaxed animate-in fade-in">
                  {irFeedback}
                </div>
              )}
            </div>
          ) : (
            <div className="p-8 rounded-2xl bg-defender/10 border border-defender/40 text-center space-y-3 shadow-2xl">
              <div className="w-12 h-12 rounded-full bg-defender/20 border border-defender flex items-center justify-center mx-auto text-defender">
                <CheckCircle2 className="w-6 h-6" />
              </div>
              <h2 className="text-lg font-bold text-white">Incident Successfully Contained & Remediated</h2>
              <p className="text-xs text-emerald-200 max-w-lg mx-auto leading-relaxed">
                You successfully applied the proper containment and eradication actions in accordance with the {activeIR.framework} standard. Threat actor persistence was severed, C2 severed, and assets restored cleanly.
              </p>
              <div className="pt-2">
                <button
                  onClick={handleResetIR}
                  className="px-4 py-2 rounded-lg bg-defender text-black font-bold text-xs"
                >
                  Replay IR Exercise
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
