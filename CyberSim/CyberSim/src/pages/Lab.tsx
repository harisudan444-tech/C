import React, { useEffect, useState } from 'react';
import { useParams, useSearchParams, Link } from 'react-router-dom';
import {
  Shield,
  ArrowLeft,
  BookOpen,
  Crosshair,
  ShieldCheck,
  GitCompare,
  Smartphone,
  HelpCircle,
  Bot,
  Terminal,
  CheckCircle2,
  Flag,
  Play,
  FileSearch,
  Layers,
  ShieldAlert,
} from 'lucide-react';
import { scenarioCatalog } from '@/scenarios/catalog';
import { useLabStore } from '@/store/useLabStore';
import { useUIStore, LabMode, MobilePane } from '@/store/useUIStore';
import { apiClient, CustomScenarioRecord } from '@/services/apiClient';
import {
  AttackStageConfig,
  ForensicArtifacts,
  getCvssBadgeMeta,
  RemediationCheckConfig,
} from '@/data/scenarioTemplates';
import { ReplayPackage } from '@/engine/types';
import { LessonPanel } from '@/components/LessonPanel';
import { SimulationStage } from '@/components/SimulationStage';
import { VisualizerPanel } from '@/visualizers/VisualizerPanel';
import { PayloadConsole } from '@/components/PayloadConsole';
import { DefensePanel } from '@/components/DefensePanel';
import { StepControls } from '@/components/StepControls';
import { PacketInspector } from '@/visualizers/PacketInspector';
import { AICopilotDrawer } from '@/components/AICopilotDrawer';

export const Lab: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [searchParams] = useSearchParams();
  const { currentScenario, setCurrentScenario, simulationResult, defenses } = useLabStore();
  const { activeLabMode, setActiveLabMode, mobileActivePane, setMobileActivePane } = useUIStore();
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [customScenario, setCustomScenario] = useState<CustomScenarioRecord | null>(null);
  const [customLoading, setCustomLoading] = useState(false);
  const [customPayload, setCustomPayload] = useState('');
  const [customExploitMatched, setCustomExploitMatched] = useState<boolean | null>(null);
  const [customFlagInput, setCustomFlagInput] = useState('');
  const [customFlagVerified, setCustomFlagVerified] = useState<boolean | null>(null);
  const [showCustomHint, setShowCustomHint] = useState(false);
  const [activeStageIdx, setActiveStageIdx] = useState(0);
  const [completedStages, setCompletedStages] = useState<number[]>([]);
  const [stageResponseText, setStageResponseText] = useState<string | null>(null);
  const [forensicTab, setForensicTab] = useState<'siem' | 'pcap' | 'source'>('siem');
  const [remediationMode, setRemediationMode] = useState(false);
  const [remediationInput, setRemediationInput] = useState('');
  const [remediationPassed, setRemediationPassed] = useState<boolean | null>(null);

  const isCustomLabRoute = Boolean(id?.startsWith('custom-'));

  useEffect(() => {
    if (id?.startsWith('custom-')) {
      setCustomLoading(true);
      setCustomExploitMatched(null);
      setCustomFlagVerified(null);
      setCustomPayload('');
      setCustomFlagInput('');
      setActiveStageIdx(0);
      setCompletedStages([]);
      setStageResponseText(null);
      setRemediationMode(false);
      setRemediationInput('');
      setRemediationPassed(null);
      void apiClient.fetchCustomScenarios().then((scenarios) => {
        const match = scenarios.find((s) => s.id === id) || null;
        setCustomScenario(match);
        setCustomLoading(false);
      });
      return;
    }

    setCustomScenario(null);
    // Find matching scenario from catalog or fallback to first
    const found = scenarioCatalog.find((s) => s.id === id) || scenarioCatalog[0];
    setCurrentScenario(found);

    const replayId = searchParams.get('replay');
    if (replayId) {
      void apiClient.fetchReplay(replayId).then((res) => {
        if (res.success && res.data) {
          useLabStore.getState().importReplay(res.data as ReplayPackage);
        }
      });
    }
  }, [id, searchParams, setCurrentScenario]);

  const matchesPattern = (input: string, pattern: string) => {
    if (!pattern) return input.trim().length > 3;
    try {
      return new RegExp(pattern, 'i').test(input);
    } catch {
      return input.toLowerCase().includes(pattern.toLowerCase());
    }
  };

  const handleRunCustomExploit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!customScenario || !customPayload.trim()) return;
    const cfg = (customScenario.configJson || {}) as Record<string, unknown>;
    const stages = Array.isArray(cfg.stages) ? (cfg.stages as AttackStageConfig[]) : [];

    if (stages.length > 0) {
      const currentStage = stages[activeStageIdx] || stages[0];
      const matched = matchesPattern(customPayload, currentStage.expectedPattern);
      setCustomExploitMatched(matched);
      if (matched) {
        setStageResponseText(currentStage.simulatedResponse);
        setCompletedStages((prev) =>
          prev.includes(activeStageIdx) ? prev : [...prev, activeStageIdx]
        );
        if (activeStageIdx < stages.length - 1) {
          setActiveStageIdx((idx) => Math.min(stages.length - 1, idx + 1));
        }
      } else {
        setStageResponseText(null);
      }
      return;
    }

    const pattern = typeof cfg.expectedPayloadPattern === 'string' ? cfg.expectedPayloadPattern : '';
    const matched = matchesPattern(customPayload, pattern);
    setCustomExploitMatched(matched);
    setStageResponseText(null);
  };

  const handleVerifyRemediation = (e: React.FormEvent) => {
    e.preventDefault();
    if (!customScenario || !remediationInput.trim()) return;
    const cfg = (customScenario.configJson || {}) as Record<string, unknown>;
    const rem = cfg.remediationCheck as RemediationCheckConfig | undefined;
    if (!rem) return;
    setRemediationPassed(matchesPattern(remediationInput, rem.expectedPattern));
  };

  const handleVerifyCustomFlag = (e: React.FormEvent) => {
    e.preventDefault();
    if (!customScenario) return;
    const cfg = (customScenario.configJson || {}) as Record<string, unknown>;
    const expectedFlag = typeof cfg.flag === 'string' ? cfg.flag.trim() : '';
    setCustomFlagVerified(Boolean(expectedFlag && customFlagInput.trim() === expectedFlag));
  };

  // Global Keyboard Navigation for Step Controls (Phase 9 Accessibility)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      const activeEl = document.activeElement as HTMLElement | null;
      if (
        activeEl &&
        (activeEl.tagName === 'INPUT' ||
          activeEl.tagName === 'TEXTAREA' ||
          activeEl.isContentEditable ||
          activeEl.closest('.monaco-editor'))
      ) {
        return;
      }

      if (e.key === 'ArrowLeft') {
        e.preventDefault();
        useLabStore.getState().stepBack();
      } else if (e.key === 'ArrowRight') {
        e.preventDefault();
        useLabStore.getState().stepForward();
      } else if (e.key === ' ' || e.code === 'Space') {
        e.preventDefault();
        useLabStore.getState().togglePlay();
      } else if (e.key === 'Home') {
        e.preventDefault();
        useLabStore.getState().restart();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  if (isCustomLabRoute) {
    if (customLoading) {
      return (
        <div className="flex-1 flex items-center justify-center p-8 text-slate-400 text-sm">
          Loading instructor custom attack lab...
        </div>
      );
    }

    if (!customScenario) {
      return (
        <div className="flex-1 flex flex-col items-center justify-center p-8 gap-3 text-slate-400 text-sm">
          <div>Custom attack lab not found or requires instructor sign-in.</div>
          <Link to="/" className="px-3 py-1.5 rounded-lg bg-info text-white text-xs font-semibold">
            Back to Attack Library
          </Link>
        </div>
      );
    }

    const cfg = (customScenario.configJson || {}) as Record<string, unknown>;
    const targetEndpoint = typeof cfg.targetEndpoint === 'string' ? cfg.targetEndpoint : '/api/vulnerable-endpoint';
    const vulnerableRequestSample =
      typeof cfg.vulnerableRequestSample === 'string' ? cfg.vulnerableRequestSample : '';
    const simulatedTargetResponse =
      typeof cfg.simulatedTargetResponse === 'string'
        ? cfg.simulatedTargetResponse
        : 'HTTP/1.1 200 OK\n{"status":"exploited"}';
    const objectives = Array.isArray(cfg.objectives) ? (cfg.objectives as string[]) : [];
    const expectedFlag = typeof cfg.flag === 'string' ? cfg.flag : '';
    const cvssScore = typeof cfg.cvssScore === 'number' ? cfg.cvssScore : null;
    const cvssVector = typeof cfg.cvssVector === 'string' ? cfg.cvssVector : '';
    const cvssMeta = cvssScore !== null ? getCvssBadgeMeta(cvssScore) : null;
    const forensics = (cfg.forensicArtifacts || null) as ForensicArtifacts | null;
    const stages = Array.isArray(cfg.stages) ? (cfg.stages as AttackStageConfig[]) : [];
    const currentStage = stages.length > 0 ? stages[activeStageIdx] || stages[0] : null;
    const earnedStageXp = completedStages.reduce(
      (sum, idx) => sum + (stages[idx]?.xp ?? 25),
      0
    );
    const remediationCheck = (cfg.remediationCheck || null) as RemediationCheckConfig | null;

    return (
      <div className="flex-1 flex flex-col h-full min-h-0 overflow-hidden bg-cyber-canvas relative z-10">
        <AICopilotDrawer
          isOpen={copilotOpen}
          onClose={() => setCopilotOpen(false)}
          context={{
            mode: 'attack',
            scenarioId: customScenario.id,
            scenarioTitle: customScenario.title,
            mitreId: customScenario.mitreId,
            cweId: customScenario.cweId,
            userInput: customPayload,
            userCode: vulnerableRequestSample,
            simulationResult: { exploitMatched: customExploitMatched },
          }}
        />

        <header className="h-12 border-b border-cyber-border bg-cyber-panel px-4 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <Link
              to="/"
              className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white transition-colors"
            >
              <ArrowLeft className="w-4 h-4" />
              <span className="hidden sm:inline font-mono">Library</span>
            </Link>
            <div className="h-4 w-px bg-cyber-border hidden sm:block" />
            <div className="flex items-center gap-2 truncate">
              <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-rose-300 px-1.5 py-0.5 rounded bg-rose-500/15 border border-rose-400/30 shrink-0">
                CUSTOM ATTACK LAB
              </span>
              <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-info px-1.5 py-0.5 rounded bg-info/10 border border-info/30 shrink-0">
                {customScenario.category}
              </span>
              <span className="font-bold text-xs md:text-sm text-white truncate">
                {customScenario.title}
              </span>
              <span className="hidden xl:inline text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-purple-300 shrink-0">
                {customScenario.mitreId}
              </span>
              <span className="hidden xl:inline text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-amber-300 shrink-0">
                {customScenario.cweId}
              </span>
              {cvssScore !== null && cvssMeta && (
                <span
                  title={cvssVector || undefined}
                  className={`hidden md:inline-flex items-center gap-1 text-[9px] font-mono font-bold px-2 py-0.5 rounded border shrink-0 ${cvssMeta.className}`}
                >
                  <ShieldAlert className="w-3 h-3" />
                  <span>CVSS {cvssScore.toFixed(1)} {cvssMeta.label}</span>
                </span>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            {remediationCheck && (
              <button
                type="button"
                onClick={() => setRemediationMode((m) => !m)}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-semibold transition-all ${
                  remediationMode
                    ? 'bg-defender text-white border-defender'
                    : 'bg-cyber-card border-cyber-border text-slate-200 hover:border-defender light-pill'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{remediationMode ? 'Blue Remediation Active' : 'Switch to Remediation'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setCopilotOpen(true)}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-info/15 border border-info/40 text-info hover:bg-info/25 text-xs font-semibold transition-all"
            >
              <Bot className="w-3.5 h-3.5" />
              <span>AI Co-Pilot</span>
            </button>
          </div>
        </header>

        <div className="flex-1 overflow-y-auto p-4 md:p-6 pb-24">
          <div className="max-w-6xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 space-y-4">
              <div className="p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold uppercase tracking-wider text-info font-mono">
                    Mission Briefing
                  </span>
                  <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-cyber-card border border-cyber-border text-slate-300">
                    {customScenario.difficulty}
                  </span>
                </div>
                {cvssScore !== null && cvssMeta && (
                  <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono">
                    <span className={`px-2 py-0.5 rounded border font-bold ${cvssMeta.className}`}>
                      CVSS v3.1: {cvssScore.toFixed(1)} ({cvssMeta.label})
                    </span>
                    {cvssVector && <span className="text-slate-400 break-all">{cvssVector}</span>}
                  </div>
                )}
                <p className="text-sm text-slate-300 leading-relaxed">{customScenario.description}</p>
                <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border space-y-1">
                  <div className="text-[10px] font-mono uppercase text-slate-400">Target Endpoint</div>
                  <div className="text-xs font-mono text-amber-300 break-all">{targetEndpoint}</div>
                </div>
              </div>

              {stages.length > 0 ? (
                <div className="p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="text-xs font-bold uppercase tracking-wider text-white flex items-center gap-1.5">
                      <Layers className="w-3.5 h-3.5 text-amber-300" />
                      <span>Kill-Chain Checkpoints ({completedStages.length}/{stages.length})</span>
                    </div>
                    <span className="text-[10px] font-mono font-bold text-emerald-400">
                      +{earnedStageXp} XP
                    </span>
                  </div>
                  <div className="space-y-2">
                    {stages.map((st, idx) => {
                      const done = completedStages.includes(idx);
                      const isCurrent = idx === activeStageIdx;
                      return (
                        <button
                          key={idx}
                          type="button"
                          onClick={() => setActiveStageIdx(idx)}
                          className={`w-full text-left p-2.5 rounded-lg border transition-all space-y-1 ${
                            isCurrent
                              ? 'bg-info/15 border-info text-white light-pill-active'
                              : done
                                ? 'bg-emerald-500/10 border-emerald-400/30 text-slate-200'
                                : 'bg-cyber-card border-cyber-border text-slate-400 light-pill'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2 text-xs font-bold">
                            <span className="flex items-center gap-1.5">
                              <CheckCircle2 className={`w-3.5 h-3.5 ${done ? 'text-emerald-400' : 'text-slate-500'}`} />
                              <span>{st.title}</span>
                            </span>
                            <span className="text-[10px] font-mono text-amber-300">+{st.xp ?? 25} XP</span>
                          </div>
                          <div className="text-[11px] opacity-90">{st.objective}</div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ) : (
                objectives.length > 0 && (
                  <div className="p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-2.5">
                    <div className="text-xs font-bold uppercase tracking-wider text-white">
                      Step-by-Step Objectives
                    </div>
                    <ul className="space-y-2">
                      {objectives.map((obj, idx) => (
                        <li key={idx} className="flex items-start gap-2 text-xs text-slate-300">
                          <CheckCircle2
                            className={`w-4 h-4 shrink-0 mt-0.5 ${
                              customExploitMatched ? 'text-emerald-400' : 'text-slate-500'
                            }`}
                          />
                          <span>{obj}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )
              )}

              {forensics && (
                <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-bold uppercase tracking-wider text-white flex items-center gap-1.5">
                      <FileSearch className="w-3.5 h-3.5 text-info" />
                      <span>Forensic Artifacts</span>
                    </span>
                    <div className="flex gap-1 text-[10px] font-mono">
                      {(['siem', 'pcap', 'source'] as const).map((tab) => (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => setForensicTab(tab)}
                          className={`px-2 py-0.5 rounded border uppercase ${
                            forensicTab === tab
                              ? 'bg-info text-white border-info light-pill-active'
                              : 'bg-cyber-card border-cyber-border text-slate-300 light-pill'
                          }`}
                        >
                          {tab}
                        </button>
                      ))}
                    </div>
                  </div>
                  <pre className="terminal-surface p-3 rounded-lg text-[11px] font-mono overflow-x-auto whitespace-pre-wrap max-h-40">
                    {forensicTab === 'siem'
                      ? (forensics.siemLogs || []).join('\n') || 'No SIEM logs attached.'
                      : forensicTab === 'pcap'
                        ? forensics.packetHexOrSummary || 'No PCAP summary attached.'
                        : forensics.sourceCodeSnippet || 'No source snippet attached.'}
                  </pre>
                </div>
              )}

              <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-2">
                <button
                  type="button"
                  onClick={() => setShowCustomHint((v) => !v)}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-info hover:underline"
                >
                  <HelpCircle className="w-3.5 h-3.5" />
                  <span>{showCustomHint ? 'Hide Hint' : 'Show Stage / Lab Hint'}</span>
                </button>
                {showCustomHint && (
                  <p className="text-xs text-slate-300 leading-relaxed pt-1">
                    {currentStage?.hint || customScenario.solutionHint}
                  </p>
                )}
              </div>
            </div>

            <div className="lg:col-span-7 space-y-4">
              {remediationMode && remediationCheck ? (
                <form
                  onSubmit={handleVerifyRemediation}
                  className="p-5 rounded-xl bg-cyber-panel border border-defender/40 space-y-3"
                >
                  <div className="flex items-center gap-2 text-xs font-bold text-defender uppercase tracking-wider">
                    <ShieldCheck className="w-4 h-4" />
                    <span>{remediationCheck.title}</span>
                  </div>
                  <p className="text-xs text-slate-300">{remediationCheck.prompt}</p>
                  <textarea
                    rows={4}
                    value={remediationInput}
                    onChange={(e) => setRemediationInput(e.target.value)}
                    placeholder={remediationCheck.placeholder}
                    className="w-full px-3 py-2 rounded-lg code-surface border border-cyber-border text-xs font-mono"
                  />
                  <div className="flex justify-end">
                    <button
                      type="submit"
                      disabled={!remediationInput.trim()}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-defender text-white text-xs font-bold hover:bg-defender/90 disabled:opacity-40"
                    >
                      <ShieldCheck className="w-3.5 h-3.5" />
                      <span>Verify Blue Team Remediation</span>
                    </button>
                  </div>
                  {remediationPassed !== null && (
                    <div
                      className={`p-3 rounded-lg border text-xs font-mono ${
                        remediationPassed
                          ? 'bg-emerald-500/15 border-emerald-400/40 text-emerald-300'
                          : 'bg-rose-500/15 border-rose-400/40 text-rose-300'
                      }`}
                    >
                      {remediationPassed
                        ? remediationCheck.successMessage
                        : 'Patch check failed. Ensure your fix directly neutralizes the root-cause vector.'}
                    </div>
                  )}
                </form>
              ) : (
                <>
                  {vulnerableRequestSample && (
                    <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-2">
                      <div className="text-xs font-bold text-white uppercase tracking-wider">
                        Vulnerable Request / Baseline Sample
                      </div>
                      <pre className="code-surface p-3 rounded-lg text-xs font-mono overflow-x-auto whitespace-pre-wrap">
                        {vulnerableRequestSample}
                      </pre>
                    </div>
                  )}

                  <form
                    onSubmit={handleRunCustomExploit}
                    className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 text-xs font-bold text-white uppercase tracking-wider">
                        <Terminal className="w-4 h-4 text-attacker" />
                        <span>
                          {currentStage ? `Exploit Runner — ${currentStage.title}` : 'Exploit Payload / Command Runner'}
                        </span>
                      </div>
                      {currentStage && (
                        <span className="text-[10px] font-mono text-amber-300">
                          Stage {activeStageIdx + 1}/{stages.length}
                        </span>
                      )}
                    </div>
                    {currentStage && (
                      <div className="text-xs text-slate-300">{currentStage.objective}</div>
                    )}
                    <textarea
                      rows={3}
                      value={customPayload}
                      onChange={(e) => setCustomPayload(e.target.value)}
                      placeholder="Enter your exploit payload, crafted HTTP header/body, or CLI command..."
                      className="w-full px-3 py-2 rounded-lg code-surface border border-cyber-border text-xs font-mono"
                    />
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-mono text-slate-400">
                        Target: {targetEndpoint}
                      </span>
                      <button
                        type="submit"
                        disabled={!customPayload.trim()}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-attacker text-white text-xs font-bold hover:bg-attacker/90 disabled:opacity-40"
                      >
                        <Play className="w-3.5 h-3.5" />
                        <span>Execute Exploit Payload</span>
                      </button>
                    </div>
                  </form>

                  {customExploitMatched !== null && (
                    <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-bold text-white uppercase tracking-wider">
                          Simulated Target Response
                        </span>
                        <span
                          className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded ${
                            customExploitMatched
                              ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-400/40'
                              : 'bg-rose-500/20 text-rose-300 border border-rose-400/40'
                          }`}
                        >
                          {customExploitMatched ? 'CHECKPOINT PASSED' : 'BLOCKED / NO MATCH'}
                        </span>
                      </div>
                      <pre className="terminal-surface p-3 rounded-lg text-xs font-mono overflow-x-auto whitespace-pre-wrap">
                        {customExploitMatched
                          ? stageResponseText || simulatedTargetResponse
                          : `HTTP/1.1 403 Forbidden\nX-Target: ${targetEndpoint}\n{"error":"Payload did not trigger vulnerability condition. Inspect the forensic artifacts or request a stage hint."}`}
                      </pre>
                    </div>
                  )}
                </>
              )}

              {expectedFlag && (
                <form
                  onSubmit={handleVerifyCustomFlag}
                  className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-2.5"
                >
                  <div className="flex items-center gap-2 text-xs font-bold text-white uppercase tracking-wider">
                    <Flag className="w-4 h-4 text-amber-300" />
                    <span>Capture &amp; Verify Lab Flag</span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <input
                      type="text"
                      value={customFlagInput}
                      onChange={(e) => setCustomFlagInput(e.target.value)}
                      placeholder="CYBERSIM{...}"
                      className="flex-1 min-w-[200px] px-3 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-xs font-mono text-white"
                    />
                    <button
                      type="submit"
                      className="px-4 py-1.5 rounded-lg bg-defender text-white text-xs font-bold hover:bg-defender/90"
                    >
                      Verify Flag
                    </button>
                  </div>
                  {customFlagVerified !== null && (
                    <div
                      className={`text-xs font-mono font-semibold ${
                        customFlagVerified ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {customFlagVerified
                        ? 'Flag verified! Custom Attack Lab completed.'
                        : 'Incorrect flag. Trigger the exploit above and extract the exact flag.'}
                    </div>
                  )}
                </form>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (!currentScenario) {
    return (
      <div className="flex-1 flex items-center justify-center p-8 text-slate-400 text-sm">
        Loading scenario environment...
      </div>
    );
  }

  const modes: { id: LabMode; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'learn', label: 'Learn', icon: BookOpen },
    { id: 'attack', label: 'Attack', icon: Crosshair },
    { id: 'defend', label: 'Defend', icon: ShieldCheck },
    { id: 'compare', label: 'Compare', icon: GitCompare },
  ];

  const mobileTabs: { id: MobilePane; label: string }[] = [
    { id: 'lesson', label: 'Lesson Panel' },
    { id: 'stage', label: 'Simulation Stage' },
    { id: 'visualizer', label: 'Visualizer Panel' },
  ];

  return (
    <div className="flex-1 flex flex-col h-full min-h-0 overflow-hidden bg-cyber-canvas relative z-10">
      <PacketInspector />
      <AICopilotDrawer
        isOpen={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        context={{
          mode: activeLabMode === 'defend' ? 'defend' : 'attack',
          scenarioId: currentScenario.id,
          scenarioTitle: currentScenario.title,
          mitreId: currentScenario.tags.mitre,
          cweId: currentScenario.tags.cwe,
          userInput: defenses,
          userCode: currentScenario.codeCompare?.vulnerable,
          simulationResult,
        }}
      />

      {/* Lab Header Top Bar (Section 8.2) */}
      <header className="h-12 border-b border-cyber-border bg-cyber-panel px-4 flex items-center justify-between gap-4 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <Link
            to="/"
            className="flex items-center gap-1.5 text-xs text-slate-400 hover:text-white transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            <span className="hidden sm:inline font-mono">Library</span>
          </Link>

          <div className="h-4 w-px bg-cyber-border hidden sm:block" />

          <div className="flex items-center gap-2 truncate">
            <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-info px-1.5 py-0.5 rounded bg-info/10 border border-info/30 shrink-0">
              {currentScenario.category}
            </span>
            <span className="font-bold text-xs md:text-sm text-white truncate">
              {currentScenario.title}
            </span>
            {currentScenario.tags.owasp && (
              <span className="hidden xl:inline text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-slate-400 shrink-0">
                {currentScenario.tags.owasp}
              </span>
            )}
            {currentScenario.tags.mitre && (
              <span className="hidden 2xl:inline text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-purple-300 shrink-0">
                {currentScenario.tags.mitre}
              </span>
            )}
            {currentScenario.tags.cwe && (
              <span className="hidden 2xl:inline text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-amber-300 shrink-0">
                {currentScenario.tags.cwe}
              </span>
            )}
          </div>
        </div>

        {/* Right side controls: AI Co-Pilot, Mode Switcher & Results Link */}
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setCopilotOpen(true)}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold text-info bg-info/10 hover:bg-info/20 border border-info/35 transition-all shadow-sm"
            title="Ask AI SOC Co-Pilot"
          >
            <Bot className="w-3.5 h-3.5" />
            <span className="hidden md:inline">Ask AI Co-Pilot</span>
          </button>

          <Link
            to="/results"
            className="hidden sm:flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold text-slate-300 hover:text-white bg-cyber-card hover:bg-cyber-panel border border-cyber-border transition-all shadow-sm light-btn-secondary"
            title="View Lab Execution Report & Take Knowledge Quiz"
          >
            <HelpCircle className="w-3.5 h-3.5 text-info" />
            <span>Results & Quiz</span>
          </Link>

          {/* Mode Switcher Tabs: [Learn][Attack][Defend][Compare] (Section 8.3) */}
          <div className="flex items-center gap-1 bg-cyber-card p-1 rounded-lg border border-cyber-border shrink-0 light-subpanel">
          {modes.map((m) => {
            const Icon = m.icon;
            const isActive = activeLabMode === m.id;

            return (
              <button
                key={m.id}
                onClick={() => setActiveLabMode(m.id)}
                className={`flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-semibold transition-all ${
                  isActive
                    ? m.id === 'attack'
                      ? 'bg-attacker text-white shadow-sm'
                      : m.id === 'defend'
                      ? 'bg-defender text-white shadow-sm'
                      : 'bg-info text-white shadow-sm light-pill-active'
                    : 'text-slate-400 hover:text-white hover:bg-cyber-panel light-pill'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span className="hidden xs:inline">{m.label}</span>
              </button>
            );
          })}
          </div>
        </div>
      </header>

      {/* Mobile Responsive Tab Switcher Bar (Section 8.4) */}
      <div className="lg:hidden flex items-center justify-around bg-cyber-card border-b border-cyber-border px-2 py-1.5 shrink-0 text-xs font-semibold">
        {mobileTabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setMobileActivePane(tab.id)}
            className={`px-3 py-1 rounded-md transition-all ${
              mobileActivePane === tab.id
                ? 'bg-info/20 text-info border border-info/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Workspace Area: Three-Pane Layout + Bottom Console (with scroll containment and pb-36) */}
      <div className="flex-1 flex flex-col p-3 gap-3 min-h-0 overflow-y-auto pb-36">
        {/* Top Split: Three Responsive Panes */}
        <div className="flex-1 min-h-[280px] lg:min-h-[320px] grid grid-cols-1 lg:grid-cols-12 gap-3 min-h-0 shrink-0">
          {/* Left Pane: Lesson Panel (cols 3) */}
          <div
            className={`lg:col-span-3 bg-cyber-panel border border-cyber-border rounded-xl overflow-hidden ${
              mobileActivePane !== 'lesson' ? 'hidden lg:flex flex-col' : 'flex flex-col'
            }`}
          >
            <LessonPanel />
          </div>

          {/* Center Pane: Simulation Stage (cols 5) */}
          <div
            className={`lg:col-span-5 code-surface rounded-xl flex flex-col overflow-hidden ${
              mobileActivePane !== 'stage' ? 'hidden lg:flex flex-col' : 'flex flex-col'
            }`}
          >
            <SimulationStage />
          </div>

          {/* Right Pane: Visualizer Panel (cols 4) */}
          <div
            className={`lg:col-span-4 flex flex-col overflow-hidden ${
              mobileActivePane !== 'visualizer' ? 'hidden lg:flex flex-col' : 'flex flex-col'
            }`}
          >
            <VisualizerPanel />
          </div>
        </div>

        {/* Lower Row: Payload Console (60%) + Defense Panel (40%) with guaranteed min-height */}
        <div className="min-h-[220px] md:h-56 grid grid-cols-1 md:grid-cols-12 gap-3 shrink-0 pb-2">
          <div className="md:col-span-7 h-full min-h-[220px] code-surface rounded-xl">
            <PayloadConsole />
          </div>
          <div className="md:col-span-5 h-full min-h-[220px]">
            <DefensePanel />
          </div>
        </div>
      </div>

      {/* Step Controls Bar (Section 8.2) */}
      <StepControls />
    </div>
  );
};
