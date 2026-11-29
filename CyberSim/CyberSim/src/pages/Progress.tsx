import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle2,
  Circle,
  ArrowRight,
  RotateCcw,
  HelpCircle,
  Shield,
  Crosshair,
  ShieldCheck,
  Code,
  FileText,
  Activity,
  Download,
  Printer,
  ChevronDown,
} from 'lucide-react';
import { scenarioCatalog } from '@/scenarios/catalog';
import { useProgressStore } from '@/store/useProgressStore';
import { patchChallenges } from '@/engine/patchValidator';
import { logAnalysisLabs } from '@/data/logAnalysisData';
import { irScenarios } from '@/data/irScenarioData';
import { downloadCompletionReport } from '@/utils/completionReportGenerator';

export const Progress: React.FC = () => {
  const progressState = useProgressStore();
  const {
    completedAttacks,
    completedDefenses,
    completedQuizzes,
    completedPatches,
    completedLogLabs,
    completedIRScenarios,
    isCompleted,
    resetProgress,
  } = progressState;

  const [showExportMenu, setShowExportMenu] = useState(false);
  const [selectedMatrixTag, setSelectedMatrixTag] = useState<{
    kind: 'owasp' | 'mitre';
    tag: string;
  } | null>(null);

  // Exclude internal dummy-demo lab
  const scenarios = scenarioCatalog.filter((s) => s.id !== 'dummy-demo');
  const total = scenarios.length;

  const owaspMatrix = React.useMemo(() => {
    const groups = new Map<string, typeof scenarios>();
    for (const sc of scenarios) {
      const code = sc.tags.owasp ? sc.tags.owasp.split(':')[0].trim() : 'Unclassified';
      groups.set(code, [...(groups.get(code) || []), sc]);
    }
    return Array.from(groups.entries()).map(([tag, labs]) => {
      const done = labs.filter((l) => isCompleted(l.id)).length;
      const pct = labs.length ? Math.round((done / labs.length) * 100) : 0;
      return { tag, labs, done, pct };
    });
  }, [scenarios, completedAttacks, completedDefenses]);

  const mitreMatrix = React.useMemo(() => {
    const groups = new Map<string, typeof scenarios>();
    for (const sc of scenarios) {
      const code = sc.tags.mitre ? sc.tags.mitre.split(' ')[0].trim() : 'T-Other';
      groups.set(code, [...(groups.get(code) || []), sc]);
    }
    return Array.from(groups.entries()).map(([tag, labs]) => {
      const done = labs.filter((l) => isCompleted(l.id)).length;
      const pct = labs.length ? Math.round((done / labs.length) * 100) : 0;
      return { tag, labs, done, pct };
    });
  }, [scenarios, completedAttacks, completedDefenses]);

  const getHeatClass = (pct: number) => {
    if (pct === 100) return 'bg-emerald-500/25 border-emerald-400/60 text-emerald-300';
    if (pct >= 50) return 'bg-cyan-500/20 border-cyan-400/50 text-cyan-300';
    if (pct > 0) return 'bg-amber-500/20 border-amber-400/50 text-amber-300';
    return 'bg-cyber-card border-cyber-border text-slate-400 hover:border-info/50';
  };

  const attackDoneCount = completedAttacks.filter((id) => scenarios.some((s) => s.id === id)).length;
  const defenseDoneCount = completedDefenses.filter((id) => scenarios.some((s) => s.id === id)).length;
  const quizDoneCount = completedQuizzes.filter((id) => scenarios.some((s) => s.id === id)).length;

  const handleDownloadReport = () => {
    downloadCompletionReport(progressState, scenarios);
    setShowExportMenu(false);
  };

  const handlePrintReport = () => {
    window.print();
    setShowExportMenu(false);
  };

  return (
    <div className="max-w-4xl mx-auto px-4 md:px-8 py-8 w-full space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-cyber-border print:border-none">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">
            Learning Progress Checklist
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Track which cyberattacks, defensive controls, and verification quizzes you have completed in your local browser sandbox.
          </p>
        </div>

        <div className="flex items-center gap-2 self-start sm:self-auto print:hidden">
          {/* Export Report Dropdown */}
          <div className="relative">
            <button
              onClick={() => setShowExportMenu(!showExportMenu)}
              aria-label="Export completion report options"
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info/10 border border-info/30 text-xs font-semibold text-info hover:bg-info/20 transition-all shadow-sm"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Report</span>
              <ChevronDown className="w-3 h-3 ml-0.5" />
            </button>

            {showExportMenu && (
              <div className="absolute right-0 mt-1.5 w-52 rounded-xl bg-cyber-panel border border-cyber-border shadow-xl z-50 p-1.5 space-y-1 font-sans animate-fade-in">
                <button
                  onClick={handleDownloadReport}
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs text-left text-slate-300 hover:text-white hover:bg-cyber-card transition-colors"
                >
                  <Download className="w-3.5 h-3.5 text-info" />
                  <div>
                    <div className="font-semibold">Download Markdown</div>
                    <div className="text-[10px] text-slate-500">.md file format</div>
                  </div>
                </button>

                <button
                  onClick={handlePrintReport}
                  className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-xs text-left text-slate-300 hover:text-white hover:bg-cyber-card transition-colors"
                >
                  <Printer className="w-3.5 h-3.5 text-defender" />
                  <div>
                    <div className="font-semibold">Printable / PDF View</div>
                    <div className="text-[10px] text-slate-500">Browser print dialog</div>
                  </div>
                </button>
              </div>
            )}
          </div>

          <button
            onClick={() => {
              if (window.confirm('Reset all local simulation and quiz progress?')) {
                resetProgress();
              }
            }}
            aria-label="Reset all local progress"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-cyber-border text-xs text-slate-400 hover:text-white hover:bg-cyber-card transition-all"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Progress</span>
          </button>
        </div>
      </div>

      {/* Completion Stat Cards (No points, strict completion checklist metrics) */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-1">
          <div className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
            <Crosshair className="w-3.5 h-3.5 text-attacker" />
            <span>Attacks Executed</span>
          </div>
          <div className="text-2xl font-bold font-mono text-white">
            <span className="text-attacker">{attackDoneCount}</span> / {total}
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            {Math.round((attackDoneCount / total) * 100)}% verified vulnerable
          </div>
        </div>

        <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-1">
          <div className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
            <ShieldCheck className="w-3.5 h-3.5 text-defender" />
            <span>Defenses Verified</span>
          </div>
          <div className="text-2xl font-bold font-mono text-white">
            <span className="text-defender">{defenseDoneCount}</span> / {total}
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            {Math.round((defenseDoneCount / total) * 100)}% remediated
          </div>
        </div>

        <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-1">
          <div className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
            <HelpCircle className="w-3.5 h-3.5 text-info" />
            <span>Quizzes Passed</span>
          </div>
          <div className="text-2xl font-bold font-mono text-white">
            <span className="text-info">{quizDoneCount}</span> / {total}
          </div>
          <div className="text-[11px] text-slate-500 font-mono">
            {Math.round((quizDoneCount / total) * 100)}% knowledge checked
          </div>
        </div>
      </div>

      {/* Defender Modes Achievements Row */}
      <div className="p-4 rounded-xl bg-cyber-panel border border-defender/30 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-defender" />
            <span className="font-bold text-xs text-white uppercase tracking-wider">
              Blue Team Defender Arena Achievements
            </span>
          </div>
          <Link
            to="/defender"
            className="text-xs font-semibold text-defender hover:text-emerald-300 flex items-center gap-1"
          >
            <span>Open Defender Arena</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs text-slate-300">
              <Code className="w-3.5 h-3.5 text-info" />
              <span>Code Patches Verified</span>
            </div>
            <span className="font-mono text-xs font-bold text-white">
              <span className="text-defender">{completedPatches.length}</span> / {patchChallenges.length}
            </span>
          </div>

          <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs text-slate-300">
              <FileText className="w-3.5 h-3.5 text-amber-400" />
              <span>SOC Logs Triaged</span>
            </div>
            <span className="font-mono text-xs font-bold text-white">
              <span className="text-defender">{completedLogLabs.length}</span> / {logAnalysisLabs.length}
            </span>
          </div>

          <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs text-slate-300">
              <Activity className="w-3.5 h-3.5 text-purple-400" />
              <span>IR Containment Protocols</span>
            </div>
            <span className="font-mono text-xs font-bold text-white">
              <span className="text-defender">{completedIRScenarios.length}</span> / {irScenarios.length}
            </span>
          </div>
        </div>
      </div>
      <div className="space-y-3">
        {scenarios.map((sc) => {
          const attackDone = completedAttacks.includes(sc.id);
          const defenseDone = completedDefenses.includes(sc.id);
          const quizDone = completedQuizzes.includes(sc.id);
          const bothDone = isCompleted(sc.id);

          return (
            <div
              key={sc.id}
              className={`p-4 rounded-xl bg-cyber-panel border transition-all flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                bothDone ? 'border-defender/40 bg-emerald-950/10' : 'border-cyber-border'
              }`}
            >
              <div className="space-y-1 max-w-xl">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono uppercase tracking-wider text-info px-1.5 py-0.5 rounded bg-info/10 font-bold">
                    {sc.category}
                  </span>
                  <span className="text-sm font-bold text-white">{sc.title}</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed line-clamp-2">{sc.summary}</p>
                <div className="flex items-center gap-2 text-[10px] font-mono text-slate-500 pt-0.5">
                  {sc.tags.owasp && <span>{sc.tags.owasp}</span>}
                  {sc.tags.mitre && <span>• {sc.tags.mitre}</span>}
                  {sc.tags.cwe && <span>• {sc.tags.cwe}</span>}
                </div>
              </div>

              {/* Status Badges & Action */}
              <div className="flex items-center justify-between sm:justify-end gap-4 shrink-0 pt-2 sm:pt-0 border-t sm:border-t-0 border-cyber-border/40">
                <div className="flex items-center gap-3 text-xs font-mono">
                  <span
                    className={`flex items-center gap-1 ${
                      attackDone ? 'text-attacker font-bold' : 'text-slate-600'
                    }`}
                    title={attackDone ? 'Attack executed successfully' : 'Attack not yet executed'}
                  >
                    {attackDone ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-attacker" />
                    ) : (
                      <Circle className="w-3.5 h-3.5 text-slate-600" />
                    )}
                    <span>Attack</span>
                  </span>

                  <span
                    className={`flex items-center gap-1 ${
                      defenseDone ? 'text-defender font-bold' : 'text-slate-600'
                    }`}
                    title={defenseDone ? 'Defense verified' : 'Defense not yet applied'}
                  >
                    {defenseDone ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-defender" />
                    ) : (
                      <Circle className="w-3.5 h-3.5 text-slate-600" />
                    )}
                    <span>Defense</span>
                  </span>

                  <span
                    className={`flex items-center gap-1 ${
                      quizDone ? 'text-info font-bold' : 'text-slate-600'
                    }`}
                    title={quizDone ? 'Quiz completed' : 'Quiz not yet taken'}
                  >
                    {quizDone ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-info" />
                    ) : (
                      <Circle className="w-3.5 h-3.5 text-slate-600" />
                    )}
                    <span>Quiz</span>
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <Link
                    to={`/lab/${sc.id}`}
                    className="px-3 py-1.5 rounded-lg bg-cyber-card hover:bg-info text-white text-xs font-semibold border border-cyber-border transition-all flex items-center gap-1"
                  >
                    <span>Lab</span>
                    <ArrowRight className="w-3 h-3" />
                  </Link>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Interactive MITRE ATT&CK & OWASP Coverage Matrix Heatmap (Sprint 1) */}
      <section className="p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Shield className="w-4 h-4 text-info" />
              <span>MITRE ATT&amp;CK &amp; OWASP Coverage Matrix</span>
            </h2>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Click any taxonomy cell to inspect matching labs and jump directly into practice.
            </p>
          </div>
          <div className="flex items-center gap-2 text-[10px] font-mono text-slate-400">
            <span className="px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border">0%</span>
            <span className="px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-400/50 text-amber-300">1–49%</span>
            <span className="px-1.5 py-0.5 rounded bg-cyan-500/20 border border-cyan-400/50 text-cyan-300">50–99%</span>
            <span className="px-1.5 py-0.5 rounded bg-emerald-500/25 border border-emerald-400/60 text-emerald-300">100%</span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-2">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              OWASP Top 10 Coverage
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {owaspMatrix.map((cell) => {
                const isSelected =
                  selectedMatrixTag?.kind === 'owasp' && selectedMatrixTag.tag === cell.tag;
                return (
                  <button
                    key={cell.tag}
                    type="button"
                    onClick={() =>
                      setSelectedMatrixTag(isSelected ? null : { kind: 'owasp', tag: cell.tag })
                    }
                    className={`p-2.5 rounded-lg border text-left transition-all font-mono ${getHeatClass(
                      cell.pct
                    )} ${isSelected ? 'ring-2 ring-info' : ''}`}
                  >
                    <div className="text-xs font-bold truncate">{cell.tag}</div>
                    <div className="text-[10px] opacity-85 mt-0.5">
                      {cell.done}/{cell.labs.length} ({cell.pct}%)
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              MITRE ATT&amp;CK Techniques
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {mitreMatrix.map((cell) => {
                const isSelected =
                  selectedMatrixTag?.kind === 'mitre' && selectedMatrixTag.tag === cell.tag;
                return (
                  <button
                    key={cell.tag}
                    type="button"
                    onClick={() =>
                      setSelectedMatrixTag(isSelected ? null : { kind: 'mitre', tag: cell.tag })
                    }
                    className={`p-2.5 rounded-lg border text-left transition-all font-mono ${getHeatClass(
                      cell.pct
                    )} ${isSelected ? 'ring-2 ring-info' : ''}`}
                  >
                    <div className="text-xs font-bold truncate">{cell.tag}</div>
                    <div className="text-[10px] opacity-85 mt-0.5">
                      {cell.done}/{cell.labs.length} ({cell.pct}%)
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {selectedMatrixTag && (
          <div className="p-3 rounded-lg bg-cyber-card border border-info/35 space-y-2">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-info font-bold">
                {selectedMatrixTag.kind.toUpperCase()} :: {selectedMatrixTag.tag}
              </span>
              <button
                type="button"
                onClick={() => setSelectedMatrixTag(null)}
                className="text-slate-400 hover:text-white text-[11px]"
              >
                Clear
              </button>
            </div>
            <div className="flex flex-wrap gap-2">
              {(selectedMatrixTag.kind === 'owasp' ? owaspMatrix : mitreMatrix)
                .find((c) => c.tag === selectedMatrixTag.tag)
                ?.labs.map((lab) => (
                  <Link
                    key={lab.id}
                    to={`/lab/${lab.id}`}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyber-panel border border-cyber-border hover:border-info text-xs text-white transition-colors"
                  >
                    <span>{lab.title}</span>
                    {isCompleted(lab.id) && (
                      <CheckCircle2 className="w-3 h-3 text-defender" />
                    )}
                  </Link>
                ))}
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
