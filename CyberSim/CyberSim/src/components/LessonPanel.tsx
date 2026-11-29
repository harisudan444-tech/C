import React, { useState } from 'react';
import {
  CheckCircle2,
  Circle,
  BookOpen,
  Layers,
  HelpCircle,
  FileText,
  ShieldCheck,
  AlertTriangle,
  Download,
  Edit3,
  Check,
} from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';
import { useProgressStore } from '@/store/useProgressStore';
import { HintButton } from './HintButton';
import { QuizCard } from './QuizCard';
import { GlossaryTooltip } from './GlossaryTooltip';
import { downloadCheatSheet } from '@/utils/cheatSheetGenerator';

export const LessonPanel: React.FC = () => {
  const { currentScenario, currentStep, setStep, simulationResult } = useLabStore();
  const { labNotes, setLabNote } = useProgressStore();
  const [panelTab, setPanelTab] = useState<'guide' | 'caseStudy' | 'quiz' | 'notes'>('guide');
  const [copiedNote, setCopiedNote] = useState(false);

  if (!currentScenario) {
    return (
      <div className="h-full flex items-center justify-center p-6 text-xs text-slate-500">
        No scenario loaded.
      </div>
    );
  }

  const { lesson, explainer, quiz } = currentScenario;
  const currentNote = labNotes[currentScenario.id] || '';

  const handleExportCheatSheet = () => {
    downloadCheatSheet(currentScenario);
  };

  return (
    <div className="h-full flex flex-col overflow-hidden text-sm select-text">
      {/* Panel Nav Tabs */}
      <div className="flex items-center justify-between p-2 border-b border-cyber-border bg-cyber-panel/90 shrink-0">
        <div className="flex items-center gap-1 overflow-x-auto">
          <button
            onClick={() => setPanelTab('guide')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold transition-all ${
              panelTab === 'guide'
                ? 'bg-info/20 text-info border border-info/40'
                : 'text-slate-400 hover:text-white hover:bg-cyber-card'
            }`}
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>Guide</span>
          </button>

          {lesson.caseStudy && (
            <button
              onClick={() => setPanelTab('caseStudy')}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold transition-all ${
                panelTab === 'caseStudy'
                  ? 'bg-info/20 text-info border border-info/40'
                  : 'text-slate-400 hover:text-white hover:bg-cyber-card'
              }`}
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Case Study</span>
            </button>
          )}

          {quiz && quiz.length > 0 && (
            <button
              onClick={() => setPanelTab('quiz')}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold transition-all ${
                panelTab === 'quiz'
                  ? 'bg-info/20 text-info border border-info/40'
                  : 'text-slate-400 hover:text-white hover:bg-cyber-card'
              }`}
            >
              <HelpCircle className="w-3.5 h-3.5" />
              <span>Quiz ({quiz.length})</span>
            </button>
          )}

          <button
            onClick={() => setPanelTab('notes')}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold transition-all ${
              panelTab === 'notes'
                ? 'bg-info/20 text-info border border-info/40'
                : 'text-slate-400 hover:text-white hover:bg-cyber-card'
            }`}
          >
            <Edit3 className="w-3.5 h-3.5" />
            <span>Notes {currentNote ? '•' : ''}</span>
          </button>
        </div>

        {/* Cheat sheet button */}
        <button
          onClick={handleExportCheatSheet}
          title="Export Cheat Sheet (.md)"
          aria-label="Export Markdown Cheat Sheet"
          className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border hover:border-info text-slate-300 hover:text-white text-xs transition-colors shrink-0"
        >
          <Download className="w-3.5 h-3.5 text-info" />
          <span className="hidden xl:inline text-[11px]">Cheat Sheet</span>
        </button>
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {panelTab === 'guide' && (
          <>
            {/* Concept Header */}
            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="text-[10px] font-mono uppercase tracking-wider text-info font-bold">
                  {currentScenario.category.toUpperCase()} • {currentScenario.difficulty.toUpperCase()}
                </span>
                {currentScenario.tags.owasp && (
                  <span className="text-[10px] font-mono text-slate-400">
                    {currentScenario.tags.owasp}
                  </span>
                )}
              </div>
              <h3 className="font-bold text-base text-white mb-2">{currentScenario.title}</h3>
              <div className="text-xs text-slate-300 leading-relaxed whitespace-pre-line bg-cyber-card/60 p-3 rounded-lg border border-cyber-border font-sans">
                <GlossaryTooltip text={lesson.concept.trim()} glossary={lesson.glossary} />
              </div>
            </div>

            {/* Guided Steps Checklist */}
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                <Layers className="w-3.5 h-3.5" />
                <span>Interactive Steps ({lesson.steps.length})</span>
              </div>

              <div className="space-y-2">
                {lesson.steps.map((step, idx) => {
                  const stepNum = idx + 1;
                  const isDone = stepNum < currentStep;
                  const isCurrent = stepNum === currentStep;

                  return (
                    <div
                      key={step.id}
                      onClick={() => setStep(stepNum)}
                      className={`p-2.5 rounded-lg border cursor-pointer transition-all ${
                        isCurrent
                          ? 'bg-cyber-card border-info/50 shadow-sm'
                          : isDone
                          ? 'bg-cyber-panel/60 border-defender/30 text-slate-300'
                          : 'bg-cyber-panel/40 border-cyber-border/60 text-slate-500 hover:border-slate-600'
                      }`}
                    >
                      <div className="flex items-start gap-2.5">
                        <div className="mt-0.5 shrink-0">
                          {isDone ? (
                            <CheckCircle2 className="w-4 h-4 text-defender" />
                          ) : isCurrent ? (
                            <div className="w-4 h-4 rounded-full border-2 border-info flex items-center justify-center">
                              <div className="w-1.5 h-1.5 rounded-full bg-info animate-ping" />
                            </div>
                          ) : (
                            <Circle className="w-4 h-4 text-slate-600" />
                          )}
                        </div>
                        <div>
                          <div className={`text-xs font-semibold ${isCurrent ? 'text-white' : ''}`}>
                            {stepNum}. {step.title}
                          </div>
                          {isCurrent && (
                            <p className="text-[11px] text-slate-300 mt-1 leading-normal">
                              <GlossaryTooltip text={step.body} glossary={lesson.glossary} />
                            </p>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Progressive Hints */}
            <HintButton hints={lesson.hints} />

            {/* Explainer Section (Dynamic on attack execution) */}
            {simulationResult && explainer && (
              <div className="space-y-2 pt-2 border-t border-cyber-border">
                <div className="text-xs font-bold text-slate-300 uppercase tracking-wider">
                  Technical Explainer
                </div>

                <div className="p-3 rounded-lg bg-attacker/10 border border-attacker/30 text-xs space-y-1">
                  <div className="flex items-center gap-1.5 text-attacker font-bold text-xs">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    <span>Why the attack worked:</span>
                  </div>
                  <p className="text-red-200 text-[11px] leading-relaxed">
                    {explainer.whyItWorked}
                  </p>
                </div>

                <div className="p-3 rounded-lg bg-defender/10 border border-defender/30 text-xs space-y-1">
                  <div className="flex items-center gap-1.5 text-defender font-bold text-xs">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>How defenses remediate:</span>
                  </div>
                  <p className="text-emerald-200 text-[11px] leading-relaxed">
                    {explainer.howDefenseHelps}
                  </p>
                </div>
              </div>
            )}
          </>
        )}

        {panelTab === 'caseStudy' && lesson.caseStudy && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-info">
              <FileText className="w-4 h-4 text-info" />
              <span>Real-World Security Incident</span>
            </div>

            <div className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-2">
              <h4 className="font-bold text-white text-sm">{lesson.caseStudy.title}</h4>
              <p className="text-xs text-slate-300 leading-relaxed">
                {lesson.caseStudy.summary}
              </p>
            </div>

            {currentScenario.tags && (
              <div className="p-3 rounded-lg bg-cyber-panel border border-cyber-border space-y-1.5 text-xs">
                <span className="font-semibold text-slate-400">Classification Tags:</span>
                <div className="flex flex-wrap gap-2 text-[11px] font-mono">
                  {currentScenario.tags.owasp && (
                    <span className="px-2 py-0.5 rounded bg-info/10 border border-info/30 text-info">
                      OWASP: {currentScenario.tags.owasp}
                    </span>
                  )}
                  {currentScenario.tags.cwe && (
                    <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-400">
                      CWE: {currentScenario.tags.cwe}
                    </span>
                  )}
                  {currentScenario.tags.mitre && (
                    <span className="px-2 py-0.5 rounded bg-purple-500/10 border border-purple-500/30 text-purple-300">
                      MITRE: {currentScenario.tags.mitre}
                    </span>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {panelTab === 'quiz' && quiz && (
          <div className="space-y-4">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-info mb-1">
              <HelpCircle className="w-4 h-4 text-info" />
              <span>Interactive Knowledge Check</span>
            </div>
            {quiz.map((q, idx) => (
              <QuizCard key={idx} quiz={q} scenarioId={currentScenario.id} />
            ))}
          </div>
        )}

        {panelTab === 'notes' && (
          <div className="space-y-3 h-full flex flex-col">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-info">
                <Edit3 className="w-4 h-4 text-info" />
                <span>Personal Lab Notes</span>
              </div>
              <div className="flex items-center gap-1.5 text-[11px] font-mono text-slate-400">
                <Check className="w-3.5 h-3.5 text-defender" />
                <span>Saved to localStorage</span>
              </div>
            </div>

            <p className="text-xs text-slate-400">
              Your notes for this lab are saved in your local browser sandbox. They persist across page reloads.
            </p>

            <textarea
              value={currentNote}
              onChange={(e) => setLabNote(currentScenario.id, e.target.value)}
              placeholder="Record your observations, payload variations, defense test notes, or attack methodology here..."
              aria-label="Personal lab notes scratchpad"
              className="flex-1 w-full min-h-[220px] p-3 rounded-lg bg-cyber-canvas border border-cyber-border focus:border-info text-slate-200 placeholder-slate-600 font-mono text-xs leading-relaxed outline-none resize-none"
            />

            <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 pt-1">
              <span>{currentNote.length} characters • {currentNote.trim().split(/\s+/).filter(Boolean).length} words</span>
              <button
                onClick={() => {
                  navigator.clipboard.writeText(currentNote);
                  setCopiedNote(true);
                  setTimeout(() => setCopiedNote(false), 2000);
                }}
                className="hover:text-slate-300 text-slate-400 transition-colors"
              >
                {copiedNote ? 'Copied to Clipboard' : 'Copy Notes'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
