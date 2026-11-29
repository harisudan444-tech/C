import React, { useState } from 'react';
import { useLabStore } from '@/store/useLabStore';
import { scenarioCatalog } from '@/scenarios/catalog';
import { QuizCard } from '@/components/QuizCard';
import { CheckCircle2, ShieldAlert, ArrowLeft, ArrowRight, ShieldCheck, HelpCircle } from 'lucide-react';
import { Link } from 'react-router-dom';

export const Results: React.FC = () => {
  const { currentScenario, simulationResult, setCurrentScenario } = useLabStore();
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(
    currentScenario?.id || scenarioCatalog[0].id
  );

  const scenario = currentScenario?.id === selectedScenarioId
    ? currentScenario
    : scenarioCatalog.find((s) => s.id === selectedScenarioId) || currentScenario || scenarioCatalog[0];

  const hasResult = currentScenario?.id === scenario.id && simulationResult;

  return (
    <div className="max-w-4xl mx-auto px-4 md:px-8 py-8 w-full space-y-6">
      {/* Top Header & Lab Switcher */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-cyber-border">
        <div className="space-y-1">
          <Link to={`/lab/${scenario.id}`} className="text-xs text-info hover:text-cyan-300 flex items-center gap-1 font-medium">
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Open in Lab Workspace</span>
          </Link>
          <h1 className="text-xl md:text-2xl font-bold text-white tracking-tight">
            Security Results & Knowledge Check
          </h1>
          <p className="text-xs text-slate-400">
            Post-simulation technical review: root cause analysis, mitigation mechanics, and verification quiz.
          </p>
        </div>

        {/* Quick Scenario Selector */}
        <div className="flex items-center gap-2 shrink-0">
          <span className="text-xs text-slate-400 font-mono">Select Lab:</span>
          <select
            value={scenario.id}
            onChange={(e) => {
              const found = scenarioCatalog.find((s) => s.id === e.target.value);
              if (found) {
                setSelectedScenarioId(found.id);
                setCurrentScenario(found);
              }
            }}
            className="bg-cyber-panel border border-cyber-border rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-info"
          >
            {scenarioCatalog.map((sc) => (
              <option key={sc.id} value={sc.id}>
                {sc.title}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Scenario Title Banner & Status */}
      <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-lg">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="text-[10px] font-mono uppercase tracking-wider text-info px-1.5 py-0.5 rounded bg-info/10 border border-info/30">
              {scenario.category}
            </span>
            <span className="text-sm font-bold text-white">{scenario.title}</span>
          </div>
          <div className="flex flex-wrap gap-2 text-[10px] font-mono text-slate-400 pt-0.5">
            {scenario.tags.owasp && <span>OWASP: {scenario.tags.owasp}</span>}
            {scenario.tags.mitre && <span>• MITRE: {scenario.tags.mitre}</span>}
            {scenario.tags.cwe && <span>• CWE: {scenario.tags.cwe}</span>}
          </div>
        </div>

        <div>
          {hasResult ? (
            <div
              className={`px-3 py-1.5 rounded-full text-xs font-bold font-mono border flex items-center gap-1.5 ${
                simulationResult.success
                  ? 'bg-attacker/15 text-attacker border-attacker/40'
                  : 'bg-defender/15 text-defender border-defender/40'
              }`}
            >
              {simulationResult.success ? (
                <>
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>ATTACK SUCCEEDED (VULNERABLE)</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>DEFENSE BLOCKED ATTACK (PROTECTED)</span>
                </>
              )}
            </div>
          ) : (
            <Link
              to={`/lab/${scenario.id}`}
              className="px-3 py-1.5 rounded-lg bg-info hover:bg-cyan-600 text-white text-xs font-semibold flex items-center gap-1 shadow-sm transition-all"
            >
              <span>Run Simulation in Lab</span>
              <ArrowRight className="w-3 h-3" />
            </Link>
          )}
        </div>
      </div>

      {/* 1. What Happened */}
      <div className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-2">
        <h3 className="text-xs font-bold text-info uppercase tracking-wider flex items-center gap-1.5">
          <span>What Happened in the Target Environment</span>
        </h3>
        <p className="text-xs text-slate-300 leading-relaxed font-sans">
          {hasResult && simulationResult.summary
            ? simulationResult.summary
            : scenario.summary}
        </p>
      </div>

      {/* 2. Side-by-Side: Why It Worked vs How Defense Stopped It */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-cyber-panel border border-attacker/30 space-y-2">
          <div className="flex items-center gap-1.5 text-xs font-bold text-attacker uppercase tracking-wider">
            <ShieldAlert className="w-4 h-4 text-attacker shrink-0" />
            <span>Why The Attack Worked (Root Cause)</span>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">
            {scenario.explainer.whyItWorked || 'Vulnerable input handling allowed attacker payloads to mutate internal control flow.'}
          </p>
        </div>

        <div className="p-4 rounded-xl bg-cyber-panel border border-defender/30 space-y-2">
          <div className="flex items-center gap-1.5 text-xs font-bold text-defender uppercase tracking-wider">
            <ShieldCheck className="w-4 h-4 text-defender shrink-0" />
            <span>How The Defense Remediated It</span>
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">
            {scenario.explainer.howDefenseHelps || 'Security controls enforced validation, context escaping, or cryptographic boundaries.'}
          </p>
        </div>
      </div>

      {/* 3. Interactive Quiz Knowledge Check */}
      {scenario.quiz && scenario.quiz.length > 0 && (
        <div className="space-y-4 pt-4 border-t border-cyber-border">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <HelpCircle className="w-4 h-4 text-info" />
              <h2 className="text-sm font-bold text-white">Scenario Quiz & Knowledge Verification</h2>
            </div>
            <span className="text-xs font-mono text-slate-400">
              {scenario.quiz.length} Question{scenario.quiz.length > 1 ? 's' : ''}
            </span>
          </div>

          <div className="space-y-4">
            {scenario.quiz.map((q, idx) => (
              <QuizCard key={idx} quiz={q} scenarioId={scenario.id} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
