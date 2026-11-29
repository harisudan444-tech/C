import React, { useEffect, useState } from 'react';
import { useParams, useSearchParams, Link } from 'react-router-dom';
import { Shield, ArrowLeft, BookOpen, Crosshair, ShieldCheck, GitCompare, Smartphone, HelpCircle, Bot } from 'lucide-react';
import { scenarioCatalog } from '@/scenarios/catalog';
import { useLabStore } from '@/store/useLabStore';
import { useUIStore, LabMode, MobilePane } from '@/store/useUIStore';
import { apiClient } from '@/services/apiClient';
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

  useEffect(() => {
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
