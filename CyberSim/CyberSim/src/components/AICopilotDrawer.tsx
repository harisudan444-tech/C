import React, { useState } from 'react';
import {
  Bot,
  X,
  Send,
  Sparkles,
  BookmarkPlus,
  Check,
  ShieldAlert,
  Loader2,
  Cpu,
} from 'lucide-react';
import { apiClient, MentorRequest, MentorResponse } from '@/services/apiClient';
import { useProgressStore } from '@/store/useProgressStore';

interface CopilotMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  meta?: MentorResponse;
  saved?: boolean;
}

interface AICopilotDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  context: {
    mode: MentorRequest['mode'];
    scenarioId: string;
    scenarioTitle: string;
    mitreId?: string;
    cweId?: string;
    userInput?: unknown;
    userCode?: string;
    simulationResult?: unknown;
  };
}

const QUICK_PROMPTS = [
  'Why did my payload fail?',
  'Audit my defense patch',
  'Explain MITRE & CWE impact',
  'Generate Post-Mortem Note',
];

export const AICopilotDrawer: React.FC<AICopilotDrawerProps> = ({
  isOpen,
  onClose,
  context,
}) => {
  const [hintLevel, setHintLevel] = useState<1 | 2 | 3>(1);
  const [question, setQuestion] = useState('');
  const [messages, setMessages] = useState<CopilotMessage[]>([]);
  const [loading, setLoading] = useState(false);
  const [engineMode, setEngineMode] = useState<'gemini-live' | 'heuristic-offline'>(
    'heuristic-offline'
  );

  const { getLabNote, setLabNote } = useProgressStore();

  if (!isOpen) return null;

  const sendQuery = async (promptText: string) => {
    const trimmed = promptText.trim();
    if (!trimmed || loading) return;

    const userMsg: CopilotMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: trimmed,
    };

    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setQuestion('');
    setLoading(true);

    const res = await apiClient.askMentor({
      mode: context.mode,
      scenarioId: context.scenarioId,
      scenarioTitle: context.scenarioTitle,
      mitreId: context.mitreId || null,
      cweId: context.cweId || null,
      hintLevel,
      userInput: trimmed === 'Why did my payload fail?' ? context.userInput : trimmed,
      userCode: context.userCode || null,
      simulationResult: context.simulationResult || null,
      conversationHistory: nextHistory.slice(-10).map((m) => ({
        role: m.role,
        content: m.content,
      })),
    });

    setEngineMode(res.engineMode);
    setMessages((prev) => [
      ...prev,
      {
        id: `a-${Date.now()}`,
        role: 'assistant',
        content: res.reply,
        meta: res,
      },
    ]);
    setLoading(false);
  };

  const handleSaveToNotes = (msgId: string, content: string, meta?: MentorResponse) => {
    const existing = getLabNote(context.scenarioId);
    const header = meta
      ? `\n\n[AI Co-Pilot | ${meta.rootCauseTag} | ${meta.mitreMapping}]\n`
      : '\n\n[AI Co-Pilot Note]\n';
    setLabNote(context.scenarioId, `${existing}${header}${content}`.trim());
    setMessages((prev) => prev.map((m) => (m.id === msgId ? { ...m, saved: true } : m)));
  };

  return (
    <div
      className="fixed inset-y-0 right-0 z-50 w-full max-w-md bg-cyber-panel border-l border-cyber-border shadow-2xl flex flex-col"
      role="dialog"
      aria-label="AI SOC Co-Pilot Drawer"
    >
      {/* Header */}
      <div className="p-4 border-b border-cyber-border flex items-center justify-between gap-2 bg-cyber-card light-subpanel">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-info shrink-0" />
            <h2 className="text-sm font-bold text-white truncate">AI SOC Co-Pilot</h2>
          </div>
          <div className="flex items-center gap-2">
            <span
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-bold border ${
                engineMode === 'gemini-live'
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-400/40'
                  : 'bg-amber-500/15 text-amber-300 border-amber-400/40'
              }`}
            >
              <Cpu className="w-3 h-3" />
              <span>
                {engineMode === 'gemini-live'
                  ? 'AI ENGINE :: GEMINI LIVE'
                  : 'AI ENGINE :: OFFLINE HEURISTIC'}
              </span>
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={onClose}
          aria-label="Close AI Co-Pilot"
          className="p-1.5 rounded-lg hover:bg-cyber-panel text-slate-400 hover:text-white light-btn-secondary"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Active Context & 3-Tier Hint Selector */}
      <div className="p-3 border-b border-cyber-border space-y-2.5 text-xs bg-cyber-card/50 light-subpanel">
        <div className="flex items-center justify-between font-mono text-[11px]">
          <span className="text-slate-400 truncate">
            Context: <strong className="text-info">{context.scenarioTitle}</strong> ({context.mode})
          </span>
          {context.mitreId && (
            <span className="px-1.5 py-0.5 rounded bg-cyber-panel border border-cyber-border text-[10px] text-purple-300 shrink-0">
              {context.mitreId}
            </span>
          )}
        </div>

        <div className="grid grid-cols-3 gap-1.5">
          {(
            [
              { level: 1, label: 'L1: Concept' },
              { level: 2, label: 'L2: Vector Clue' },
              { level: 3, label: 'L3: Blueprint' },
            ] as const
          ).map((tier) => (
            <button
              key={tier.level}
              type="button"
              onClick={() => setHintLevel(tier.level)}
              className={`py-1.5 px-2 rounded-lg text-[11px] font-semibold border transition-all ${
                hintLevel === tier.level
                  ? 'bg-info text-white border-info shadow-sm light-pill-active'
                  : 'bg-cyber-panel border-cyber-border text-slate-300 hover:text-white light-pill'
              }`}
            >
              {tier.label}
            </button>
          ))}
        </div>

        {/* Quick-Action Chips */}
        <div className="flex flex-wrap gap-1.5">
          {QUICK_PROMPTS.map((chip) => (
            <button
              key={chip}
              type="button"
              onClick={() => void sendQuery(chip)}
              disabled={loading}
              className="px-2 py-1 rounded-md text-[10px] font-medium bg-cyber-panel border border-cyber-border hover:border-info text-slate-300 hover:text-white transition-colors light-pill"
            >
              {chip}
            </button>
          ))}
        </div>
      </div>

      {/* Messages */}
      <div className="flex-1 overflow-y-auto p-4 space-y-3">
        {messages.length === 0 && (
          <div className="p-4 rounded-xl bg-cyber-card border border-cyber-border text-xs text-slate-300 space-y-2 light-subpanel">
            <div className="flex items-center gap-1.5 font-bold text-info">
              <Sparkles className="w-4 h-4" />
              <span>Socratic SecOps Mentor Ready</span>
            </div>
            <p className="leading-relaxed text-slate-400">
              Select a hint tier above or click a quick-action chip to diagnose your payload, audit your defense patch, or generate a post-mortem study note.
            </p>
          </div>
        )}

        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`p-3 rounded-xl border text-xs space-y-2 ${
              msg.role === 'user'
                ? 'bg-info/10 border-info/30 ml-6'
                : 'bg-cyber-card border-cyber-border mr-2 light-subpanel'
            }`}
          >
            <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
              <span className="font-bold uppercase">
                {msg.role === 'user' ? 'You' : 'AI SOC Co-Pilot'}
              </span>
              {msg.meta && (
                <span className="text-amber-300">{msg.meta.rootCauseTag}</span>
              )}
            </div>

            <div className="whitespace-pre-wrap leading-relaxed text-slate-200">
              {msg.content}
            </div>

            {msg.role === 'assistant' && (
              <div className="pt-1.5 border-t border-cyber-border/60 flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono text-slate-400 flex items-center gap-1 truncate">
                  <ShieldAlert className="w-3 h-3 text-info shrink-0" />
                  <span className="truncate">{msg.meta?.mitreMapping}</span>
                </span>
                <button
                  type="button"
                  onClick={() => handleSaveToNotes(msg.id, msg.content, msg.meta)}
                  disabled={msg.saved}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-cyber-panel border border-cyber-border hover:border-defender text-[10px] font-semibold text-defender shrink-0 light-btn-secondary"
                >
                  {msg.saved ? (
                    <>
                      <Check className="w-3 h-3" />
                      <span>Saved</span>
                    </>
                  ) : (
                    <>
                      <BookmarkPlus className="w-3 h-3" />
                      <span>Save to Notes</span>
                    </>
                  )}
                </button>
              </div>
            )}
          </div>
        ))}

        {loading && (
          <div className="flex items-center gap-2 text-xs font-mono text-info p-2">
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
            <span>Analyzing simulation telemetry...</span>
          </div>
        )}
      </div>

      {/* Input Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendQuery(question);
        }}
        className="p-3 border-t border-cyber-border bg-cyber-card flex items-center gap-2 light-subpanel"
      >
        <input
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask about your payload, patch, or MITRE mapping..."
          className="flex-1 px-3 py-2 rounded-lg bg-cyber-panel border border-cyber-border text-xs text-white focus:border-info outline-none"
        />
        <button
          type="submit"
          disabled={loading || !question.trim()}
          aria-label="Send question to AI Co-Pilot"
          className="p-2 rounded-lg bg-info text-white hover:bg-info/90 disabled:opacity-40 transition-colors"
        >
          <Send className="w-4 h-4" />
        </button>
      </form>
    </div>
  );
};
