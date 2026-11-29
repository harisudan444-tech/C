import React, { useState } from 'react';
import { HelpCircle, CheckCircle, XCircle, RotateCcw } from 'lucide-react';
import { useProgressStore } from '@/store/useProgressStore';

interface QuizCardProps {
  quiz: {
    question: string;
    options: string[];
    answer: number;
    explanation: string;
  };
  scenarioId?: string;
}

export const QuizCard: React.FC<QuizCardProps> = ({ quiz, scenarioId }) => {
  const [selected, setSelected] = useState<number | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const markQuizCompleted = useProgressStore((s) => s.markQuizCompleted);

  const isCorrect = selected === quiz.answer;

  const handleSubmit = () => {
    if (selected === null) return;
    setSubmitted(true);
    if (scenarioId) {
      markQuizCompleted(scenarioId);
    }
  };

  const handleReset = () => {
    setSelected(null);
    setSubmitted(false);
  };

  return (
    <div className="bg-cyber-card border border-cyber-border rounded-xl p-4 space-y-3 shadow-lg">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs font-semibold text-info">
          <HelpCircle className="w-4 h-4" />
          <span>Knowledge Check</span>
        </div>
        {submitted && (
          <span
            className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold border ${
              isCorrect
                ? 'bg-defender/15 text-defender border-defender/30'
                : 'bg-attacker/15 text-attacker border-attacker/30'
            }`}
          >
            {isCorrect ? 'PASSED' : 'INCORRECT'}
          </span>
        )}
      </div>

      <p className="text-xs text-white font-medium leading-relaxed">
        {quiz.question}
      </p>

      <div className="space-y-1.5">
        {quiz.options.map((option, idx) => {
          let btnStyle = 'bg-cyber-panel border-cyber-border text-slate-300 hover:border-slate-500';
          if (submitted) {
            if (idx === quiz.answer) {
              btnStyle = 'bg-defender/20 border-defender text-emerald-300 font-semibold shadow-sm';
            } else if (idx === selected) {
              btnStyle = 'bg-attacker/20 border-attacker text-red-300 shadow-sm';
            } else {
              btnStyle = 'bg-cyber-panel/40 border-cyber-border/40 text-slate-600';
            }
          } else if (selected === idx) {
            btnStyle = 'bg-info/20 border-info text-cyan-200 font-medium shadow-sm';
          }

          return (
            <button
              key={idx}
              onClick={() => !submitted && setSelected(idx)}
              disabled={submitted}
              className={`w-full text-left px-3 py-2.5 rounded-lg border text-xs transition-all flex items-center justify-between ${btnStyle}`}
            >
              <div className="flex items-center gap-2">
                <span className="font-mono text-[10px] text-slate-400">
                  {String.fromCharCode(65 + idx)}.
                </span>
                <span>{option}</span>
              </div>
              {submitted && idx === quiz.answer && (
                <CheckCircle className="w-4 h-4 text-defender shrink-0" />
              )}
              {submitted && selected === idx && idx !== quiz.answer && (
                <XCircle className="w-4 h-4 text-attacker shrink-0" />
              )}
            </button>
          );
        })}
      </div>

      <div className="flex items-center justify-between pt-1">
        {!submitted ? (
          <button
            onClick={handleSubmit}
            disabled={selected === null}
            className="py-1.5 px-3 bg-info hover:bg-cyan-600 disabled:opacity-40 text-white font-semibold text-xs rounded-lg transition-all shadow-sm"
          >
            Check Answer
          </button>
        ) : (
          <button
            onClick={handleReset}
            className="flex items-center gap-1.5 text-[11px] text-slate-400 hover:text-white transition-colors"
          >
            <RotateCcw className="w-3 h-3" />
            <span>Try Again</span>
          </button>
        )}
      </div>

      {submitted && (
        <div
          className={`p-3 rounded-lg border text-xs leading-relaxed animate-in fade-in slide-in-from-top-1 ${
            isCorrect
              ? 'bg-defender/10 border-defender/30 text-emerald-200'
              : 'bg-attacker/10 border-attacker/30 text-red-200'
          }`}
        >
          <div className="font-bold mb-1 flex items-center gap-1.5">
            {isCorrect ? '✓ Correct Understanding!' : '✗ Explanation:'}
          </div>
          <div className="text-[11px] leading-relaxed text-slate-300">
            {quiz.explanation}
          </div>
        </div>
      )}
    </div>
  );
};
