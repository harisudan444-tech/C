import React, { useState } from 'react';
import { BookOpen } from 'lucide-react';

interface GlossaryTooltipProps {
  text: string;
  glossary?: Record<string, string>;
  className?: string;
}

export const GlossaryTooltip: React.FC<GlossaryTooltipProps> = ({
  text,
  glossary,
  className = '',
}) => {
  const [activePopup, setActivePopup] = useState<string | null>(null);

  if (!glossary || Object.keys(glossary).length === 0 || !text) {
    return <span className={className}>{text}</span>;
  }

  // Sort terms by descending length to match longer multi-word phrases first
  const terms = Object.keys(glossary).sort((a, b) => b.length - a.length);

  // Escape special regex characters in terms
  const escapedTerms = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escapedTerms.join('|')})`, 'gi');

  const parts = text.split(regex);

  return (
    <span className={className}>
      {parts.map((part, idx) => {
        const lower = part.toLowerCase();
        const matchedKey = terms.find((t) => t.toLowerCase() === lower);

        if (!matchedKey) {
          return <React.Fragment key={idx}>{part}</React.Fragment>;
        }

        const definition = glossary[matchedKey];
        const isOpen = activePopup === `${idx}-${matchedKey}`;

        return (
          <span
            key={idx}
            className="relative inline-block group"
            onMouseEnter={() => setActivePopup(null)}
          >
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                setActivePopup(isOpen ? null : `${idx}-${matchedKey}`);
              }}
              className="border-b border-dotted border-info/70 text-cyan-300 hover:text-white font-medium cursor-help transition-colors inline-flex items-baseline"
            >
              {part}
            </button>

            {/* Floating Tooltip Card */}
            <div
              className={`absolute bottom-full left-1/2 -translate-x-1/2 mb-2 w-64 max-w-xs p-3 rounded-xl bg-cyber-card border border-info/40 shadow-2xl z-50 text-left pointer-events-auto transition-all ${
                isOpen ? 'block' : 'hidden group-hover:block'
              }`}
            >
              <div className="flex items-center gap-1.5 text-[11px] font-bold text-info pb-1 mb-1 border-b border-cyber-border">
                <BookOpen className="w-3.5 h-3.5" />
                <span>{matchedKey}</span>
              </div>
              <p className="text-[11px] text-slate-300 leading-relaxed font-sans normal-case">
                {definition}
              </p>
              {/* Arrow */}
              <div className="absolute top-full left-1/2 -translate-x-1/2 border-4 border-transparent border-t-cyber-card" />
            </div>
          </span>
        );
      })}
    </span>
  );
};
