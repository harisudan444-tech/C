import React, { useState } from 'react';
import { DiffEditor } from '@monaco-editor/react';
import { Code, Check, Copy, SplitSquareVertical, Download } from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';
import { downloadCheatSheet } from '@/utils/cheatSheetGenerator';

interface CodeCompareProps {
  language?: string;
  vulnerable?: string;
  fixed?: string;
}

export const CodeCompare: React.FC<CodeCompareProps> = ({
  language = 'typescript',
  vulnerable = '// Vulnerable code here',
  fixed = '// Defended code here',
}) => {
  const { currentScenario } = useLabStore();
  const [copied, setCopied] = useState(false);
  const [useMonaco, setUseMonaco] = useState(true);

  const handleCopyFixed = () => {
    navigator.clipboard.writeText(fixed);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="h-full flex flex-col bg-cyber-canvas border border-cyber-border rounded-xl overflow-hidden">
      {/* Header Bar */}
      <div className="flex items-center justify-between px-4 py-2 border-b border-cyber-border bg-cyber-panel shrink-0">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
          <Code className="w-4 h-4 text-info" />
          <span>Vulnerability vs. Remediation Diff ({language})</span>
        </div>

        <div className="flex items-center gap-2">
          {currentScenario && (
            <button
              onClick={() => downloadCheatSheet(currentScenario)}
              title="Export Full Markdown Cheat Sheet"
              aria-label="Export Markdown Cheat Sheet"
              className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border hover:border-info text-slate-300 hover:text-white text-xs transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-info" />
              <span>Cheat Sheet</span>
            </button>
          )}

          <button
            onClick={() => setUseMonaco(!useMonaco)}
            title="Toggle Monaco Diff / Side-by-Side View"
            aria-label="Toggle Monaco Diff or Standard Diff view"
            className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border hover:border-slate-500 text-slate-400 hover:text-white text-xs transition-colors"
          >
            <SplitSquareVertical className="w-3.5 h-3.5" />
            <span>{useMonaco ? 'Monaco Diff' : 'Standard Diff'}</span>
          </button>

          <button
            onClick={handleCopyFixed}
            aria-label="Copy fixed code snippet"
            className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border hover:border-slate-500 text-slate-300 text-xs transition-colors"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-defender" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
            <span>{copied ? 'Copied' : 'Copy Fix'}</span>
          </button>
        </div>
      </div>

      {/* Diff View */}
      <div className="flex-1 min-h-0 relative">
        {useMonaco ? (
          <DiffEditor
            height="100%"
            language={language}
            original={vulnerable}
            modified={fixed}
            theme="vs-dark"
            options={{
              readOnly: true,
              minimap: { enabled: false },
              renderSideBySide: true,
              fontSize: 12,
              scrollBeyondLastLine: false,
              lineNumbers: 'on',
              wordWrap: 'on',
              automaticLayout: true,
            }}
            loading={
              <div className="h-full flex items-center justify-center text-slate-500 font-mono text-xs">
                Loading Monaco Diff Editor...
              </div>
            }
          />
        ) : (
          <div className="h-full grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-cyber-border overflow-auto font-mono text-xs">
            {/* Vulnerable Code Panel */}
            <div className="p-4 bg-red-950/10 overflow-auto">
              <div className="flex items-center gap-2 text-attacker font-bold mb-2">
                <span className="w-2 h-2 rounded-full bg-attacker" />
                <span>VULNERABLE IMPLEMENTATION</span>
              </div>
              <pre className="text-red-200 leading-relaxed font-mono whitespace-pre-wrap">
                {vulnerable}
              </pre>
            </div>

            {/* Defended Code Panel */}
            <div className="p-4 bg-emerald-950/10 overflow-auto">
              <div className="flex items-center gap-2 text-defender font-bold mb-2">
                <span className="w-2 h-2 rounded-full bg-defender" />
                <span>DEFENDED IMPLEMENTATION</span>
              </div>
              <pre className="text-emerald-200 leading-relaxed font-mono whitespace-pre-wrap">
                {fixed}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
