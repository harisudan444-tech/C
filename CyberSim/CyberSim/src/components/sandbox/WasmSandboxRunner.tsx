import React, { useState } from 'react';
import Editor from '@monaco-editor/react';
import {
  Cpu,
  Play,
  RotateCcw,
  CheckCircle2,
  XCircle,
  Terminal,
  ShieldCheck,
  Bot,
  Trash2,
} from 'lucide-react';
import {
  runHarnessInWasm,
  WasmHarnessId,
  WasmHarnessResult,
  wasmHarnessScenarios,
} from '@/sandbox/harnessScenarios';
import { wasmEngine } from '@/sandbox/wasmEngine';
import { useProgressStore } from '@/store/useProgressStore';
import { AICopilotDrawer } from '@/components/AICopilotDrawer';

export const WasmSandboxRunner: React.FC = () => {
  const [selectedId, setSelectedId] = useState<WasmHarnessId>('sqli-verifier');
  const activeScenario =
    wasmHarnessScenarios.find((s) => s.id === selectedId) || wasmHarnessScenarios[0];

  const [code, setCode] = useState(activeScenario.vulnerableCode);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<WasmHarnessResult | null>(null);
  const [copilotOpen, setCopilotOpen] = useState(false);

  const { completedPatches, markPatchCompleted } = useProgressStore();

  const handleSelectScenario = (id: WasmHarnessId) => {
    const found = wasmHarnessScenarios.find((s) => s.id === id) || wasmHarnessScenarios[0];
    setSelectedId(id);
    setCode(found.vulnerableCode);
    setResult(null);
  };

  const handleRunWasm = async () => {
    setRunning(true);
    const res = await runHarnessInWasm(selectedId, code);
    setResult(res);
    setRunning(false);
    if (res.passed) {
      markPatchCompleted(selectedId);
    }
  };

  const handleKillReset = () => {
    wasmEngine.killAndReset();
    setRunning(false);
    setResult(null);
  };

  return (
    <div className="space-y-4">
      <AICopilotDrawer
        isOpen={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        context={{
          mode: 'patch',
          scenarioId: activeScenario.id,
          scenarioTitle: activeScenario.title,
          mitreId: activeScenario.mitre,
          cweId: activeScenario.cwe,
          userCode: code,
          userInput: result?.execution.stderr.join('\n') || undefined,
          simulationResult: result
            ? {
                passed: result.passed,
                syscallTrace: result.execution.syscallTrace,
                assertions: result.assertions,
              }
            : null,
        }}
      />

      {/* Wasm Runtime HUD Bar */}
      <div className="p-3 rounded-xl bg-cyber-panel border border-cyber-border flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 flex-wrap">
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-info/15 border border-info/40 text-info text-[11px] font-mono font-bold">
            <Cpu className="w-3.5 h-3.5" />
            <span>RUNTIME :: QUICKJS WASM (ISOLATED)</span>
          </span>
          {result && (
            <div className="flex items-center gap-2 text-[11px] font-mono text-slate-300">
              <span className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border">
                Time: {result.execution.executionTimeMs} ms
              </span>
              <span className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border">
                Heap: {(result.execution.memoryUsedBytes / 1024).toFixed(1)} KB
              </span>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setCopilotOpen(true)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-info/15 border border-info/40 text-info text-xs font-semibold hover:bg-info/25"
          >
            <Bot className="w-3.5 h-3.5" />
            <span>Ask AI Co-Pilot to Analyze Trace</span>
          </button>

          <button
            type="button"
            onClick={handleKillReset}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-attacker/15 border border-attacker/40 text-attacker text-xs font-semibold hover:bg-attacker/25"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Kill / Reset VM</span>
          </button>
        </div>
      </div>

      {/* Harness Selector */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
        {wasmHarnessScenarios.map((sc) => {
          const isSelected = sc.id === selectedId;
          const isDone = completedPatches.includes(sc.id);
          return (
            <button
              key={sc.id}
              type="button"
              onClick={() => handleSelectScenario(sc.id)}
              className={`p-3 rounded-xl border text-left transition-all flex items-start justify-between gap-2 ${
                isSelected
                  ? 'bg-info/15 border-info text-white light-pill-active'
                  : 'bg-cyber-panel border-cyber-border text-slate-300 hover:border-info/50 light-pill'
              }`}
            >
              <div className="min-w-0">
                <div className="text-xs font-bold truncate">{sc.title}</div>
                <div className="text-[10px] font-mono opacity-80 mt-0.5">
                  {sc.cwe} • {sc.mitre}
                </div>
              </div>
              {isDone && <CheckCircle2 className="w-4 h-4 text-defender shrink-0" />}
            </button>
          );
        })}
      </div>

      {/* Main Split: Monaco Code Editor & Assertion/Syscall Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-slate-300">{activeScenario.description}</p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setCode(activeScenario.vulnerableCode)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border text-[11px] text-slate-300 hover:text-white light-btn-secondary"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Reset</span>
              </button>
              <button
                type="button"
                onClick={() => setCode(activeScenario.referenceFixedCode)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border text-[11px] text-defender hover:border-defender light-btn-secondary"
              >
                <ShieldCheck className="w-3 h-3" />
                <span>Load Reference Fix</span>
              </button>
              <button
                type="button"
                onClick={handleRunWasm}
                disabled={running}
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-defender text-white text-xs font-bold hover:bg-defender/90 disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{running ? 'Running in Wasm...' : 'Run in Wasm VM'}</span>
              </button>
            </div>
          </div>

          <div className="h-80 rounded-xl overflow-hidden border border-cyber-border code-editor-surface">
            <Editor
              height="100%"
              defaultLanguage="javascript"
              theme="vs-dark"
              value={code}
              onChange={(v) => setCode(v ?? '')}
              options={{
                minimap: { enabled: false },
                fontSize: 12,
                scrollBeyondLastLine: false,
                automaticLayout: true,
              }}
            />
          </div>
        </div>

        {/* Assertion & Syscall Trace Inspector */}
        <div className="lg:col-span-5 p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-white flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-info" />
              <span>Syscall &amp; Assertion Inspector</span>
            </span>
            {result && (
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                  result.passed
                    ? 'bg-defender/20 text-defender'
                    : 'bg-attacker/20 text-attacker'
                }`}
              >
                {result.passed ? 'ALL TESTS PASSED' : 'VULNERABILITY / FAILURE'}
              </span>
            )}
          </div>

          {!result && (
            <div className="p-4 rounded-lg bg-cyber-card border border-cyber-border text-xs text-slate-400 light-subpanel">
              Click <strong>Run in Wasm VM</strong> to execute your code inside a 16MB / 1500ms isolated QuickJS WebAssembly sandbox against benign and adversarial test cases.
            </div>
          )}

          {result && (
            <div className="space-y-3">
              {/* Assertions */}
              <div className="space-y-1.5">
                {result.assertions.map((a, idx) => (
                  <div
                    key={idx}
                    className={`p-2.5 rounded-lg border text-xs ${
                      a.passed
                        ? 'bg-defender/10 border-defender/35 text-emerald-200'
                        : 'bg-attacker/10 border-attacker/35 text-red-200'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 font-semibold">
                      <span className="flex items-center gap-1.5">
                        {a.passed ? (
                          <CheckCircle2 className="w-3.5 h-3.5 text-defender shrink-0" />
                        ) : (
                          <XCircle className="w-3.5 h-3.5 text-attacker shrink-0" />
                        )}
                        <span>{a.name}</span>
                      </span>
                      <span className="text-[9px] font-mono uppercase opacity-80">{a.kind}</span>
                    </div>
                    <div className="text-[10px] font-mono opacity-80 mt-1 truncate">
                      {a.detail}
                    </div>
                  </div>
                ))}
              </div>

              {/* stderr */}
              {result.execution.stderr.length > 0 && (
                <div className="p-2.5 rounded-lg bg-attacker/10 border border-attacker/30 text-[11px] font-mono text-red-300">
                  {result.execution.stderr.join('\n')}
                </div>
              )}

              {/* Syscall Trace */}
              <div className="rounded-lg border border-cyber-border overflow-hidden">
                <div className="px-2.5 py-1.5 bg-cyber-card border-b border-cyber-border text-[10px] font-mono font-bold text-slate-300 light-subpanel">
                  Virtual Syscall Trace ({result.execution.syscallTrace.length})
                </div>
                <div className="max-h-32 overflow-y-auto divide-y divide-cyber-border/50 text-[10px] font-mono">
                  {result.execution.syscallTrace.length === 0 ? (
                    <div className="p-2 text-slate-500">No syscalls invoked.</div>
                  ) : (
                    result.execution.syscallTrace.map((sc, i) => (
                      <div key={i} className="px-2.5 py-1.5 flex items-center justify-between gap-2">
                        <span className="text-info font-bold">{sc.syscall}</span>
                        <span className="text-slate-300 truncate">{JSON.stringify(sc.args)}</span>
                        <span className="text-amber-300 shrink-0">{sc.resultSummary}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
