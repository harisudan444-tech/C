import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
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
  WasmHarnessResult,
  wasmHarnessScenarios,
} from '@/sandbox/harnessScenarios';
import { wasmEngine } from '@/sandbox/wasmEngine';
import { useProgressStore } from '@/store/useProgressStore';
import { AICopilotDrawer } from '@/components/AICopilotDrawer';
import { apiClient, CustomScenarioRecord } from '@/services/apiClient';

export const WasmSandboxRunner: React.FC = () => {
  const [searchParams] = useSearchParams();
  const customIdParam = searchParams.get('custom');
  const [selectedId, setSelectedId] = useState<string>(customIdParam || 'sqli-verifier');
  const [customScenarios, setCustomScenarios] = useState<CustomScenarioRecord[]>([]);

  const builtInScenario =
    wasmHarnessScenarios.find((s) => s.id === selectedId) || null;
  const customScenario =
    customScenarios.find((s) => s.id === selectedId) || null;
  const activeScenario = builtInScenario || wasmHarnessScenarios[0];

  const [code, setCode] = useState(activeScenario.vulnerableCode);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<WasmHarnessResult | null>(null);
  const [copilotOpen, setCopilotOpen] = useState(false);

  const { completedPatches, markPatchCompleted } = useProgressStore();

  useEffect(() => {
    void apiClient.fetchCustomScenarios().then((list) => {
      setCustomScenarios(list);
      if (customIdParam) {
        const match = list.find((s) => s.id === customIdParam);
        if (match) {
          setSelectedId(match.id);
          setCode(match.starterCode);
        }
      }
    });
  }, [customIdParam]);

  const handleSelectScenario = (id: string) => {
    setSelectedId(id);
    setResult(null);
    const builtIn = wasmHarnessScenarios.find((s) => s.id === id);
    if (builtIn) {
      setCode(builtIn.vulnerableCode);
      return;
    }
    const cust = customScenarios.find((s) => s.id === id);
    if (cust) {
      setCode(cust.starterCode);
    }
  };

  const handleRunWasm = async () => {
    setRunning(true);
    if (customScenario) {
      const runner = `
${code}
const __results = [];
${customScenario.benignTests
  .map(
    (expr, i) =>
      `try { __results.push({ name: 'Benign #${i + 1}', kind: 'benign', passed: Boolean(${expr}), detail: ${JSON.stringify(expr)} }); } catch (e) { __results.push({ name: 'Benign #${i + 1}', kind: 'benign', passed: false, detail: e.message }); }`
  )
  .join('\n')}
${customScenario.adversarialTests
  .map(
    (expr, i) =>
      `try { __results.push({ name: 'Adversarial #${i + 1}', kind: 'adversarial', passed: Boolean(${expr}), detail: ${JSON.stringify(expr)} }); } catch (e) { __results.push({ name: 'Adversarial #${i + 1}', kind: 'adversarial', passed: false, detail: e.message }); }`
  )
  .join('\n')}
JSON.stringify(__results);
`;
      const execution = await wasmEngine.execute(runner, { timeoutMs: 1500 });
      let assertions: WasmHarnessResult['assertions'] = [];
      if (!execution.crashed && typeof execution.returnValue === 'string') {
        try {
          assertions = JSON.parse(execution.returnValue);
        } catch {
          assertions = [];
        }
      }
      const passed =
        !execution.crashed &&
        !execution.timedOut &&
        assertions.length > 0 &&
        assertions.every((a) => a.passed);
      setResult({ harnessId: 'sqli-verifier', passed, assertions, execution });
      setRunning(false);
      if (passed) markPatchCompleted(customScenario.id);
      return;
    }

    const res = await runHarnessInWasm(activeScenario.id, code);
    setResult(res);
    setRunning(false);
    if (res.passed) {
      markPatchCompleted(activeScenario.id);
    }
  };

  const handleKillReset = () => {
    wasmEngine.killAndReset();
    setRunning(false);
    setResult(null);
  };

  const displayTitle = customScenario ? customScenario.title : activeScenario.title;
  const displayDesc = customScenario ? customScenario.description : activeScenario.description;
  const displayMitre = customScenario ? customScenario.mitreId : activeScenario.mitre;
  const displayCwe = customScenario ? customScenario.cweId : activeScenario.cwe;

  return (
    <div className="space-y-4">
      <AICopilotDrawer
        isOpen={copilotOpen}
        onClose={() => setCopilotOpen(false)}
        context={{
          mode: 'patch',
          scenarioId: selectedId,
          scenarioTitle: displayTitle,
          mitreId: displayMitre,
          cweId: displayCwe,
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

        {customScenarios.map((cs) => {
          const isSelected = cs.id === selectedId;
          const isDone = completedPatches.includes(cs.id);
          return (
            <button
              key={cs.id}
              type="button"
              onClick={() => handleSelectScenario(cs.id)}
              className={`p-3 rounded-xl border text-left transition-all flex items-start justify-between gap-2 ${
                isSelected
                  ? 'bg-info/15 border-info text-white light-pill-active'
                  : 'bg-cyber-panel border-cyber-border text-slate-300 hover:border-info/50 light-pill'
              }`}
            >
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="text-[9px] font-mono font-bold px-1 py-0.2 rounded bg-amber-500/20 text-amber-300 border border-amber-400/30 shrink-0">
                    CUSTOM LAB
                  </span>
                  <span className="text-xs font-bold truncate">{cs.title}</span>
                </div>
                <div className="text-[10px] font-mono opacity-80 mt-0.5">
                  {cs.cweId} • {cs.mitreId}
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
            <p className="text-xs text-slate-300">{displayDesc}</p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  setCode(customScenario ? customScenario.starterCode : activeScenario.vulnerableCode)
                }
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border text-[11px] text-slate-300 hover:text-white light-btn-secondary"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Reset</span>
              </button>
              {!customScenario && (
                <button
                  type="button"
                  onClick={() => setCode(activeScenario.referenceFixedCode)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyber-card border border-cyber-border text-[11px] text-defender hover:border-defender light-btn-secondary"
                >
                  <ShieldCheck className="w-3 h-3" />
                  <span>Load Reference Fix</span>
                </button>
              )}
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

              {result.execution.stderr.length > 0 && (
                <div className="p-2.5 rounded-lg bg-attacker/10 border border-attacker/30 text-[11px] font-mono text-red-300">
                  {result.execution.stderr.join('\n')}
                </div>
              )}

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
