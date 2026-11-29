import React, { useEffect, useState } from 'react';
import Editor from '@monaco-editor/react';
import {
  Cpu,
  Play,
  Plus,
  Trash2,
  CheckCircle2,
  XCircle,
  Upload,
} from 'lucide-react';
import { apiClient, CustomScenarioRecord } from '@/services/apiClient';
import { wasmEngine } from '@/sandbox/wasmEngine';

export const ScenarioStudioTab: React.FC = () => {
  const [title, setTitle] = useState('Custom SSRF URL Allowlist Challenge');
  const [category, setCategory] = useState<'web' | 'network' | 'social' | 'system' | 'crypto'>('web');
  const [difficulty, setDifficulty] = useState<'beginner' | 'intermediate' | 'advanced'>('intermediate');
  const [mitreId, setMitreId] = useState('T1190');
  const [cweId, setCweId] = useState('CWE-918');
  const [description, setDescription] = useState(
    'Implement validateExternalUrl(url) to allow HTTPS URLs while blocking internal metadata IPs.'
  );
  const [starterCode, setStarterCode] = useState(
    `function validateExternalUrl(url) {\n  // Fix me: block 169.254.169.254 and 127.0.0.1\n  return String(url).startsWith('https://');\n}`
  );
  const [solutionHint, setSolutionHint] = useState(
    'Reject non-HTTPS schemes and block 127.0.0.1, localhost, and 169.254.169.254.'
  );
  const [benignTestsText, setBenignTestsText] = useState(
    "validateExternalUrl('https://api.cybersim.edu/status') === true"
  );
  const [adversarialTestsText, setAdversarialTestsText] = useState(
    "validateExternalUrl('http://169.254.169.254/latest/meta-data/') === false"
  );

  const [previewResult, setPreviewResult] = useState<{
    passed: boolean;
    details: string;
  } | null>(null);
  const [publishMsg, setPublishMsg] = useState<string | null>(null);
  const [scenarios, setScenarios] = useState<CustomScenarioRecord[]>([]);

  const loadScenarios = async () => {
    const list = await apiClient.fetchCustomScenarios();
    setScenarios(list);
  };

  useEffect(() => {
    void loadScenarios();
  }, []);

  const parseLines = (raw: string) =>
    raw
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);

  const handlePreviewWasm = async () => {
    const benign = parseLines(benignTestsText);
    const adversarial = parseLines(adversarialTestsText);
    const runner = `
${starterCode}
const __out = [];
${benign.map((expr, i) => `__out.push({ name: 'Benign #${i + 1}', ok: Boolean(${expr}) });`).join('\n')}
${adversarial.map((expr, i) => `__out.push({ name: 'Adversarial #${i + 1}', ok: Boolean(${expr}) });`).join('\n')}
JSON.stringify(__out);
`;
    const exec = await wasmEngine.execute(runner, { timeoutMs: 1500 });
    if (exec.crashed) {
      setPreviewResult({ passed: false, details: exec.stderr.join('; ') || 'Wasm VM error' });
      return;
    }
    try {
      const checks = JSON.parse(String(exec.returnValue)) as { name: string; ok: boolean }[];
      const allOk = checks.length > 0 && checks.every((c) => c.ok);
      setPreviewResult({
        passed: allOk,
        details: checks.map((c) => `${c.name}: ${c.ok ? 'PASS' : 'FAIL'}`).join(' | '),
      });
    } catch {
      setPreviewResult({ passed: false, details: 'Failed to parse test output' });
    }
  };

  const handlePublish = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await apiClient.createCustomScenario({
      title,
      category,
      difficulty,
      mitreId,
      cweId,
      description,
      starterCode,
      solutionHint,
      benignTests: parseLines(benignTestsText),
      adversarialTests: parseLines(adversarialTestsText),
    });
    setPublishMsg(res.message);
    if (res.success) {
      await loadScenarios();
    }
    setTimeout(() => setPublishMsg(null), 4000);
  };

  const handleDelete = async (id: string) => {
    await apiClient.deleteCustomScenario(id);
    await loadScenarios();
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <form
        onSubmit={handlePublish}
        className="lg:col-span-7 p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-4"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <Cpu className="w-4 h-4 text-info" />
            <span>Cyber Range Scenario Builder</span>
          </h2>
          <span className="text-[10px] font-mono text-info px-2 py-0.5 rounded bg-info/10 border border-info/30">
            WASM-VERIFIED
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="sm:col-span-2">
            <label className="block text-slate-300 mb-1">Scenario Title</label>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white"
            />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Category</label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value as typeof category)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white"
            >
              <option value="web">Web</option>
              <option value="network">Network</option>
              <option value="social">Social</option>
              <option value="system">System</option>
              <option value="crypto">Crypto</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-3 gap-3 text-xs">
          <div>
            <label className="block text-slate-300 mb-1">Difficulty</label>
            <select
              value={difficulty}
              onChange={(e) => setDifficulty(e.target.value as typeof difficulty)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white"
            >
              <option value="beginner">Beginner</option>
              <option value="intermediate">Intermediate</option>
              <option value="advanced">Advanced</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">MITRE ATT&amp;CK ID</label>
            <input
              type="text"
              required
              value={mitreId}
              onChange={(e) => setMitreId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
            />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">CWE ID</label>
            <input
              type="text"
              required
              value={cweId}
              onChange={(e) => setCweId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
            />
          </div>
        </div>

        <div className="text-xs">
          <label className="block text-slate-300 mb-1">Description</label>
          <textarea
            rows={2}
            required
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white"
          />
        </div>

        <div className="space-y-1 text-xs">
          <label className="block text-slate-300">Starter Code (JavaScript executed in QuickJS Wasm)</label>
          <div className="h-44 rounded-xl overflow-hidden border border-cyber-border code-editor-surface">
            <Editor
              height="100%"
              defaultLanguage="javascript"
              theme="vs-dark"
              value={starterCode}
              onChange={(v) => setStarterCode(v ?? '')}
              options={{ minimap: { enabled: false }, fontSize: 12, scrollBeyondLastLine: false }}
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div>
            <label className="block text-slate-300 mb-1">Benign Assertions (1 JS expression/line)</label>
            <textarea
              rows={2}
              value={benignTestsText}
              onChange={(e) => setBenignTestsText(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-[11px]"
            />
          </div>
          <div>
            <label className="block text-slate-300 mb-1">Adversarial Assertions (1 JS expression/line)</label>
            <textarea
              rows={2}
              value={adversarialTestsText}
              onChange={(e) => setAdversarialTestsText(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-[11px]"
            />
          </div>
        </div>

        <div className="text-xs">
          <label className="block text-slate-300 mb-1">Solution Hint</label>
          <input
            type="text"
            required
            value={solutionHint}
            onChange={(e) => setSolutionHint(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white"
          />
        </div>

        {previewResult && (
          <div
            className={`p-3 rounded-lg border text-xs font-mono flex items-center gap-2 ${
              previewResult.passed
                ? 'bg-defender/15 border-defender/40 text-emerald-300'
                : 'bg-attacker/15 border-attacker/40 text-red-300'
            }`}
          >
            {previewResult.passed ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" />
            ) : (
              <XCircle className="w-4 h-4 shrink-0" />
            )}
            <span>{previewResult.details}</span>
          </div>
        )}

        {publishMsg && (
          <div className="text-xs font-mono text-info">{publishMsg}</div>
        )}

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={handlePreviewWasm}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border hover:border-info text-xs font-semibold text-white light-btn-secondary"
          >
            <Play className="w-3.5 h-3.5 text-info" />
            <span>Test Scenario in Wasm VM</span>
          </button>
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-info text-white text-xs font-bold hover:bg-info/90"
          >
            <Upload className="w-3.5 h-3.5" />
            <span>Publish Custom Scenario</span>
          </button>
        </div>
      </form>

      {/* Published Custom Scenarios List */}
      <div className="lg:col-span-5 p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
        <h3 className="text-sm font-bold text-white flex items-center gap-2">
          <Plus className="w-4 h-4 text-defender" />
          <span>Published Custom Labs ({scenarios.length})</span>
        </h3>
        {scenarios.length === 0 ? (
          <p className="text-xs text-slate-400">
            No custom scenarios published yet. Create one on the left to surface it in the Attack Library and Open Sandbox.
          </p>
        ) : (
          <div className="space-y-2.5 max-h-[540px] overflow-y-auto">
            {scenarios.map((sc) => (
              <div
                key={sc.id}
                className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-1.5 light-subpanel"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-bold text-white truncate">{sc.title}</span>
                  <button
                    type="button"
                    onClick={() => handleDelete(sc.id)}
                    aria-label={`Delete ${sc.title}`}
                    className="p-1 rounded hover:bg-attacker/20 text-slate-400 hover:text-attacker"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
                <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                  <span className="px-1.5 py-0.5 rounded bg-info/15 text-info uppercase">{sc.category}</span>
                  <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300">{sc.mitreId}</span>
                  <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300">{sc.cweId}</span>
                </div>
                <p className="text-[11px] text-slate-400 line-clamp-2">{sc.description}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
