import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import Editor from '@monaco-editor/react';
import {
  Cpu,
  Play,
  Plus,
  Trash2,
  CheckCircle2,
  XCircle,
  Upload,
  Crosshair,
  Swords,
  Sparkles,
  ExternalLink,
  Search,
  ShieldAlert,
  FileSearch,
  Layers,
  ShieldCheck,
  Network,
} from 'lucide-react';
import {
  apiClient,
  CustomScenarioCategory,
  CustomScenarioRecord,
  CustomScenarioType,
} from '@/services/apiClient';
import { createInitialTopology } from '@/simulation/networkEngine';
import {
  AttackStageConfig,
  getCvssBadgeMeta,
  RemediationCheckConfig,
  SCENARIO_TEMPLATES,
  ScenarioTemplate,
} from '@/data/scenarioTemplates';
import { wasmEngine } from '@/sandbox/wasmEngine';

interface ArenaNodeDraft {
  id: string;
  label: string;
  role: string;
}

interface ArenaRedCardDraft {
  id: string;
  label: string;
  mitre: string;
  cost: number;
  damage: number;
  targetNode: string;
}

interface ArenaBlueCardDraft {
  id: string;
  label: string;
  cost: number;
  mitigation: string;
}

const DEFAULT_ARENA_NODES: ArenaNodeDraft[] = [
  { id: 'edge-waf', label: 'Edge Firewall', role: 'Perimeter' },
  { id: 'auth-gateway', label: 'API Gateway', role: 'Auth / JWT' },
  { id: 'app-cluster', label: 'Internal DB', role: 'Data Tier' },
  { id: 'core-vault', label: 'Domain Controller', role: 'IAM Core' },
];

const DEFAULT_RED_CARDS: ArenaRedCardDraft[] = [
  { id: 'recon_scan', label: 'Port & Service Recon', mitre: 'T1046', cost: 15, damage: 8, targetNode: 'edge-waf' },
  { id: 'craft_exploit', label: 'SQLi / Payload Exploit', mitre: 'T1190', cost: 30, damage: 20, targetNode: 'auth-gateway' },
  { id: 'escalate_privileges', label: 'Lateral Pivot & Escalation', mitre: 'T1068', cost: 40, damage: 25, targetNode: 'app-cluster' },
];

const DEFAULT_BLUE_CARDS: ArenaBlueCardDraft[] = [
  { id: 'deploy_waf', label: 'Deploy WAF Signature', cost: 25, mitigation: 'deploy_waf' },
  { id: 'enable_rate_limit', label: 'Enable Rate-Limiter', cost: 20, mitigation: 'enable_rate_limit' },
  { id: 'patch_endpoint', label: 'Patch & Isolate Host', cost: 40, mitigation: 'patch_endpoint' },
];

export const ScenarioStudioTab: React.FC = () => {
  const navigate = useNavigate();

  const [scenarioType, setScenarioType] = useState<CustomScenarioType>('wasm-code');
  const [title, setTitle] = useState('Custom SSRF URL Allowlist Challenge');
  const [category, setCategory] = useState<CustomScenarioCategory>('web');
  const [difficulty, setDifficulty] = useState<'beginner' | 'intermediate' | 'advanced'>('intermediate');
  const [mitreId, setMitreId] = useState('T1190');
  const [cweId, setCweId] = useState('CWE-918');
  const [description, setDescription] = useState(
    'Implement validateExternalUrl(url) to allow HTTPS URLs while blocking internal metadata IPs.'
  );

  // Mode 1: wasm-code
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

  // Mode 2: attack-lab
  const [targetEndpoint, setTargetEndpoint] = useState('POST /api/v1/auth/login');
  const [vulnerableRequestSample, setVulnerableRequestSample] = useState(
    '{"username": "admin", "password": "password123"}'
  );
  const [simulatedTargetResponse, setSimulatedTargetResponse] = useState(
    'HTTP 200 OK — Authenticated as admin! Flag: CYBERSIM{SQLI_LOGIN_BYPASS_VERIFIED}'
  );
  const [objectivesText, setObjectivesText] = useState(
    'Inspect the login query behavior\nInject a boolean SQL tautology to bypass authentication\nCapture the admin session flag'
  );
  const [expectedPayloadPattern, setExpectedPayloadPattern] = useState("' OR 1=1|OR '1'='1|UNION SELECT");
  const [flagFormat, setFlagFormat] = useState('CYBERSIM{SQLI_LOGIN_BYPASS_VERIFIED}');

  // Mode 3: arena-battle
  const [arenaNodes, setArenaNodes] = useState<ArenaNodeDraft[]>(DEFAULT_ARENA_NODES);
  const [redCards, setRedCards] = useState<ArenaRedCardDraft[]>(DEFAULT_RED_CARDS);
  const [blueCards, setBlueCards] = useState<ArenaBlueCardDraft[]>(DEFAULT_BLUE_CARDS);

  // CVSS, Forensic Artifacts, Multi-Stage Checkpoints & Remediation Check
  const [templateFilter, setTemplateFilter] = useState<
    'all' | 'web-api' | 'network' | 'cloud-devsecops' | 'wasm' | 'arena'
  >('all');
  const [templateSearch, setTemplateSearch] = useState('');
  const [cvssScore, setCvssScore] = useState<number>(8.6);
  const [cvssVector, setCvssVector] = useState('AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N');
  const [siemLogsText, setSiemLogsText] = useState(
    '[2026-11-30T10:11:02Z] WARN edge-api: Unexpected internal IP probe 169.254.169.254'
  );
  const [packetSummary, setPacketSummary] = useState(
    'GET /api/v1/preview?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1'
  );
  const [sourceCodeSnippet, setSourceCodeSnippet] = useState(
    'const res = await fetch(req.query.url); // Missing allowlist'
  );
  const [stages, setStages] = useState<AttackStageConfig[]>(
    SCENARIO_TEMPLATES[0].stages || []
  );
  const [enableRemediation, setEnableRemediation] = useState(true);
  const [remediationCheck, setRemediationCheck] = useState<RemediationCheckConfig>(
    SCENARIO_TEMPLATES[0].remediationCheck || {
      title: 'Blue Team Patch',
      prompt: 'Provide the parameterized query or WAF rule.',
      placeholder: 'db.prepare("SELECT * FROM users WHERE username = ?").get(u)',
      expectedPattern: '(prepare|\\?)',
      successMessage: 'Verified! Remediation blocks the exploit.',
    }
  );
  const [showForensicsEditor, setShowForensicsEditor] = useState(false);
  const [selectedRangeTemplate, setSelectedRangeTemplate] = useState<ScenarioTemplate | null>(null);

  const [previewResult, setPreviewResult] = useState<{ passed: boolean; details: string } | null>(null);
  const [publishMsg, setPublishMsg] = useState<string | null>(null);
  const [lastPublishedId, setLastPublishedId] = useState<string | null>(null);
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

  const applyTemplate = (tpl: ScenarioTemplate) => {
    setPreviewResult(null);
    setScenarioType(tpl.scenarioType);
    setTitle(tpl.title);
    setCategory(tpl.category);
    setDifficulty(tpl.difficulty);
    setMitreId(tpl.mitreId);
    setCweId(tpl.cweId);
    setDescription(tpl.description);
    setSolutionHint(tpl.solutionHint);
    setCvssScore(tpl.cvssScore);
    setCvssVector(tpl.cvssVector);
    setSiemLogsText((tpl.forensicArtifacts?.siemLogs || []).join('\n'));
    setPacketSummary(tpl.forensicArtifacts?.packetHexOrSummary || '');
    setSourceCodeSnippet(tpl.forensicArtifacts?.sourceCodeSnippet || '');

    if (tpl.scenarioType === 'wasm-code') {
      setStarterCode(tpl.starterCode || '');
      setBenignTestsText((tpl.benignTests || []).join('\n'));
      setAdversarialTestsText((tpl.adversarialTests || []).join('\n'));
    } else if (tpl.scenarioType === 'attack-lab') {
      setTargetEndpoint(tpl.targetEndpoint || '');
      setVulnerableRequestSample(tpl.vulnerableRequestSample || '');
      setSimulatedTargetResponse(tpl.simulatedTargetResponse || '');
      setObjectivesText((tpl.objectives || []).join('\n'));
      setExpectedPayloadPattern(tpl.expectedPayloadPattern || '');
      setFlagFormat(tpl.flag || '');
      setStages(tpl.stages || []);
      if (tpl.remediationCheck) {
        setEnableRemediation(true);
        setRemediationCheck(tpl.remediationCheck);
      } else {
        setEnableRemediation(false);
      }
    } else if (tpl.scenarioType === 'arena-battle') {
      setArenaNodes(tpl.nodes || DEFAULT_ARENA_NODES);
      setRedCards(tpl.redAttacks || DEFAULT_RED_CARDS);
      setBlueCards(tpl.blueDefenses || DEFAULT_BLUE_CARDS);
      setSelectedRangeTemplate(null);
    } else if (tpl.scenarioType === 'network-range') {
      setSelectedRangeTemplate(tpl);
    }
  };

  const filteredTemplates = SCENARIO_TEMPLATES.filter((t) => {
    const q = templateSearch.trim().toLowerCase();
    const matchesSearch =
      !q ||
      t.label.toLowerCase().includes(q) ||
      t.title.toLowerCase().includes(q) ||
      t.mitreId.toLowerCase().includes(q) ||
      t.cweId.toLowerCase().includes(q);
    if (!matchesSearch) return false;
    if (templateFilter === 'all') return true;
    if (templateFilter === 'web-api') return t.domainTag === 'Web/API' || t.domainTag === 'AppSec';
    if (templateFilter === 'network') return t.domainTag === 'Network';
    if (templateFilter === 'cloud-devsecops') return t.domainTag === 'Cloud/DevSecOps';
    if (templateFilter === 'wasm') return t.scenarioType === 'wasm-code';
    if (templateFilter === 'arena') return t.scenarioType === 'arena-battle';
    return true;
  });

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

    const forensicArtifacts = {
      siemLogs: parseLines(siemLogsText),
      packetHexOrSummary: packetSummary,
      sourceCodeSnippet,
    };

    const sharedMeta = {
      cvssScore: Number(cvssScore),
      cvssVector,
      forensicArtifacts,
    };

    const payload =
      scenarioType === 'wasm-code'
        ? {
            title,
            category,
            difficulty,
            mitreId,
            cweId,
            description,
            scenarioType,
            starterCode,
            solutionHint,
            benignTests: parseLines(benignTestsText),
            adversarialTests: parseLines(adversarialTestsText),
            configJson: {
              ...sharedMeta,
            },
          }
        : scenarioType === 'attack-lab'
        ? {
            title,
            category,
            difficulty,
            mitreId,
            cweId,
            description,
            solutionHint,
            scenarioType,
            configJson: {
              ...sharedMeta,
              targetEndpoint,
              vulnerableRequestSample,
              simulatedTargetResponse,
              objectives: parseLines(objectivesText),
              expectedPayloadPattern,
              flag: flagFormat,
              flagFormat,
              ...(stages.length > 0 ? { stages } : {}),
              ...(enableRemediation ? { remediationCheck } : {}),
            },
          }
        : scenarioType === 'arena-battle'
        ? {
            title,
            category,
            difficulty,
            mitreId,
            cweId,
            description,
            solutionHint,
            scenarioType,
            configJson: {
              ...sharedMeta,
              nodes: arenaNodes,
              redAttacks: redCards,
              blueDefenses: blueCards,
            },
          }
        : (() => {
            const starterRange = createInitialTopology('enterprise-dmz');
            const useTpl =
              selectedRangeTemplate && selectedRangeTemplate.scenarioType === 'network-range';
            return {
              title,
              category,
              difficulty,
              mitreId,
              cweId,
              description,
              solutionHint,
              scenarioType,
              configJson: {
                ...sharedMeta,
                nodes: useTpl ? selectedRangeTemplate.rangeNodes : starterRange.nodes,
                links: useTpl ? selectedRangeTemplate.rangeLinks : starterRange.links,
                wasmScripts: useTpl ? selectedRangeTemplate.wasmScripts || {} : {},
                winConditions: useTpl
                  ? selectedRangeTemplate.winConditions
                  : {
                      minPostureScore: 80,
                      maxCompromisedNodes: 0,
                      requiredBlockedAttacks: 2,
                    },
              },
            };
          })();

    const res = await apiClient.createCustomScenario(payload);
    setPublishMsg(res.message);
    if (res.success && res.data) {
      const rec = res.data as CustomScenarioRecord;
      setLastPublishedId(rec.id);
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
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <Cpu className="w-4 h-4 text-info" />
            <span>Cyber Range Scenario Builder</span>
          </h2>
          {(() => {
            const cvssMeta = getCvssBadgeMeta(cvssScore);
            return (
              <span className={`inline-flex items-center gap-1.5 text-[10px] font-mono font-bold px-2.5 py-1 rounded border ${cvssMeta.className}`}>
                <ShieldAlert className="w-3 h-3" />
                <span>CVSS {cvssScore.toFixed(1)} • {cvssMeta.label}</span>
              </span>
            );
          })()}
        </div>

        {/* 14-Template Library Filter Bar & Search */}
        <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-2.5 light-subpanel">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[11px] font-mono font-bold text-slate-200 flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5 text-amber-300" />
              <span>Multi-Domain Scenario Templates ({filteredTemplates.length}/{SCENARIO_TEMPLATES.length})</span>
            </span>
            <div className="relative">
              <Search className="w-3 h-3 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={templateSearch}
                onChange={(e) => setTemplateSearch(e.target.value)}
                placeholder="Search templates, MITRE, CWE..."
                className="pl-7 pr-2.5 py-1 rounded-lg bg-cyber-panel border border-cyber-border text-[11px] text-white w-48"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5 text-[10px]">
            {(
              [
                { id: 'all', label: `All (${SCENARIO_TEMPLATES.length})` },
                { id: 'web-api', label: 'Web/API' },
                { id: 'network', label: 'Network' },
                { id: 'cloud-devsecops', label: 'Cloud/DevSecOps' },
                { id: 'wasm', label: 'Wasm Code' },
                { id: 'arena', label: 'Arena Battle' },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setTemplateFilter(f.id)}
                className={`px-2.5 py-1 rounded-md border font-mono font-semibold transition-all ${
                  templateFilter === f.id
                    ? 'bg-info text-white border-info light-pill-active'
                    : 'bg-cyber-panel border-cyber-border text-slate-300 hover:border-info/50 light-pill'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 max-h-40 overflow-y-auto pr-1">
            {filteredTemplates.map((tpl) => {
              const cvss = getCvssBadgeMeta(tpl.cvssScore);
              return (
                <button
                  key={tpl.id}
                  type="button"
                  onClick={() => applyTemplate(tpl)}
                  className="p-2 rounded-lg bg-cyber-panel border border-cyber-border hover:border-info text-left transition-all space-y-1 light-pill"
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="text-[9px] font-mono uppercase px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-info">
                      {tpl.scenarioType}
                    </span>
                    <span className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded border ${cvss.className}`}>
                      {tpl.cvssScore.toFixed(1)}
                    </span>
                  </div>
                  <div className="text-[11px] font-bold text-white truncate">{tpl.label}</div>
                  <div className="text-[9px] font-mono text-slate-400 truncate">
                    {tpl.domainTag} • {tpl.mitreId} • {tpl.cweId}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* 4-Mode Scenario Selector */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {(
            [
              { id: 'wasm-code', label: 'Code Patch / Wasm Lab', icon: Cpu },
              { id: 'attack-lab', label: 'Web & Network Attack Lab', icon: Crosshair },
              { id: 'arena-battle', label: 'Red vs. Blue Arena', icon: Swords },
              { id: 'network-range', label: 'Network Range Lab', icon: Network },
            ] as const
          ).map((m) => {
            const Icon = m.icon;
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => setScenarioType(m.id)}
                className={`p-2 rounded-xl border text-xs font-semibold flex items-center justify-center gap-1.5 transition-all ${
                  scenarioType === m.id
                    ? 'bg-info text-white border-info light-pill-active'
                    : 'bg-cyber-card border-cyber-border text-slate-300 light-pill'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span className="truncate">{m.label}</span>
              </button>
            );
          })}
        </div>

        {/* Common Metadata */}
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
            <label className="block text-slate-300 mb-1">Domain Category</label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value as CustomScenarioCategory)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white"
            >
              <option value="web">Web Security</option>
              <option value="network">Network Attacks</option>
              <option value="crypto">Cryptography</option>
              <option value="cloud">Cloud / IAM</option>
              <option value="malware">Malware / Forensics</option>
              <option value="system">System / Memory</option>
              <option value="social">Social Engineering</option>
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

        {/* CVSS v3.1 & Forensic Artifacts */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div>
            <label className="block text-slate-300 mb-1">CVSS v3.1 Score (0.0–10.0)</label>
            <input
              type="number"
              min={0}
              max={10}
              step={0.1}
              value={cvssScore}
              onChange={(e) => setCvssScore(Number(e.target.value))}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
            />
          </div>
          <div className="sm:col-span-2">
            <label className="block text-slate-300 mb-1">CVSS v3.1 Vector</label>
            <input
              type="text"
              value={cvssVector}
              onChange={(e) => setCvssVector(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
            />
          </div>
        </div>

        <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-2 text-xs light-subpanel">
          <button
            type="button"
            onClick={() => setShowForensicsEditor((v) => !v)}
            className="w-full flex items-center justify-between font-semibold text-slate-200"
          >
            <span className="flex items-center gap-1.5">
              <FileSearch className="w-3.5 h-3.5 text-info" />
              <span>Simulated Forensic Artifacts (SIEM Logs, PCAP Summary, Source Snippet)</span>
            </span>
            <span className="text-[10px] font-mono text-info">{showForensicsEditor ? 'Hide' : 'Edit'}</span>
          </button>
          {showForensicsEditor && (
            <div className="space-y-2 pt-2">
              <div>
                <label className="block text-[11px] text-slate-300 mb-1">SIEM Logs (1 per line)</label>
                <textarea
                  rows={2}
                  value={siemLogsText}
                  onChange={(e) => setSiemLogsText(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-white font-mono text-[11px]"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-300 mb-1">PCAP / Wire Summary</label>
                <input
                  type="text"
                  value={packetSummary}
                  onChange={(e) => setPacketSummary(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-white font-mono text-[11px]"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-300 mb-1">Source Code / Config Snippet</label>
                <textarea
                  rows={2}
                  value={sourceCodeSnippet}
                  onChange={(e) => setSourceCodeSnippet(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-white font-mono text-[11px]"
                />
              </div>
            </div>
          )}
        </div>

        {/* MODE 1: WASM CODE */}
        {scenarioType === 'wasm-code' && (
          <>
            <div className="space-y-1 text-xs">
              <label className="block text-slate-300">Starter Code (QuickJS Wasm)</label>
              <div className="h-40 rounded-xl overflow-hidden border border-cyber-border code-editor-surface">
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
                <label className="block text-slate-300 mb-1">Benign Assertions</label>
                <textarea rows={2} value={benignTestsText} onChange={(e) => setBenignTestsText(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-[11px]" />
              </div>
              <div>
                <label className="block text-slate-300 mb-1">Adversarial Assertions</label>
                <textarea rows={2} value={adversarialTestsText} onChange={(e) => setAdversarialTestsText(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-[11px]" />
              </div>
            </div>
            <div className="text-xs">
              <label className="block text-slate-300 mb-1">Solution Hint</label>
              <input type="text" required value={solutionHint} onChange={(e) => setSolutionHint(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white" />
            </div>
          </>
        )}

        {/* MODE 2: ATTACK LAB */}
        {scenarioType === 'attack-lab' && (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-300 mb-1">Target Host / Endpoint</label>
                <input type="text" required value={targetEndpoint} onChange={(e) => setTargetEndpoint(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono" />
              </div>
              <div>
                <label className="block text-slate-300 mb-1">Capture Flag</label>
                <input type="text" required value={flagFormat} onChange={(e) => setFlagFormat(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono" />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-slate-300 mb-1">Vulnerable Request / Packet Sample</label>
                <input type="text" value={vulnerableRequestSample} onChange={(e) => setVulnerableRequestSample(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono" />
              </div>
              <div>
                <label className="block text-slate-300 mb-1">Exploit Validation Regex / Pattern</label>
                <input type="text" required value={expectedPayloadPattern} onChange={(e) => setExpectedPayloadPattern(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono" />
              </div>
            </div>
            <div>
              <label className="block text-slate-300 mb-1">Simulated Target Response (Revealed on Exploit)</label>
              <input type="text" value={simulatedTargetResponse} onChange={(e) => setSimulatedTargetResponse(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono" />
            </div>
            <div>
              <label className="block text-slate-300 mb-1">Step-by-Step Attack Objectives (1 per line)</label>
              <textarea rows={3} value={objectivesText} onChange={(e) => setObjectivesText(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-white" />
            </div>

            {/* Progressive Multi-Stage Checkpoints */}
            <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-2 light-subpanel">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-amber-300" />
                  <span>Progressive Kill-Chain Stages ({stages.length})</span>
                </span>
                <button
                  type="button"
                  onClick={() =>
                    setStages((prev) => [
                      ...prev,
                      {
                        title: `Stage ${prev.length + 1}: New Checkpoint`,
                        objective: 'Describe checkpoint objective...',
                        expectedPattern: '.*',
                        simulatedResponse: 'HTTP/1.1 200 OK',
                        hint: 'Hint for this stage',
                        xp: 25,
                      },
                    ])
                  }
                  className="text-[10px] font-mono px-2 py-0.5 rounded bg-info/20 border border-info/40 text-info"
                >
                  + Add Stage
                </button>
              </div>
              {stages.map((st, idx) => (
                <div key={idx} className="p-2 rounded-lg bg-cyber-panel border border-cyber-border space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <input
                      type="text"
                      value={st.title}
                      onChange={(e) => {
                        const next = [...stages];
                        next[idx] = { ...next[idx], title: e.target.value };
                        setStages(next);
                      }}
                      className="flex-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border text-[11px] font-bold text-white"
                    />
                    <button
                      type="button"
                      onClick={() => setStages(stages.filter((_, i) => i !== idx))}
                      className="text-[10px] text-rose-400 hover:underline"
                    >
                      Remove
                    </button>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                    <input
                      type="text"
                      value={st.objective}
                      onChange={(e) => {
                        const next = [...stages];
                        next[idx] = { ...next[idx], objective: e.target.value };
                        setStages(next);
                      }}
                      placeholder="Stage objective"
                      className="px-2 py-1 rounded bg-cyber-card border border-cyber-border text-[11px] text-slate-200"
                    />
                    <input
                      type="text"
                      value={st.expectedPattern}
                      onChange={(e) => {
                        const next = [...stages];
                        next[idx] = { ...next[idx], expectedPattern: e.target.value };
                        setStages(next);
                      }}
                      placeholder="Regex match pattern"
                      className="px-2 py-1 rounded bg-cyber-card border border-cyber-border text-[11px] font-mono text-amber-300"
                    />
                  </div>
                </div>
              ))}
            </div>

            {/* Defender Remediation Check Toggle */}
            <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-2 light-subpanel">
              <label className="flex items-center justify-between cursor-pointer">
                <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-defender" />
                  <span>Include Blue Team Remediation Verification Check</span>
                </span>
                <input
                  type="checkbox"
                  checked={enableRemediation}
                  onChange={(e) => setEnableRemediation(e.target.checked)}
                />
              </label>
              {enableRemediation && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                  <input
                    type="text"
                    value={remediationCheck.prompt}
                    onChange={(e) => setRemediationCheck({ ...remediationCheck, prompt: e.target.value })}
                    placeholder="Remediation prompt"
                    className="px-2.5 py-1.5 rounded bg-cyber-panel border border-cyber-border text-[11px] text-white"
                  />
                  <input
                    type="text"
                    value={remediationCheck.expectedPattern}
                    onChange={(e) => setRemediationCheck({ ...remediationCheck, expectedPattern: e.target.value })}
                    placeholder="Expected fix regex"
                    className="px-2.5 py-1.5 rounded bg-cyber-panel border border-cyber-border text-[11px] font-mono text-emerald-300"
                  />
                </div>
              )}
            </div>
          </div>
        )}

        {/* MODE 3: ARENA BATTLE */}
        {scenarioType === 'arena-battle' && (
          <div className="space-y-3 text-xs">
            <div>
              <label className="block text-slate-300 mb-1 font-bold">4 Infrastructure Nodes</label>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {arenaNodes.map((n, idx) => (
                  <input
                    key={n.id}
                    type="text"
                    value={n.label}
                    onChange={(e) => {
                      const next = [...arenaNodes];
                      next[idx] = { ...next[idx], label: e.target.value };
                      setArenaNodes(next);
                    }}
                    className="px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-[11px]"
                  />
                ))}
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="p-2.5 rounded-lg bg-cyber-card border border-cyber-border space-y-1.5 light-subpanel">
                <div className="font-bold text-attacker font-mono text-[11px]">Red Team Cards ({redCards.length})</div>
                {redCards.map((c, idx) => (
                  <div key={idx} className="text-[11px] font-mono text-slate-300 flex justify-between">
                    <span>{c.label} ({c.mitre})</span>
                    <span className="text-amber-300">-{c.cost}E / {c.damage}dmg</span>
                  </div>
                ))}
              </div>
              <div className="p-2.5 rounded-lg bg-cyber-card border border-cyber-border space-y-1.5 light-subpanel">
                <div className="font-bold text-info font-mono text-[11px]">Blue Team Cards ({blueCards.length})</div>
                {blueCards.map((c, idx) => (
                  <div key={idx} className="text-[11px] font-mono text-slate-300 flex justify-between">
                    <span>{c.label}</span>
                    <span className="text-defender">-{c.cost}E</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* MODE 4: NETWORK RANGE LAB */}
        {scenarioType === 'network-range' && (
          <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-2.5 text-xs light-subpanel">
            <div className="font-bold text-white flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5">
                <Network className="w-4 h-4 text-emerald-400" />
                <span>Visual Network Cyber Range Lab</span>
              </span>
              <button
                type="button"
                onClick={() => navigate('/sandbox?mode=range')}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-info/20 border border-info/40 text-info text-[11px] font-semibold"
              >
                <ExternalLink className="w-3 h-3" />
                <span>Open Visual Range Builder</span>
              </button>
            </div>
            <p className="text-[11px] text-slate-300 leading-relaxed">
              Publishing from this tab initializes an Enterprise DMZ 3-Tier topology with automated win conditions (Posture &gt;= 80%, Compromised = 0, Blocked &gt;= 2). For custom node/cable layouts and Wasm DPI scripts, design directly in the Visual Range Builder and click <strong>Publish Lab</strong>.
            </p>
          </div>
        )}

        {previewResult && (
          <div
            className={`p-3 rounded-lg border text-xs font-mono flex items-center gap-2 ${
              previewResult.passed
                ? 'bg-defender/15 border-defender/40 text-emerald-300'
                : 'bg-attacker/15 border-attacker/40 text-red-300'
            }`}
          >
            {previewResult.passed ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <XCircle className="w-4 h-4 shrink-0" />}
            <span>{previewResult.details}</span>
          </div>
        )}

        {publishMsg && <div className="text-xs font-mono text-info">{publishMsg}</div>}

        <div className="flex flex-wrap gap-2">
          {scenarioType === 'wasm-code' && (
            <button type="button" onClick={handlePreviewWasm} className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border hover:border-info text-xs font-semibold text-white light-btn-secondary">
              <Play className="w-3.5 h-3.5 text-info" />
              <span>Test Scenario in Wasm VM</span>
            </button>
          )}
          {scenarioType === 'attack-lab' && lastPublishedId && (
            <button type="button" onClick={() => navigate(`/lab/${lastPublishedId}`)} className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border hover:border-info text-xs font-semibold text-white light-btn-secondary">
              <ExternalLink className="w-3.5 h-3.5 text-info" />
              <span>Preview Attack Lab</span>
            </button>
          )}
          {scenarioType === 'arena-battle' && (
            <button type="button" onClick={() => navigate('/defender?tab=arena')} className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border hover:border-info text-xs font-semibold text-white light-btn-secondary">
              <Swords className="w-3.5 h-3.5 text-attacker" />
              <span>Launch in Live Arena</span>
            </button>
          )}
          <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-info text-white text-xs font-bold hover:bg-info/90">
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
            No custom scenarios published yet. Choose any mode on the left to build a Wasm, Attack Lab, or Live Arena scenario.
          </p>
        ) : (
          <div className="space-y-2.5 max-h-[600px] overflow-y-auto">
            {scenarios.map((sc) => (
              <div key={sc.id} className="p-3 rounded-xl bg-cyber-card border border-cyber-border space-y-1.5 light-subpanel">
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
                  <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 uppercase">
                    {sc.scenarioType || 'wasm-code'}
                  </span>
                  <span className="px-1.5 py-0.5 rounded bg-info/15 text-info uppercase">{sc.category}</span>
                  <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300">{sc.mitreId}</span>
                </div>
                <p className="text-[11px] text-slate-400 line-clamp-2">{sc.description}</p>
                {sc.scenarioType === 'network-range' && (
                  <button
                    type="button"
                    onClick={() => navigate(`/sandbox?mode=range&custom=${encodeURIComponent(sc.id)}`)}
                    className="inline-flex items-center gap-1 text-[11px] font-semibold text-info hover:underline"
                  >
                    <ExternalLink className="w-3 h-3" />
                    <span>Launch in Visual Range</span>
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
