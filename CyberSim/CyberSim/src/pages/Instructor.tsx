import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  GraduationCap,
  BookOpen,
  CheckSquare,
  Square,
  Copy,
  Check,
  Download,
  Upload,
  ExternalLink,
  Shield,
  Layers,
  Sparkles,
  Activity,
  RefreshCw,
  Cpu,
  BarChart2,
} from 'lucide-react';
import { scenarioCatalog } from '@/scenarios/catalog';
import {
  AssignmentBundle,
  encodeAssignmentBundle,
  decodeAssignmentBundle,
  generateAssignmentShareUrl,
} from '@/utils/assignmentBundle';
import { apiClient, AdminTelemetryResponse } from '@/services/apiClient';
import { ScenarioStudioTab } from '@/components/instructor/ScenarioStudioTab';
import { CohortAnalyticsTab } from '@/components/instructor/CohortAnalyticsTab';

export const Instructor: React.FC = () => {
  const navigate = useNavigate();
  const scenarios = scenarioCatalog.filter((s) => s.id !== 'dummy-demo');
  const [activeTab, setActiveTab] = useState<'curriculum' | 'studio' | 'analytics'>('curriculum');

  // Form states
  const [title, setTitle] = useState('Offensive & Defensive Security Lab Assignment');
  const [instructor, setInstructor] = useState('Cybersecurity Faculty');
  const [cohort, setCohort] = useState('');
  const [instructions, setInstructions] = useState(
    'Complete the assigned attack simulations, apply the defensive remediations, and pass each knowledge quiz.'
  );
  const [dueDate, setDueDate] = useState('');
  const [selectedLabs, setSelectedLabs] = useState<string[]>([
    'sqli',
    'xss',
    'csrf',
    'port-scan',
    'buffer-overflow',
  ]);

  // UI state
  const [copiedLink, setCopiedLink] = useState(false);
  const [shareStatus, setShareStatus] = useState<string | null>(null);
  const [importInput, setImportInput] = useState('');
  const [importStatus, setImportStatus] = useState<string | null>(null);
  const [telemetryData, setTelemetryData] = useState<AdminTelemetryResponse | null>(null);
  const [loadingTelemetry, setLoadingTelemetry] = useState(false);

  const handleLoadTelemetry = async () => {
    setLoadingTelemetry(true);
    const res = await apiClient.fetchAdminTelemetry(20);
    setTelemetryData(res);
    setLoadingTelemetry(false);
  };

  // Group scenarios by category
  const categories: Array<'web' | 'network' | 'social' | 'system' | 'crypto'> = [
    'web',
    'network',
    'social',
    'system',
    'crypto',
  ];

  const handleToggleLab = (id: string) => {
    setSelectedLabs((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleSelectCategory = (cat: string, selectAll: boolean) => {
    const catLabIds = scenarios.filter((s) => s.category === cat).map((s) => s.id);
    if (selectAll) {
      setSelectedLabs((prev) => Array.from(new Set([...prev, ...catLabIds])));
    } else {
      setSelectedLabs((prev) => prev.filter((id) => !catLabIds.includes(id)));
    }
  };

  const currentBundle: AssignmentBundle = {
    id: `assign-${Date.now().toString(36)}`,
    title: title || 'CyberSim Assignment',
    instructor: instructor || undefined,
    instructions: instructions || undefined,
    dueDate: dueDate || undefined,
    labIds: selectedLabs,
    createdAt: new Date().toISOString(),
  };

  const shareUrl = generateAssignmentShareUrl(currentBundle);

  const handleShareAssignmentLink = async () => {
    try {
      await navigator.clipboard.writeText(shareUrl);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 2500);

    const res = await apiClient.publishAssignment(currentBundle, cohort.trim() || undefined);
    if (!res.success && res.source === 'remote-api') {
      setShareStatus(`Validation error: ${res.message}${res.traceId ? ` [Trace: ${res.traceId.slice(0, 8)}]` : ''}`);
    } else {
      setShareStatus(
        res.source === 'remote-api'
          ? `Published to /api/assignments & copied link.${res.traceId ? ` [Trace: ${res.traceId.slice(0, 8)}]` : ''}`
          : 'Saved locally (offline) & copied link.'
      );
    }
    setTimeout(() => setShareStatus(null), 4000);
  };

  const handleDownloadBundleJson = () => {
    const json = JSON.stringify(currentBundle, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybersim-assignment-${currentBundle.id}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleImportBundle = () => {
    let raw = importInput.trim();
    if (!raw) return;

    // Extract query param if full URL was pasted
    if (raw.includes('bundle=')) {
      const match = raw.match(/bundle=([^&]+)/);
      if (match) raw = match[1];
    }

    let bundle: AssignmentBundle | null = null;
    if (raw.startsWith('{')) {
      try {
        bundle = JSON.parse(raw);
      } catch {
        bundle = null;
      }
    } else {
      bundle = decodeAssignmentBundle(raw);
    }

    if (bundle && Array.isArray(bundle.labIds)) {
      setTitle(bundle.title || '');
      setInstructor(bundle.instructor || '');
      setInstructions(bundle.instructions || '');
      setDueDate(bundle.dueDate || '');
      setSelectedLabs(bundle.labIds);
      setImportStatus(`Loaded assignment: "${bundle.title}" (${bundle.labIds.length} labs)`);
      setTimeout(() => setImportStatus(null), 3500);
      setImportInput('');
    } else {
      setImportStatus('Invalid assignment code or JSON.');
      setTimeout(() => setImportStatus(null), 3000);
    }
  };

  return (
    <div className="max-w-6xl mx-auto px-4 md:px-8 py-8 w-full space-y-8 select-text">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-6 border-b border-cyber-border">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono font-bold uppercase tracking-wider text-info mb-1">
            <GraduationCap className="w-4 h-4 text-info" />
            <span>Instructor Hub & Lab Curriculum Studio</span>
          </div>
          <h1 className="text-2xl md:text-3xl font-bold text-white tracking-tight">
            Curriculum Assignment Builder
          </h1>
          <p className="text-xs text-slate-400 mt-1.5 max-w-2xl leading-relaxed">
            Assemble focused sets of offensive and defensive labs for students. Generates shareable, zero-backend enrollment links that automatically filter student dashboards to your assigned curriculum.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 self-start sm:self-auto">
          <button
            type="button"
            onClick={() => setActiveTab('curriculum')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-all ${
              activeTab === 'curriculum'
                ? 'bg-info text-white border-info light-pill-active'
                : 'bg-cyber-card border-cyber-border text-slate-300 light-pill'
            }`}
          >
            Curriculum Builder
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('studio')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border transition-all ${
              activeTab === 'studio'
                ? 'bg-info text-white border-info light-pill-active'
                : 'bg-cyber-card border-cyber-border text-slate-300 light-pill'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>Scenario Studio</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('analytics')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border transition-all ${
              activeTab === 'analytics'
                ? 'bg-info text-white border-info light-pill-active'
                : 'bg-cyber-card border-cyber-border text-slate-300 light-pill'
            }`}
          >
            <BarChart2 className="w-3.5 h-3.5" />
            <span>Cohort Analytics</span>
          </button>
          <button
            onClick={() => {
              const encoded = encodeAssignmentBundle(currentBundle);
              navigate(`/?bundle=${encoded}`);
            }}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info/10 border border-info/30 text-xs font-semibold text-info hover:bg-info/20 transition-all shadow-sm"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            <span>Preview Student View</span>
          </button>
        </div>
      </div>

      {activeTab === 'studio' && <ScenarioStudioTab />}
      {activeTab === 'analytics' && <CohortAnalyticsTab />}
      {activeTab === 'curriculum' && (
      <>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        {/* Left Column: Assignment Details & Share Card */}
        <div className="space-y-6">
          <div className="p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-4">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <Layers className="w-4 h-4 text-info" />
              <span>Assignment Information</span>
            </h2>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Assignment Title</label>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Midterm Lab Set A"
                className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none font-sans"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Instructor / Class Name</label>
              <input
                type="text"
                value={instructor}
                onChange={(e) => setInstructor(e.target.value)}
                placeholder="e.g. Prof. Turing / SEC-401"
                className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none font-sans"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Cohort / Section (Optional)</label>
              <input
                type="text"
                value={cohort}
                onChange={(e) => setCohort(e.target.value)}
                placeholder="e.g. SEC-401"
                className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Target Due Date (Optional)</label>
              <input
                type="date"
                value={dueDate}
                onChange={(e) => setDueDate(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Student Instructions</label>
              <textarea
                value={instructions}
                onChange={(e) => setInstructions(e.target.value)}
                rows={3}
                placeholder="Provide guidance or completion criteria for your students..."
                className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none font-sans resize-none"
              />
            </div>
          </div>

          {/* Share & Export Card */}
          <div className="p-5 rounded-xl bg-cyber-panel border border-info/30 space-y-4 shadow-lg">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-info" />
                <span>Share Assignment</span>
              </h2>
              <span className="text-xs font-mono font-bold text-info bg-info/10 px-2 py-0.5 rounded border border-info/30">
                {selectedLabs.length} Labs Selected
              </span>
            </div>

            <p className="text-xs text-slate-400 leading-relaxed">
              Copy this link or download the JSON package. Students who open this link will have their Attack Library focused on your assigned labs with your custom instructions banner.
            </p>

            <button
              onClick={handleShareAssignmentLink}
              disabled={selectedLabs.length === 0}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-info text-white hover:bg-info/90 text-xs font-bold transition-all shadow-md disabled:opacity-40 disabled:pointer-events-none"
            >
              {copiedLink ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
              <span>{copiedLink ? 'Share Link Copied!' : 'Share Link'}</span>
            </button>
            {shareStatus && (
              <div className="text-[11px] font-mono text-defender animate-fade-in">
                {shareStatus}
              </div>
            )}

            <button
              onClick={handleDownloadBundleJson}
              disabled={selectedLabs.length === 0}
              className="w-full flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-cyber-card border border-cyber-border hover:border-slate-500 text-xs text-slate-300 hover:text-white transition-all disabled:opacity-40"
            >
              <Download className="w-4 h-4 text-slate-400" />
              <span>Download Assignment Bundle (.json)</span>
            </button>
          </div>

          {/* Import / Load Existing Assignment */}
          <div className="p-4 rounded-xl bg-cyber-card/60 border border-cyber-border space-y-3">
            <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5 text-slate-400" />
              <span>Load Existing Assignment</span>
            </h3>
            <input
              type="text"
              value={importInput}
              onChange={(e) => setImportInput(e.target.value)}
              placeholder="Paste student share link or JSON string..."
              className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-canvas border border-cyber-border text-xs text-white focus:border-info outline-none font-mono"
            />
            <button
              onClick={handleImportBundle}
              className="w-full px-3 py-1.5 rounded-lg bg-cyber-panel border border-cyber-border hover:border-info text-xs text-slate-300 hover:text-white transition-all font-medium"
            >
              Load into Editor
            </button>
            {importStatus && (
              <div className="text-[11px] font-mono text-defender animate-fade-in">
                {importStatus}
              </div>
            )}
          </div>
        </div>

        {/* Right Columns: Multi-Category Lab Selection Grid */}
        <div className="lg:col-span-2 space-y-6">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-white tracking-tight">
              Select Laboratories to Include ({selectedLabs.length}/{scenarios.length})
            </h2>
            <div className="flex items-center gap-2 text-xs">
              <button
                onClick={() => setSelectedLabs(scenarios.map((s) => s.id))}
                className="text-info hover:underline"
              >
                Select All
              </button>
              <span className="text-slate-600">•</span>
              <button
                onClick={() => setSelectedLabs([])}
                className="text-slate-400 hover:underline"
              >
                Clear All
              </button>
            </div>
          </div>

          <div className="space-y-6">
            {categories.map((cat) => {
              const catScenarios = scenarios.filter((s) => s.category === cat);
              if (catScenarios.length === 0) return null;
              const allSelected = catScenarios.every((s) => selectedLabs.includes(s.id));
              const someSelected = catScenarios.some((s) => selectedLabs.includes(s.id));

              return (
                <div
                  key={cat}
                  className="rounded-xl bg-cyber-panel border border-cyber-border overflow-hidden"
                >
                  <div className="flex items-center justify-between px-4 py-2.5 bg-cyber-card/80 border-b border-cyber-border">
                    <div className="flex items-center gap-2 font-mono text-xs font-bold uppercase tracking-wider text-slate-200">
                      <span className="w-2 h-2 rounded-full bg-info" />
                      <span>{cat} Laboratory Cluster</span>
                      <span className="text-slate-500">({catScenarios.length})</span>
                    </div>

                    <button
                      onClick={() => handleSelectCategory(cat, !allSelected)}
                      className="text-[11px] font-mono text-slate-400 hover:text-white transition-colors"
                    >
                      {allSelected ? 'Deselect Category' : 'Select All in Category'}
                    </button>
                  </div>

                  <div className="p-3 grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {catScenarios.map((sc) => {
                      const isChecked = selectedLabs.includes(sc.id);
                      return (
                        <div
                          key={sc.id}
                          onClick={() => handleToggleLab(sc.id)}
                          className={`flex items-start gap-2.5 p-2.5 rounded-lg border cursor-pointer select-none transition-all ${
                            isChecked
                              ? 'bg-info/10 border-info/40 text-white'
                              : 'bg-cyber-canvas border-cyber-border/80 text-slate-400 hover:bg-cyber-card'
                          }`}
                        >
                          <div className="mt-0.5 text-info">
                            {isChecked ? (
                              <CheckSquare className="w-4 h-4 text-info" />
                            ) : (
                              <Square className="w-4 h-4 text-slate-600" />
                            )}
                          </div>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center justify-between gap-1">
                              <span className="font-semibold text-xs truncate text-slate-200">
                                {sc.title}
                              </span>
                              <span className="text-[9px] font-mono uppercase px-1 py-0.2 rounded bg-cyber-panel text-slate-400 border border-cyber-border shrink-0">
                                {sc.difficulty}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-500 line-clamp-1 mt-0.5">
                              {sc.summary}
                            </p>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Security Telemetry & Audit Feed (Sprint 2) */}
      <section className="p-5 rounded-xl bg-cyber-panel border border-cyber-border space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 text-info" />
              <span>Security Telemetry &amp; Audit Feed</span>
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Inspect live OpenTelemetry API latency, route error rates, and recent security audit events.
            </p>
          </div>
          <button
            type="button"
            onClick={handleLoadTelemetry}
            disabled={loadingTelemetry}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info/15 border border-info/40 hover:bg-info/25 text-info text-xs font-semibold transition-all disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingTelemetry ? 'animate-spin' : ''}`} />
            <span>{telemetryData ? 'Refresh Telemetry' : 'Load Live Telemetry'}</span>
          </button>
        </div>

        {telemetryData && !telemetryData.success && (
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300 font-mono">
            {telemetryData.message}
          </div>
        )}

        {telemetryData?.success && telemetryData.telemetry && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
              <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border">
                <div className="text-slate-400 text-[10px] uppercase">Service</div>
                <div className="text-white font-bold mt-0.5">{telemetryData.telemetry.service}</div>
              </div>
              <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border">
                <div className="text-slate-400 text-[10px] uppercase">Total Requests</div>
                <div className="text-info font-bold mt-0.5">{telemetryData.telemetry.totalRequests}</div>
              </div>
              <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border">
                <div className="text-slate-400 text-[10px] uppercase">Error Rate</div>
                <div className="text-amber-300 font-bold mt-0.5">
                  {Math.round(telemetryData.telemetry.errorRate * 100)}%
                </div>
              </div>
              <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border">
                <div className="text-slate-400 text-[10px] uppercase">Avg Latency</div>
                <div className="text-defender font-bold mt-0.5">
                  {telemetryData.telemetry.avgLatencyMs} ms
                </div>
              </div>
            </div>

            {telemetryData.auditLogs && telemetryData.auditLogs.length > 0 && (
              <div className="rounded-lg border border-cyber-border overflow-hidden">
                <div className="px-3 py-2 bg-cyber-card border-b border-cyber-border text-[11px] font-mono font-bold text-slate-300">
                  Recent Security Audit Events ({telemetryData.auditLogs.length})
                </div>
                <div className="max-h-52 overflow-y-auto divide-y divide-cyber-border/60">
                  {telemetryData.auditLogs.map((log) => (
                    <div
                      key={log.id}
                      className="px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono"
                    >
                      <div className="flex items-center gap-2">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                            log.statusCode >= 400
                              ? 'bg-attacker/15 text-attacker border border-attacker/30'
                              : 'bg-defender/15 text-defender border border-defender/30'
                          }`}
                        >
                          {log.statusCode}
                        </span>
                        <span className="text-white font-semibold">{log.eventType}</span>
                        <span className="text-slate-400">{log.route}</span>
                      </div>
                      <div className="text-slate-500 text-[10px]">
                        {log.traceId ? `trace:${log.traceId.slice(0, 8)}` : ''} •{' '}
                        {new Date(log.createdAt).toLocaleTimeString()}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </section>
      </>
      )}
    </div>
  );
};
