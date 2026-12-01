import React, { useEffect, useState } from 'react';
import { Activity, BarChart2, Download, RefreshCw, Search, Users } from 'lucide-react';
import { apiClient, InstructorAnalyticsResponse } from '@/services/apiClient';

interface LiveClassroomSession {
  sessionId: string;
  username: string;
  labTitle: string;
  postureScore: number;
  compromisedCount: number;
  xdpDrops: number;
  wasmDrops: number;
  mttrMs: number;
  status: 'Hardened' | 'Under Attack' | 'Compromised';
  updatedAt: string;
}

export const CohortAnalyticsTab: React.FC = () => {
  const [data, setData] = useState<InstructorAnalyticsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [liveSessions, setLiveSessions] = useState<LiveClassroomSession[]>([]);

  useEffect(() => {
    const token = apiClient.getToken();
    if (!token || typeof WebSocket === 'undefined') return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws/arena?token=${encodeURIComponent(token)}`;
    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => {
        ws?.send(JSON.stringify({ type: 'subscribe_classroom_monitor' }));
      };
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(String(ev.data));
          if (msg.type === 'CLASSROOM_TELEMETRY_SNAPSHOT' && Array.isArray(msg.sessions)) {
            setLiveSessions(msg.sessions);
          } else if (msg.type === 'RANGE_TELEMETRY_PING' && msg.telemetry) {
            setLiveSessions((prev) => [
              msg.telemetry,
              ...prev.filter((s) => s.sessionId !== msg.telemetry.sessionId),
            ]);
          }
        } catch {
          // ignore malformed WS frames
        }
      };
    } catch {
      // ignore offline WS errors
    }
    return () => {
      ws?.close();
    };
  }, []);

  const loadAnalytics = async () => {
    setLoading(true);
    const res = await apiClient.fetchInstructorAnalytics();
    setData(res);
    setLoading(false);
  };

  useEffect(() => {
    void loadAnalytics();
  }, []);

  const students = (data?.analytics?.students || []).filter((s) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      s.username.toLowerCase().includes(q) ||
      s.email.toLowerCase().includes(q) ||
      s.cohort.toLowerCase().includes(q)
    );
  });

  const handleExportCsv = () => {
    const headers = [
      'Username',
      'Email',
      'Cohort',
      'CompletionRate(%)',
      'CompletedLabs',
      'WasmScore(%)',
      'ArenaWins',
      'ArenaLosses',
      'WeakestMITRE',
    ];
    const rows = students.map((s) => [
      s.username,
      s.email,
      s.cohort,
      String(s.completionRate),
      String(s.completedCount),
      String(s.wasmScore),
      String(s.arenaWins),
      String(s.arenaLosses),
      s.weakestMitre,
    ]);
    const csv = [headers.join(','), ...rows.map((r) => r.map((v) => `"${v}"`).join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybersim-gradebook-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <BarChart2 className="w-4 h-4 text-info" />
            <span>Cohort Mastery Analytics &amp; Gradebook</span>
          </h2>
          <p className="text-xs text-slate-400">
            Aggregated student completion rates, QuickJS Wasm scores, Arena win/loss records, and MITRE weak-topic coverage.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadAnalytics}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-xs font-semibold text-slate-200 hover:border-info light-btn-secondary"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            disabled={students.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-defender text-white text-xs font-bold hover:bg-defender/90 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV Gradebook</span>
          </button>
        </div>
      </div>

      {data && !data.success && (
        <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300 font-mono">
          {data.message}
        </div>
      )}

      {data?.success && data.analytics && (
        <>
          {/* Summary KPI Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
            <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border">
              <div className="text-[10px] text-slate-400 uppercase flex items-center gap-1">
                <Users className="w-3 h-3 text-info" />
                <span>Students</span>
              </div>
              <div className="text-xl font-bold text-white mt-1">
                {data.analytics.summary.totalStudents}
              </div>
            </div>
            <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border">
              <div className="text-[10px] text-slate-400 uppercase">Avg Completion</div>
              <div className="text-xl font-bold text-defender mt-1">
                {data.analytics.summary.avgCompletionRate}%
              </div>
            </div>
            <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border">
              <div className="text-[10px] text-slate-400 uppercase">Avg Wasm Score</div>
              <div className="text-xl font-bold text-info mt-1">
                {data.analytics.summary.avgWasmScore}%
              </div>
            </div>
            <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border">
              <div className="text-[10px] text-slate-400 uppercase">Arena Matches</div>
              <div className="text-xl font-bold text-amber-300 mt-1">
                {data.analytics.summary.totalArenaMatches}
              </div>
            </div>
          </div>

          {/* Class-Wide MITRE ATT&CK Weak-Topic Bars */}
          <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
            <div className="text-xs font-bold text-white uppercase tracking-wider">
              Class-Wide MITRE ATT&amp;CK Coverage &amp; Weak-Topic Gaps
            </div>
            <div className="space-y-2">
              {data.analytics.mitreHeatmap.map((row) => {
                const total = row.completionCount + row.failureCount;
                const passPct = total > 0 ? Math.round((row.completionCount / total) * 100) : 0;
                return (
                  <div key={row.mitre} className="space-y-1 text-xs font-mono">
                    <div className="flex justify-between">
                      <span className="text-slate-200">{row.mitre}</span>
                      <span className="text-slate-400">
                        {row.completionCount}/{total} mastered ({passPct}%)
                      </span>
                    </div>
                    <div className="w-full h-2 rounded-full bg-cyber-card border border-cyber-border overflow-hidden">
                      <div
                        className={`h-full ${passPct >= 70 ? 'bg-defender' : passPct >= 40 ? 'bg-amber-400' : 'bg-attacker'}`}
                        style={{ width: `${passPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Searchable Student Roster */}
          <div className="p-4 rounded-xl bg-cyber-panel border border-cyber-border space-y-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter student roster by username, email, or cohort..."
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white"
              />
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-cyber-border text-slate-400 text-[10px] uppercase">
                    <th className="py-2 pr-3">Student</th>
                    <th className="py-2 pr-3">Cohort</th>
                    <th className="py-2 pr-3">Completion</th>
                    <th className="py-2 pr-3">Wasm Score</th>
                    <th className="py-2 pr-3">Arena W/L</th>
                    <th className="py-2">Weakest MITRE</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-cyber-border/50">
                  {students.map((st) => (
                    <tr key={st.id}>
                      <td className="py-2 pr-3 text-white font-semibold">
                        {st.username}
                        <div className="text-[10px] text-slate-400 font-normal">{st.email}</div>
                      </td>
                      <td className="py-2 pr-3 text-info">{st.cohort}</td>
                      <td className="py-2 pr-3 text-defender">{st.completionRate}%</td>
                      <td className="py-2 pr-3 text-amber-300">{st.wasmScore}%</td>
                      <td className="py-2 pr-3">
                        {st.arenaWins}W / {st.arenaLosses}L
                      </td>
                      <td className="py-2 text-attacker">{st.weakestMitre}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Live Classroom Monitor (WebSocket Range Telemetry) */}
          <div className="p-4 rounded-xl bg-cyber-panel border border-cyan-500/40 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-bold text-white flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                <span>Live Classroom Monitor ({liveSessions.length} Active Range Sandbox)</span>
              </h3>
              <span className="text-[10px] font-mono text-cyan-300">
                WS Stream: RANGE_TELEMETRY_PING
              </span>
            </div>
            {liveSessions.length === 0 ? (
              <p className="text-xs font-mono text-slate-400">
                No active student network-range sandboxes streaming right now. When students launch a published Cyber Range lab, live posture and XDP/Wasm drop metrics appear here.
              </p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {liveSessions.map((sess) => (
                  <div
                    key={sess.sessionId}
                    className="p-3 rounded-lg bg-cyber-card border border-cyber-border space-y-1.5 text-xs font-mono light-subpanel"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-bold text-white truncate">{sess.username}</span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                          sess.status === 'Hardened'
                            ? 'bg-emerald-500/20 text-emerald-300'
                            : sess.status === 'Compromised'
                              ? 'bg-rose-500/20 text-rose-300'
                              : 'bg-amber-500/20 text-amber-300'
                        }`}
                      >
                        {sess.status}
                      </span>
                    </div>
                    <div className="text-[11px] text-cyan-300 truncate">{sess.labTitle}</div>
                    <div className="text-[10.5px] text-slate-300 flex flex-wrap gap-x-3 gap-y-0.5">
                      <span>Posture: {sess.postureScore}%</span>
                      <span>Compromised: {sess.compromisedCount}</span>
                      <span>XDP: {sess.xdpDrops}</span>
                      <span>Wasm: {sess.wasmDrops}</span>
                      <span>MTTR: {sess.mttrMs}ms</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};
