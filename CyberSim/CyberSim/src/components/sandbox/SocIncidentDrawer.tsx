import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Award,
  CheckCircle2,
  Clock,
  Eye,
  ShieldBan,
  X,
} from 'lucide-react';
import type { SocEventRecord, SocHuntSessionState } from '@/simulation/socTriageEngine';

type AlertFilter = 'all' | 'high-critical' | 'anomalies';

interface SocIncidentDrawerProps {
  session: SocHuntSessionState;
  onQuarantineIp: (ip: string) => void;
  onResetHunt: () => void;
  onClose?: () => void;
}

function formatSla(sec: number): string {
  const clamped = Math.max(0, sec);
  const mm = String(Math.floor(clamped / 60)).padStart(2, '0');
  const ss = String(clamped % 60).padStart(2, '0');
  return `${mm}:${ss}`;
}

export const SocIncidentDrawer: React.FC<SocIncidentDrawerProps> = ({
  session,
  onQuarantineIp,
  onResetHunt,
  onClose,
}) => {
  const [filter, setFilter] = useState<AlertFilter>('all');
  const [inspectedEvent, setInspectedEvent] = useState<SocEventRecord | null>(null);

  const filteredEvents = useMemo(() => {
    if (filter === 'high-critical') {
      return session.events.filter(
        (e) => e.severity === 'high' || e.severity === 'critical'
      );
    }
    if (filter === 'anomalies') {
      return session.events.filter(
        (e) => e.severity === 'anomaly' || e.entropyBits >= 6.0
      );
    }
    return session.events;
  }, [session.events, filter]);

  return (
    <div className="rounded-xl bg-[#090e1a] border border-amber-500/40 overflow-hidden shadow-xl text-xs">
      {/* Top SOC Hunt Header & SLA Metrics */}
      <div className="px-3.5 py-2.5 bg-[#101729] border-b border-amber-500/30 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-bold text-amber-300">
            <Activity className="w-3.5 h-3.5" />
            <span>SOC Analyst Hunt &amp; SOAR Triage</span>
          </span>

          <span
            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-mono text-[10.5px] font-bold border ${
              session.contained
                ? 'bg-emerald-500/15 border-emerald-400/45 text-emerald-300'
                : session.slaRemainingSec <= 30
                  ? 'bg-rose-500/20 border-rose-400/50 text-rose-200 animate-pulse'
                  : 'bg-amber-500/15 border-amber-400/40 text-amber-200'
            }`}
          >
            <Clock className="w-3 h-3" />
            <span>SLA: {formatSla(session.slaRemainingSec)}</span>
          </span>

          <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[10px] text-slate-300">
            False Positives: {session.falsePositives}
          </span>

          <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 font-mono text-[10px] text-cyan-300">
            Data Saved: {session.dataSavedPercent}%
          </span>

          {session.contained && session.grade && (
            <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-emerald-600 text-white font-mono text-[10.5px] font-bold">
              <Award className="w-3 h-3" />
              <span>
                CONTAINED • MTTC {session.mttcSec}s • Grade {session.grade}
              </span>
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onResetHunt}
            className="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-700 hover:border-amber-400/50 text-slate-200 font-semibold text-[10.5px]"
          >
            Reset Hunt
          </button>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="p-1 rounded bg-slate-900 border border-slate-700 text-slate-400 hover:text-white"
              title="Close SOC Triage"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Filter Bar */}
      <div className="px-3.5 py-2 bg-[#0b1120] border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          {(
            [
              { id: 'all', label: `All Events (${session.events.length})` },
              { id: 'high-critical', label: 'High / Critical' },
              { id: 'anomalies', label: 'Anomalies' },
            ] as { id: AlertFilter; label: string }[]
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`px-2.5 py-1 rounded-lg font-mono text-[10px] font-bold border ${
                filter === tab.id
                  ? 'bg-amber-500/20 border-amber-400 text-amber-200'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <span className="text-[10px] font-mono text-slate-400">
          Spot high-entropy beacons / anomalous probes and quarantine the true attacker IP.
        </span>
      </div>

      {/* Alert Queue + Payload Inspector */}
      <div className="p-3 space-y-2.5">
        <div className="max-h-52 overflow-y-auto space-y-1.5 pr-1">
          {filteredEvents.length === 0 ? (
            <div className="p-4 text-center font-mono text-[11px] text-slate-400">
              Enable &quot;Background Traffic: ON&quot; or launch an attack wave to stream telemetry events.
            </div>
          ) : (
            filteredEvents.map((ev) => {
              const isQuarantined = session.quarantinedIps.includes(ev.srcIp);
              const sevBadge =
                ev.severity === 'critical'
                  ? 'bg-rose-500/20 border-rose-400/50 text-rose-200'
                  : ev.severity === 'high'
                    ? 'bg-amber-500/20 border-amber-400/50 text-amber-200'
                    : ev.severity === 'anomaly'
                      ? 'bg-purple-500/20 border-purple-400/50 text-purple-200'
                      : 'bg-slate-800 border-slate-700 text-slate-300';

              return (
                <div
                  key={ev.id}
                  className="p-2 rounded-lg bg-[#0d1424] border border-slate-800 flex flex-wrap items-center justify-between gap-2 font-mono text-[10.5px]"
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span className="text-slate-500">{ev.timestamp}</span>
                    <span className={`px-1.5 py-0.5 rounded border uppercase text-[9.5px] font-bold ${sevBadge}`}>
                      {ev.severity}
                    </span>
                    <span className="text-cyan-300 font-bold">{ev.srcIp}</span>
                    <span className="text-slate-500">→ :{ev.dstPort}</span>
                    <span className="text-slate-200 truncate">{ev.summary}</span>
                    <span className="text-amber-300">
                      H={ev.entropyBits.toFixed(1)}b • Risk {ev.riskScore}
                    </span>
                    {ev.mitreId && (
                      <span className="px-1.5 py-0.5 rounded bg-rose-500/15 border border-rose-400/35 text-rose-300 text-[9px]">
                        {ev.mitreId}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => setInspectedEvent(ev)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 border border-slate-700 hover:border-cyan-400 text-cyan-200 text-[10px]"
                    >
                      <Eye className="w-3 h-3" />
                      <span>Inspect Payload</span>
                    </button>
                    <button
                      type="button"
                      disabled={isQuarantined}
                      onClick={() => onQuarantineIp(ev.srcIp)}
                      className={`inline-flex items-center gap-1 px-2 py-1 rounded font-bold text-[10px] ${
                        isQuarantined
                          ? 'bg-emerald-500/20 border border-emerald-400/40 text-emerald-300 cursor-default'
                          : 'bg-rose-600 hover:bg-rose-500 text-white'
                      }`}
                    >
                      {isQuarantined ? (
                        <>
                          <CheckCircle2 className="w-3 h-3" />
                          <span>Quarantined</span>
                        </>
                      ) : (
                        <>
                          <ShieldBan className="w-3 h-3" />
                          <span>Quarantine Source IP</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>

        {inspectedEvent && (
          <div className="p-2.5 rounded-lg bg-[#070b14] border border-cyan-500/35 font-mono text-[10.5px] space-y-1">
            <div className="flex items-center justify-between text-cyan-300 font-bold">
              <span className="inline-flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                <span>
                  Packet Payload Inspection — {inspectedEvent.srcIp} → {inspectedEvent.dstIp}:
                  {inspectedEvent.dstPort}
                </span>
              </span>
              <button
                type="button"
                onClick={() => setInspectedEvent(null)}
                className="text-slate-400 hover:text-white"
              >
                Close
              </button>
            </div>
            <div className="text-amber-200 break-all">{inspectedEvent.payload}</div>
          </div>
        )}
      </div>
    </div>
  );
};
