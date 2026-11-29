import React, { useState, useMemo } from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  Search,
  Filter,
  Shield,
  ShieldAlert,
  ArrowRight,
  Globe,
  Network,
  Users,
  Cpu,
  Key,
  CheckCircle2,
  Lock,
  GraduationCap,
  X,
  Sparkles,
} from 'lucide-react';
import { scenarioCatalog } from '@/scenarios/catalog';
import { CategoryType, DifficultyType } from '@/engine/types';
import { useProgressStore } from '@/store/useProgressStore';
import { decodeAssignmentBundle, AssignmentBundle } from '@/utils/assignmentBundle';

export const Library: React.FC = () => {
  const location = useLocation();
  const searchParams = new URLSearchParams(location.search);
  const bundleParam = searchParams.get('bundle');

  const assignedBundle = useMemo<AssignmentBundle | null>(() => {
    if (!bundleParam) return null;
    return decodeAssignmentBundle(bundleParam);
  }, [bundleParam]);

  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [selectedDifficulty, setSelectedDifficulty] = useState<string>('all');
  const [selectedOwasp, setSelectedOwasp] = useState<string>('all');
  const [showOnlyAssigned, setShowOnlyAssigned] = useState<boolean>(true);

  const { isCompleted } = useProgressStore();

  const categories: { id: string; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'all', label: 'All Domains', icon: Filter },
    { id: 'web', label: 'Web Security', icon: Globe },
    { id: 'network', label: 'Network & Infrastructure', icon: Network },
    { id: 'social', label: 'Social Engineering', icon: Users },
    { id: 'system', label: 'System & Memory', icon: Cpu },
    { id: 'crypto', label: 'Applied Cryptography', icon: Key },
  ];

  const difficulties: { id: string; label: string; color: string }[] = [
    { id: 'all', label: 'All Levels', color: 'border-slate-700 text-slate-300' },
    { id: 'beginner', label: 'Beginner', color: 'border-defender/40 text-defender' },
    { id: 'intermediate', label: 'Intermediate', color: 'border-suspicious/40 text-suspicious' },
    { id: 'advanced', label: 'Advanced', color: 'border-attacker/40 text-attacker' },
  ];

  const owaspFilters = [
    { id: 'all', label: 'All OWASP' },
    { id: 'A01', label: 'A01: Broken Access' },
    { id: 'A02', label: 'A02: Cryptographic Failures' },
    { id: 'A03', label: 'A03: Injection' },
    { id: 'A05', label: 'A05: Security Misconfiguration' },
    { id: 'A07', label: 'A07: Auth Failures' },
  ];

  const filteredScenarios = useMemo(() => {
    return scenarioCatalog.filter((sc) => {
      // Hide internal test scenarios from public library
      if (sc.id === 'dummy-demo') return false;

      // Assigned bundle filter
      if (assignedBundle && showOnlyAssigned && !assignedBundle.labIds.includes(sc.id)) {
        return false;
      }

      // Category Filter
      if (selectedCategory !== 'all' && sc.category !== selectedCategory) {
        return false;
      }
      // Difficulty Filter
      if (selectedDifficulty !== 'all' && sc.difficulty !== selectedDifficulty) {
        return false;
      }
      // OWASP Filter
      if (selectedOwasp !== 'all') {
        if (!sc.tags.owasp || !sc.tags.owasp.startsWith(selectedOwasp)) {
          return false;
        }
      }
      // Search Query
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchTitle = sc.title.toLowerCase().includes(q);
        const matchSummary = sc.summary.toLowerCase().includes(q);
        const matchTag = Object.values(sc.tags).some((t) => t?.toLowerCase().includes(q));
        const matchCategory = sc.category.toLowerCase().includes(q);
        if (!matchTitle && !matchSummary && !matchTag && !matchCategory) return false;
      }

      return true;
    });
  }, [searchQuery, selectedCategory, selectedDifficulty, selectedOwasp, assignedBundle, showOnlyAssigned]);

  return (
    <div className="max-w-7xl mx-auto px-4 md:px-8 py-8 w-full space-y-8">
      {/* Assigned Curriculum Alert Banner if bundle loaded */}
      {assignedBundle && (
        <div className="p-4 rounded-xl bg-cyber-panel border-2 border-info/50 shadow-xl space-y-2 animate-fade-in">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded-lg bg-info/20 border border-info/40 flex items-center justify-center text-info">
                <GraduationCap className="w-5 h-5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-info px-1.5 py-0.2 rounded bg-info/10 border border-info/30">
                    Assigned Curriculum
                  </span>
                  {assignedBundle.instructor && (
                    <span className="text-xs text-slate-400 font-mono">
                      By: {assignedBundle.instructor}
                    </span>
                  )}
                  {assignedBundle.dueDate && (
                    <span className="text-xs text-amber-400 font-mono">
                      • Due: {assignedBundle.dueDate}
                    </span>
                  )}
                </div>
                <h2 className="text-base font-bold text-white tracking-tight">
                  {assignedBundle.title}
                </h2>
              </div>
            </div>

            <div className="flex items-center gap-2 self-start sm:self-auto">
              <button
                onClick={() => setShowOnlyAssigned(!showOnlyAssigned)}
                className="px-2.5 py-1 rounded text-xs font-semibold bg-cyber-card border border-cyber-border hover:border-info text-slate-300 hover:text-white transition-colors"
              >
                {showOnlyAssigned ? 'Show Full Catalog' : 'Show Assigned Only'}
              </button>
              <Link
                to="/"
                className="p-1 rounded text-slate-400 hover:text-white hover:bg-cyber-card transition-colors"
                title="Dismiss assignment view"
              >
                <X className="w-4 h-4" />
              </Link>
            </div>
          </div>

          {assignedBundle.instructions && (
            <p className="text-xs text-slate-300 bg-cyber-canvas/70 p-2.5 rounded-lg border border-cyber-border font-sans">
              <strong>Instructions:</strong> {assignedBundle.instructions}
            </p>
          )}
        </div>
      )}

      {/* Hero Welcome / Platform Overview */}
      <section className="bg-cyber-panel border border-cyber-border rounded-2xl p-6 md:p-8 relative overflow-hidden shadow-2xl">
        <div className="absolute top-0 right-0 w-96 h-full bg-gradient-to-l from-info/10 to-transparent pointer-events-none" />

        <div className="max-w-3xl space-y-3 relative z-10">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-info/10 border border-info/30 text-info text-xs font-mono font-semibold">
            <Shield className="w-3.5 h-3.5" />
            <span>INTERACTIVE CYBERSECURITY SIMULATOR</span>
          </div>

          <h1 className="text-2xl md:text-3xl font-extrabold text-white tracking-tight">
            Learn Cyberattacks Through Simulation. <span className="text-info">Engineer the Defenses.</span>
          </h1>

          <p className="text-sm text-slate-300 leading-relaxed">
            Practice modern offensive security techniques across in-browser simulated targets, inspect live ASTs and packet flows, then apply the defense to verify remediation in real time.
          </p>

          <div className="flex items-center gap-6 pt-2 text-xs font-mono text-slate-400">
            <div>
              <strong className="text-white font-bold">{scenarioCatalog.length}</strong> Labs Available
            </div>
            <div>•</div>
            <div>
              <strong className="text-defender font-bold">100%</strong> Offline & Safe
            </div>
            <div>•</div>
            <div>
              <strong className="text-info font-bold">4-Step</strong> Loop: Learn ➔ Attack ➔ Defend ➔ Compare
            </div>
          </div>
        </div>
      </section>

      {/* Filter and Search Bar Section */}
      <section className="space-y-4">
        {/* Search Input Bar */}
        <div className="relative">
          <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search attack labs by technique, CWE, OWASP, or keyword (e.g. SQLi, ARP, SYN Flood, T1190)..."
            className="w-full bg-cyber-panel border border-cyber-border rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-info transition-colors shadow-sm"
          />
        </div>

        {/* Categories Bar */}
        <div className="flex items-center gap-2 overflow-x-auto pb-1">
          {categories.map((cat) => {
            const Icon = cat.icon;
            const isSelected = selectedCategory === cat.id;

            return (
              <button
                key={cat.id}
                onClick={() => setSelectedCategory(cat.id)}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold whitespace-nowrap transition-all border ${
                  isSelected
                    ? 'bg-info/20 text-info border-info shadow-sm'
                    : 'bg-cyber-panel border-cyber-border text-slate-400 hover:text-white hover:border-slate-600'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{cat.label}</span>
              </button>
            );
          })}
        </div>

        {/* Secondary Filter Row: Difficulty & OWASP */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-400 text-xs font-mono">Difficulty:</span>
            {difficulties.map((d) => (
              <button
                key={d.id}
                onClick={() => setSelectedDifficulty(d.id)}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium border transition-colors ${
                  selectedDifficulty === d.id
                    ? `${d.color} bg-cyber-card font-bold shadow-sm`
                    : 'border-cyber-border text-slate-400 hover:text-white'
                }`}
              >
                {d.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-400 text-xs font-mono">OWASP Standard:</span>
            {owaspFilters.map((o) => (
              <button
                key={o.id}
                onClick={() => setSelectedOwasp(o.id)}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium border transition-colors ${
                  selectedOwasp === o.id
                    ? 'bg-info/15 text-info border-info/40 font-bold'
                    : 'border-cyber-border text-slate-400 hover:text-white'
                }`}
              >
                {o.label}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Attack Scenario Grid */}
      <section>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {filteredScenarios.map((sc) => {
            const completed = isCompleted(sc.id);

            return (
              <div
                key={sc.id}
                className="bg-cyber-panel border border-cyber-border rounded-xl p-5 flex flex-col justify-between hover:border-info/50 hover:shadow-xl transition-all group"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-mono uppercase tracking-wider font-semibold text-info px-2 py-0.5 rounded bg-info/10 border border-info/20">
                      {sc.category}
                    </span>

                    <div className="flex items-center gap-2">
                      <span
                        className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded border ${
                          sc.difficulty === 'beginner'
                            ? 'text-defender border-defender/30 bg-defender/10'
                            : sc.difficulty === 'intermediate'
                            ? 'text-suspicious border-suspicious/30 bg-suspicious/10'
                            : 'text-attacker border-attacker/30 bg-attacker/10'
                        }`}
                      >
                        {sc.difficulty}
                      </span>

                      {sc.mode && (
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-slate-400">
                          [{sc.mode}]
                        </span>
                      )}
                    </div>
                  </div>

                  <h3 className="text-base font-bold text-white group-hover:text-info transition-colors leading-snug">
                    {sc.title}
                  </h3>

                  <p className="text-xs text-slate-300 leading-relaxed line-clamp-3">
                    {sc.summary}
                  </p>

                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    {sc.tags.owasp && (
                      <span className="text-[10px] font-mono text-slate-400 bg-cyber-card px-2 py-0.5 rounded border border-cyber-border">
                        {sc.tags.owasp}
                      </span>
                    )}
                    {sc.tags.cwe && (
                      <span className="text-[10px] font-mono text-slate-400 bg-cyber-card px-2 py-0.5 rounded border border-cyber-border">
                        {sc.tags.cwe}
                      </span>
                    )}
                    {sc.tags.mitre && (
                      <span className="text-[10px] font-mono text-slate-400 bg-cyber-card px-2 py-0.5 rounded border border-cyber-border">
                        {sc.tags.mitre}
                      </span>
                    )}
                  </div>
                </div>

                <div className="pt-5 mt-4 border-t border-cyber-border/70 flex items-center justify-between">
                  <div className="flex items-center gap-1.5 text-xs text-slate-400">
                    {completed ? (
                      <div className="flex items-center gap-1 text-defender font-medium text-[11px]">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>Completed</span>
                      </div>
                    ) : (
                      <span className="text-[11px] text-slate-500 font-mono">Ready to practice</span>
                    )}
                  </div>

                  <Link
                    to={`/lab/${sc.id}`}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-card hover:bg-info text-white text-xs font-semibold transition-all group-hover:border-info border border-cyber-border"
                  >
                    <span>Launch Lab</span>
                    <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
                  </Link>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
};
