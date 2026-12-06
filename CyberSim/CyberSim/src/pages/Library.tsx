import React, { useState, useMemo, useEffect } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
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
  Fingerprint,
  Activity,
  Wrench,
} from 'lucide-react';
import { scenarioCatalog } from '@/scenarios/catalog';
import { CategoryType, DifficultyType, Scenario } from '@/engine/types';
import { useProgressStore } from '@/store/useProgressStore';
import { useUIStore } from '@/store/useUIStore';
import { decodeAssignmentBundle, AssignmentBundle } from '@/utils/assignmentBundle';
import { apiClient, CustomScenarioRecord } from '@/services/apiClient';
import { getCvssBadgeMeta } from '@/data/scenarioTemplates';
import { AttackTopologyTheater } from '@/components/library/AttackTopologyTheater';
import { getValidatedAttackIds } from '@/simulation/basValidation';
import { BREAK_FIX_SCENARIOS } from '@/data/breakFixScenarios';

type LibrarySimMode = 'inline' | 'sandbox';
const SIM_MODE_STORAGE_KEY = 'cybersim.library.simMode';

export const Library: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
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
  const [customScenarios, setCustomScenarios] = useState<CustomScenarioRecord[]>([]);
  const [validatedAttackIds, setValidatedAttackIds] = useState<string[]>(() =>
    getValidatedAttackIds()
  );
  const [simMode, setSimMode] = useState<LibrarySimMode>(() => {
    try {
      const saved = localStorage.getItem(SIM_MODE_STORAGE_KEY);
      return saved === 'sandbox' ? 'sandbox' : 'inline';
    } catch {
      return 'inline';
    }
  });
  const [selectedAttack, setSelectedAttack] = useState<Scenario | null>(null);

  const handleSetSimMode = (mode: LibrarySimMode) => {
    setSimMode(mode);
    try {
      localStorage.setItem(SIM_MODE_STORAGE_KEY, mode);
    } catch {
      // ignore storage errors
    }
  };

  useEffect(() => {
    void apiClient.fetchCustomScenarios().then(setCustomScenarios);
  }, []);

  useEffect(() => {
    setValidatedAttackIds(getValidatedAttackIds());
  }, [selectedAttack]);

  const { isCompleted } = useProgressStore();
  const reducedMotion = useUIStore((s) => s.reducedMotion);

  const categoryTheme: Record<
    string,
    { badge: string; active: string; glow: string }
  > = {
    all: {
      badge: 'text-cyan-300 bg-cyan-500/15 border-cyan-400/35',
      active: 'bg-cyan-500/20 text-cyan-200 border-cyan-400/60 shadow-[0_0_14px_rgba(6,182,212,0.25)]',
      glow: 'hover:border-cyan-400/50',
    },
    web: {
      badge: 'text-amber-300 bg-amber-500/15 border-amber-400/35',
      active: 'bg-amber-500/20 text-amber-200 border-amber-400/60 shadow-[0_0_14px_rgba(245,158,11,0.25)]',
      glow: 'hover:border-amber-400/55',
    },
    network: {
      badge: 'text-cyan-300 bg-cyan-500/15 border-cyan-400/35',
      active: 'bg-cyan-500/20 text-cyan-200 border-cyan-400/60 shadow-[0_0_14px_rgba(6,182,212,0.25)]',
      glow: 'hover:border-cyan-400/55',
    },
    social: {
      badge: 'text-yellow-300 bg-yellow-500/15 border-yellow-400/35',
      active: 'bg-yellow-500/20 text-yellow-200 border-yellow-400/60 shadow-[0_0_14px_rgba(250,204,21,0.25)]',
      glow: 'hover:border-yellow-400/55',
    },
    system: {
      badge: 'text-rose-300 bg-rose-500/15 border-rose-400/35',
      active: 'bg-rose-500/20 text-rose-200 border-rose-400/60 shadow-[0_0_14px_rgba(244,63,94,0.25)]',
      glow: 'hover:border-rose-400/55',
    },
    crypto: {
      badge: 'text-purple-300 bg-purple-500/15 border-purple-400/35',
      active: 'bg-purple-500/20 text-purple-200 border-purple-400/60 shadow-[0_0_14px_rgba(168,85,247,0.25)]',
      glow: 'hover:border-purple-400/55',
    },
    'break-fix': {
      badge: 'text-orange-300 bg-orange-500/15 border-orange-400/35',
      active: 'bg-orange-500/20 text-orange-200 border-orange-400/60 shadow-[0_0_14px_rgba(249,115,22,0.25)]',
      glow: 'hover:border-orange-400/55',
    },
  };

  const categories: { id: string; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'all', label: 'All Domains', icon: Filter },
    { id: 'web', label: 'Web Security', icon: Globe },
    { id: 'network', label: 'Network & Infrastructure', icon: Network },
    { id: 'social', label: 'Social Engineering', icon: Users },
    { id: 'system', label: 'System & Memory', icon: Cpu },
    { id: 'crypto', label: 'Applied Cryptography', icon: Key },
    { id: 'break-fix', label: 'Break-Fix Troubleshooting', icon: Wrench },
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
      <section className="hud-glass hud-card-hover border border-amber-400/25 rounded-2xl p-6 md:p-8 relative overflow-hidden">
        <div className="absolute top-0 right-0 w-96 h-full bg-gradient-to-l from-amber-500/10 via-cyan-500/5 to-transparent pointer-events-none" />

        {/* Holographic Corner Reticles */}
        <span className="pointer-events-none absolute top-2.5 left-2.5 w-4 h-4 border-t-2 border-l-2 border-amber-400/80 rounded-tl-sm" />
        <span className="pointer-events-none absolute top-2.5 right-2.5 w-4 h-4 border-t-2 border-r-2 border-cyan-400/80 rounded-tr-sm" />
        <span className="pointer-events-none absolute bottom-2.5 left-2.5 w-4 h-4 border-b-2 border-l-2 border-cyan-400/80 rounded-bl-sm" />
        <span className="pointer-events-none absolute bottom-2.5 right-2.5 w-4 h-4 border-b-2 border-r-2 border-amber-400/80 rounded-br-sm" />

        {/* Subtle Background Binary / Packet Telemetry Ticker */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute bottom-2 left-10 right-10 overflow-hidden opacity-30 font-mono text-[10px] tracking-widest text-amber-300/80 whitespace-nowrap select-none"
        >
          <span className={reducedMotion ? '' : 'inline-block animate-pulse'}>
            01 100 // PKT::SYN→ACK [10.0.4.12:443] // 00 11 01 // TLSv1.3 CIPHER_OK // 10 01 111 000 // HUD::ARMED
          </span>
        </div>

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6 relative z-10">
          <div className="max-w-3xl space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-amber-500/15 border border-amber-400/40 text-amber-300 text-xs font-mono font-semibold shadow-[0_0_14px_rgba(245,158,11,0.2)]">
                <Shield className="w-3.5 h-3.5" />
                <span>INTERACTIVE CYBERSECURITY SIMULATOR</span>
              </div>
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-cyan-500/15 border border-cyan-400/35 text-cyan-300 text-[10px] font-mono font-semibold">
                <span className={`w-1.5 h-1.5 rounded-full bg-rose-400 ${reducedMotion ? '' : 'animate-ping'}`} />
                THREAT_FEED::LIVE
              </span>
            </div>

            <h1 className="text-2xl md:text-3xl font-extrabold text-white tracking-tight">
              Learn Cyberattacks Through Simulation.{' '}
              <span className="bg-gradient-to-r from-amber-300 via-yellow-200 to-cyan-300 bg-clip-text text-transparent light-hero-gradient">
                Engineer the Defenses.
              </span>
            </h1>

            <p className="text-sm text-slate-200/90 leading-relaxed light-hero-subtitle">
              Practice modern offensive security techniques across in-browser simulated targets, inspect live ASTs and packet flows, then apply the defense to verify remediation in real time.
            </p>

            <div className="flex flex-wrap items-center gap-4 md:gap-6 pt-2 text-xs font-mono text-slate-300">
              <div>
                <strong className="text-amber-300 font-bold">{scenarioCatalog.length}</strong> Labs Available
              </div>
              <div>•</div>
              <div>
                <strong className="text-emerald-400 font-bold">100%</strong> Offline & Safe
              </div>
              <div>•</div>
              <div>
                <strong className="text-cyan-300 font-bold">4-Step</strong> Loop: Learn ➔ Attack ➔ Defend ➔ Compare
              </div>
            </div>
          </div>

          {/* Orbital Holographic Padlock & Node Constellation SVG */}
          <div className="hidden lg:flex flex-col items-center justify-center shrink-0 pr-2 group">
            <div className="relative w-44 h-44 flex items-center justify-center transition-transform duration-300 group-hover:scale-105">
              <svg
                viewBox="0 0 180 180"
                className="w-full h-full drop-shadow-[0_0_20px_rgba(255,170,0,0.3)]"
                aria-hidden="true"
              >
                <defs>
                  <radialGradient id="padlock-core-glow" cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="#fff8e7" stopOpacity="0.45" />
                    <stop offset="55%" stopColor="#ffd166" stopOpacity="0.2" />
                    <stop offset="100%" stopColor="#00e5ff" stopOpacity="0" />
                  </radialGradient>
                </defs>

                {/* Glowing Core Backdrop */}
                <circle cx="90" cy="90" r="64" fill="url(#padlock-core-glow)" />

                {/* Fine Circuit Lines to Radial Satellite Nodes */}
                <g stroke="rgba(0, 229, 255, 0.4)" strokeWidth="1" strokeDasharray="2 3">
                  <line x1="90" y1="90" x2="90" y2="18" />
                  <line x1="90" y1="90" x2="158" y2="66" />
                  <line x1="90" y1="90" x2="134" y2="148" />
                  <line x1="90" y1="90" x2="46" y2="148" />
                  <line x1="90" y1="90" x2="22" y2="66" />
                </g>

                {/* Concentric Rotating Dashed & Dotted Orbital Rings */}
                <circle
                  cx="90"
                  cy="90"
                  r="66"
                  fill="none"
                  stroke="#ffd166"
                  strokeWidth="1.1"
                  strokeDasharray="6 6"
                  opacity="0.55"
                  className={reducedMotion ? '' : 'origin-center animate-[spin_28s_linear_infinite]'}
                />
                <circle
                  cx="90"
                  cy="90"
                  r="52"
                  fill="none"
                  stroke="#00e5ff"
                  strokeWidth="1.2"
                  strokeDasharray="2 7"
                  opacity="0.6"
                  className={reducedMotion ? '' : 'origin-center animate-[spin_18s_linear_infinite_reverse]'}
                />
                <circle
                  cx="90"
                  cy="90"
                  r="39"
                  fill="none"
                  stroke="#ff8c00"
                  strokeWidth="1.3"
                  strokeDasharray="14 8"
                  opacity="0.7"
                  className={reducedMotion ? '' : 'origin-center animate-[spin_12s_linear_infinite]'}
                />

                {/* Central White-and-Gold Padlock */}
                <g>
                  <path
                    d="M78 82 V72 C78 65.4 83.4 60 90 60 C96.6 60 102 65.4 102 72 V82"
                    fill="none"
                    stroke="#fff8e7"
                    strokeWidth="3.2"
                    strokeLinecap="round"
                  />
                  <rect
                    x="72"
                    y="82"
                    width="36"
                    height="28"
                    rx="6"
                    fill="rgba(255, 209, 102, 0.22)"
                    stroke="#ffd166"
                    strokeWidth="2.2"
                  />
                  <circle cx="90" cy="95" r="3.2" fill="#fff8e7" />
                  <line x1="90" y1="98" x2="90" y2="103" stroke="#fff8e7" strokeWidth="2.2" strokeLinecap="round" />
                </g>
              </svg>

              {/* 5 Connected Radial Satellite Node Badges */}
              <div
                title="Perimeter Shield"
                className="absolute top-1 left-1/2 -translate-x-1/2 w-6 h-6 rounded-full bg-[rgba(10,12,20,0.85)] border border-amber-400/60 flex items-center justify-center text-amber-300 shadow-[0_0_10px_rgba(245,158,11,0.35)]"
              >
                <Shield className="w-3 h-3" />
              </div>
              <div
                title="Biometric Auth"
                className="absolute top-[30%] right-1 w-6 h-6 rounded-full bg-[rgba(10,12,20,0.85)] border border-cyan-400/60 flex items-center justify-center text-cyan-300 shadow-[0_0_10px_rgba(0,229,255,0.35)]"
              >
                <Fingerprint className="w-3 h-3" />
              </div>
              <div
                title="Global Threat Feed"
                className="absolute bottom-3 right-6 w-6 h-6 rounded-full bg-[rgba(10,12,20,0.85)] border border-rose-400/60 flex items-center justify-center text-rose-300 shadow-[0_0_10px_rgba(244,63,94,0.35)]"
              >
                <Globe className="w-3 h-3" />
              </div>
              <div
                title="Network / AI Core"
                className="absolute bottom-3 left-6 w-6 h-6 rounded-full bg-[rgba(10,12,20,0.85)] border border-purple-400/60 flex items-center justify-center text-purple-300 shadow-[0_0_10px_rgba(168,85,247,0.35)]"
              >
                <Cpu className="w-3 h-3" />
              </div>
              <div
                title="Security Telemetry"
                className="absolute top-[30%] left-1 w-6 h-6 rounded-full bg-[rgba(10,12,20,0.85)] border border-emerald-400/60 flex items-center justify-center text-emerald-300 shadow-[0_0_10px_rgba(16,185,129,0.35)]"
              >
                <Activity className="w-3 h-3" />
              </div>
            </div>

            <div className="mt-1 flex items-center gap-2 text-[10px] font-mono tracking-wider">
              <span className="text-amber-300 uppercase">CORE::LOCKED</span>
              <span className="text-slate-500">|</span>
              <span className="text-cyan-300">NODES:5/5</span>
            </div>
          </div>
        </div>
      </section>

      {/* Filter and Search Bar Section */}
      <section className="space-y-4">
        {/* Simulation Launch Preference Switch + Search Input Bar */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search attack labs by technique, CWE, OWASP, or keyword (e.g. SQLi, ARP, SYN Flood, T1190)..."
              className="w-full bg-cyber-panel border border-cyber-border rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-info transition-colors shadow-sm light-search-input"
            />
          </div>

          <div className="flex items-center gap-1.5 bg-cyber-panel border border-cyber-border rounded-xl p-1 text-[11px] font-mono shrink-0">
            <span className="px-2 text-slate-400 hidden sm:inline">Simulation Launch:</span>
            <button
              type="button"
              onClick={() => handleSetSimMode('inline')}
              className={`px-2.5 py-1.5 rounded-lg font-bold transition-colors ${simMode === 'inline'
                ? 'bg-info text-white shadow-sm'
                : 'text-slate-300 hover:text-white'
                }`}
            >
              Inline Topology Preview
            </button>
            <button
              type="button"
              onClick={() => handleSetSimMode('sandbox')}
              className={`px-2.5 py-1.5 rounded-lg font-bold transition-colors ${simMode === 'sandbox'
                ? 'bg-amber-600 text-white shadow-sm'
                : 'text-slate-300 hover:text-white'
                }`}
            >
              Direct Full-Range Launch
            </button>
          </div>
        </div>

        {/* Categories Bar */}
        <div className="flex items-center gap-2 overflow-x-auto pb-1">
          {categories.map((cat) => {
            const Icon = cat.icon;
            const isSelected = selectedCategory === cat.id;
            const theme = categoryTheme[cat.id] || categoryTheme.all;

            return (
              <button
                key={cat.id}
                onClick={() => setSelectedCategory(cat.id)}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold whitespace-nowrap transition-all border ${isSelected
                  ? `${theme.active} light-pill-active`
                  : 'bg-cyber-panel border-cyber-border text-slate-300 hover:text-white hover:border-cyan-400/40 light-pill'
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
                className={`px-2.5 py-1 rounded-lg text-xs font-medium border transition-colors ${selectedDifficulty === d.id
                  ? `${d.color} bg-cyber-card font-bold shadow-sm light-pill-active`
                  : 'border-cyber-border text-slate-400 hover:text-white light-pill'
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
                className={`px-2.5 py-1 rounded-lg text-xs font-medium border transition-colors ${selectedOwasp === o.id
                  ? 'bg-info/15 text-info border-info/40 font-bold light-pill-active'
                  : 'border-cyber-border text-slate-400 hover:text-white light-pill'
                  }`}
              >
                {o.label}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Inline Attack Detail & Interactive Topology Theater */}
      {selectedAttack && (
        <section className="bg-cyber-panel/95 border border-info/40 rounded-2xl p-5 space-y-4 shadow-xl">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                <span className="px-2 py-0.5 rounded bg-info/15 border border-info/40 text-info font-bold uppercase">
                  {selectedAttack.category} • {selectedAttack.difficulty}
                </span>
                {selectedAttack.tags?.mitre && (
                  <span className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border text-amber-300">
                    MITRE {selectedAttack.tags.mitre}
                  </span>
                )}
                <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-400/40 text-emerald-300">
                  How to Run &amp; Learn Guide Included
                </span>
              </div>
              <h2 className="text-lg font-bold text-white">{selectedAttack.title}</h2>
              <p className="text-xs text-slate-300 max-w-3xl">{selectedAttack.summary}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Link
                to={`/sandbox?mode=attack-range&attackId=${encodeURIComponent(selectedAttack.id)}`}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-bold"
              >
                <Network className="w-3.5 h-3.5" />
                <span>Open Full Range in Sandbox</span>
              </Link>
              <Link
                to={`/lab/${selectedAttack.id}`}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info hover:bg-info/90 text-white text-xs font-bold"
              >
                <span>Launch Guided Lab</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <button
                type="button"
                onClick={() => setSelectedAttack(null)}
                aria-label="Close topology preview"
                className="p-1.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-300 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <AttackTopologyTheater attackId={selectedAttack.id} />
        </section>
      )}

      {/* Attack Scenario Grid (or Break-Fix Production Outage Labs) */}
      <section>
        {selectedCategory === 'break-fix' ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {BREAK_FIX_SCENARIOS.map((bf) => (
              <div
                key={bf.id}
                className="bg-cyber-panel border border-orange-500/35 rounded-xl p-5 flex flex-col justify-between gap-4 hover:border-orange-400/70 transition-all light-lab-card"
              >
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-mono uppercase tracking-wider font-semibold px-2 py-0.5 rounded border text-orange-300 bg-orange-500/15 border-orange-400/35">
                      Break-Fix Production Outage
                    </span>
                    <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-rose-500/20 border border-rose-400/40 text-rose-300">
                      {bf.severity} INCIDENT
                    </span>
                  </div>
                  <h3 className="text-base font-bold text-white leading-snug">{bf.title}</h3>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    <strong className="text-amber-300">Symptom:</strong> {bf.symptom}
                  </p>
                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    <strong className="text-cyan-300">Root Cause Hint:</strong> {bf.rootCause}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    navigate(
                      `/sandbox?mode=attack-range&attackId=${encodeURIComponent(
                        bf.targetAttackRangeId
                      )}&breakFix=${encodeURIComponent(bf.id)}`
                    )
                  }
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-orange-600 hover:bg-orange-500 text-white text-xs font-bold"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Launch Break-Fix Lab -&gt;</span>
                </button>
              </div>
            ))}
          </div>
        ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {filteredScenarios.map((sc) => {
            const completed = isCompleted(sc.id);
            const catStyle = categoryTheme[sc.category] || categoryTheme.all;

            return (
              <div
                key={sc.id}
                className={`bg-cyber-panel border border-cyber-border rounded-xl p-5 flex flex-col justify-between hud-card-hover ${catStyle.glow} transition-all group light-lab-card`}
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      data-domain={sc.category}
                      className={`text-[11px] font-mono uppercase tracking-wider font-semibold px-2 py-0.5 rounded border ${catStyle.badge}`}
                    >
                      {sc.category}
                    </span>

                    <div className="flex items-center gap-2">
                      <span
                        data-difficulty={sc.difficulty}
                        className={`text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded border ${sc.difficulty === 'beginner'
                          ? 'text-defender border-defender/30 bg-defender/10'
                          : sc.difficulty === 'intermediate'
                            ? 'text-suspicious border-suspicious/30 bg-suspicious/10'
                            : 'text-attacker border-attacker/30 bg-attacker/10'
                          }`}
                      >
                        {sc.difficulty}
                      </span>

                      {validatedAttackIds.includes(sc.id) && (
                        <span
                          className="inline-flex items-center gap-1 text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-400/45 text-emerald-300"
                          title="Control validation re-test passed"
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          <span>Gap Closed</span>
                        </span>
                      )}

                      {sc.mode && (
                        <span
                          data-tag-pill="true"
                          className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-slate-400"
                        >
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
                      <span data-tag-pill="true" className="text-[10px] font-mono text-slate-400 bg-cyber-card px-2 py-0.5 rounded border border-cyber-border">
                        {sc.tags.owasp}
                      </span>
                    )}
                    {sc.tags.cwe && (
                      <span data-tag-pill="true" className="text-[10px] font-mono text-slate-400 bg-cyber-card px-2 py-0.5 rounded border border-cyber-border">
                        {sc.tags.cwe}
                      </span>
                    )}
                    {sc.tags.mitre && (
                      <span data-tag-pill="true" className="text-[10px] font-mono text-slate-400 bg-cyber-card px-2 py-0.5 rounded border border-cyber-border">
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

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        if (simMode === 'sandbox') {
                          navigate(`/sandbox?mode=attack-range&attackId=${encodeURIComponent(sc.id)}`);
                        } else {
                          setSelectedAttack(sc);
                          window.scrollTo({ top: 0, behavior: 'smooth' });
                        }
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-500/15 border border-amber-400/40 hover:bg-amber-500/25 text-amber-200 text-xs font-semibold transition-all"
                    >
                      <Network className="w-3.5 h-3.5" />
                      <span>Simulate Attack</span>
                    </button>

                    <Link
                      to={`/lab/${sc.id}`}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyber-card hover:bg-info text-white text-xs font-semibold transition-all group-hover:border-info border border-cyber-border light-launch-btn"
                    >
                      <span>Launch Lab</span>
                      <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
                    </Link>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
        )}

        {customScenarios.length > 0 && (
          <div className="mt-8 space-y-3">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-amber-300" />
              <span>Instructor Custom Cyber Range Labs ({customScenarios.length})</span>
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
              {customScenarios.map((cs) => {
                const isAttackLab = cs.scenarioType === 'attack-lab';
                const isArena = cs.scenarioType === 'arena-battle';
                const isNetworkRange = cs.scenarioType === 'network-range';
                const badgeLabel = isAttackLab
                  ? 'CUSTOM ATTACK LAB'
                  : isArena
                    ? 'CUSTOM ARENA'
                    : isNetworkRange
                      ? 'NETWORK RANGE LAB'
                      : 'CUSTOM LAB';
                const badgeClass = isAttackLab
                  ? 'bg-rose-500/20 border-rose-400/40 text-rose-300'
                  : isArena
                    ? 'bg-cyan-500/20 border-cyan-400/40 text-cyan-300'
                    : isNetworkRange
                      ? 'bg-emerald-500/20 border-emerald-400/40 text-emerald-300'
                      : 'bg-amber-500/20 border-amber-400/40 text-amber-300';
                const launchTo = isAttackLab
                  ? `/lab/${encodeURIComponent(cs.id)}`
                  : isArena
                    ? `/defender?tab=arena&scenario=${encodeURIComponent(cs.id)}`
                    : isNetworkRange
                      ? `/sandbox?mode=range&custom=${encodeURIComponent(cs.id)}`
                      : `/sandbox?custom=${encodeURIComponent(cs.id)}`;
                const launchLabel = isAttackLab
                  ? 'Launch Attack Lab'
                  : isArena
                    ? 'Launch Arena Battle'
                    : isNetworkRange
                      ? 'Launch Network Range'
                      : 'Launch Custom Lab';

                return (
                  <div
                    key={cs.id}
                    className="bg-cyber-panel border border-cyber-border rounded-xl p-5 flex flex-col justify-between hud-card-hover light-lab-card"
                  >
                    <div className="space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded border ${badgeClass}`}
                        >
                          {badgeLabel}
                        </span>
                        <span className="text-[10px] font-mono text-info uppercase">
                          {cs.category} • {cs.difficulty}
                        </span>
                      </div>
                      <h3 className="text-base font-bold text-white">{cs.title}</h3>
                      <p className="text-xs text-slate-300 line-clamp-2">{cs.description}</p>
                      <div className="flex flex-wrap gap-1.5 text-[10px] font-mono text-slate-400">
                        <span data-tag-pill="true" className="px-2 py-0.5 rounded border border-cyber-border">
                          {cs.mitreId}
                        </span>
                        <span data-tag-pill="true" className="px-2 py-0.5 rounded border border-cyber-border">
                          {cs.cweId}
                        </span>
                        {typeof cs.configJson?.cvssScore === 'number' && (() => {
                          const cvss = getCvssBadgeMeta(cs.configJson.cvssScore as number);
                          return (
                            <span className={`px-2 py-0.5 rounded border font-bold ${cvss.className}`}>
                              CVSS {(cs.configJson.cvssScore as number).toFixed(1)} {cvss.label}
                            </span>
                          );
                        })()}
                      </div>
                    </div>
                    <div className="pt-4 mt-4 border-t border-cyber-border/70 flex justify-end">
                      <Link
                        to={launchTo}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-info text-white text-xs font-semibold light-launch-btn"
                      >
                        <span>{launchLabel}</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </Link>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
