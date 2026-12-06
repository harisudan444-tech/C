import React, { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  Shield,
  BookOpen,
  Layers,
  BarChart2,
  ShieldAlert,
  ShieldCheck,
  GraduationCap,
  Sparkles,
  ZapOff,
  User,
  LogIn,
  LogOut,
  Menu,
  X,
  Palette,
  Search,
  ChevronDown,
} from 'lucide-react';
import { EthicalNoticeModal } from './EthicalNoticeModal';
import { AuthModal } from './AuthModal';
import { CyberBackground } from './CyberBackground';
import { CommandPalette } from './CommandPalette';
import { CyberTheme, useUIStore } from '@/store/useUIStore';
import { useProgressStore } from '@/store/useProgressStore';
import { apiClient, AuthUser } from '@/services/apiClient';

const THEME_OPTIONS: { id: CyberTheme; label: string; dot: string }[] = [
  { id: 'soc-obsidian', label: 'SOC Obsidian', dot: 'bg-sky-400' },
  { id: 'red-team', label: 'Red Team Terminal', dot: 'bg-rose-500' },
  { id: 'enterprise-light', label: 'Enterprise Light', dot: 'bg-amber-400' },
];

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const location = useLocation();
  const isLab = location.pathname.startsWith('/lab');
  const isSandbox = location.pathname.startsWith('/sandbox');
  const { reducedMotion, toggleReducedMotion, theme, setTheme } = useUIStore();
  const [user, setUser] = useState<AuthUser | null>(() => apiClient.getCurrentUser());
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [mobileDrawerOpen, setMobileDrawerOpen] = useState(false);
  const [themeMenuOpen, setThemeMenuOpen] = useState(false);

  useEffect(() => {
    if (apiClient.getToken()) {
      void useProgressStore.getState().hydrateFromBackend();
    }
  }, []);

  const handleAuthSuccess = (authenticatedUser: AuthUser) => {
    setUser(authenticatedUser);
    void useProgressStore.getState().hydrateFromBackend();
  };

  const handleLogout = () => {
    apiClient.logout();
    setUser(null);
  };

  const navLinks = [
    { path: '/', label: 'Attack Library', icon: BookOpen },
    { path: '/defender', label: 'Defender Arena', icon: ShieldCheck },
    { path: '/sandbox', label: 'Open Sandbox', icon: Sparkles },
    { path: '/instructor', label: 'Instructor Hub', icon: GraduationCap },
    { path: '/progress', label: 'Progress Checklist', icon: Layers },
    { path: '/case-studies', label: 'Case Studies', icon: BarChart2 },
  ];

  return (
    <div
      className={`relative flex flex-col bg-surface-canvas/40 text-content-primary selection:bg-info selection:text-white ${
        isLab ? 'h-screen overflow-hidden' : 'min-h-screen'
      }`}
    >
      <CyberBackground />
      <EthicalNoticeModal />
      <CommandPalette open={cmdOpen} onOpenChange={setCmdOpen} />
      <AuthModal
        isOpen={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        onAuthSuccess={handleAuthSuccess}
      />

      {/* Mobile Navigation Slide-Over Drawer */}
      {mobileDrawerOpen && (
        <div className="fixed inset-0 z-50 md:hidden flex">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setMobileDrawerOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-72 max-w-[85vw] h-full bg-cyber-panel border-r border-cyber-border p-4 flex flex-col justify-between shadow-2xl">
            <div className="space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-cyber-border">
                <div className="flex items-center gap-2 font-bold text-base text-white">
                  <Shield className="w-5 h-5 text-info" />
                  <span>CyberSim</span>
                </div>
                <button
                  onClick={() => setMobileDrawerOpen(false)}
                  aria-label="Close navigation drawer"
                  className="p-1.5 rounded-lg hover:bg-cyber-card text-slate-400 hover:text-white"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <nav className="space-y-1">
                {navLinks.map((item) => {
                  const Icon = item.icon;
                  const isActive = location.pathname === item.path;
                  return (
                    <Link
                      key={item.path}
                      to={item.path}
                      onClick={() => setMobileDrawerOpen(false)}
                      className={`flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-xs font-semibold transition-all ${
                        isActive
                          ? 'bg-info/15 text-info border border-info/35'
                          : 'text-slate-300 hover:bg-cyber-card hover:text-white'
                      }`}
                    >
                      <Icon className="w-4 h-4" />
                      <span>{item.label}</span>
                    </Link>
                  );
                })}
              </nav>
            </div>

            <div className="pt-4 border-t border-cyber-border space-y-2">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                Theme
              </div>
              <div className="grid grid-cols-1 gap-1">
                {THEME_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    onClick={() => setTheme(opt.id)}
                    className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                      theme === opt.id
                        ? 'bg-info/15 border-info/40 text-info'
                        : 'border-cyber-border text-slate-300 hover:bg-cyber-card'
                    }`}
                  >
                    <span className={`w-2 h-2 rounded-full ${opt.dot}`} />
                    <span>{opt.label}</span>
                  </button>
                ))}
              </div>
            </div>
          </aside>
        </div>
      )}

      {/* Floating Smoked-Glass Top Navigation HUD */}
      <header className="mx-3 md:mx-6 mt-2.5 h-14 rounded-2xl border border-edge-accent bg-surface-elevated hud-glass sticky top-2.5 z-40 px-4 md:px-6 flex items-center justify-between shrink-0">
        <div className="flex items-center gap-3 md:gap-6">
          <button
            onClick={() => setMobileDrawerOpen(true)}
            aria-label="Open navigation menu"
            className="md:hidden p-1.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-300 hover:text-white"
          >
            <Menu className="w-4 h-4" />
          </button>

          <Link to="/" className="flex items-center gap-2.5 group">
            <div className="w-8 h-8 rounded-lg bg-amber-500/15 border border-amber-400/40 flex items-center justify-center text-amber-300 group-hover:scale-105 transition-transform shadow-[0_0_12px_rgba(245,158,11,0.25)]">
              <Shield className="w-5 h-5 text-amber-300" />
            </div>
            <div className="font-bold text-lg tracking-tight text-white">
              Cyber<span className="bg-gradient-to-r from-amber-300 to-cyan-300 bg-clip-text text-transparent">Sim</span>
            </div>
          </Link>

          <nav className="hidden md:flex items-center gap-1">
            {navLinks.map((item) => {
              const Icon = item.icon;
              const isActive = location.pathname === item.path;
              return (
                <Link
                  key={item.path}
                  to={item.path}
                  className={`flex items-center gap-2 px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                    isActive
                      ? 'bg-cyber-card text-info border border-info/30 shadow-sm light-pill-active'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-cyber-card/60 light-pill border-transparent'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center gap-2 md:gap-3">
          {/* Command Palette Trigger (Ctrl+K / Cmd+K) */}
          <button
            onClick={() => setCmdOpen(true)}
            aria-label="Open Command Palette"
            title="Command Palette (Ctrl+K / Cmd+K)"
            className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-cyber-card border border-cyber-border hover:border-info text-slate-300 hover:text-white text-[11px] font-mono transition-all light-nav-pill"
          >
            <Search className="w-3 h-3 text-info" />
            <span className="hidden lg:inline">Search</span>
            <kbd className="hidden sm:inline px-1 py-0.2 rounded bg-cyber-panel border border-cyber-border text-[9px] text-slate-400">
              Ctrl+K
            </kbd>
          </button>

          {/* Theme Switcher Dropdown */}
          <div className="relative">
            <button
              onClick={() => setThemeMenuOpen((prev) => !prev)}
              aria-label="Switch UI theme"
              aria-expanded={themeMenuOpen}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-cyber-card border border-cyber-border hover:border-info text-slate-300 hover:text-white text-[11px] font-medium transition-all light-nav-pill"
            >
              <Palette className="w-3 h-3 text-amber-400" />
              <span className="hidden xl:inline">
                {THEME_OPTIONS.find((t) => t.id === theme)?.label}
              </span>
              <ChevronDown className="w-3 h-3 text-slate-400" />
            </button>

            {themeMenuOpen && (
              <div className="absolute right-0 mt-2 w-48 rounded-xl bg-cyber-panel border border-cyber-border shadow-2xl p-1.5 z-50 space-y-1">
                {THEME_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    onClick={() => {
                      setTheme(opt.id);
                      setThemeMenuOpen(false);
                    }}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-xs transition-colors ${
                      theme === opt.id
                        ? 'bg-info/15 text-info font-semibold'
                        : 'text-slate-300 hover:bg-cyber-card hover:text-white'
                    }`}
                  >
                    <span className="flex items-center gap-2">
                      <span className={`w-2 h-2 rounded-full ${opt.dot}`} />
                      <span>{opt.label}</span>
                    </span>
                    {theme === opt.id && <span className="text-[9px] font-mono">ON</span>}
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Motion Reduction Toggle Button (Phase 9 Accessibility) */}
          <button
            onClick={toggleReducedMotion}
            aria-pressed={reducedMotion}
            aria-label={reducedMotion ? 'Enable UI animations' : 'Reduce UI motion animations for accessibility'}
            title={
              reducedMotion
                ? 'Motion Reduced (Static Mode Active) - Click to restore animation'
                : 'Reduce Motion (Accessibility Mode) - Replaces continuous animations with static steps'
            }
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium border transition-all light-nav-pill ${
              reducedMotion
                ? 'bg-amber-500/10 border-amber-500/40 text-amber-300'
                : 'bg-cyber-card border-cyber-border text-slate-400 hover:text-white'
            }`}
          >
            {reducedMotion ? (
              <ZapOff className="w-3 h-3 text-amber-400" />
            ) : (
              <Sparkles className="w-3 h-3 text-info" />
            )}
            <span className="hidden sm:inline">
              {reducedMotion ? 'Motion: Off' : 'Motion: On'}
            </span>
          </button>

          <div className="hidden sm:flex items-center gap-2 px-2.5 py-1 rounded-full bg-defender/10 border border-defender/35 text-[11px] font-mono font-medium text-defender shadow-[0_0_12px_rgba(16,185,129,0.2)]">
            <span
              className={`w-1.5 h-1.5 rounded-full bg-defender shadow-[0_0_8px_#10b981] ${
                reducedMotion ? '' : 'animate-pulse'
              }`}
            />
            <span>SANDBOX::ISOLATED</span>
          </div>

          {user ? (
            <div className="flex items-center gap-1.5 pl-2.5 pr-1.5 py-1 rounded-full bg-cyber-card border border-info/30 text-[11px] light-nav-pill">
              <User className="w-3 h-3 text-info shrink-0" />
              <span className="font-semibold text-white max-w-[100px] truncate">{user.username}</span>
              <span className="px-1.5 py-0.2 rounded bg-info/15 text-info font-mono uppercase text-[9px] border border-info/30">
                {user.role}
              </span>
              <button
                onClick={handleLogout}
                title="Sign Out"
                aria-label="Sign out"
                className="p-1 rounded-full hover:bg-cyber-panel text-slate-400 hover:text-white transition-colors"
              >
                <LogOut className="w-3 h-3" />
              </button>
            </div>
          ) : (
            <button
              onClick={() => setAuthModalOpen(true)}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-info/15 border border-info/40 text-info hover:bg-info/25 text-[11px] font-semibold transition-all"
            >
              <LogIn className="w-3 h-3" />
              <span>Sign In</span>
            </button>
          )}
        </div>
      </header>

      {/* Main Content Area: Flex-bounded on Lab page to prevent overflow clipping */}
      <main className={`relative z-10 flex-1 flex flex-col ${isLab ? 'min-h-0 overflow-hidden' : ''}`}>
        {children}
      </main>

      {/* Footer with Persistent Ethical Notice (Sandbox renders its own viewport-pinned portal footer) */}
      {!isSandbox && (
      <footer className="relative border-t border-edge-subtle bg-surface-elevated hud-glass py-2.5 px-4 md:px-8 text-xs text-content-secondary shrink-0 z-20 select-none">
        <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-[11px]">
            <ShieldAlert className="w-3.5 h-3.5 text-suspicious shrink-0" />
            <span>
              <strong>Ethical Simulation Notice:</strong> All exercises, network models, and databases run exclusively within simulated client-side sandboxes. Zero external traffic is generated.
            </span>
          </div>
          <div className="flex items-center gap-3 text-slate-500 font-mono text-[11px]">
            <span>CyberSim v0.1.0-alpha</span>
            <span>•</span>
            <span>MIT License</span>
            <span>•</span>
            <Link to="/case-studies" className="hover:text-info">Case Studies</Link>
          </div>
        </div>
      </footer>
      )}
    </div>
  );
};
