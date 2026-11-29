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
} from 'lucide-react';
import { EthicalNoticeModal } from './EthicalNoticeModal';
import { AuthModal } from './AuthModal';
import { useUIStore } from '@/store/useUIStore';
import { useProgressStore } from '@/store/useProgressStore';
import { apiClient, AuthUser } from '@/services/apiClient';

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const location = useLocation();
  const isLab = location.pathname.startsWith('/lab');
  const { reducedMotion, toggleReducedMotion } = useUIStore();
  const [user, setUser] = useState<AuthUser | null>(() => apiClient.getCurrentUser());
  const [authModalOpen, setAuthModalOpen] = useState(false);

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
      className={`flex flex-col bg-cyber-canvas text-slate-100 selection:bg-info selection:text-white ${
        isLab ? 'h-screen overflow-hidden' : 'min-h-screen'
      }`}
    >
      <EthicalNoticeModal />
      <AuthModal
        isOpen={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        onAuthSuccess={handleAuthSuccess}
      />

      {/* Top Navigation */}
      <header className="h-14 border-b border-cyber-border bg-cyber-panel/80 backdrop-blur-md sticky top-0 z-40 px-4 md:px-8 flex items-center justify-between shrink-0">
        <div className="flex items-center gap-6">
          <Link to="/" className="flex items-center gap-2.5 group">
            <div className="w-8 h-8 rounded-lg bg-info/10 border border-info/30 flex items-center justify-center text-info group-hover:scale-105 transition-transform">
              <Shield className="w-5 h-5 text-info" />
            </div>
            <div className="font-bold text-lg tracking-tight text-white">
              Cyber<span className="text-info">Sim</span>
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
                      ? 'bg-cyber-card text-info border border-info/30 shadow-sm'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-cyber-card/60'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center gap-3">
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
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium border transition-all ${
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

          <div className="hidden sm:flex items-center gap-2 px-2.5 py-1 rounded-full bg-defender/10 border border-defender/30 text-[11px] font-medium text-defender">
            <span
              className={`w-1.5 h-1.5 rounded-full bg-defender ${
                reducedMotion ? '' : 'animate-pulse'
              }`}
            />
            <span>Sandbox Secure (Offline Simulation)</span>
          </div>

          {user ? (
            <div className="flex items-center gap-1.5 pl-2.5 pr-1.5 py-1 rounded-full bg-cyber-card border border-info/30 text-[11px]">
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
      <main className={`flex-1 flex flex-col ${isLab ? 'min-h-0 overflow-hidden' : ''}`}>
        {children}
      </main>

      {/* Footer with Persistent Ethical Notice (PROJECT_SPEC Section 3) */}
      <footer className="border-t border-cyber-border bg-cyber-panel/70 py-2.5 px-4 md:px-8 text-xs text-slate-400 shrink-0 z-30 select-none">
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
    </div>
  );
};
