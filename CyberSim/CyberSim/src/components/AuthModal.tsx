import React, { useState } from 'react';
import { X, Shield, LogIn, UserPlus, AlertCircle, Loader2 } from 'lucide-react';
import { apiClient, AuthUser, UserRole } from '@/services/apiClient';

interface AuthModalProps {
  isOpen: boolean;
  onClose: () => void;
  onAuthSuccess: (user: AuthUser) => void;
}

export const AuthModal: React.FC<AuthModalProps> = ({ isOpen, onClose, onAuthSuccess }) => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<UserRole>('student');
  const [cohort, setCohort] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [traceId, setTraceId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setTraceId(null);
    setLoading(true);

    try {
      const res =
        mode === 'login'
          ? await apiClient.login(email.trim(), password)
          : await apiClient.register(
              email.trim(),
              username.trim(),
              password,
              role,
              cohort.trim() || undefined
            );

      if (!res.success || !res.user) {
        setError(res.message || 'Authentication failed.');
        setTraceId(res.traceId || null);
        setLoading(false);
        return;
      }

      onAuthSuccess(res.user);
      onClose();
    } catch (err) {
      setError((err as Error).message || 'Unexpected authentication error.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
    >
      <div className="w-full max-w-md rounded-xl bg-cyber-panel border border-cyber-border shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-cyber-border bg-cyber-card/70">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-info" />
            <h2 id="auth-modal-title" className="text-sm font-bold text-white tracking-tight">
              {mode === 'login' ? 'Sign In to CyberSim' : 'Create CyberSim Account'}
            </h2>
          </div>
          <button
            onClick={onClose}
            aria-label="Close authentication modal"
            className="p-1 rounded hover:bg-cyber-panel text-slate-400 hover:text-white transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          <div className="flex rounded-lg bg-cyber-canvas p-1 border border-cyber-border text-xs font-medium">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`flex-1 flex items-center justify-center gap-1.5 py-1.5 rounded-md transition-all ${
                mode === 'login' ? 'bg-info text-white font-semibold' : 'text-slate-400 hover:text-white'
              }`}
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Sign In</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`flex-1 flex items-center justify-center gap-1.5 py-1.5 rounded-md transition-all ${
                mode === 'register' ? 'bg-info text-white font-semibold' : 'text-slate-400 hover:text-white'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" />
              <span>Register</span>
            </button>
          </div>

          {error && (
            <div className="flex items-start gap-2 p-2.5 rounded-lg bg-attacker/10 border border-attacker/30 text-xs text-red-300">
              <AlertCircle className="w-4 h-4 text-attacker shrink-0 mt-0.5" />
              <div className="space-y-1">
                <div>{error}</div>
                {traceId && (
                  <div className="text-[10px] font-mono text-slate-400">
                    Trace ID: {traceId}
                  </div>
                )}
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="student@cybersim.edu"
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none"
            />
          </div>

          {mode === 'register' && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Username</label>
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="alex_sec"
                className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
            <input
              type="password"
              required
              minLength={6}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Minimum 6 characters"
              className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none"
            />
          </div>

          {mode === 'register' && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Role</label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value as UserRole)}
                  className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none"
                >
                  <option value="student">Student</option>
                  <option value="instructor">Instructor</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Cohort (Optional)</label>
                <input
                  type="text"
                  value={cohort}
                  onChange={(e) => setCohort(e.target.value)}
                  placeholder="e.g. SEC-401"
                  className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white focus:border-info outline-none font-mono"
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full flex items-center justify-center gap-2 py-2.5 rounded-lg bg-info hover:bg-info/90 text-white text-xs font-bold transition-all disabled:opacity-50"
          >
            {loading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>{mode === 'login' ? 'Sign In' : 'Create Account'}</span>
          </button>

          <p className="text-[11px] text-slate-400 text-center">
            Offline? All simulations and localStorage progress continue working without signing in.
          </p>
        </form>
      </div>
    </div>
  );
};
