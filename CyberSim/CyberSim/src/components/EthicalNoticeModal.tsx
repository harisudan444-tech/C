import React from 'react';
import { ShieldAlert, CheckCircle2, Lock } from 'lucide-react';
import { useUIStore } from '@/store/useUIStore';

export const EthicalNoticeModal: React.FC = () => {
  const { hasAcceptedEthicalNotice, acceptEthicalNotice } = useUIStore();

  if (hasAcceptedEthicalNotice) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/85 backdrop-blur-md">
      <div className="w-full max-w-lg bg-cyber-panel border border-cyber-border rounded-xl shadow-2xl p-6 relative overflow-hidden animate-in fade-in zoom-in-95 duration-200">
        <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-attacker via-suspicious to-defender" />

        <div className="flex items-center gap-3 mb-4">
          <div className="p-2.5 rounded-lg bg-attacker/15 text-attacker border border-attacker/30">
            <ShieldAlert className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white tracking-wide">
              CyberSim Ethical Use Policy
            </h2>
            <span className="text-xs text-slate-400 font-mono">
              RFC-SIMULATION-DISCLAIMER
            </span>
          </div>
        </div>

        <div className="text-sm text-slate-300 space-y-3 leading-relaxed mb-6">
          <p>
            Welcome to <strong className="text-info font-semibold">CyberSim</strong>. This platform provides an isolated, in-browser visual cybersecurity laboratory for educational learning and defensive engineering.
          </p>
          <div className="bg-cyber-card border border-cyber-border rounded-lg p-3.5 space-y-2 text-xs">
            <div className="flex items-start gap-2 text-slate-300">
              <Lock className="w-4 h-4 text-defender mt-0.5 shrink-0" />
              <span>
                <strong>100% Simulated & Offline:</strong> All targets, memory states, databases, and networks run purely client-side in fake sandboxes. No real attacks or exploits are ever launched.
              </span>
            </div>
            <div className="flex items-start gap-2 text-slate-300">
              <CheckCircle2 className="w-4 h-4 text-info mt-0.5 shrink-0" />
              <span>
                <strong>Defensive Purpose:</strong> Concepts taught here are strictly for unauthorized vulnerability remediation, network hardening, and security research.
              </span>
            </div>
          </div>
          <p className="text-xs text-slate-400">
            By proceeding, you agree to apply these concepts strictly in authorized environments and comply with ethical computer security standards.
          </p>
        </div>

        <button
          onClick={acceptEthicalNotice}
          className="w-full py-2.5 px-4 bg-gradient-to-r from-info to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold text-sm rounded-lg shadow-lg shadow-info/20 transition-all transform active:scale-[0.99]"
        >
          I Understand & Agree to Ethical Practice
        </button>
      </div>
    </div>
  );
};
