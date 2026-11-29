import React, { useState, useEffect } from 'react';
import { Terminal, Play, AlertCircle, Zap } from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';

export const PayloadConsole: React.FC = () => {
  const { currentScenario, runAttack, simulationResult } = useLabStore();
  const [inputValues, setInputValues] = useState<Record<string, string>>({});

  useEffect(() => {
    if (currentScenario?.attack.inputs) {
      const defaults: Record<string, string> = {};
      currentScenario.attack.inputs.forEach((f) => {
        defaults[f.id] = String(f.defaultValue || '');
      });
      setInputValues(defaults);
    }
  }, [currentScenario]);

  if (!currentScenario) return null;

  const handleInputChange = (id: string, val: string) => {
    setInputValues((prev) => ({ ...prev, [id]: val }));
  };

  const handleExecute = (e: React.FormEvent) => {
    e.preventDefault();
    runAttack(inputValues);
  };

  // Scenario-specific quick payloads
  const quickPayloadPresets: Record<string, { label: string; desc: string; fieldId?: string }[]> = {
    sqli: [
      { label: "admin' --", desc: 'Comment bypass' },
      { label: "' OR '1'='1' --", desc: 'Tautology bypass' },
      { label: "' OR 1=1 #", desc: 'Alternative comment' },
      { label: "' UNION SELECT 1,'admin','hash','admin','adm@sim.local' --", desc: 'Union injection' },
    ],
    xss: [
      { label: '<script>alert(document.cookie)</script>', desc: 'Standard script tag' },
      { label: '<img src=x onerror=alert(1)>', desc: 'Broken image event handler' },
      { label: "<svg onload=alert('XSS')>", desc: 'SVG onload event' },
    ],
    'xss-reflected': [
      { label: '<script>alert(document.cookie)</script>', desc: 'Standard script tag' },
      { label: '<img src=x onerror=alert(1)>', desc: 'Broken image event handler' },
      { label: "<svg onload=alert('XSS')>", desc: 'SVG onload event' },
    ],
    csrf: [
      { label: '5000', desc: 'Steal $5,000', fieldId: 'amount' },
      { label: '10000', desc: 'Empty account ($10,000)', fieldId: 'amount' },
      { label: 'attacker_mallory', desc: 'Target attacker account', fieldId: 'recipient' },
    ],
    'session-hijacking': [
      { label: 'sess_admin_98234a', desc: 'Stolen Admin Cookie' },
      { label: 'sess_alice_55410b', desc: 'Stolen Alice Cookie' },
    ],
    idor: [
      { label: '102', desc: 'Alice Invoice ($42,500)' },
      { label: '100', desc: 'Corporate Master Account' },
      { label: '999', desc: 'Non-existent ID probe' },
    ],
    'command-injection': [
      { label: '8.8.8.8; cat /etc/passwd', desc: 'Semicolon separator + read /etc/passwd' },
      { label: '127.0.0.1 && whoami', desc: 'Logical AND + whoami' },
      { label: '8.8.8.8 | id', desc: 'Pipe operator + id' },
    ],
    'path-traversal': [
      { label: '../../../../etc/passwd', desc: 'Traverse to /etc/passwd' },
      { label: '../../etc/shadow', desc: 'Traverse to /etc/shadow' },
      { label: '....//....//etc/passwd', desc: 'Nested filter bypass' },
    ],
    'brute-force': [
      { label: '50', desc: 'Batch 50 guesses/sec' },
      { label: '100', desc: 'High velocity (100 guesses/sec)' },
      { label: '500', desc: 'Aggressive dictionary flood' },
    ],
    'port-scan': [
      { label: '21,22,80,443,3306,8080', desc: 'Full service scan probe' },
      { label: '80,443', desc: 'Web ports only' },
      { label: '21,22,3306', desc: 'High-risk database & management ports' },
    ],
    'packet-sniffing': [
      { label: 'eth0', desc: 'Primary subnet interface' },
      { label: 'wlan0', desc: 'Wireless 802.11 interface' },
    ],
    'arp-spoofing': [
      { label: '192.168.1.1', desc: 'Default Gateway' },
      { label: '192.168.1.50', desc: 'Production Web Server' },
    ],
    'dns-spoofing': [
      { label: 'secure-bank.internal', desc: 'Internal banking hostname' },
      { label: 'corp-auth.internal', desc: 'Corporate SSO gateway' },
    ],
    'syn-flood': [
      { label: '10000', desc: '10,000 SYN pkts/sec' },
      { label: '50000', desc: '50,000 SYN pkts/sec' },
    ],
    'ssl-stripping': [
      { label: 'http://secure-portal.internal', desc: 'Downgrade target portal' },
    ],
    phishing: [
      { label: 'security-alerts@paypa1-update.com', desc: 'Lookalike Typosquatted Domain', fieldId: 'sender' },
      { label: 'http://login.paypa1-update.com/verify-account', desc: 'Phishing Lure Destination', fieldId: 'targetLink' },
    ],
    'fake-login': [
      { label: 'employee@company.internal', desc: 'Target Employee', fieldId: 'username' },
      { label: 'admin@company.internal', desc: 'Target Admin', fieldId: 'username' },
    ],
    'buffer-overflow': [
      { label: '56', desc: '56 Bytes (Overwrites RIP)', fieldId: 'inputLength' },
      { label: '40', desc: '40 Bytes (Overwrites EBP only)', fieldId: 'inputLength' },
      { label: '24', desc: '24 Bytes (Safe within buffer)', fieldId: 'inputLength' },
    ],
    ransomware: [
      { label: 'High (Multi-threaded AES)', desc: 'Multi-threaded Encryption' },
    ],
    'lateral-movement': [
      { label: 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0', desc: 'Local Admin NTLM Hash', fieldId: 'ntlmHash' },
    ],
    'privilege-escalation': [
      { label: '/usr/bin/find . -exec /bin/sh -p \\; -quit', desc: 'SUID find shell breakout', fieldId: 'command' },
    ],
    'keylogger-trojan': [
      { label: 'c2-bad.internal:8443', desc: 'Covert C2 Destination', fieldId: 'c2Server' },
    ],
    'password-cracking': [
      { label: '8.5 Billion Hashes/Sec (RTX 4090)', desc: 'GPU Dictionary Flood', fieldId: 'wordlistSpeed' },
    ],
    'hash-cracking': [
      { label: '098f6bcd4621d373cade4e832627b4f6', desc: 'Unsalted MD5 for "test"', fieldId: 'hashInput' },
    ],
    'padding-oracle': [
      { label: '0x01..0xFF', desc: 'CBC PKCS#7 Byte Matrix Probe', fieldId: 'oracleProbe' },
    ],
  };

  const quickPayloads = quickPayloadPresets[currentScenario.id] || [];

  const applyQuickPayload = (payload: string, fieldId?: string) => {
    const targetField = fieldId || currentScenario.attack.inputs[0]?.id;
    if (targetField) {
      setInputValues((prev) => ({
        ...prev,
        [targetField]: payload,
      }));
    }
  };

  return (
    <div className="h-full flex flex-col bg-cyber-panel border border-cyber-border rounded-xl p-3.5 overflow-hidden">
      <div className="flex items-center justify-between mb-2 pb-2 border-b border-cyber-border shrink-0">
        <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-attacker">
          <Terminal className="w-3.5 h-3.5 text-attacker" />
          <span>Payload / Action Console</span>
        </div>
        <span className="text-[10px] font-mono text-slate-500">
          TARGET: {currentScenario.target.type.toUpperCase()}
        </span>
      </div>

      <form onSubmit={handleExecute} className="flex-1 flex flex-col justify-between space-y-2.5 min-h-0 overflow-y-auto pr-0.5">
        <div className="space-y-2.5">
          {/* Quick-Fill Attack Payloads Bar */}
          {quickPayloads.length > 0 && (
            <div className="space-y-1">
              <div className="flex items-center gap-1.5 text-[10px] text-amber-400 font-mono font-medium">
                <Zap className="w-3 h-3 text-amber-400" />
                <span>Quick-Fill Attack Payloads:</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {quickPayloads.map((qp, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => applyQuickPayload(qp.label, qp.fieldId)}
                    title={qp.desc}
                    className="px-2 py-0.5 bg-cyber-card hover:bg-attacker/20 border border-cyber-border hover:border-attacker/50 text-[10px] font-mono text-slate-300 hover:text-red-200 rounded transition-all"
                  >
                    <code>{qp.label}</code>
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Form Inputs (Free text typing supported) */}
          <div className="space-y-2">
            {currentScenario.attack.inputs.map((field) => (
              <div key={field.id} className="space-y-1">
                <label className="text-[11px] font-medium text-slate-300 flex items-center justify-between">
                  <span>{field.label}</span>
                  <span className="text-[10px] text-slate-500 font-mono">id: {field.id}</span>
                </label>
                <input
                  type={field.type === 'password' ? 'password' : 'text'}
                  value={inputValues[field.id] ?? ''}
                  onChange={(e) => handleInputChange(field.id, e.target.value)}
                  placeholder={field.placeholder}
                  className="w-full bg-cyber-canvas border border-cyber-border rounded-lg px-3 py-1.5 text-xs text-white font-mono focus:outline-none focus:border-info transition-colors"
                />
              </div>
            ))}
          </div>
        </div>

        {/* Status / Output Feedback - Always visible without clipping */}
        {simulationResult && (
          <div
            className={`p-2.5 rounded-lg border text-xs font-mono flex items-start gap-2 shrink-0 ${
              simulationResult.success
                ? 'bg-attacker/10 border-attacker/40 text-red-300'
                : 'bg-defender/10 border-defender/40 text-emerald-300'
            }`}
          >
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <div className="leading-snug">
              <div className="font-semibold">{simulationResult.summary}</div>
            </div>
          </div>
        )}

        <button
          type="submit"
          className="w-full py-2 px-3 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider flex items-center justify-center gap-2 shadow-lg shadow-attacker/20 transition-all active:scale-[0.99] shrink-0 mt-auto"
        >
          <Play className="w-3.5 h-3.5 fill-white" />
          <span>Execute Attack Payload</span>
        </button>
      </form>
    </div>
  );
};
