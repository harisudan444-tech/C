import React, { useState } from 'react';
import {
  Globe,
  Lock,
  User,
  Key,
  CheckCircle2,
  AlertOctagon,
  ShieldAlert,
  Terminal,
  DollarSign,
  FileText,
  Search,
  Activity,
  Cookie,
  Server,
  Zap,
  Mail,
  Cpu,
  FolderLock,
  Skull,
  ShieldCheck,
  Share2,
} from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';
import { useUIStore } from '@/store/useUIStore';
import { NetworkGraph } from '@/visualizers/NetworkGraph';
import { CodeCompare } from './CodeCompare';

export const SimulationStage: React.FC = () => {
  const { currentScenario, simulationResult, defenses, runAttack } = useLabStore();
  const { activeLabMode } = useUIStore();

  const [inputState, setInputState] = useState<Record<string, string>>({});

  if (!currentScenario) {
    return (
      <div className="h-full flex items-center justify-center p-6 text-slate-500 text-xs">
        Select a lab from the Attack Library.
      </div>
    );
  }

  // If user is in Compare mode, display side-by-side vulnerable vs defended code comparison
  if (activeLabMode === 'compare') {
    return (
      <div className="h-full p-2">
        <CodeCompare
          language={currentScenario.codeCompare?.language}
          vulnerable={currentScenario.codeCompare?.vulnerable}
          fixed={currentScenario.codeCompare?.fixed}
        />
      </div>
    );
  }

  // If target is network, display interactive NetworkGraph
  if (currentScenario.target.type === 'network') {
    return (
      <div className="h-full p-2">
        <NetworkGraph />
      </div>
    );
  }

  const isBypassed = simulationResult?.success;
  const activeDefensesCount = Object.values(defenses).filter(Boolean).length;
  const isProtected = activeDefensesCount > 0;

  // Render Scenario-Specific Stages
  const renderScenarioContent = () => {
    switch (currentScenario.id) {
      // 1. Cross-Site Scripting (XSS) with isolated sandbox iframe
      case 'xss':
      case 'xss-reflected': {
        const payload = inputState['payload'] ?? '<script>alert(document.cookie)</script>';
        const isEncoded = !!defenses['output-encoding'];
        const isCsp = !!defenses['csp'];
        const isSanitized = !!defenses['input-sanitization'];

        // Build safe sandboxed srcdoc
        let displayHtml = payload;
        if (isEncoded) {
          displayHtml = payload.replace(/</g, '&lt;').replace(/>/g, '&gt;');
        } else if (isSanitized) {
          displayHtml = payload.replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '');
        }

        const iframeSrcDoc = `
          <!DOCTYPE html>
          <html>
            <head>
              ${isCsp ? "<meta http-equiv='Content-Security-Policy' content=\"default-src 'self'; script-src 'self'\">" : ''}
              <style>
                body { font-family: monospace; font-size: 11px; background: #0b0f17; color: #f8fafc; padding: 12px; margin: 0; }
                .comment { background: #161e2e; border: 1px solid #232d3f; border-radius: 6px; padding: 8px; margin-top: 8px; }
              </style>
            </head>
            <body>
              <div style="color: #0ea5e9; font-weight: bold; margin-bottom: 6px;">[Target DOM Preview]</div>
              <div class="comment">${displayHtml}</div>
            </body>
          </html>
        `;

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-cyber-border pb-3">
              <div className="flex items-center gap-2">
                <Search className="w-4 h-4 text-info" />
                <span className="font-bold text-white text-xs">Community Forum Preview</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">Context: HTML Body</span>
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] text-slate-300 font-medium">Post a Public Comment:</label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={payload}
                  onChange={(e) => setInputState({ payload: e.target.value })}
                  className="flex-1 bg-cyber-canvas border border-cyber-border rounded px-2.5 py-1.5 text-xs text-white font-mono focus:border-info outline-none"
                  placeholder="e.g. <script>alert(1)</script>"
                />
                <button
                  onClick={() => runAttack({ payload })}
                  className="px-3 py-1.5 bg-attacker hover:bg-red-600 text-white rounded text-xs font-bold uppercase transition-colors"
                >
                  Inject
                </button>
              </div>
            </div>

            {/* Sandboxed iframe (Strict compliance with Section 3 hard safety rule) */}
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                <span>Isolated Sandbox Viewport (&lt;iframe sandbox srcdoc&gt;):</span>
                {isBypassed ? (
                  <span className="text-attacker font-bold">XSS Payload Executed</span>
                ) : (
                  <span className="text-defender">Rendered Safely</span>
                )}
              </div>
              <div className="h-28 rounded-lg overflow-hidden border border-cyber-border bg-black/40">
                <iframe
                  title="XSS Sandbox"
                  sandbox="allow-scripts"
                  srcDoc={iframeSrcDoc}
                  className="w-full h-full border-0"
                />
              </div>
            </div>
          </div>
        );
      }

      // 2. CSRF
      case 'csrf': {
        const amount = inputState['amount'] ?? '5000';
        const recipient = inputState['recipient'] ?? 'attacker_mallory';

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-cyber-border pb-3">
              <div className="flex items-center gap-2">
                <DollarSign className="w-4 h-4 text-emerald-400" />
                <span className="font-bold text-white text-xs">SecureBank Online Transfer Portal</span>
              </div>
              <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/40 border border-emerald-800/40 px-2 py-0.5 rounded">
                Active Balance: $10,000.00
              </span>
            </div>

            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border space-y-2 text-xs">
              <div className="text-slate-400 font-semibold text-[11px] uppercase tracking-wider">
                Simulated Cross-Site Attacker Form (http://evil-promo.local):
              </div>
              <div className="font-mono text-[11px] text-slate-300 space-y-1 bg-black/30 p-2 rounded">
                <div>&lt;form action="https://bank.internal/api/transfer" method="POST"&gt;</div>
                <div className="text-amber-400">  &lt;input type="hidden" name="recipient" value="{recipient}" /&gt;</div>
                <div className="text-amber-400">  &lt;input type="hidden" name="amount" value="{amount}" /&gt;</div>
                <div>&lt;/form&gt; &lt;script&gt;document.forms[0].submit();&lt;/script&gt;</div>
              </div>
            </div>

            <button
              onClick={() => runAttack({ amount, recipient })}
              className="w-full py-2 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider flex items-center justify-center gap-2 transition-colors"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>Simulate Cross-Site Auto-Submit Attack</span>
            </button>
          </div>
        );
      }

      // 3. Session Hijacking
      case 'session-hijacking': {
        const stolenToken = inputState['stolenToken'] ?? 'sess_admin_98234a';

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-cyber-border pb-3">
              <div className="flex items-center gap-2">
                <Cookie className="w-4 h-4 text-amber-400" />
                <span className="font-bold text-white text-xs">Cookie Storage & Session Inspector</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">Target: Cookie Store</span>
            </div>

            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border space-y-2 font-mono text-xs">
              <div className="text-slate-400 text-[11px]">Active Cookie Header in Storage:</div>
              <div className="p-2 bg-black/40 rounded border border-cyber-border text-amber-300 truncate">
                Set-Cookie: session_id={stolenToken}; Path=/;
              </div>
              <div className="grid grid-cols-2 gap-2 text-[10px] text-slate-400 pt-1">
                <div>HttpOnly: <strong className={defenses['httponly'] ? 'text-defender' : 'text-attacker'}>{defenses['httponly'] ? 'TRUE' : 'FALSE'}</strong></div>
                <div>Secure: <strong className={defenses['httponly'] ? 'text-defender' : 'text-attacker'}>{defenses['httponly'] ? 'TRUE' : 'FALSE'}</strong></div>
              </div>
            </div>

            <button
              onClick={() => runAttack({ stolenToken })}
              className="w-full py-2 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider flex items-center justify-center gap-2 transition-colors"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>Replay Stolen Cookie Token</span>
            </button>
          </div>
        );
      }

      // 4. IDOR
      case 'idor': {
        const targetId = inputState['targetId'] ?? '102';

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-cyber-border pb-3">
              <div className="flex items-center gap-2">
                <FileText className="w-4 h-4 text-info" />
                <span className="font-bold text-white text-xs">Corporate Invoice Viewer</span>
              </div>
              <span className="text-[10px] font-mono text-info bg-info/10 border border-info/30 px-2 py-0.5 rounded">
                Logged in: User 101 (Bob)
              </span>
            </div>

            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400 font-mono">GET /api/v1/invoices/</span>
              <input
                type="text"
                value={targetId}
                onChange={(e) => setInputState({ targetId: e.target.value })}
                className="w-20 bg-cyber-canvas border border-cyber-border rounded px-2 py-1 text-white font-mono text-xs focus:border-info outline-none"
              />
              <button
                onClick={() => runAttack({ targetId })}
                className="px-3 py-1 bg-info hover:bg-sky-500 text-white rounded text-xs font-bold uppercase transition-colors"
              >
                Fetch
              </button>
            </div>

            {isBypassed ? (
              <div className="p-3 rounded-lg bg-attacker/15 border border-attacker text-xs space-y-1">
                <div className="font-bold text-attacker">UNAUTHORIZED INVOICE #102 ACCESSED:</div>
                <div className="font-mono text-slate-300 text-[11px]">Owner: Alice (User 102)</div>
                <div className="font-mono text-slate-300 text-[11px]">Amount: $42,500.00 (Confidential P.O.)</div>
              </div>
            ) : (
              <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border text-xs text-slate-400 font-mono">
                Invoice #101: Bob (Authorized User) — Total: $140.00
              </div>
            )}
          </div>
        );
      }

      // 5. Command Injection
      case 'command-injection': {
        const host = inputState['host'] ?? '8.8.8.8; cat /etc/passwd';

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-cyber-border pb-3">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-amber-400" />
                <span className="font-bold text-white text-xs">Server Network Diagnostics Tool</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">System Shell (/bin/sh)</span>
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] text-slate-300 font-medium">Ping Diagnostic Host:</label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={host}
                  onChange={(e) => setInputState({ host: e.target.value })}
                  className="flex-1 bg-cyber-canvas border border-cyber-border rounded px-2.5 py-1.5 text-xs text-white font-mono focus:border-info outline-none"
                  placeholder="e.g. 8.8.8.8; whoami"
                />
                <button
                  onClick={() => runAttack({ host })}
                  className="px-3 py-1.5 bg-attacker hover:bg-red-600 text-white rounded text-xs font-bold uppercase transition-colors"
                >
                  Run Ping
                </button>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-black/50 border border-cyber-border font-mono text-[11px] space-y-1 text-slate-300 h-28 overflow-y-auto">
              <div className="text-slate-500">$ ping -c 2 {host}</div>
              {isBypassed ? (
                <div className="text-red-300">
                  <div>root:x:0:0:root:/root:/bin/bash</div>
                  <div>www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin</div>
                </div>
              ) : (
                <div className="text-slate-400">PING 8.8.8.8 (8.8.8.8): 56 data bytes. 2 packets received.</div>
              )}
            </div>
          </div>
        );
      }

      // 6. Path Traversal
      case 'path-traversal': {
        const filepath = inputState['filepath'] ?? '../../../../etc/passwd';

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-cyber-border pb-3">
              <div className="flex items-center gap-2">
                <FileText className="w-4 h-4 text-info" />
                <span className="font-bold text-white text-xs">Public Document Viewer API</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">Storage Jail: /var/app/reports/</span>
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] text-slate-300 font-medium">Document Path Parameter (?file=):</label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={filepath}
                  onChange={(e) => setInputState({ filepath: e.target.value })}
                  className="flex-1 bg-cyber-canvas border border-cyber-border rounded px-2.5 py-1.5 text-xs text-white font-mono focus:border-info outline-none"
                  placeholder="e.g. ../../../../etc/passwd"
                />
                <button
                  onClick={() => runAttack({ filepath })}
                  className="px-3 py-1.5 bg-attacker hover:bg-red-600 text-white rounded text-xs font-bold uppercase transition-colors"
                >
                  Read
                </button>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-black/50 border border-cyber-border font-mono text-[11px] space-y-1 text-slate-300 h-28 overflow-y-auto">
              <div className="text-slate-500">[FILE OPEN] {filepath}</div>
              {isBypassed ? (
                <div className="text-red-300">
                  <div>root:x:0:0:root:/root:/bin/bash</div>
                  <div>daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</div>
                </div>
              ) : (
                <div className="text-slate-400">Q4 Financial Summary: Total Revenue = $1,240,000.</div>
              )}
            </div>
          </div>
        );
      }

      // 7. Brute Force
      case 'brute-force': {
        const attempts = inputState['attempts'] ?? '50';

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-cyber-border pb-3">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-attacker" />
                <span className="font-bold text-white text-xs">Automated Credential Stuffing Tool</span>
              </div>
              <span className="text-[10px] font-mono text-attacker animate-pulse">Target: admin</span>
            </div>

            <div className="grid grid-cols-2 gap-2 text-center">
              <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border">
                <div className="text-[10px] text-slate-400 font-mono">Attempt Velocity</div>
                <div className="text-lg font-bold text-white font-mono">{attempts} req/s</div>
              </div>
              <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border">
                <div className="text-[10px] text-slate-400 font-mono">Attack Status</div>
                <div className={`text-lg font-bold font-mono ${isBypassed ? 'text-attacker' : isProtected ? 'text-defender' : 'text-slate-400'}`}>
                  {isBypassed ? 'CRACKED' : isProtected ? 'BLOCKED' : 'READY'}
                </div>
              </div>
            </div>

            <button
              onClick={() => runAttack({ attempts: Number(attempts) })}
              className="w-full py-2 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider flex items-center justify-center gap-2 transition-colors"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>Launch Automated Dictionary Attack</span>
            </button>
          </div>
        );
      }

      // 8. Spear Phishing & Email Spoofing
      case 'phishing': {
        const isDmarc = !!defenses['dmarc-enforcement'];
        const isHover = !!defenses['link-inspection'];
        const isTrained = !!defenses['awareness-training'];

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-4 shadow-xl space-y-3 font-sans">
            <div className="flex items-center justify-between pb-2 border-b border-cyber-border text-xs">
              <div className="flex items-center gap-2 text-white font-bold">
                <Mail className="w-4 h-4 text-info" />
                <span>Corporate Webmail Inbox</span>
              </div>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                isDmarc ? 'bg-defender/15 text-defender border-defender/30' : 'bg-attacker/15 text-attacker border-attacker/30'
              }`}>
                DMARC: {isDmarc ? 'PASS (p=reject)' : 'UNENFORCED'}
              </span>
            </div>

            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border space-y-2 text-xs">
              <div className="text-[11px] text-slate-400">
                <div>From: <strong className="text-white">Security Alerts</strong> &lt;security-alerts@paypa1-update.com&gt;</div>
                <div>To: victim-employee@corporate.internal</div>
                <div>Subject: <strong className="text-red-300">Urgent: Unauthorized Account Access</strong></div>
              </div>

              {isHover && (
                <div className="p-2 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <span>Warning: Link target "paypa1-update.com" does not match genuine domain!</span>
                </div>
              )}

              <p className="text-slate-300 text-xs leading-relaxed pt-1">
                We detected an unauthorized transaction on your corporate card. Click below within 2 hours to confirm your identity or your account will be locked.
              </p>

              <div className="pt-2 flex items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => runAttack()}
                  className="flex-1 py-1.5 px-3 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold transition-all text-center"
                >
                  Click Lure Link
                </button>
                {isTrained && (
                  <span className="text-[11px] text-defender font-bold flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Reported to SOC</span>
                  </span>
                )}
              </div>
            </div>
          </div>
        );
      }

      // 9. Fake Login (Credential Harvesting)
      case 'fake-login': {
        const isFido2 = !!defenses['fido2-mfa'];
        const isPassManager = !!defenses['password-manager'];

        return (
          <div className="w-full max-w-sm bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="text-center space-y-1">
              <div className="w-10 h-10 rounded-xl bg-attacker/10 border border-attacker/30 flex items-center justify-center mx-auto text-attacker">
                <Globe className="w-5 h-5" />
              </div>
              <h4 className="font-bold text-white text-base">SSO Authentication Portal</h4>
              <p className="text-[10px] font-mono text-attacker">http://auth.c0mpany-login.internal (Cloned Replica)</p>
            </div>

            <div className="space-y-3">
              <div className="space-y-1">
                <label className="text-[11px] text-slate-300">Username</label>
                <div className="p-2 rounded bg-cyber-canvas border border-cyber-border text-xs text-white font-mono">
                  employee@company.internal
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-[11px] text-slate-300">Password</label>
                <div className="p-2 rounded bg-cyber-canvas border border-cyber-border text-xs text-slate-500 font-mono">
                  ••••••••••••••••
                </div>
              </div>

              {isPassManager && (
                <div className="p-2 rounded bg-defender/10 border border-defender/30 text-defender text-[11px]">
                  ✓ Password manager withheld autofill: origin domain mismatch.
                </div>
              )}

              {isFido2 && (
                <div className="p-2 rounded bg-info/10 border border-info/30 text-cyan-300 text-[11px]">
                  ✓ FIDO2 WebAuthn cryptographic origin binding active.
                </div>
              )}

              <button
                type="button"
                onClick={() => runAttack()}
                className="w-full py-2 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider flex items-center justify-center gap-2 transition-colors"
              >
                <span>Submit to Harvester</span>
              </button>
            </div>
          </div>
        );
      }

      // 10. Buffer Overflow (Memory Target)
      case 'buffer-overflow': {
        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-4 shadow-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-cyber-border text-xs">
              <div className="flex items-center gap-2 text-white font-bold">
                <Cpu className="w-4 h-4 text-info" />
                <span>x86_64 Stack Frame Execution Target</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">buffer[32]</span>
            </div>

            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border text-xs space-y-2">
              <p className="text-slate-300 leading-relaxed text-[11px]">
                The target C process allocates a 32-byte local array on the stack. Providing 48+ bytes overwrites the saved EIP/RIP return address.
              </p>

              <button
                type="button"
                onClick={() => runAttack({ inputLength: 56 })}
                className="w-full py-2 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider transition-colors flex items-center justify-center gap-2"
              >
                <Terminal className="w-3.5 h-3.5" />
                <span>Transmit 56-Byte Overrun Payload</span>
              </button>
            </div>
          </div>
        );
      }

      // 11. Ransomware Lateral Spread
      case 'ransomware': {
        const isBackups = !!defenses['immutable-backups'];
        const isSeg = !!defenses['network-segmentation'];

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-4 shadow-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-cyber-border text-xs">
              <div className="flex items-center gap-2 text-white font-bold">
                <FolderLock className="w-4 h-4 text-attacker" />
                <span>Corporate Share Storage Cluster</span>
              </div>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                isSeg || isBackups ? 'bg-defender/15 text-defender border-defender/30' : 'bg-attacker/15 text-attacker border-attacker/30'
              }`}>
                {isSeg ? 'ISOLATED' : isBackups ? 'WORM PROTECTED' : 'UNSEGMENTED'}
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2 text-center text-xs">
              {['\\\\CORP_FS\\docs', '\\\\FINANCE\\share', '\\\\BACKUP\\repo'].map((share, idx) => (
                <div key={idx} className="p-2 rounded bg-cyber-card border border-cyber-border space-y-1">
                  <div className="text-[10px] text-slate-400 font-mono truncate">{share}</div>
                  <div className={`text-xs font-bold font-mono ${isBypassed ? 'text-attacker' : 'text-defender'}`}>
                    {isBypassed ? 'ENCRYPTED' : 'INTACT'}
                  </div>
                </div>
              ))}
            </div>

            <button
              type="button"
              onClick={() => runAttack()}
              className="w-full py-2 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider transition-colors flex items-center justify-center gap-2"
            >
              <Skull className="w-3.5 h-3.5" />
              <span>Simulate Ransomware Detonation</span>
            </button>
          </div>
        );
      }

      // 12. Lateral Movement (Pass-the-Hash)
      case 'lateral-movement': {
        const isLaps = !!defenses['least-privilege'];
        const isKerb = !!defenses['disable-ntlm'];

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-4 shadow-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-cyber-border text-xs">
              <div className="flex items-center gap-2 text-white font-bold">
                <Share2 className="w-4 h-4 text-info" />
                <span>Active Directory Domain Fabric</span>
              </div>
              <span className="text-[10px] font-mono text-purple-300">Port 445 / SMB</span>
            </div>

            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border text-xs space-y-2">
              <div className="text-[11px] font-mono text-slate-300">
                <div>Source: WS-101 (Compromised Host)</div>
                <div>Hash: aad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0</div>
                <div>Target: CORP-DC01 (Domain Controller)</div>
              </div>

              <button
                type="button"
                onClick={() => runAttack()}
                className="w-full py-2 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider transition-colors flex items-center justify-center gap-2"
              >
                <span>Execute Pass-the-Hash Pivot</span>
              </button>
            </div>
          </div>
        );
      }

      // 13. SUID Privilege Escalation
      case 'privilege-escalation': {
        const isHardened = !!defenses['least-privilege'];

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-4 shadow-xl space-y-3 font-mono">
            <div className="flex items-center justify-between pb-2 border-b border-cyber-border text-xs">
              <div className="flex items-center gap-2 text-white font-bold">
                <Terminal className="w-4 h-4 text-defender" />
                <span>Simulated Linux Shell (Ubuntu 22.04)</span>
              </div>
              <span className={`text-[10px] font-mono ${isBypassed ? 'text-attacker font-bold' : 'text-slate-400'}`}>
                {isBypassed ? 'EUID=0 (ROOT)' : 'UID=1001 (USER)'}
              </span>
            </div>

            <div className="p-3 rounded-lg bg-black/60 border border-cyber-border text-xs space-y-1 text-slate-300">
              <div className="text-slate-500">$ id</div>
              <div>uid=1001(webuser) gid=1001(webuser)</div>
              <div className="text-slate-500">$ ls -l /usr/bin/find</div>
              <div className={isHardened ? 'text-defender' : 'text-amber-400'}>
                {isHardened ? '-rwxr-xr-x 1 root root (mode 0755)' : '-rwsr-xr-x 1 root root (SUID mode 4755)'}
              </div>
            </div>

            <button
              type="button"
              onClick={() => runAttack()}
              className="w-full py-2 bg-info hover:bg-sky-500 text-white rounded-lg text-xs font-bold uppercase tracking-wider transition-colors flex items-center justify-center gap-2"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>Execute SUID Shell Breakout</span>
            </button>
          </div>
        );
      }

      // 14. Keylogger & Trojan Behavioral Detection
      case 'keylogger-trojan': {
        const isEdr = !!defenses['edr-monitoring'];

        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-4 shadow-xl space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-cyber-border text-xs">
              <div className="flex items-center gap-2 text-white font-bold">
                <Activity className="w-4 h-4 text-amber-400" />
                <span>Process Telemetry Explorer</span>
              </div>
              <span className={`text-[10px] font-mono ${isEdr ? 'text-defender' : 'text-attacker'}`}>
                {isEdr ? 'EDR ACTIVE' : 'UNMONITORED'}
              </span>
            </div>

            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border text-xs font-mono space-y-1">
              <div>Process: update_helper.exe (PID 4820)</div>
              <div>Hook: SetWindowsHookExW(WH_KEYBOARD_LL)</div>
              <div>C2 Destination: c2-bad.internal:8443</div>
            </div>

            <button
              type="button"
              onClick={() => runAttack()}
              className="w-full py-2 bg-attacker hover:bg-red-600 text-white rounded-lg text-xs font-bold uppercase tracking-wider transition-colors flex items-center justify-center gap-2"
            >
              <span>Detonate Trojan Payload</span>
            </button>
          </div>
        );
      }

      // 15. Password Cracking / Hash Cracking / Padding Oracle
      case 'password-cracking':
      case 'hash-cracking':
      case 'padding-oracle': {
        return (
          <div className="w-full max-w-md bg-cyber-panel border border-cyber-border rounded-xl p-4 shadow-xl space-y-3 font-mono">
            <div className="flex items-center justify-between pb-2 border-b border-cyber-border text-xs">
              <div className="flex items-center gap-2 text-white font-bold">
                <Key className="w-4 h-4 text-info" />
                <span>Cryptographic Analyzer</span>
              </div>
              <span className="text-[10px] text-slate-400">{currentScenario.title}</span>
            </div>

            <div className="p-3 rounded-lg bg-cyber-card border border-cyber-border text-xs space-y-2">
              <div className="text-[11px] text-slate-300">
                Target: <strong>{currentScenario.attack.inputs[0]?.defaultValue ? String(currentScenario.attack.inputs[0].defaultValue) : 'Cryptographic Object'}</strong>
              </div>

              <button
                type="button"
                onClick={() => runAttack()}
                className="w-full py-2 bg-info hover:bg-sky-500 text-white rounded-lg text-xs font-bold uppercase tracking-wider transition-colors flex items-center justify-center gap-2 font-sans"
              >
                <span>Execute Cryptanalysis Attack</span>
              </button>
            </div>
          </div>
        );
      }

      // Default: SQL Injection Login Gateway
      default: {
        return (
          <div className="w-full max-w-sm bg-cyber-panel border border-cyber-border rounded-xl p-5 shadow-2xl space-y-4">
            <div className="text-center space-y-1">
              <div className="w-10 h-10 rounded-xl bg-info/10 border border-info/30 flex items-center justify-center mx-auto text-info">
                <Lock className="w-5 h-5" />
              </div>
              <h4 className="font-bold text-white text-base">Corporate Gateway</h4>
              <p className="text-[11px] text-slate-400">Internal SQLite Authentication Service</p>
            </div>

            {isBypassed ? (
              <div className="p-4 rounded-xl bg-attacker/15 border border-attacker text-center space-y-2 animate-in zoom-in-95 duration-200">
                <div className="flex items-center justify-center gap-2 text-attacker font-bold text-sm">
                  <AlertOctagon className="w-5 h-5" />
                  <span>UNAUTHORIZED ACCESS GRANTED</span>
                </div>
                <p className="text-xs text-red-200 font-mono">
                  Authenticated Identity: <strong className="text-white">admin</strong>
                </p>
                <div className="text-[11px] text-red-300 font-mono bg-black/40 p-2 rounded border border-attacker/30 text-left space-y-0.5">
                  <div>Role: SuperAdministrator</div>
                  <div>Email: admin@cybersim.local</div>
                  <div className="truncate">Token: eyJhbGciOiJIUzI1NiIsInR5cCI6...</div>
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-slate-300 flex items-center justify-between">
                    <span className="flex items-center gap-1.5">
                      <User className="w-3.5 h-3.5 text-slate-400" />
                      <span>Username</span>
                    </span>
                    <span className="text-[10px] text-amber-400 font-mono">SQL Injection Target</span>
                  </label>
                  <div className="p-2 rounded bg-cyber-canvas border border-cyber-border text-xs text-slate-400 font-mono">
                    {currentScenario.attack.inputs[0]?.defaultValue ? String(currentScenario.attack.inputs[0].defaultValue) : 'admin'}
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="text-[11px] font-medium text-slate-300 flex items-center gap-1.5">
                    <Key className="w-3.5 h-3.5 text-slate-400" />
                    <span>Password</span>
                  </label>
                  <div className="p-2 rounded bg-cyber-canvas border border-cyber-border text-xs text-slate-500 font-mono">
                    ••••••••••••
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => runAttack()}
                  className="w-full py-2 bg-info hover:bg-sky-500 text-white rounded-lg text-xs font-bold uppercase tracking-wider flex items-center justify-center gap-2 transition-colors"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>Simulate Gateway Login</span>
                </button>
              </div>
            )}
          </div>
        );
      }
    }
  };

  return (
    <div className="h-full flex flex-col bg-cyber-canvas/90 border border-cyber-border rounded-xl overflow-hidden p-3 relative">
      {/* Target Browser Frame Chrome */}
      <div className="flex items-center gap-2 px-3 py-2 bg-cyber-panel border border-cyber-border rounded-lg mb-3 shrink-0">
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-red-500/80" />
          <span className="w-2.5 h-2.5 rounded-full bg-yellow-500/80" />
          <span className="w-2.5 h-2.5 rounded-full bg-green-500/80" />
        </div>

        <div className="flex-1 max-w-sm mx-auto flex items-center gap-2 px-3 py-1 bg-cyber-canvas rounded border border-cyber-border text-[11px] font-mono text-slate-400">
          <Globe className="w-3.5 h-3.5 text-info" />
          <span className="text-white truncate">https://target-service.internal.local/app</span>
          {isProtected ? (
            <span className="flex items-center gap-1 text-defender ml-auto text-[10px]">
              <Lock className="w-3 h-3 text-defender" />
              <span className="hidden sm:inline">Protected</span>
            </span>
          ) : (
            <span className="flex items-center gap-1 text-red-400 ml-auto text-[10px]">
              <ShieldAlert className="w-3 h-3 text-red-400" />
              <span className="hidden sm:inline">Vulnerable</span>
            </span>
          )}
        </div>
      </div>

      {/* Target Mock Page Canvas */}
      <div className="flex-1 flex flex-col items-center justify-center p-4 overflow-y-auto">
        {renderScenarioContent()}

        {isProtected && (
          <div className="mt-3 flex items-center gap-2 px-3 py-1.5 rounded-lg bg-defender/10 border border-defender/30 text-[11px] text-defender">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>
              {activeDefensesCount} Active Defense{activeDefensesCount > 1 ? 's' : ''} Guarding Target
            </span>
          </div>
        )}
      </div>
    </div>
  );
};
