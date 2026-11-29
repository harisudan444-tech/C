import React, { useState, useEffect } from 'react';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  Database,
  Lock,
  Search,
  FileText,
  MessageSquare,
  RotateCcw,
  Play,
  CheckCircle2,
  AlertTriangle,
  Code,
  Globe,
  Terminal,
} from 'lucide-react';
import {
  CorpPortalDefenses,
  defaultCorpPortalDefenses,
  corpPortalLogin,
  corpPortalSearchEmployees,
  corpPortalGetInvoice,
  corpPortalSubmitTicket,
  resetCorpPortalDb,
  CorpPortalResponse,
} from '@/simulators/corpPortalSim';

export const CorpPortalView: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'login' | 'search' | 'invoice' | 'tickets'>('login');
  const [defenses, setDefenses] = useState<CorpPortalDefenses>({ ...defaultCorpPortalDefenses });

  // Login form state
  const [loginUser, setLoginUser] = useState("admin' --");
  const [loginPass, setLoginPass] = useState('anything');

  // Search state
  const [searchQuery, setSearchQuery] = useState("Engineering' UNION SELECT id, name, department, ssn FROM portal_employees --");

  // Invoice state (Logged in as Alice, User ID #2)
  const [invoiceId, setInvoiceId] = useState('102');

  // Ticket state
  const [ticketAuthor, setTicketAuthor] = useState('mallory');
  const [ticketTitle, setTicketTitle] = useState('Critical Urgent Ticket');
  const [ticketContent, setTicketContent] = useState("<script>alert('XSS Session Stolen: ' + document.cookie);</script>");

  // Inspector state
  const [lastResponse, setLastResponse] = useState<CorpPortalResponse | null>(null);
  const [dbResetNotice, setDbResetNotice] = useState(false);

  const toggleDefense = (key: keyof CorpPortalDefenses) => {
    setDefenses((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleResetDb = () => {
    resetCorpPortalDb();
    setDbResetNotice(true);
    setTimeout(() => setDbResetNotice(false), 2000);
  };

  // Execute login
  const handleRunLogin = async () => {
    const res = await corpPortalLogin(loginUser, loginPass, defenses);
    setLastResponse(res as CorpPortalResponse);
  };

  // Execute search
  const handleRunSearch = async () => {
    const res = await corpPortalSearchEmployees(searchQuery, defenses);
    setLastResponse(res as CorpPortalResponse);
  };

  // Execute invoice fetch
  const handleRunInvoice = async () => {
    const idNum = parseInt(invoiceId, 10) || 101;
    const res = await corpPortalGetInvoice(idNum, 2, defenses);
    setLastResponse(res as CorpPortalResponse);
  };

  // Execute ticket submit
  const handleRunTicket = async () => {
    const res = await corpPortalSubmitTicket(
      { author: ticketAuthor, title: ticketTitle, content: ticketContent },
      defenses
    );
    setLastResponse(res as CorpPortalResponse);
  };

  // Auto-run when tab opens or defenses change
  useEffect(() => {
    if (activeTab === 'login') handleRunLogin();
    if (activeTab === 'search') handleRunSearch();
    if (activeTab === 'invoice') handleRunInvoice();
    if (activeTab === 'tickets') handleRunTicket();
  }, [activeTab, defenses]);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 select-text">
      {/* Left 7 Columns: CorpPortal Application Mockup */}
      <div className="lg:col-span-7 flex flex-col space-y-4">
        {/* Browser Mockup Window */}
        <div className="rounded-xl border border-cyber-border bg-cyber-panel shadow-2xl overflow-hidden flex flex-col">
          {/* Browser Bar */}
          <div className="bg-cyber-card px-4 py-2 border-b border-cyber-border flex items-center justify-between gap-3 text-xs">
            <div className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-red-500/80" />
              <span className="w-2.5 h-2.5 rounded-full bg-amber-500/80" />
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-500/80" />
            </div>

            <div className="flex-1 max-w-md mx-2 flex items-center gap-2 bg-cyber-canvas px-3 py-1 rounded-md border border-cyber-border/80 font-mono text-[11px] text-slate-300">
              <Globe className="w-3.5 h-3.5 text-info shrink-0" />
              <span className="truncate">https://corpportal.internal.net/{activeTab}</span>
            </div>

            <button
              onClick={handleResetDb}
              title="Reset in-memory SQLite database to seed state"
              className="flex items-center gap-1 px-2 py-0.5 rounded bg-cyber-panel hover:bg-cyber-canvas border border-cyber-border text-slate-400 hover:text-white transition-all text-[11px]"
            >
              <RotateCcw className="w-3 h-3 text-slate-400" />
              <span>{dbResetNotice ? 'Reset Done!' : 'Reset DB'}</span>
            </button>
          </div>

          {/* Navigation Tabs */}
          <div className="flex items-center gap-1 px-3 pt-2 bg-cyber-card/40 border-b border-cyber-border overflow-x-auto text-xs font-semibold">
            <button
              onClick={() => setActiveTab('login')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-t-lg transition-all ${
                activeTab === 'login'
                  ? 'bg-cyber-panel text-info border-t-2 border-info font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              <span>1. Auth Login (SQLi)</span>
            </button>

            <button
              onClick={() => setActiveTab('search')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-t-lg transition-all ${
                activeTab === 'search'
                  ? 'bg-cyber-panel text-info border-t-2 border-info font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <Search className="w-3.5 h-3.5" />
              <span>2. Directory (Union SQLi)</span>
            </button>

            <button
              onClick={() => setActiveTab('invoice')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-t-lg transition-all ${
                activeTab === 'invoice'
                  ? 'bg-cyber-panel text-info border-t-2 border-info font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <FileText className="w-3.5 h-3.5" />
              <span>3. Invoices (IDOR)</span>
            </button>

            <button
              onClick={() => setActiveTab('tickets')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-t-lg transition-all ${
                activeTab === 'tickets'
                  ? 'bg-cyber-panel text-info border-t-2 border-info font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <MessageSquare className="w-3.5 h-3.5" />
              <span>4. Support Desk (XSS)</span>
            </button>
          </div>

          {/* Application Body */}
          <div className="p-5 flex-1 space-y-4">
            {/* Tab 1: Login */}
            {activeTab === 'login' && (
              <div className="space-y-4 max-w-lg mx-auto py-2">
                <div>
                  <h3 className="font-bold text-white text-base">Corporate Single Sign-On</h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Test authentication bypasses with arbitrary SQL injection strings.
                  </p>
                </div>

                <div className="space-y-3">
                  <div>
                    <label className="block text-xs font-mono text-slate-300 mb-1">Username / ID</label>
                    <input
                      type="text"
                      value={loginUser}
                      onChange={(e) => setLoginUser(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border focus:border-info text-white font-mono text-xs outline-none"
                    />
                  </div>

                  <div>
                    <label className="block text-xs font-mono text-slate-300 mb-1">Password</label>
                    <input
                      type="text"
                      value={loginPass}
                      onChange={(e) => setLoginPass(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border focus:border-info text-white font-mono text-xs outline-none"
                    />
                  </div>

                  {/* Quick payloads */}
                  <div className="space-y-1">
                    <span className="text-[10px] font-mono text-slate-400 uppercase">Quick Attack Payloads:</span>
                    <div className="flex flex-wrap gap-1.5">
                      {["admin' --", "' OR '1'='1' --", "' OR 1=1 #"].map((p) => (
                        <button
                          key={p}
                          onClick={() => {
                            setLoginUser(p);
                            setLoginPass('anything');
                          }}
                          className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border hover:border-attacker text-[11px] font-mono text-slate-300 hover:text-white transition-colors"
                        >
                          {p}
                        </button>
                      ))}
                    </div>
                  </div>

                  <button
                    onClick={handleRunLogin}
                    className="w-full py-2 rounded-lg bg-info hover:bg-info/90 text-white font-bold text-xs flex items-center justify-center gap-2 transition-all shadow-md"
                  >
                    <Play className="w-3.5 h-3.5 fill-current" />
                    <span>Submit Authentication Request</span>
                  </button>
                </div>
              </div>
            )}

            {/* Tab 2: Employee Search */}
            {activeTab === 'search' && (
              <div className="space-y-4">
                <div>
                  <h3 className="font-bold text-white text-base">Internal Personnel Directory</h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Query employee records. Try injecting UNION SELECT statements to extract confidential tables like <code className="text-info font-mono">portal_users</code>.
                  </p>
                </div>

                <div className="flex gap-2">
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search by department or name..."
                    className="flex-1 px-3 py-2 rounded-lg bg-cyber-card border border-cyber-border focus:border-info text-white font-mono text-xs outline-none"
                  />
                  <button
                    onClick={handleRunSearch}
                    className="px-4 py-2 rounded-lg bg-info text-white font-bold text-xs flex items-center gap-1.5 shrink-0"
                  >
                    <Search className="w-3.5 h-3.5" />
                    <span>Search</span>
                  </button>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {[
                    "Finance",
                    "Engineering' UNION SELECT id, username, role, password FROM portal_users --",
                    "HR' UNION SELECT id, name, department, ssn FROM portal_employees --",
                  ].map((p) => (
                    <button
                      key={p}
                      onClick={() => setSearchQuery(p)}
                      className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border hover:border-attacker text-[11px] font-mono text-slate-300 hover:text-white transition-colors truncate max-w-xs"
                      title={p}
                    >
                      {p}
                    </button>
                  ))}
                </div>

                {/* Results Table */}
                {Array.isArray(lastResponse?.data) && (
                  <div className="border border-cyber-border rounded-lg overflow-x-auto max-h-56 bg-cyber-canvas">
                    <table className="w-full text-xs text-left font-mono">
                      <thead className="bg-cyber-card text-slate-400 border-b border-cyber-border text-[10px] uppercase">
                        <tr>
                          {lastResponse.data.length > 0 &&
                            Object.keys(lastResponse.data[0] as Record<string, unknown>).map((k) => (
                              <th key={k} className="px-3 py-1.5 font-semibold">
                                {k}
                              </th>
                            ))}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-cyber-border/60">
                        {lastResponse.data.map((row: any, idx: number) => (
                          <tr key={idx} className="hover:bg-cyber-panel/60">
                            {Object.values(row).map((val: any, i: number) => (
                              <td key={i} className="px-3 py-1.5 text-slate-200">
                                {String(val)}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {/* Tab 3: Invoice Viewer / IDOR */}
            {activeTab === 'invoice' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="font-bold text-white text-base">Corporate Accounts Receivable</h3>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Currently authenticated as <strong className="text-info">Alice (User ID #2)</strong>.
                    </p>
                  </div>
                  <span className="text-[11px] font-mono bg-info/10 text-info px-2 py-0.5 rounded border border-info/30">
                    Session: Alice (Analyst)
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-cyber-card/60 border border-cyber-border space-y-2">
                  <label className="block text-xs font-mono text-slate-300">
                    Target Invoice Parameter: <span className="text-info">?invoice_id=</span>
                  </label>
                  <div className="flex gap-2">
                    <input
                      type="number"
                      value={invoiceId}
                      onChange={(e) => setInvoiceId(e.target.value)}
                      className="w-36 px-3 py-1.5 rounded-lg bg-cyber-canvas border border-cyber-border text-white font-mono text-xs focus:border-info outline-none"
                    />
                    <button
                      onClick={handleRunInvoice}
                      className="px-4 py-1.5 rounded-lg bg-info text-white font-bold text-xs"
                    >
                      Fetch Invoice
                    </button>
                  </div>

                  <div className="flex items-center gap-2 pt-1 text-xs">
                    <span className="text-slate-500 font-mono text-[10px]">Quick IDOR Tests:</span>
                    <button
                      onClick={() => setInvoiceId('101')}
                      className="px-2 py-0.5 rounded bg-cyber-panel hover:bg-cyber-card border border-cyber-border text-slate-300 text-[11px] font-mono"
                    >
                      #101 (Alice's Own Invoice)
                    </button>
                    <button
                      onClick={() => setInvoiceId('102')}
                      className="px-2 py-0.5 rounded bg-cyber-panel hover:bg-cyber-card border border-attacker/50 text-attacker text-[11px] font-mono font-semibold"
                    >
                      #102 (Admin's Restricted DoD Invoice)
                    </button>
                  </div>
                </div>

                {/* Invoice Display */}
                {lastResponse?.data && typeof lastResponse.data === 'object' && !Array.isArray(lastResponse.data) ? (
                  <div className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-2 font-mono text-xs">
                    <div className="flex items-center justify-between border-b border-cyber-border/60 pb-2">
                      <span className="font-bold text-white text-sm">
                        {(lastResponse.data as any).customer}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-defender/10 text-defender font-bold">
                        {(lastResponse.data as any).amount}
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-2 text-slate-400 text-[11px]">
                      <div>Invoice ID: #{(lastResponse.data as any).id}</div>
                      <div>Status: {(lastResponse.data as any).status}</div>
                      <div>Assigned Owner: User #{(lastResponse.data as any).owner_id}</div>
                    </div>
                    <div className="p-2.5 rounded bg-cyber-canvas border border-cyber-border text-slate-300 text-xs mt-2">
                      <div className="text-[10px] uppercase font-bold text-slate-500 mb-1">Confidential Contract Notes:</div>
                      {(lastResponse.data as any).contract_notes}
                    </div>
                  </div>
                ) : null}
              </div>
            )}

            {/* Tab 4: Support Tickets / XSS */}
            {activeTab === 'tickets' && (
              <div className="space-y-4">
                <div>
                  <h3 className="font-bold text-white text-base">Employee Support Ticket Submission</h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Submit ticket issues with HTML/JS payloads. Inspect how Output Encoding and CSP defend the victim.
                  </p>
                </div>

                <div className="space-y-2">
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label className="block text-[11px] font-mono text-slate-400 mb-1">Author Name</label>
                      <input
                        type="text"
                        value={ticketAuthor}
                        onChange={(e) => setTicketAuthor(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-mono text-slate-400 mb-1">Ticket Subject</label>
                      <input
                        type="text"
                        value={ticketTitle}
                        onChange={(e) => setTicketTitle(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-xs"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="block text-[11px] font-mono text-slate-400 mb-1">Message Body / Payload</label>
                    <textarea
                      value={ticketContent}
                      onChange={(e) => setTicketContent(e.target.value)}
                      rows={2}
                      className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono text-xs outline-none"
                    />
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {[
                      "<script>alert('XSS Stolen Cookie: ' + document.cookie);</script>",
                      "<img src=x onerror=alert('Image XSS Attack')>",
                      "<b style='color:red;'>Formatted urgent notice</b>",
                    ].map((p) => (
                      <button
                        key={p}
                        onClick={() => setTicketContent(p)}
                        className="px-2 py-0.5 rounded bg-cyber-card border border-cyber-border hover:border-attacker text-[11px] font-mono text-slate-300 hover:text-white transition-colors truncate max-w-xs"
                      >
                        {p}
                      </button>
                    ))}
                  </div>

                  <button
                    onClick={handleRunTicket}
                    className="w-full py-2 rounded-lg bg-info text-white font-bold text-xs"
                  >
                    Submit Ticket & Render Sandbox View
                  </button>
                </div>

                {/* Rendered Safe Iframe Sandbox View */}
                {lastResponse?.data && (lastResponse.data as any).safePreviewHtml && (
                  <div className="border border-cyber-border rounded-xl overflow-hidden bg-black/40">
                    <div className="bg-cyber-card px-3 py-1.5 border-b border-cyber-border flex items-center justify-between text-[11px] font-mono text-slate-400">
                      <span>Victim Browser Rendered Output (&lt;iframe sandbox="allow-scripts"&gt;)</span>
                      <span className="text-defender">Safe Client Isolation</span>
                    </div>
                    <iframe
                      sandbox="allow-scripts"
                      srcDoc={(lastResponse.data as any).safePreviewHtml}
                      title="XSS Sandbox Execution Stage"
                      className="w-full h-36 bg-slate-900 border-none"
                    />
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Right 5 Columns: Live Security Middleware Panel & Query Inspector */}
      <div className="lg:col-span-5 space-y-4">
        {/* Security Middleware Controls */}
        <div className="rounded-xl border border-cyber-border bg-cyber-panel p-4 space-y-3">
          <div className="flex items-center justify-between border-b border-cyber-border pb-2">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-defender" />
              <h3 className="font-bold text-white text-xs uppercase tracking-wider">
                Live Security Middleware
              </h3>
            </div>
            <button
              onClick={() => setDefenses({ ...defaultCorpPortalDefenses })}
              className="text-[10px] font-mono text-slate-400 hover:text-white"
            >
              Disable All
            </button>
          </div>

          <div className="space-y-2 text-xs">
            {/* Toggle 1: Parameterized Queries */}
            <div
              onClick={() => toggleDefense('parameterizedQueries')}
              className={`p-2.5 rounded-lg border cursor-pointer select-none transition-all flex items-center justify-between ${
                defenses.parameterizedQueries
                  ? 'bg-defender/10 border-defender/50 text-white'
                  : 'bg-cyber-card border-cyber-border text-slate-400 hover:text-slate-200'
              }`}
            >
              <div>
                <div className="font-semibold flex items-center gap-1.5">
                  <span>Parameterized Queries</span>
                  {defenses.parameterizedQueries && <ShieldCheck className="w-3.5 h-3.5 text-defender" />}
                </div>
                <div className="text-[10px] text-slate-400 font-mono">
                  Binds untrusted inputs as query literals (?, $1)
                </div>
              </div>
              <input
                type="checkbox"
                checked={defenses.parameterizedQueries}
                readOnly
                className="accent-defender w-4 h-4"
              />
            </div>

            {/* Toggle 2: Output HTML Encoding */}
            <div
              onClick={() => toggleDefense('outputEncoding')}
              className={`p-2.5 rounded-lg border cursor-pointer select-none transition-all flex items-center justify-between ${
                defenses.outputEncoding
                  ? 'bg-defender/10 border-defender/50 text-white'
                  : 'bg-cyber-card border-cyber-border text-slate-400 hover:text-slate-200'
              }`}
            >
              <div>
                <div className="font-semibold flex items-center gap-1.5">
                  <span>Context-Aware HTML Encoding</span>
                  {defenses.outputEncoding && <ShieldCheck className="w-3.5 h-3.5 text-defender" />}
                </div>
                <div className="text-[10px] text-slate-400 font-mono">
                  Neutralizes &lt;, &gt;, &quot;, &#39; into safe HTML entities
                </div>
              </div>
              <input
                type="checkbox"
                checked={defenses.outputEncoding}
                readOnly
                className="accent-defender w-4 h-4"
              />
            </div>

            {/* Toggle 3: Content Security Policy */}
            <div
              onClick={() => toggleDefense('contentSecurityPolicy')}
              className={`p-2.5 rounded-lg border cursor-pointer select-none transition-all flex items-center justify-between ${
                defenses.contentSecurityPolicy
                  ? 'bg-defender/10 border-defender/50 text-white'
                  : 'bg-cyber-card border-cyber-border text-slate-400 hover:text-slate-200'
              }`}
            >
              <div>
                <div className="font-semibold flex items-center gap-1.5">
                  <span>Content Security Policy (CSP)</span>
                  {defenses.contentSecurityPolicy && <ShieldCheck className="w-3.5 h-3.5 text-defender" />}
                </div>
                <div className="text-[10px] text-slate-400 font-mono">
                  Enforces default-src 'self' script restrictions
                </div>
              </div>
              <input
                type="checkbox"
                checked={defenses.contentSecurityPolicy}
                readOnly
                className="accent-defender w-4 h-4"
              />
            </div>

            {/* Toggle 4: Server-Side AuthZ */}
            <div
              onClick={() => toggleDefense('serverSideAuthZ')}
              className={`p-2.5 rounded-lg border cursor-pointer select-none transition-all flex items-center justify-between ${
                defenses.serverSideAuthZ
                  ? 'bg-defender/10 border-defender/50 text-white'
                  : 'bg-cyber-card border-cyber-border text-slate-400 hover:text-slate-200'
              }`}
            >
              <div>
                <div className="font-semibold flex items-center gap-1.5">
                  <span>Object-Level Authorization Check</span>
                  {defenses.serverSideAuthZ && <ShieldCheck className="w-3.5 h-3.5 text-defender" />}
                </div>
                <div className="text-[10px] text-slate-400 font-mono">
                  Verifies session.userId === record.ownerId
                </div>
              </div>
              <input
                type="checkbox"
                checked={defenses.serverSideAuthZ}
                readOnly
                className="accent-defender w-4 h-4"
              />
            </div>

            {/* Toggle 5: WAF Rules */}
            <div
              onClick={() => toggleDefense('wafRules')}
              className={`p-2.5 rounded-lg border cursor-pointer select-none transition-all flex items-center justify-between ${
                defenses.wafRules
                  ? 'bg-defender/10 border-defender/50 text-white'
                  : 'bg-cyber-card border-cyber-border text-slate-400 hover:text-slate-200'
              }`}
            >
              <div>
                <div className="font-semibold flex items-center gap-1.5">
                  <span>Web Application Firewall (WAF)</span>
                  {defenses.wafRules && <ShieldCheck className="w-3.5 h-3.5 text-defender" />}
                </div>
                <div className="text-[10px] text-slate-400 font-mono">
                  Inspects inputs for ModSecurity CRS attack patterns
                </div>
              </div>
              <input
                type="checkbox"
                checked={defenses.wafRules}
                readOnly
                className="accent-defender w-4 h-4"
              />
            </div>
          </div>
        </div>

        {/* Live Request / SQL / Cookie Inspector */}
        <div className="rounded-xl border border-cyber-border bg-cyber-panel p-4 space-y-3 font-mono text-xs">
          <div className="flex items-center justify-between border-b border-cyber-border pb-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-info" />
              <h3 className="font-bold text-white text-xs uppercase tracking-wider font-sans">
                Request & Query Telemetry
              </h3>
            </div>
            {lastResponse && (
              <span
                className={`text-[10px] px-2 py-0.5 rounded font-bold ${
                  lastResponse.status === 200 || lastResponse.status === 201
                    ? 'bg-defender/10 text-defender border border-defender/30'
                    : lastResponse.status === 403
                    ? 'bg-amber-500/10 text-amber-400 border border-amber-500/30'
                    : 'bg-attacker/10 text-attacker border border-attacker/30'
                }`}
              >
                HTTP {lastResponse.status} ({lastResponse.latencyMs}ms)
              </span>
            )}
          </div>

          {/* Executed SQL Query Display */}
          <div>
            <div className="text-[10px] text-slate-400 uppercase font-semibold mb-1">
              Executed SQL / Backend Command:
            </div>
            <pre className="p-2.5 rounded-lg bg-cyber-canvas border border-cyber-border text-sky-300 whitespace-pre-wrap break-all leading-relaxed max-h-32 overflow-y-auto">
              {lastResponse?.query || '// No query executed yet'}
            </pre>
          </div>

          {/* Error Banner if any */}
          {lastResponse?.error && (
            <div className="p-2.5 rounded-lg bg-red-950/30 border border-attacker/40 text-red-200 text-xs flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-attacker shrink-0 mt-0.5" />
              <span>{lastResponse.error}</span>
            </div>
          )}

          {/* Session Cookie / Security Headers Inspector */}
          <div>
            <div className="text-[10px] text-slate-400 uppercase font-semibold mb-1">
              Simulated Session Cookie & Headers:
            </div>
            <div className="p-2.5 rounded-lg bg-cyber-canvas border border-cyber-border space-y-1 text-[11px] text-slate-300">
              <div>
                <span className="text-slate-500">Cookie: </span>
                <span className="text-amber-300">{lastResponse?.cookie || 'session_id=sess_guest_anonymous'}</span>
              </div>
              {lastResponse?.headers &&
                Object.entries(lastResponse.headers).map(([k, v]) => (
                  <div key={k} className="truncate">
                    <span className="text-slate-500">{k}: </span>
                    <span className="text-slate-300">{v}</span>
                  </div>
                ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
