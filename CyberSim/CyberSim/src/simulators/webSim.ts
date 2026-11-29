import { DefenseState, VizEvent, SimulationResult } from '@/engine/types';

// ==========================================
// 1. Cross-Site Scripting (XSS) Simulator
// ==========================================
export interface XssOutput extends SimulationResult {
  renderedHtml: string;
  isExecuted: boolean;
  sanitized: boolean;
}

export function simulateXss(
  input: { payload?: string } | unknown,
  defenses: DefenseState = {}
): XssOutput {
  const { payload = '' } = (input as { payload?: string }) || {};
  const isOutputEncoding = !!defenses['output-encoding'];
  const isCsp = !!defenses['csp'];
  const isInputSanitization = !!defenses['input-sanitization'];

  const raw = String(payload).trim();
  const logs: string[] = [`[HTTP] Received user input: "${raw.slice(0, 40)}"`];
  const events: VizEvent[] = [];

  const hasDangerousTags =
    /<script[\s>]/i.test(raw) ||
    /onerror\s*=/i.test(raw) ||
    /onload\s*=/i.test(raw) ||
    /javascript:/i.test(raw) ||
    /<iframe[\s>]/i.test(raw) ||
    /<svg[\s>]/i.test(raw);

  // Defense 1: Input Sanitization
  if (isInputSanitization) {
    logs.push(`[DEFENSE: Input Sanitization] Stripping dangerous HTML tags and event handlers.`);
    const clean = raw
      .replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
      .replace(/on\w+\s*=\s*(?:["'][^"']*["']|[^\s>]+)/gi, '')
      .replace(/javascript:/gi, '');

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'waf-filter', label: 'POST /comment (XSS payload)', malicious: hasDangerousTags },
      { t: 1, type: 'node-state', node: 'firewall', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'Input sanitizer stripped active script payloads.' }
    );

    return {
      success: false,
      isExecuted: false,
      sanitized: true,
      renderedHtml: clean,
      summary: 'Blocked: Input Sanitization stripped script tags and event handlers before DOM insertion.',
      logs,
      events,
    };
  }

  // Defense 2: Output Encoding
  if (isOutputEncoding) {
    logs.push(`[DEFENSE: Output Encoding] Applying context-aware HTML entity encoding to untrusted data.`);
    const encoded = raw
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#x27;');

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'web-server', label: 'GET /search?q=...', malicious: hasDangerousTags },
      { t: 1, type: 'node-state', node: 'web-server', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'HTML entities encoded (&lt;script&gt;); browser treats payload as inert string literal.' }
    );

    return {
      success: false,
      isExecuted: false,
      sanitized: false,
      renderedHtml: encoded,
      summary: 'Blocked: Output Encoding converted metacharacters into HTML entities. Script executed 0 times.',
      logs,
      events,
    };
  }

  // Defense 3: Content Security Policy (CSP)
  if (isCsp) {
    logs.push(`[DEFENSE: CSP] Enforcing Header Content-Security-Policy: default-src 'self'; script-src 'self'.`);
    logs.push(`[BROWSER CSP VIOLATION] Refused to execute inline script because it violates directive 'script-src 'self''.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'browser', label: 'Injected HTML Response', malicious: true },
      { t: 1, type: 'node-state', node: 'web-server', state: 'protected' },
      { t: 2, type: 'log', level: 'alert', message: 'CSP header blocked inline script execution and dispatched telemetry report.' }
    );

    return {
      success: false,
      isExecuted: false,
      sanitized: false,
      renderedHtml: raw,
      summary: "Blocked: Content Security Policy (CSP) blocked inline script execution (script-src 'self').",
      logs,
      events,
    };
  }

  // Vulnerable Execution
  const isExploit = hasDangerousTags;
  if (isExploit) {
    logs.push(`[VULNERABLE DOM] Injecting raw unsanitized user payload directly into document innerHTML.`);
    logs.push(`[ALERT: SCRIPT EXECUTED] Payload evaluated inside client DOM context!`);
    logs.push(`[EXPLOIT SUCCESS] Stolen victim cookie: "session_token=admin_778f21e09c"`);
  } else {
    logs.push(`[INFO] Normal string rendered without script execution.`);
  }

  events.push(
    { t: 0, type: 'packet', from: 'attacker', to: 'web-server', label: 'Injected Payload Delivery', malicious: isExploit },
    { t: 1, type: 'node-state', node: 'web-server', state: isExploit ? 'suspicious' : 'normal' },
    { t: 2, type: 'node-state', node: 'client-browser', state: isExploit ? 'compromised' : 'normal' },
    { t: 3, type: 'log', level: isExploit ? 'alert' : 'info', message: isExploit ? 'Cross-Site Scripting executed! Client session exposed.' : 'Content displayed safely.' }
  );

  return {
    success: isExploit,
    isExecuted: isExploit,
    sanitized: false,
    renderedHtml: raw,
    summary: isExploit
      ? 'Exploit Successful: Injected JavaScript executed in the victim browser context! Session tokens intercepted.'
      : 'Attack Ineffective: Input did not contain executable HTML/JS payload tags.',
    logs,
    events,
  };
}

// ==========================================
// 2. Cross-Site Request Forgery (CSRF) Simulator
// ==========================================
export function simulateCsrf(
  input: { action?: string; amount?: string; recipient?: string } | unknown,
  defenses: DefenseState = {}
): SimulationResult {
  const { amount = '5000', recipient = 'attacker_mallory' } =
    (input as { amount?: string; recipient?: string }) || {};

  const isCsrfToken = !!defenses['csrf-tokens'];
  const isSameSite = !!defenses['samesite-strict'];

  const logs: string[] = [
    `[CROSS-SITE] Malicious site "http://evil-bank-promo.local" dispatched POST /api/v1/transfer`,
    `[PAYLOAD] Form submitted: amount=$${amount}, to=${recipient}`,
  ];
  const events: VizEvent[] = [];

  if (isCsrfToken) {
    logs.push(`[DEFENSE: Anti-CSRF Token] Checking request for anti-CSRF synchronizer token...`);
    logs.push(`[DEFENSE: Anti-CSRF Token] REJECTED: Missing or invalid X-CSRF-Token header in request.`);
    logs.push(`[HTTP] Returned 403 Forbidden: "Anti-CSRF validation failed".`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker-site', to: 'bank-server', label: 'Forged POST /transfer (No Token)', malicious: true },
      { t: 1, type: 'node-state', node: 'bank-server', state: 'protected' },
      { t: 2, type: 'log', level: 'alert', message: 'CSRF token missing; request rejected before state modification.' }
    );

    return {
      success: false,
      summary: 'Blocked: Synchronizer CSRF token was missing from cross-origin form submission.',
      logs,
      events,
    };
  }

  if (isSameSite) {
    logs.push(`[DEFENSE: SameSite Cookie] Session cookie is flagged SameSite=Strict.`);
    logs.push(`[BROWSER] Ambient authentication cookie suppressed on cross-origin navigation.`);
    logs.push(`[HTTP] Request treated as unauthenticated (401 Unauthorized).`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker-site', to: 'bank-server', label: 'Cross-origin POST (Cookie Suppressed)', malicious: true },
      { t: 1, type: 'node-state', node: 'bank-server', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'SameSite=Strict cookie omitted on cross-site submission.' }
    );

    return {
      success: false,
      summary: 'Blocked: SameSite=Strict cookie attribute prevented ambient cookie transmission.',
      logs,
      events,
    };
  }

  // Vulnerable Execution
  logs.push(`[VULNERABLE BACKEND] Ambient session cookie automatically attached by victim browser.`);
  logs.push(`[TRANSACTION] Successfully transferred $${amount} from victim Alice to ${recipient}!`);

  events.push(
    { t: 0, type: 'packet', from: 'attacker-site', to: 'victim-browser', label: 'Hostile iframe auto-submit', malicious: true },
    { t: 1, type: 'packet', from: 'victim-browser', to: 'bank-server', label: `Forged POST /transfer $${amount}`, malicious: true },
    { t: 2, type: 'node-state', node: 'bank-server', state: 'compromised' },
    { t: 3, type: 'metric', name: 'Unauthorized Transfers ($)', value: Number(amount) || 5000 },
    { t: 4, type: 'log', level: 'alert', message: `CSRF succeeded: $${amount} transferred to ${recipient} without user intent.` }
  );

  return {
    success: true,
    summary: `Exploit Successful: Victim browser submitted ambient session cookies. $${amount} transferred to ${recipient}!`,
    logs,
    events,
  };
}

// ==========================================
// 3. Session Hijacking Simulator
// ==========================================
export function simulateSessionHijack(
  input: { stolenToken?: string } | unknown,
  defenses: DefenseState = {}
): SimulationResult {
  const { stolenToken = 'sess_admin_98234a' } = (input as { stolenToken?: string }) || {};

  const isHttpOnly = !!defenses['httponly'];
  const isRotation = !!defenses['session-rotation'];

  const logs: string[] = [
    `[ATTACK] Attacker attempting session replay using intercepted token: "${String(stolenToken).slice(0, 16)}..."`,
  ];
  const events: VizEvent[] = [];

  if (isHttpOnly) {
    logs.push(`[DEFENSE: HttpOnly & Secure Flags] Cookies are flagged HttpOnly and Secure.`);
    logs.push(`[BROWSER ENGINE] document.cookie reads return empty string; script cannot access session tokens.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'victim-browser', label: 'XSS Cookie Extraction Probe', malicious: true },
      { t: 1, type: 'node-state', node: 'client-browser', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'HttpOnly flag blocked JavaScript access to authentication cookies.' }
    );

    return {
      success: false,
      summary: 'Blocked: HttpOnly flag prevented client-side JavaScript access to authentication cookies.',
      logs,
      events,
    };
  }

  if (isRotation) {
    logs.push(`[DEFENSE: Session Rotation] Server rotates session identifier upon authentication & binds TLS fingerprint.`);
    logs.push(`[AUTH] Intercepted token flagged as stale/invalidated. Replay attempt denied.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'auth-server', label: 'Replayed Stale Session Token', malicious: true },
      { t: 1, type: 'node-state', node: 'auth-server', state: 'protected' },
      { t: 2, type: 'log', level: 'warn', message: 'Stale session token rejected; automatic revocation triggered.' }
    );

    return {
      success: false,
      summary: 'Blocked: Session rotation and client fingerprinting invalidated replayed session tokens.',
      logs,
      events,
    };
  }

  logs.push(`[VULNERABLE SESSION] Session token accepted without IP/device binding or rotation.`);
  logs.push(`[AUTH GRANTED] Attacker impersonating user "Administrator" (Role: SuperAdmin).`);

  events.push(
    { t: 0, type: 'packet', from: 'attacker', to: 'auth-server', label: 'Replay Cookie: sess_admin_98234a', malicious: true },
    { t: 1, type: 'node-state', node: 'auth-server', state: 'compromised' },
    { t: 2, type: 'log', level: 'alert', message: 'Session hijacked! Unauthorized administrator session assumed.' }
  );

  return {
    success: true,
    summary: 'Exploit Successful: Insecure cookie was stolen and replayed. Attacker assumed administrator session!',
    logs,
    events,
  };
}

// ==========================================
// 4. Insecure Direct Object Reference (IDOR) Simulator
// ==========================================
export function simulateIdor(
  input: { targetId?: string } | unknown,
  defenses: DefenseState = {}
): SimulationResult {
  const { targetId = '102' } = (input as { targetId?: string }) || {};
  const currentUserId = '101'; // Logged in as user 101 (Bob)

  const isOwnershipCheck = !!defenses['ownership-check'];
  const isNonSequentialUuid = !!defenses['uuid-identifiers'];

  const logs: string[] = [
    `[AUTH IDENTITY] Authenticated as User 101 (Bob)`,
    `[HTTP GET] Requesting resource: /api/v1/invoices/${targetId}`,
  ];
  const events: VizEvent[] = [];

  const isAttemptingOtherUser = String(targetId) !== currentUserId;

  if (isOwnershipCheck && isAttemptingOtherUser) {
    logs.push(`[DEFENSE: Ownership Check] Checking authorization rule: req.user.id === invoice.owner_id`);
    logs.push(`[DEFENSE: Ownership Check] DENIED: User 101 does NOT own Invoice ${targetId} (Owner: 102).`);
    logs.push(`[HTTP] Responded 403 Forbidden: "Unauthorized resource access."`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'api-server', label: `GET /invoices/${targetId}`, malicious: true },
      { t: 1, type: 'node-state', node: 'api-server', state: 'protected' },
      { t: 2, type: 'log', level: 'alert', message: 'IDOR blocked: Server-side authorization check denied foreign resource access.' }
    );

    return {
      success: false,
      summary: `Blocked: Server-side ownership check verified User 101 does not own resource #${targetId}.`,
      logs,
      events,
    };
  }

  if (isNonSequentialUuid && isAttemptingOtherUser && /^\d+$/.test(String(targetId))) {
    logs.push(`[DEFENSE: UUID Identifiers] Direct integer ID rejected. System requires cryptographically secure UUIDv4.`);
    logs.push(`[HTTP] Responded 404 Not Found: "Resource not found."`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'api-server', label: `GET /invoices/${targetId}`, malicious: true },
      { t: 1, type: 'node-state', node: 'api-server', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'Predictable integer enumeration neutralized by UUIDv4.' }
    );

    return {
      success: false,
      summary: 'Blocked: Non-sequential UUIDs prevented predictable integer enumeration of records.',
      logs,
      events,
    };
  }

  if (isAttemptingOtherUser) {
    logs.push(`[VULNERABLE ENDPOINT] Database query: SELECT * FROM invoices WHERE id = ${targetId}`);
    logs.push(`[DATA EXPOSURE] Leaked Confidential Invoice #102 belonging to Alice ($42,500.00)!`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'api-server', label: `GET /invoices/${targetId}`, malicious: true },
      { t: 1, type: 'node-state', node: 'api-server', state: 'compromised' },
      { t: 2, type: 'log', level: 'alert', message: `IDOR Successful: User 101 accessed private record of User ${targetId}!` }
    );

    return {
      success: true,
      summary: `Exploit Successful: Parameter tampering from #101 to #${targetId} leaked private victim data!`,
      logs,
      events,
    };
  }

  return {
    success: false,
    summary: 'Standard Access: User accessed their own authorized record (#101). No vulnerability exploited.',
    logs,
    events,
  };
}

// ==========================================
// 5. Command Injection Simulator
// ==========================================
export function simulateCommandInjection(
  input: { host?: string } | unknown,
  defenses: DefenseState = {}
): SimulationResult {
  const { host = '8.8.8.8; cat /etc/passwd' } = (input as { host?: string }) || {};

  const isAllowlist = !!defenses['input-allowlist'];
  const isNoShell = !!defenses['no-shell'];

  const rawHost = String(host).trim();
  const logs: string[] = [
    `[DIAGNOSTICS] Network Ping Utility received target input: "${rawHost}"`,
  ];
  const events: VizEvent[] = [];

  const hasCommandMetachars = /[;&|`$]/.test(rawHost);

  if (isAllowlist) {
    logs.push(`[DEFENSE: Allowlist Validation] Checking host against regex allowlist: ^([0-9]{1,3}\\.){3}[0-9]{1,3}$`);
    const isIp = /^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(rawHost);

    if (!isIp) {
      logs.push(`[DEFENSE: Allowlist Validation] REJECTED: Disallowed shell metacharacters in target parameter.`);
      logs.push(`[HTTP] Returned 400 Bad Request.`);

      events.push(
        { t: 0, type: 'packet', from: 'attacker', to: 'ping-service', label: 'Hostile Input (Metacharacters)', malicious: true },
        { t: 1, type: 'node-state', node: 'firewall', state: 'protected' },
        { t: 2, type: 'log', level: 'alert', message: 'Command injection blocked by strict input allowlisting.' }
      );

      return {
        success: false,
        summary: 'Blocked: Input validation allowlist rejected shell metacharacters (; & | ` $).',
        logs,
        events,
      };
    }
  }

  if (isNoShell) {
    logs.push(`[DEFENSE: Parameterized Exec] Using execFile('ping', ['-c', '2', host]) without system shell.`);
    logs.push(`[EXEC ENGINE] Target passed as raw command-line argument; metacharacters treated as literal string.`);
    logs.push(`[PING ERROR] ping: cannot resolve "${rawHost}": Name or service not known`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'ping-service', label: 'POST /diagnostics/ping', malicious: hasCommandMetachars },
      { t: 1, type: 'node-state', node: 'web-server', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'execFile without shell prevented command chaining.' }
    );

    return {
      success: false,
      summary: 'Blocked: Parameterized execution (no shell) treated payload as a single literal argument.',
      logs,
      events,
    };
  }

  if (hasCommandMetachars) {
    logs.push(`[VULNERABLE EXEC] Executing in shell: /bin/sh -c "ping -c 2 ${rawHost}"`);
    logs.push(`[SYSTEM SHELL] Secondary command executed: cat /etc/passwd`);
    logs.push(`[OUTPUT EXFILTRATED] root:x:0:0:root:/root:/bin/bash`);
    logs.push(`[OUTPUT EXFILTRATED] www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'ping-service', label: `Payload: ${rawHost.slice(0, 20)}`, malicious: true },
      { t: 1, type: 'node-state', node: 'web-server', state: 'compromised' },
      { t: 2, type: 'node-state', node: 'database', state: 'compromised' },
      { t: 3, type: 'log', level: 'alert', message: 'Command injection successful: Arbitrary shell command executed!' }
    );

    return {
      success: true,
      summary: 'Exploit Successful: Injected command separator executed arbitrary shell commands! Extracted /etc/passwd.',
      logs,
      events,
    };
  }

  logs.push(`[PING EXEC] Pinging ${rawHost}... 2 packets transmitted, 2 received, 0% packet loss.`);
  return {
    success: false,
    summary: 'Standard Execution: Ping executed normally without command injection.',
    logs,
    events,
  };
}

// ==========================================
// 6. Path Traversal Simulator
// ==========================================
export function simulatePathTraversal(
  input: { filepath?: string } | unknown,
  defenses: DefenseState = {}
): SimulationResult {
  const { filepath = '../../../../etc/passwd' } = (input as { filepath?: string }) || {};

  const isPathNormalization = !!defenses['path-normalization'];
  const isAllowlist = !!defenses['file-allowlist'];

  const rawPath = String(filepath).trim();
  const logs: string[] = [
    `[FILE VIEWER] Request to view document: "${rawPath}"`,
  ];
  const events: VizEvent[] = [];

  const hasTraversal = rawPath.includes('..') || rawPath.startsWith('/');

  if (isAllowlist) {
    logs.push(`[DEFENSE: File ID Allowlist] Resolving file token against allowlist map.`);
    const allowed = ['report_2024.pdf', 'invoice_apr.pdf', 'terms.txt'];

    if (!allowed.includes(rawPath)) {
      logs.push(`[DEFENSE: Allowlist] REJECTED: File not in approved documents allowlist.`);
      logs.push(`[HTTP] Responded 403 Forbidden.`);

      events.push(
        { t: 0, type: 'packet', from: 'attacker', to: 'doc-viewer', label: 'Hostile Path Request', malicious: true },
        { t: 1, type: 'node-state', node: 'web-server', state: 'protected' },
        { t: 2, type: 'log', level: 'alert', message: 'Path traversal rejected by immutable file allowlist.' }
      );

      return {
        success: false,
        summary: 'Blocked: File ID allowlist rejected unapproved filesystem reference.',
        logs,
        events,
      };
    }
  }

  if (isPathNormalization) {
    logs.push(`[DEFENSE: Path Normalization] Resolving path.resolve(BASE_DIR, userInput)...`);
    logs.push(`[JAIL CHECK] Resolved canonical path escapes /var/app/public/documents/ jail!`);
    logs.push(`[HTTP] Responded 403 Forbidden: "Access Denied".`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'doc-viewer', label: `Path Traversal Probe: ${rawPath}`, malicious: true },
      { t: 1, type: 'node-state', node: 'web-server', state: 'protected' },
      { t: 2, type: 'log', level: 'warn', message: 'Canonical path resolution prevented directory breakout.' }
    );

    return {
      success: false,
      summary: 'Blocked: Path normalization verified destination escaped the base document jail.',
      logs,
      events,
    };
  }

  if (hasTraversal) {
    logs.push(`[VULNERABLE FS] Opening /var/app/documents/${rawPath}`);
    logs.push(`[FS ACCESS] Reading system configuration /etc/passwd.`);
    logs.push(`[CONTENT LEAKED] daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'doc-viewer', label: 'Traversal: ../../../../etc/passwd', malicious: true },
      { t: 1, type: 'node-state', node: 'web-server', state: 'compromised' },
      { t: 2, type: 'log', level: 'alert', message: 'Path traversal successful: Sensitive system file retrieved.' }
    );

    return {
      success: true,
      summary: 'Exploit Successful: Directory traversal broke out of web root and exposed system /etc/passwd!',
      logs,
      events,
    };
  }

  logs.push(`[FS ACCESS] Reading safe document /var/app/documents/${rawPath}`);
  return {
    success: false,
    summary: 'Standard Access: Normal document retrieved from safe storage.',
    logs,
    events,
  };
}

// ==========================================
// 7. Brute Force / Credential Stuffing Simulator
// ==========================================
export function simulateBruteForce(
  input: { attempts?: number } | unknown,
  defenses: DefenseState = {}
): SimulationResult {
  const { attempts = 50 } = (input as { attempts?: number }) || {};

  const isRateLimited = !!defenses['rate-limiting'];
  const isLockout = !!defenses['account-lockout'];
  const isMfa = !!defenses['mfa'];

  const logs: string[] = [
    `[CREDENTIAL STUFFING] Automated botnet testing ${attempts} password candidates/sec against account "admin"`,
  ];
  const events: VizEvent[] = [];

  if (isRateLimited) {
    logs.push(`[DEFENSE: Rate Limiting] Token bucket exceeded: Max 5 attempts per 60s per IP.`);
    logs.push(`[HTTP] Responded 429 Too Many Requests: "Rate limit exceeded. Try again in 60s."`);

    events.push(
      { t: 0, type: 'metric', name: 'Requests/sec', value: 85 },
      { t: 1, type: 'node-state', node: 'firewall', state: 'protected' },
      { t: 2, type: 'log', level: 'alert', message: 'Rate limiter throttled credential stuffing attack.' }
    );

    return {
      success: false,
      summary: 'Blocked: Rate limiting throttled attack with HTTP 429 after 5 failed attempts.',
      logs,
      events,
    };
  }

  if (isLockout) {
    logs.push(`[DEFENSE: Account Lockout] 3 consecutive incorrect attempts detected for user "admin".`);
    logs.push(`[IDENTITY LOCK] Account temporarily frozen for 15 minutes. Alert emailed to security operations.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'auth-server', label: 'Rapid Password Probing', malicious: true },
      { t: 1, type: 'node-state', node: 'auth-server', state: 'protected' },
      { t: 2, type: 'log', level: 'warn', message: 'Account locked out after threshold exceeded.' }
    );

    return {
      success: false,
      summary: 'Blocked: Account lockout policy locked "admin" after 3 failed password attempts.',
      logs,
      events,
    };
  }

  if (isMfa) {
    logs.push(`[PASSWORD MATCH] Primary password "admin123" matched at attempt #14!`);
    logs.push(`[DEFENSE: MFA] Second factor required: Time-based One-Time Password (TOTP) prompt.`);
    logs.push(`[BOTNET BLOCKED] Automated script cannot generate valid 6-digit TOTP token.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'auth-server', label: 'Correct Password Submitted', malicious: false },
      { t: 1, type: 'node-state', node: 'auth-server', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'MFA challenge prevented unauthorized access despite password match.' }
    );

    return {
      success: false,
      summary: 'Blocked: Multi-Factor Authentication (MFA) challenge prevented account takeover.',
      logs,
      events,
    };
  }

  logs.push(`[VULNERABLE AUTH] No rate limiting or lockout enforced.`);
  logs.push(`[PASSWORD CRACKED] Attempt #14 matched password "admin123"!`);
  logs.push(`[SESSION GRANTED] Administrator session established via automated dictionary attack.`);

  events.push(
    { t: 0, type: 'metric', name: 'Failed Attempts', value: 14 },
    { t: 1, type: 'node-state', node: 'auth-server', state: 'compromised' },
    { t: 2, type: 'log', level: 'alert', message: 'Account compromised via automated dictionary brute force!' }
  );

  return {
    success: true,
    summary: 'Exploit Successful: Rapid automated dictionary attack cracked "admin123" at attempt #14!',
    logs,
    events,
  };
}
