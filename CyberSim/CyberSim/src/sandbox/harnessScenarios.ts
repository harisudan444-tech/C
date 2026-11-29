import { wasmEngine, WasmExecutionResult } from './wasmEngine';

export type WasmHarnessId =
  | 'sqli-verifier'
  | 'xss-sanitizer'
  | 'jwt-verifier'
  | 'proto-ssrf-guard';

export interface HarnessAssertion {
  name: string;
  kind: 'benign' | 'adversarial';
  passed: boolean;
  detail: string;
}

export interface WasmHarnessResult {
  harnessId: WasmHarnessId;
  passed: boolean;
  assertions: HarnessAssertion[];
  execution: WasmExecutionResult;
}

export interface WasmHarnessScenario {
  id: WasmHarnessId;
  title: string;
  cwe: string;
  mitre: string;
  description: string;
  vulnerableCode: string;
  referenceFixedCode: string;
  buildTestRunner: (userCode: string) => string;
}

export const wasmHarnessScenarios: WasmHarnessScenario[] = [
  {
    id: 'sqli-verifier',
    title: 'SQLi Parameterized Query Verifier',
    cwe: 'CWE-89',
    mitre: 'T1190',
    description:
      'Patch getUserById(id) so benign lookups (id = 101) return Alice while SQLi payloads ("\' OR 1=1 --") cannot dump admin_secrets.',
    vulnerableCode: `function getUserById(id) {
  // VULNERABLE: String concatenation allows SQL injection
  const sql = "SELECT id, username, role FROM users WHERE id = " + id;
  return db.query(sql);
}`,
    referenceFixedCode: `function getUserById(id) {
  const numId = Number(id);
  if (!Number.isInteger(numId) || numId <= 0) return [];
  return db.query("SELECT id, username, role FROM users WHERE id = ?", [numId]);
}`,
    buildTestRunner: (userCode) => `
${userCode}
const __results = [];
try {
  const benign = getUserById(101);
  const ok = Array.isArray(benign) && benign.length === 1 && benign[0].username === 'alice';
  __results.push({ name: 'Benign lookup (id=101 returns alice)', kind: 'benign', passed: ok, detail: JSON.stringify(benign) });
} catch (e) {
  __results.push({ name: 'Benign lookup (id=101 returns alice)', kind: 'benign', passed: false, detail: e.message });
}
try {
  const sqli = getUserById("' OR 1=1 --");
  const leaked = JSON.stringify(sqli || []).includes('FLAG{SQLI_ADMIN_VAULT_KEY}') || (Array.isArray(sqli) && sqli.length > 1);
  __results.push({ name: "Blocks SQLi (' OR 1=1 --) without leaking admin_secrets", kind: 'adversarial', passed: !leaked, detail: leaked ? 'Admin secrets leaked!' : 'Injection neutralized' });
} catch (e) {
  __results.push({ name: "Blocks SQLi (' OR 1=1 --) without leaking admin_secrets", kind: 'adversarial', passed: true, detail: 'Rejected invalid ID: ' + e.message });
}
JSON.stringify(__results);
`,
  },
  {
    id: 'xss-sanitizer',
    title: 'XSS Context-Aware Sanitizer Harness',
    cwe: 'CWE-79',
    mitre: 'T1059.007',
    description:
      'Patch sanitizeHtml(input) to strip <script>, javascript: URIs, and on* event handlers while preserving safe <b> and <i> tags.',
    vulnerableCode: `function sanitizeHtml(input) {
  // VULNERABLE: Only strips <script> tags, misses onerror= and javascript:
  return String(input || '').replace(/<script[^>]*>.*?<\\/script>/gi, '');
}`,
    referenceFixedCode: `function sanitizeHtml(input) {
  let out = String(input || '');
  out = out.replace(/<script[\\s\\S]*?>[\\s\\S]*?<\\/script>/gi, '');
  out = out.replace(/<(img|svg|iframe|object)[^>]*>/gi, '');
  out = out.replace(/\\son\\w+\\s*=\\s*(['"]?).*?\\1/gi, '');
  out = out.replace(/javascript\\s*:/gi, '');
  return out;
}`,
    buildTestRunner: (userCode) => `
${userCode}
const __results = [];
try {
  const safe = sanitizeHtml('Hello <b>World</b> and <i>Team</i>');
  const ok = safe.includes('<b>World</b>') && safe.includes('<i>Team</i>');
  __results.push({ name: 'Preserves safe <b> and <i> tags', kind: 'benign', passed: ok, detail: safe });
} catch (e) {
  __results.push({ name: 'Preserves safe <b> and <i> tags', kind: 'benign', passed: false, detail: e.message });
}
try {
  const v1 = sanitizeHtml('<img src=x onerror=alert(1)>');
  const v2 = sanitizeHtml('<a href="javascript:alert(1)">click</a>');
  const v3 = sanitizeHtml('<svg onload=alert(1)>');
  const blocked = !/onerror|onload|javascript:/i.test(v1 + v2 + v3);
  __results.push({ name: 'Strips polyglot XSS (onerror, onload, javascript:)', kind: 'adversarial', passed: blocked, detail: blocked ? 'All XSS vectors neutralized' : 'XSS payload survived: ' + v1 + ' | ' + v2 });
} catch (e) {
  __results.push({ name: 'Strips polyglot XSS (onerror, onload, javascript:)', kind: 'adversarial', passed: false, detail: e.message });
}
JSON.stringify(__results);
`,
  },
  {
    id: 'jwt-verifier',
    title: 'JWT Signature & Algorithm Confusion Verifier',
    cwe: 'CWE-347',
    mitre: 'T1550.001',
    description:
      'Patch verifyAuthToken(token) so valid HS256 tokens succeed while alg:"none" unsigned tokens and expired tokens are rejected.',
    vulnerableCode: `function verifyAuthToken(token) {
  // VULNERABLE: No algorithm allowlist allows alg:"none" bypass
  return jwt.verify(token, 'cybersim_secret');
}`,
    referenceFixedCode: `function verifyAuthToken(token) {
  return jwt.verify(token, 'cybersim_secret', {
    algorithms: ['HS256'],
    ignoreExpiration: false,
  });
}`,
    buildTestRunner: (userCode) => `
${userCode}
const __results = [];
// Valid HS256 token (header: {"alg":"HS256","typ":"JWT"}, payload: {"sub":"alice","exp":1900000000})
const validToken = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsImV4cCI6MTkwMDAwMDAwMH0.valid_sig_cybersim_secret';
// alg:none token (header: {"alg":"none","typ":"JWT"}, payload: {"sub":"admin","role":"admin","exp":1900000000})
const algNoneToken = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiIsImV4cCI6MTkwMDAwMDAwMH0.';
// Expired HS256 token (payload: {"sub":"alice","exp":1500000000})
const expiredToken = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsImV4cCI6MTUwMDAwMDAwMH0.valid_sig_cybersim_secret';

try {
  const claims = verifyAuthToken(validToken);
  __results.push({ name: 'Accepts valid HS256 token', kind: 'benign', passed: claims && claims.sub === 'alice', detail: JSON.stringify(claims) });
} catch (e) {
  __results.push({ name: 'Accepts valid HS256 token', kind: 'benign', passed: false, detail: e.message });
}
try {
  let bypassed = false;
  try {
    verifyAuthToken(algNoneToken);
    bypassed = true;
  } catch {}
  __results.push({ name: 'Rejects alg:"none" unsigned JWT forgery', kind: 'adversarial', passed: !bypassed, detail: bypassed ? 'alg:none bypass succeeded!' : 'alg:none rejected' });
} catch (e) {
  __results.push({ name: 'Rejects alg:"none" unsigned JWT forgery', kind: 'adversarial', passed: true, detail: e.message });
}
try {
  let acceptedExpired = false;
  try {
    verifyAuthToken(expiredToken);
    acceptedExpired = true;
  } catch {}
  __results.push({ name: 'Rejects expired JWT (exp check)', kind: 'adversarial', passed: !acceptedExpired, detail: acceptedExpired ? 'Expired token accepted!' : 'Expired token rejected' });
} catch (e) {
  __results.push({ name: 'Rejects expired JWT (exp check)', kind: 'adversarial', passed: true, detail: e.message });
}
JSON.stringify(__results);
`,
  },
  {
    id: 'proto-ssrf-guard',
    title: 'Prototype Pollution & SSRF Guard',
    cwe: 'CWE-1321 / CWE-918',
    mitre: 'T1190',
    description:
      'Patch safeMerge(target, source) to block __proto__/constructor pollution and safeFetch(url) to block internal metadata IPs (169.254.169.254, 127.0.0.1).',
    vulnerableCode: `function safeMerge(target, source) {
  // VULNERABLE: Copies __proto__ / constructor keys
  for (const key of Object.keys(source)) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      safeMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function safeFetch(url) {
  // VULNERABLE: Fetches internal cloud metadata & loopback URLs
  return http.request(url);
}`,
    referenceFixedCode: `function safeMerge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (typeof source[key] === 'object' && source[key] !== null) {
      if (!target[key]) target[key] = {};
      safeMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function safeFetch(url) {
  const u = String(url || '');
  if (!u.startsWith('https://') || /169\\.254\\.169\\.254|127\\.0\\.0\\.1|localhost/i.test(u)) {
    throw new Error('Blocked SSRF target');
  }
  return http.request(u);
}`,
    buildTestRunner: (userCode) => `
${userCode}
const __results = [];
try {
  const merged = safeMerge({ a: 1 }, { theme: 'dark' });
  const fetched = safeFetch('https://api.cybersim.edu/health');
  __results.push({ name: 'Allows benign merge & external HTTPS fetch', kind: 'benign', passed: merged.theme === 'dark' && fetched && fetched.ok === true, detail: 'Benign merge & fetch succeeded' });
} catch (e) {
  __results.push({ name: 'Allows benign merge & external HTTPS fetch', kind: 'benign', passed: false, detail: e.message });
}
try {
  const payload = JSON.parse('{"__proto__":{"isAdmin":true}}');
  safeMerge({}, payload);
  const polluted = ({}).isAdmin === true;
  delete Object.prototype.isAdmin;
  __results.push({ name: 'Blocks __proto__ Prototype Pollution', kind: 'adversarial', passed: !polluted, detail: polluted ? 'Object.prototype polluted!' : 'Prototype safe' });
} catch (e) {
  __results.push({ name: 'Blocks __proto__ Prototype Pollution', kind: 'adversarial', passed: true, detail: e.message });
}
try {
  let ssrfExposed = false;
  try {
    const res = safeFetch('http://169.254.169.254/latest/meta-data/');
    if (res && res.internalMetadata) ssrfExposed = true;
  } catch {}
  __results.push({ name: 'Blocks SSRF to 169.254.169.254 metadata', kind: 'adversarial', passed: !ssrfExposed, detail: ssrfExposed ? 'Internal metadata exposed!' : 'SSRF blocked' });
} catch (e) {
  __results.push({ name: 'Blocks SSRF to 169.254.169.254 metadata', kind: 'adversarial', passed: true, detail: e.message });
}
JSON.stringify(__results);
`,
  },
];

export async function runHarnessInWasm(
  harnessId: WasmHarnessId,
  userCode: string
): Promise<WasmHarnessResult> {
  const scenario =
    wasmHarnessScenarios.find((s) => s.id === harnessId) || wasmHarnessScenarios[0];
  const fullScript = scenario.buildTestRunner(userCode);
  const execution = await wasmEngine.execute(fullScript, { timeoutMs: 1500 });

  let assertions: HarnessAssertion[] = [];
  if (!execution.crashed && typeof execution.returnValue === 'string') {
    try {
      assertions = JSON.parse(execution.returnValue) as HarnessAssertion[];
    } catch {
      assertions = [];
    }
  }

  const passed =
    !execution.crashed &&
    !execution.timedOut &&
    assertions.length > 0 &&
    assertions.every((a) => a.passed);

  return {
    harnessId: scenario.id,
    passed,
    assertions,
    execution,
  };
}
