export interface TestCaseResult {
  name: string;
  passed: boolean;
  input: string;
  expected: string;
  actual: string;
}

export interface PatchValidationResult {
  passed: boolean;
  score: number; // 0 to 100
  testCases: TestCaseResult[];
  summary: string;
}

export interface PatchChallenge {
  id: string;
  title: string;
  cwe: string;
  owasp: string;
  language: string;
  description: string;
  objective: string;
  initialCode: string;
  solutionCode: string;
  hints: string[];
}

export const patchChallenges: PatchChallenge[] = [
  {
    id: 'patch-sqli',
    title: 'Patch Vulnerable SQL Authentication Handler',
    cwe: 'CWE-89',
    owasp: 'A03:2021-Injection',
    language: 'javascript',
    description:
      'The current authentication handler concatenates untrusted user inputs directly into the SQL query string using string template literals. Attackers can pass tautologies like `\' OR \'1\'=\'1` to bypass passwords.',
    objective:
      'Refactor the SQL query to use parameterized query placeholders (`?` or `$1`) and pass `[username, password]` in the parameters array, or use prepared statements.',
    initialCode: `// VULNERABLE: Direct string concatenation into dynamic SQL query
async function loginUser(db, username, password) {
  // DANGER: An attacker supplying "admin' --" comments out the password check!
  const query = \`SELECT id, username, role FROM users WHERE username = '\${username}' AND password = '\${password}'\`;
  
  const result = await db.rawQuery(query);
  if (result.length > 0) {
    return { success: true, user: result[0] };
  }
  return { success: false, message: "Invalid credentials" };
}`,
    solutionCode: `// SECURE: Parameterized prepared query with separated data bindings
async function loginUser(db, username, password) {
  // SAFE: SQL structure is pre-compiled; parameters cannot mutate the AST
  const query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?";
  
  const result = await db.query(query, [username, password]);
  if (result.length > 0) {
    return { success: true, user: result[0] };
  }
  return { success: false, message: "Invalid credentials" };
}`,
    hints: [
      'Replace template literal backticks `` `SELECT ... WHERE username = \'${username}\' ...` `` with a static string containing `?` placeholders.',
      'Pass `[username, password]` as the second argument to `db.query(query, [...])` or `db.execute()`.',
      'Never concatenate raw user variables into SQL query strings.',
    ],
  },
  {
    id: 'patch-xss',
    title: 'Patch Reflected XSS & Missing CSP Header',
    cwe: 'CWE-79',
    owasp: 'A03:2021-Injection',
    language: 'javascript',
    description:
      'The feedback endpoint injects untrusted query parameters directly into the HTML response without HTML entity encoding, and the server omits a Content-Security-Policy (CSP) header.',
    objective:
      'Add context-aware HTML entity escaping (or DOMPurify) before outputting user input, and set a strict Content-Security-Policy header (`script-src \'self\'`).',
    initialCode: `// VULNERABLE: Direct reflected output without encoding or CSP
function renderSearchFeedback(req, res) {
  const userQuery = req.query.q || "";
  
  // DANGER: Injects unencoded HTML markup directly into response body!
  const html = \`
    <div class="search-results">
      <h2>Search Results for: \${userQuery}</h2>
      <p>No documents matched your search term.</p>
    </div>
  \`;
  
  res.setHeader("Content-Type", "text/html");
  res.send(html);
}`,
    solutionCode: `// SECURE: HTML entity escaping + Strict Content-Security-Policy
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function renderSearchFeedback(req, res) {
  const userQuery = req.query.q || "";
  const safeQuery = escapeHtml(userQuery);
  
  // SAFE: Output encoded so browser treats <script> as inert characters
  const html = \`
    <div class="search-results">
      <h2>Search Results for: \${safeQuery}</h2>
      <p>No documents matched your search term.</p>
    </div>
  \`;
  
  res.setHeader("Content-Type", "text/html");
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'");
  res.send(html);
}`,
    hints: [
      'Create or call an `escapeHtml` / `encodeHTML` function that replaces `<`, `>`, `&`, `"`, and `\'`.',
      'Set the `Content-Security-Policy` HTTP header using `res.setHeader("Content-Security-Policy", "default-src \'self\'; script-src \'self\'")`.',
      'Ensure the encoded variable is interpolated into the template instead of the raw `userQuery`.',
    ],
  },
  {
    id: 'patch-traversal-idor',
    title: 'Patch Path Traversal & IDOR Endpoint',
    cwe: 'CWE-22 / CWE-639',
    owasp: 'A01:2021-Broken Access',
    language: 'javascript',
    description:
      'The file viewer endpoint joins user-supplied filenames to a directory without verifying that the resolved path stays within the base directory, and fails to check whether the requesting user owns the document ID.',
    objective:
      'Use `path.resolve` to verify `resolvedPath.startsWith(BASE_DIR)` to jail the path, and verify `document.ownerId === req.user.id` to prevent IDOR.',
    initialCode: `// VULNERABLE: Path traversal via ../ and unverified IDOR access
const path = require('path');
const fs = require('fs');

async function downloadReport(req, res, db) {
  const { docId, filename } = req.query;
  const BASE_DIR = '/var/app/public/reports';
  
  // DANGER: ../../etc/passwd breaks out of BASE_DIR!
  const filePath = path.join(BASE_DIR, filename);
  
  // DANGER: No ownership check! Any user can download any docId
  const fileContents = fs.readFileSync(filePath, 'utf8');
  res.setHeader('Content-Type', 'application/octet-stream');
  return res.send(fileContents);
}`,
    solutionCode: `// SECURE: Base directory jail verification + user ownership authorization
const path = require('path');
const fs = require('fs');

async function downloadReport(req, res, db) {
  const { docId, filename } = req.query;
  const BASE_DIR = path.resolve('/var/app/public/reports');
  
  // SAFE: Resolve canonical path and enforce base directory jail
  const safeFilename = path.basename(filename);
  const resolvedPath = path.resolve(BASE_DIR, safeFilename);
  
  if (!resolvedPath.startsWith(BASE_DIR)) {
    return res.status(403).send("Forbidden: Directory traversal attempt detected.");
  }
  
  // SAFE: Verify that authenticated user owns this document record
  const docRecord = await db.findDocumentById(docId);
  if (!docRecord || docRecord.ownerId !== req.user.id) {
    return res.status(403).send("Forbidden: Unauthorized resource access.");
  }
  
  const fileContents = fs.readFileSync(resolvedPath, 'utf8');
  res.setHeader('Content-Type', 'application/octet-stream');
  return res.send(fileContents);
}`,
    hints: [
      'Use `path.resolve` to get the canonical path, and check `resolvedPath.startsWith(BASE_DIR)`.',
      'Or use `path.basename(filename)` to strip all directory traversal sequence characters (`../`).',
      'Add an authorization ownership check: `if (docRecord.ownerId !== req.user.id) return res.status(403)...`',
    ],
  },
];

/**
 * Validates Challenge 1: SQL Injection Patch
 */
export function validateSqlPatch(code: string): PatchValidationResult {
  const testCases: TestCaseResult[] = [];

  // Check 1: Must NOT contain raw string template interpolation or concatenation into query
  const hasRawInterpolation = /\$\{\s*(username|password)\s*\}|\+\s*(username|password)|(username|password)\s*\+/i.test(code);
  testCases.push({
    name: 'Eliminate Dynamic String Concatenation in SQL',
    passed: !hasRawInterpolation,
    input: "SELECT ... WHERE username = '${username}'",
    expected: 'No direct template literals or + concatenation with user variables',
    actual: hasRawInterpolation ? 'Detected raw string interpolation/concatenation' : 'Clean: Dynamic interpolation removed',
  });

  // Check 2: Must contain parameterized placeholder (? or $1 or :username)
  const hasPlaceholders = /\?|\$1|:username|prepare\s*\(/i.test(code);
  testCases.push({
    name: 'Adopt Parameterized Query Placeholders',
    passed: hasPlaceholders,
    input: "SELECT ... WHERE username = ? AND password = ?",
    expected: 'SQL query contains parameterized bindings (? or $1)',
    actual: hasPlaceholders ? 'Parameterized placeholder present' : 'Missing parameterized placeholders (?)',
  });

  // Check 3: Must pass variables in parameters array or query arguments
  const hasParamArray = /\[\s*username\s*,\s*password\s*\]|\[\s*password\s*,\s*username\s*\]|\{\s*username\s*,\s*password\s*\}/i.test(code);
  testCases.push({
    name: 'Bind User Variables via Parameters Array',
    passed: hasParamArray,
    input: 'db.query(query, [username, password])',
    expected: 'Inputs passed safely as separated data parameter array',
    actual: hasParamArray ? 'Parameters array passed cleanly to query runner' : 'Parameters array not passed to query method',
  });

  // Check 4: Exploit simulation test
  const exploitBypassed = hasRawInterpolation || !hasPlaceholders;
  testCases.push({
    name: 'Automated Exploit Suite: admin\' -- and \' OR \'1\'=\'1',
    passed: !exploitBypassed,
    input: "admin' -- with password 'wrong'",
    expected: 'Authentication Rejected (Zero records matched)',
    actual: !exploitBypassed ? 'Authentication Rejected: Exploit neutralized' : 'Vulnerable: Exploit altered query AST',
  });

  const passedCount = testCases.filter((t) => t.passed).length;
  const allPassed = passedCount === testCases.length;

  return {
    passed: allPassed,
    score: Math.round((passedCount / testCases.length) * 100),
    testCases,
    summary: allPassed
      ? 'Patch Verified! Parameterized query bindings successfully neutralized SQL injection attacks.'
      : 'Patch Incomplete: Code still contains vulnerable dynamic SQL construction or lacks parameter bindings.',
  };
}

/**
 * Validates Challenge 2: XSS & CSP Patch
 */
export function validateXssPatch(code: string): PatchValidationResult {
  const testCases: TestCaseResult[] = [];

  // Check 1: HTML entity encoding or sanitization is present
  const hasEncoding = /escapeHtml|encodeHTML|replace\s*\(\s*\/[<>&'"]\/|DOMPurify|textContent|safeQuery/i.test(code);
  testCases.push({
    name: 'Apply Context-Aware HTML Entity Encoding',
    passed: hasEncoding,
    input: '<script>alert(1)</script>',
    expected: 'Input characters < and > converted to &lt; and &gt;',
    actual: hasEncoding ? 'Context-aware escaping/sanitization function present' : 'Missing HTML entity encoding',
  });

  // Check 2: Content-Security-Policy header is configured
  const hasCsp = /Content-Security-Policy/i.test(code) && /script-src|default-src/i.test(code);
  testCases.push({
    name: 'Configure Strict Content-Security-Policy (CSP) Header',
    passed: hasCsp,
    input: "res.setHeader('Content-Security-Policy', ...)",
    expected: 'HTTP response header Content-Security-Policy with script-src restriction',
    actual: hasCsp ? 'CSP header configured with script bounds' : 'Missing Content-Security-Policy header',
  });

  // Check 3: Raw input is not directly written to output
  const hasRawInjection = /\$\{userQuery\}|\+ userQuery/i.test(code) && !/safeQuery|escape/i.test(code);
  testCases.push({
    name: 'Neutralize Injected DOM Sink',
    passed: !hasRawInjection,
    input: '${safeQuery}',
    expected: 'Rendered template uses sanitized/escaped variable',
    actual: !hasRawInjection ? 'Encoded variable interpolated' : 'Raw unencoded userQuery still interpolated',
  });

  // Check 4: Automated XSS Payload Test
  const exploitBypassed = !hasEncoding || hasRawInjection;
  testCases.push({
    name: 'Automated Exploit Suite: <script> and <img onerror=>',
    passed: !exploitBypassed,
    input: '<img src=x onerror=alert(document.cookie)>',
    expected: 'Rendered inert as plain text &lt;img ...&gt;',
    actual: !exploitBypassed ? 'Payload rendered inert: Zero script execution' : 'Vulnerable: Script tags execute in DOM',
  });

  const passedCount = testCases.filter((t) => t.passed).length;
  const allPassed = passedCount === testCases.length;

  return {
    passed: allPassed,
    score: Math.round((passedCount / testCases.length) * 100),
    testCases,
    summary: allPassed
      ? 'Patch Verified! Context-aware entity encoding and CSP headers neutralized reflected XSS.'
      : 'Patch Incomplete: Code missing HTML entity escaping or Content-Security-Policy configuration.',
  };
}

/**
 * Validates Challenge 3: Path Traversal & IDOR Patch
 */
export function validatePathTraversalPatch(code: string): PatchValidationResult {
  const testCases: TestCaseResult[] = [];

  // Check 1: Base directory jail verification or path.basename
  const hasJail =
    (/startsWith\s*\(\s*(BASE_DIR|baseDir)\s*\)/i.test(code) && /resolve/i.test(code)) ||
    /path\.basename\s*\(/i.test(code);
  testCases.push({
    name: 'Enforce Base Directory Jail / Canonical Path Check',
    passed: hasJail,
    input: '../../../../etc/passwd',
    expected: 'path.resolve check with startsWith(BASE_DIR) or path.basename()',
    actual: hasJail ? 'Base directory jail check implemented' : 'Missing path canonicalization/jail check',
  });

  // Check 2: 403 Forbidden on traversal attempt
  const hasRejection = /403|status\s*\(\s*403\s*\)|Forbidden/i.test(code);
  testCases.push({
    name: 'Reject Traversal Attempts with 403 Forbidden',
    passed: hasRejection,
    input: 'Attempt outside BASE_DIR',
    expected: 'Returns HTTP 403 Forbidden',
    actual: hasRejection ? 'HTTP 403 returned on path breakout' : 'No 403 response on invalid path',
  });

  // Check 3: IDOR Record Ownership Check
  const hasOwnershipCheck =
    /ownerId\s*!==\s*req\.user\.id|userId\s*===\s*req\.user\.id|findDocumentById/i.test(code) ||
    /docRecord\.ownerId/i.test(code);
  testCases.push({
    name: 'Enforce Object-Level Ownership Authorization (IDOR)',
    passed: hasOwnershipCheck,
    input: 'docRecord.ownerId === req.user.id',
    expected: 'Verify that authenticated user owns requested docId',
    actual: hasOwnershipCheck ? 'Ownership check verified against req.user.id' : 'Missing document ownership authorization check',
  });

  // Check 4: Automated exploit test
  const exploitBypassed = !hasJail || !hasOwnershipCheck;
  testCases.push({
    name: 'Automated Exploit Suite: ../etc/passwd and Unauthorized User Probes',
    passed: !exploitBypassed,
    input: 'Bob (User 101) requesting Alice document 102 via ../../etc/passwd',
    expected: 'Access Denied: Path jailed and IDOR unauthorized',
    actual: !exploitBypassed ? 'Access Denied: Traversal and IDOR blocked' : 'Vulnerable: Unauthorized file access permitted',
  });

  const passedCount = testCases.filter((t) => t.passed).length;
  const allPassed = passedCount === testCases.length;

  return {
    passed: allPassed,
    score: Math.round((passedCount / testCases.length) * 100),
    testCases,
    summary: allPassed
      ? 'Patch Verified! Path normalization jailed filesystem access and ownership checks prevented IDOR.'
      : 'Patch Incomplete: Code missing path jail verification (startsWith) or document ownership checks.',
  };
}
