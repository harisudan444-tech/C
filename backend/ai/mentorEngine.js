const HINT_TIER_INSTRUCTIONS = {
  1: 'Level 1 (Conceptual Nudge): Explain the underlying security principle or flaw conceptually. Do NOT reveal exact payload syntax or exact code lines.',
  2: 'Level 2 (Technical Vector / Syntax Clue): Point out the specific token, parser behavior, header, or API pattern involved without giving a copy-paste solution.',
  3: 'Level 3 (Guided Remediation Blueprint): Provide a structured step-by-step diagnostic and remediation blueprint explaining what to change and why, without dumping raw flags.',
};

function stringifySafe(val) {
  if (val === undefined || val === null) return '';
  if (typeof val === 'string') return val;
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

export function analyzeWithHeuristics(payload) {
  const {
    mode,
    scenarioId,
    scenarioTitle,
    mitreId,
    cweId,
    hintLevel = 1,
    userInput,
    userCode,
    simulationResult,
  } = payload;

  const inputText = stringifySafe(userInput);
  const codeText = stringifySafe(userCode);
  const combined = `${scenarioId} ${scenarioTitle || ''} ${inputText} ${codeText}`.toLowerCase();
  const simSuccess =
    typeof simulationResult === 'object' && simulationResult !== null
      ? Boolean(simulationResult.success)
      : null;

  const mitreMapping = mitreId || inferMitre(combined);
  let rootCauseTag = 'SECURITY_MISCONFIGURATION';
  let diagnosis = '';
  let nextStep = '';

  // 1. SQL Injection Inspection
  if (combined.includes('sqli') || combined.includes('select ') || combined.includes('union') || combined.includes('or 1=1') || combined.includes("' or '")) {
    rootCauseTag = cweId || 'CWE-89::SQL_INJECTION';
    const hasParam = codeText.includes('?') || codeText.includes('$1') || codeText.toLowerCase().includes('prepare(');
    const hasSqliTokens = /(\bor\b|\bunion\b|--|;|')/i.test(inputText);

    if (mode === 'patch' || mode === 'defend') {
      diagnosis = hasParam
        ? 'Your code shows parameterized placeholders, which separate SQL structure from untrusted input.'
        : 'User input is still interpolated into the SQL query string, allowing quotes or boolean operators to alter query logic.';
      nextStep =
        hintLevel === 1
          ? 'Separate query structure from user data before execution.'
          : hintLevel === 2
          ? 'Replace string concatenation/template literals with prepared statement placeholders (? or $1).'
          : '1. Convert the query to a prepared statement with bound parameters. 2. Remove direct ${...} interpolation. 3. Re-run the test payload to confirm login bypass fails.';
    } else {
      diagnosis = hasSqliTokens
        ? simSuccess === false
          ? 'Your payload contains SQL metacharacters, but active defenses (parameterized queries or input validation) neutralized the syntax break.'
          : 'Your input includes SQL boolean/comment tokens that can terminate the string literal and alter the WHERE clause.'
        : 'Your current input is treated purely as a literal value and does not break out of the SQL string context.';
      nextStep =
        hintLevel === 1
          ? 'Think about how string delimiters and boolean logic change a WHERE clause.'
          : hintLevel === 2
          ? 'Inspect how a single quote combined with a boolean condition and comment delimiter affects query parsing.'
          : '1. Observe the Query Builder AST view. 2. Test how closing the quote changes token boundaries. 3. Compare behavior with Parameterized Queries toggled on.';
    }
  }
  // 2. XSS Inspection
  else if (combined.includes('xss') || combined.includes('<script') || combined.includes('onerror=') || combined.includes('innerhtml')) {
    rootCauseTag = cweId || 'CWE-79::CROSS_SITE_SCRIPTING';
    const hasXssVector = /(<script|onerror=|onload=|javascript:|<img|<svg)/i.test(inputText);
    const usesSafeSink = codeText.includes('textContent') || codeText.includes('escapeHtml') || codeText.includes('DOMPurify');

    if (mode === 'patch' || mode === 'defend') {
      diagnosis = usesSafeSink
        ? 'Safe text rendering or sanitization is present; verify no raw innerHTML or dangerouslySetInnerHTML sinks remain.'
        : 'Untrusted input reaches an HTML execution sink without contextual output encoding or sanitization.';
      nextStep =
        hintLevel === 1
          ? 'Ensure untrusted strings are rendered as text, not executable markup.'
          : hintLevel === 2
          ? 'Audit innerHTML / dangerouslySetInnerHTML calls and apply HTML entity encoding or textContent.'
          : '1. Replace raw HTML sinks with textContent or an allowlist sanitizer. 2. Add a Content-Security-Policy header restricting inline scripts. 3. Re-test event-handler payloads.';
    } else {
      diagnosis = hasXssVector
        ? 'An HTML/event-handler vector is present; whether it executes depends on output encoding and Content-Security-Policy.'
        : 'Plain text input will be safely rendered unless it introduces HTML tag or attribute-breaking syntax.';
      nextStep =
        hintLevel === 1
          ? 'Consider how browsers interpret unescaped angle brackets or event attributes.'
          : hintLevel === 2
          ? 'Check if <script> tags are stripped while HTML element event attributes (like onerror) are parsed.'
          : '1. Inspect the sandboxed iframe DOM output. 2. Compare HTML-tag vs. attribute-based execution contexts. 3. Toggle Output Encoding & CSP to observe mitigation.';
    }
  }
  // 3. Firewall ACL / Network Inspection
  else if (combined.includes('firewall') || combined.includes('acl') || combined.includes('port') || combined.includes('syn') || combined.includes('arp') || combined.includes('dns') || mode === 'sandbox') {
    rootCauseTag = cweId || 'CWE-284::NETWORK_EXPOSURE';
    const hasDenyRule = /\b(drop|deny|block|reject)\b/i.test(`${inputText} ${codeText}`);

    diagnosis = hasDenyRule
      ? 'Explicit deny/drop rules are present; verify rule ordering so specific DENY rules precede broad ALLOW ANY rules.'
      : 'Permissive network rules or unauthenticated L2/L3 traffic allow unauthorized reconnaissance or packet injection.';
    nextStep =
      hintLevel === 1
        ? 'Apply least-privilege network segmentation and inspect rule evaluation order.'
        : hintLevel === 2
        ? 'Check whether inbound traffic on sensitive ports (22, 3306, 80) is filtered before reaching internal hosts.'
        : '1. Place explicit DENY rules for untrusted source subnets at the top of the ACL. 2. Restrict administrative ports to management VLANs. 3. Re-run packet flow visualization.';
  }
  // 4. CSRF / Session / Auth / Crypto / Path Traversal
  else if (combined.includes('csrf') || combined.includes('samesite') || combined.includes('session') || combined.includes('cookie')) {
    rootCauseTag = cweId || 'CWE-352::CSRF_SESSION_EXPOSURE';
    diagnosis = 'State-changing requests or session cookies lack anti-CSRF tokens, SameSite=Strict/Lax, or HttpOnly/Secure flags.';
    nextStep =
      hintLevel === 1
        ? 'Verify how the server distinguishes intentional same-origin requests from cross-origin ones.'
        : hintLevel === 2
        ? 'Inspect cookie attributes (HttpOnly, SameSite) and unpredictable per-session CSRF tokens.'
        : '1. Require a cryptographically random CSRF token on state-changing routes. 2. Set HttpOnly, Secure, and SameSite=Lax on session cookies. 3. Re-test cross-origin form submission.';
  } else if (combined.includes('path') || combined.includes('traversal') || combined.includes('..')) {
    rootCauseTag = cweId || 'CWE-22::PATH_TRAVERSAL';
    diagnosis = 'File path resolution allows parent-directory sequences (../) to escape the intended root directory.';
    nextStep =
      hintLevel === 1
        ? 'Normalize paths before checking whether they stay inside the base directory.'
        : hintLevel === 2
        ? 'Use path.resolve() and verify the resolved path starts with the canonical base directory.'
        : '1. Canonicalize the target path with path.resolve(baseDir, userFile). 2. Reject any path not prefixed by baseDir + path.sep. 3. Re-test ../etc/passwd.';
  } else {
    rootCauseTag = cweId || 'SECOPS::GUIDED_ANALYSIS';
    diagnosis = `Analyzing ${scenarioTitle || scenarioId} in ${mode.toUpperCase()} mode. Focus on how untrusted input or misconfigured trust boundaries affect execution.`;
    nextStep =
      hintLevel === 1
        ? 'Identify the trust boundary where untrusted input enters the system.'
        : hintLevel === 2
        ? 'Inspect the simulation events and compare behavior with defensive controls enabled.'
        : '1. Review the Attack Timeline events. 2. Identify the root vulnerability in Code Compare. 3. Toggle the primary defense and verify the attack fails.';
  }

  const tierLabel =
    hintLevel === 1
      ? 'Conceptual Nudge'
      : hintLevel === 2
      ? 'Technical Vector Clue'
      : 'Guided Remediation Blueprint';

  const reply = `[${tierLabel}] ${diagnosis}\n\nNext Step: ${nextStep}`;

  return {
    reply,
    hintLevel,
    rootCauseTag,
    mitreMapping,
    recommendedNextStep: nextStep,
    engineMode: 'heuristic-offline',
  };
}

function inferMitre(text) {
  if (text.includes('sqli') || text.includes('xss') || text.includes('command')) return 'T1190 (Exploit Public-Facing Application)';
  if (text.includes('brute') || text.includes('password') || text.includes('hash')) return 'T1110 (Brute Force)';
  if (text.includes('phish') || text.includes('fake-login')) return 'T1566 (Phishing)';
  if (text.includes('port-scan')) return 'T1046 (Network Service Discovery)';
  if (text.includes('arp') || text.includes('dns') || text.includes('sniff') || text.includes('ssl')) return 'T1557 (Adversary-in-the-Middle)';
  return 'T1059 / Defense-in-Depth';
}

export async function runMentorEngine(payload) {
  const apiKey = (process.env.GEMINI_API_KEY || '').trim();
  if (!apiKey) {
    return analyzeWithHeuristics(payload);
  }

  const systemPrompt = [
    'You are CyberSim AI SOC Co-Pilot, a Socratic cybersecurity mentor.',
    'Diagnose why the user payload succeeded/failed or what flaw remains in their code/firewall rule.',
    HINT_TIER_INSTRUCTIONS[payload.hintLevel] || HINT_TIER_INSTRUCTIONS[1],
    'Respond ONLY as valid JSON with keys: reply, rootCauseTag, mitreMapping, recommendedNextStep.',
  ].join(' ');

  const userPrompt = JSON.stringify({
    mode: payload.mode,
    scenarioId: payload.scenarioId,
    scenarioTitle: payload.scenarioTitle,
    mitreId: payload.mitreId,
    cweId: payload.cweId,
    hintLevel: payload.hintLevel,
    userInput: payload.userInput,
    userCode: payload.userCode,
    simulationResult: payload.simulationResult,
    conversationHistory: payload.conversationHistory,
  });

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${encodeURIComponent(
        apiKey
      )}`,
      {
        method: 'POST',
        signal: controller.signal,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: [{ role: 'user', parts: [{ text: userPrompt }] }],
          generationConfig: { responseMimeType: 'application/json', temperature: 0.3 },
        }),
      }
    );
    clearTimeout(timeout);

    if (!res.ok) {
      return analyzeWithHeuristics(payload);
    }

    const data = await res.json();
    const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!rawText) {
      return analyzeWithHeuristics(payload);
    }

    const parsed = JSON.parse(rawText);
    return {
      reply: String(parsed.reply || ''),
      hintLevel: payload.hintLevel,
      rootCauseTag: String(parsed.rootCauseTag || payload.cweId || 'SECOPS::ANALYSIS'),
      mitreMapping: String(parsed.mitreMapping || payload.mitreId || 'T1190'),
      recommendedNextStep: String(parsed.recommendedNextStep || ''),
      engineMode: 'gemini-live',
    };
  } catch {
    return analyzeWithHeuristics(payload);
  }
}
