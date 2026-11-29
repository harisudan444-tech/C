import { Scenario } from '@/engine/types';
import { simulateCsrf } from '@/simulators/webSim';

export const csrfScenario: Scenario = {
  id: 'csrf',
  title: 'Cross-Site Request Forgery (CSRF)',
  category: 'web',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    owasp: 'A01:2021-Broken Access',
    mitre: 'T1566',
    cwe: 'CWE-352',
  },
  summary:
    'Trick an authenticated victim browser into submitting unauthorized transactions to a trusted banking API using ambient credential transmission.',
  lesson: {
    concept: `
### What is Cross-Site Request Forgery (CSRF)?
CSRF (CWE-352) is an attack where an attacker tricks a victim into executing state-changing actions on a trusted web application where the victim is currently authenticated.

Browsers automatically attach ambient credentials (such as HTTP session cookies) to all requests sent to a given domain—even if the request was initiated by an external, malicious third-party website!

---

### How the Attack Operates
1. Victim logs into their online banking portal at \`bank.internal.local\` and receives a session cookie.
2. In another browser tab, the victim visits a malicious site (\`http://evil-promo.local\`).
3. The malicious page contains an auto-submitting hidden HTML form:
\`\`\`html
<form action="http://bank.internal.local/api/transfer" method="POST">
  <input type="hidden" name="recipient" value="attacker_mallory" />
  <input type="hidden" name="amount" value="5000" />
</form>
<script>document.forms[0].submit();</script>
\`\`\`
4. The victim's browser sends the POST request to the bank, **automatically including the victim's session cookies**.
5. The bank server processes the transfer because the session cookie is valid, unaware the request was forged!
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Victim Authenticated Session',
        body: 'The victim is logged in at the banking gateway with an active balance of $10,000.',
      },
      {
        id: 's2',
        title: 'Launch Malicious Forged Transfer',
        body: 'Submit a forged transaction of $5,000 to recipient `attacker_mallory` simulating the external hidden form submit.',
      },
      {
        id: 's3',
        title: 'Verify Fund Transfer Execution',
        body: 'Notice that without anti-CSRF defenses, the server processes the transfer using ambient cookies.',
      },
      {
        id: 's4',
        title: 'Toggle Anti-CSRF Token or SameSite Cookies',
        body: 'Activate Anti-CSRF Synchronizer Tokens or SameSite=Strict cookies in Defense Controls to block ambient submission.',
      },
    ],
    hints: [
      "CSRF exploits the browser's behavior of automatically sending cookies with every request to a target domain.",
      "Synchronizer tokens are unique, secret values that a third-party website cannot read or guess due to the Same-Origin Policy.",
      "The `SameSite=Strict` cookie attribute ensures cookies are never sent on cross-site requests.",
    ],
    glossary: {
      'Ambient Credentials': 'Credentials (like cookies or HTTP Basic Auth) sent automatically by the browser with every request.',
      'Synchronizer Token Pattern': 'A defense where a cryptographically secure random token is embedded in forms and verified by the server.',
      'SameSite Cookie Attribute': 'A cookie policy declaring whether cookies should be sent on cross-site requests.',
    },
    caseStudy: {
      title: 'Netflix CSRF Vulnerability (2006)',
      summary:
        'Security researcher Petko Petkov discovered a CSRF flaw in Netflix where visiting a malicious web page could change the user’s shipping address, add movies to their queue, or even alter the account login email without the user’s consent.',
    },
  },
  target: {
    type: 'web',
    config: {
      endpoint: '/api/v1/transfer',
      origin: 'bank.internal.local',
    },
  },
  attack: {
    inputs: [
      {
        id: 'recipient',
        label: 'Recipient Account',
        type: 'text',
        placeholder: 'e.g. attacker_mallory',
        defaultValue: 'attacker_mallory',
      },
      {
        id: 'amount',
        label: 'Transfer Amount ($)',
        type: 'text',
        placeholder: '5000',
        defaultValue: '5000',
      },
    ],
    run: (input, defenses) => simulateCsrf(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'csrf-tokens',
      name: 'Anti-CSRF Synchronizer Tokens',
      description: 'Generates a unique, unpredictable cryptographically random token per session/form and verifies it on state-changing requests.',
      effect: 'Rejects cross-origin POST requests with HTTP 403 Forbidden because external sites cannot read the token.',
    },
    {
      id: 'samesite-strict',
      name: 'SameSite=Strict Cookie Flag',
      description: 'Configures Set-Cookie: session_id=...; SameSite=Strict; Secure; HttpOnly.',
      effect: 'Instructs modern browsers never to send the session cookie on cross-site requests.',
    },
  ],
  codeCompare: {
    language: 'typescript',
    vulnerable: `// VULNERABLE: State-changing endpoint relying only on ambient cookies
app.post('/api/v1/transfer', (req, res) => {
  // FLURRY OF VULNERABILITY (CWE-352):
  // Cookie verified, but no CSRF token checked.
  // Any external website can trigger this action!
  const user = authenticateSession(req.cookies.session_id);
  if (!user) return res.status(401).send("Unauthorized");

  const { recipient, amount } = req.body;
  executeBankTransfer(user.id, recipient, amount);
  return res.json({ status: "Transfer complete" });
});`,
    fixed: `// DEFENDED: Strict Anti-CSRF Token Validation
import csrf from 'csurf';
const csrfProtection = csrf({ cookie: false }); // Stored in server session

app.post('/api/v1/transfer', csrfProtection, (req, res) => {
  // SECURE: Validates matching cryptographically signed CSRF token
  // Third-party domains cannot read or inject this token due to SOP.
  const user = authenticateSession(req.session.userId);
  if (!user) return res.status(401).send("Unauthorized");

  const { recipient, amount } = req.body;
  executeBankTransfer(user.id, recipient, amount);
  return res.json({ status: "Transfer complete" });
});`,
  },
  explainer: {
    whyItWorked:
      "Browsers automatically include cookies for a domain regardless of which website originated the HTTP request. Because the vulnerable endpoint checked only the ambient session cookie and did not verify origin intent, the forged transfer was accepted.",
    howDefenseHelps:
      "Anti-CSRF synchronizer tokens require a secret value known only to the user's active session. Since the browser's Same-Origin Policy (SOP) prevents cross-site domains from reading responses from the bank, the attacker cannot read or submit the valid token.",
  },
  quiz: [
    {
      question: "Why do browsers automatically include session cookies on cross-origin requests by default?",
      options: [
        "It was designed historically so embedded images and resources could authenticate",
        "It is required by the TCP/IP network protocol specification",
        "Cookies are encrypted using the user's Windows login password",
        "Cross-origin requests cannot transmit HTTP bodies",
      ],
      answer: 0,
      explanation: "Historical browser behavior sends ambient cookies on requests to matching domains, which CSRF exploits.",
    },
    {
      question: "Which cookie attribute prevents cookies from being attached to cross-site requests?",
      options: ["HttpOnly", "SameSite=Strict", "Domain=.local", "Path=/"],
      answer: 1,
      explanation: "SameSite=Strict instructs the browser never to include the cookie in cross-site requests, effectively neutralizing CSRF.",
    },
  ],
};
