import { Scenario } from '@/engine/types';
import { simulateSessionHijack } from '@/simulators/webSim';

export const sessionHijackingScenario: Scenario = {
  id: 'session-hijacking',
  title: 'Session Hijacking & Cookie Theft',
  category: 'web',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    owasp: 'A07:2021-Auth Failures',
    mitre: 'T1539',
    cwe: 'CWE-384',
  },
  summary:
    'Intercept sensitive session identifiers through insecure cookie configurations and replay them to impersonate authenticated administrators without knowing passwords.',
  lesson: {
    concept: `
### What is Session Hijacking?
Session Hijacking (CWE-384) occurs when an unauthorized party steals or predicts a valid session token to impersonate an authenticated user.

Once authenticated, web applications issue a session identifier (typically stored in a browser cookie). If the session cookie lacks defensive security flags:
1. **Missing \`HttpOnly\`**: Any cross-site script (XSS) can read \`document.cookie\` and exfiltrate the token to an external attacker-controlled server.
2. **Missing \`Secure\`**: The cookie can be transmitted over unencrypted HTTP connections, allowing eavesdroppers on the same Wi-Fi network to intercept it.
3. **Missing Session Rotation**: The application reuses the same session token before and after login, opening the door to session fixation attacks.

---

### Replay Attack Mechanism
Because the server trusts the session identifier as proof of identity, whoever presents the token is granted full access to that user's session without being prompted for credentials.
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Victim Session Cookie',
        body: 'Examine the simulated active administrator session with token `sess_admin_98234a`. Notice that the cookie lacks HttpOnly and Secure flags.',
      },
      {
        id: 's2',
        title: 'Replay Intercepted Session Token',
        body: 'Submit the stolen token into the authorization header/cookie field in the Payload Console.',
      },
      {
        id: 's3',
        title: 'Verify Administrative Takeover',
        body: 'The server accepts the replayed cookie and grants unauthorized administrative control.',
      },
      {
        id: 's4',
        title: 'Activate HttpOnly & Session Rotation Defenses',
        body: 'Enable HttpOnly Flags and Session Rotation in the Defense Controls panel to invalidate stale/stolen tokens.',
      },
    ],
    hints: [
      "The `HttpOnly` flag prevents JavaScript from reading cookies via `document.cookie`.",
      "The `Secure` flag ensures cookies are only transmitted over HTTPS connections.",
      "Session rotation generates a fresh session ID whenever privileges change (such as after login).",
    ],
    glossary: {
      'Session Token': 'A cryptographically random string identifying an active authenticated user session.',
      'HttpOnly Flag': 'A cookie security attribute instructing the browser to restrict cookie access from client-side scripts.',
      'Session Rotation': 'The practice of discarding existing session IDs and issuing new tokens upon authentication state changes.',
    },
    caseStudy: {
      title: 'Firesheep Wi-Fi Cookie Theft (2010)',
      summary:
        'In 2010, the Firesheep Firefox extension demonstrated how easily attackers on open public Wi-Fi could capture unencrypted session cookies from major platforms (Facebook, Twitter) and take over accounts with a single click, spurring universal HTTPS adoption.',
    },
  },
  target: {
    type: 'web',
    config: {
      endpoint: '/api/v1/session/verify',
      storage: 'Cookie Store',
    },
  },
  attack: {
    inputs: [
      {
        id: 'stolenToken',
        label: 'Stolen Session Identifier',
        type: 'text',
        placeholder: 'e.g. sess_admin_98234a',
        defaultValue: 'sess_admin_98234a',
      },
    ],
    run: (input, defenses) => simulateSessionHijack(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'httponly',
      name: 'HttpOnly & Secure Cookie Flags',
      description: 'Sets HttpOnly and Secure attributes on all authentication cookies.',
      effect: 'Blocks client-side JavaScript access and prevents transmission over unencrypted channels.',
    },
    {
      id: 'session-rotation',
      name: 'Session ID Rotation & Binding',
      description: 'Regenerates session identifiers on login and invalidates previous tokens.',
      effect: 'Rejects replayed or stale session tokens, triggering automatic session termination.',
    },
  ],
  codeCompare: {
    language: 'typescript',
    vulnerable: `// VULNERABLE: Insecure cookie configuration
res.cookie('session_id', userSessionId, {
  // CRITICAL VULNERABILITY (CWE-384):
  // httpOnly: false (default) allows JavaScript access via document.cookie!
  // secure: false allows unencrypted HTTP transit.
  path: '/',
});`,
    fixed: `// DEFENDED: Strict cookie security attributes
res.cookie('session_id', newSessionId, {
  httpOnly: true, // Inaccessible to JavaScript
  secure: true,   // Transmitted only over HTTPS
  sameSite: 'strict',
  path: '/',
  maxAge: 3600000 // 1 hour expiration
});
// Destroy previous session to prevent fixation
req.session.regenerate((err) => { ... });`,
  },
  explainer: {
    whyItWorked:
      "Because the cookie lacked the `HttpOnly` flag, an attacker was able to access the session token via client-side script and replay it against the authentication endpoint without being blocked by device or IP fingerprinting.",
    howDefenseHelps:
      "`HttpOnly` completely shields the cookie from client-side script contexts. Combined with session rotation, any attempt to reuse an old or fixation token is immediately rejected by the server.",
  },
  quiz: [
    {
      question: "What is the primary effect of marking a cookie as `HttpOnly`?",
      options: [
        "It prevents the cookie from being sent to HTTP endpoints",
        "It prevents client-side scripts like JavaScript from accessing `document.cookie`",
        "It encrypts the payload on the client side with RSA",
        "It deletes the cookie as soon as the tab closes",
      ],
      answer: 1,
      explanation: "HttpOnly instructs the browser that the cookie is reserved for HTTP(S) transmission only and cannot be accessed via script.",
    },
  ],
};
