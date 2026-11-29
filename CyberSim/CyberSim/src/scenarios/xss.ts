import { Scenario } from '@/engine/types';
import { simulateXss } from '@/simulators/webSim';

export const xssScenario: Scenario = {
  id: 'xss',
  title: 'Cross-Site Scripting (Reflected & Stored XSS)',
  category: 'web',
  difficulty: 'beginner',
  mode: 'H',
  tags: {
    owasp: 'A03:2021-Injection',
    mitre: 'T1059.007',
    cwe: 'CWE-79',
  },
  summary:
    'Inject malicious executable JavaScript into an application to execute script in victim browsers, stealing cookies and manipulating page content.',
  lesson: {
    concept: `
### What is Cross-Site Scripting (XSS)?
Cross-Site Scripting (CWE-79) occurs when a web application accepts untrusted user input and incorporates it directly into a web page without proper validation or context-aware encoding.

When another user views the rendered page, the browser cannot distinguish between legitimate script sent by the application author and malicious script injected by the attacker. As a result, the browser executes the injected code within the victim's authenticated security origin!

---

### Core XSS Flavors:
1. **Reflected XSS**: The malicious script is part of a request (such as a search query parameter) and reflected immediately in the HTTP response.
2. **Stored XSS**: The malicious script is permanently stored on the server (in a database, forum post, or profile comment) and delivered to any user who visits that page.
3. **DOM-based XSS**: The vulnerability exists entirely within client-side JavaScript that writes untrusted data to an execution sink like \`innerHTML\` or \`eval()\`.

---

### Security Impact
- **Session Hijacking**: Stealing authenticated session cookies using \`document.cookie\`.
- **Credential Harvesting**: Displaying fake login modals over the legitimate page.
- **CSRF Token Theft**: Exfiltrating anti-CSRF tokens to perform actions on behalf of the victim.
    `,
    steps: [
      {
        id: 's1',
        title: 'Examine Vulnerable Feedback Forum',
        body: 'Notice that comments entered in the search/comment field are rendered straight into the DOM without sanitization.',
      },
      {
        id: 's2',
        title: 'Inject Script Payload',
        body: 'Submit a test payload such as `<script>alert(document.cookie)</script>` or `<img src=x onerror=alert(1)>`.',
      },
      {
        id: 's3',
        title: 'Observe Execution in Sandboxed Frame',
        body: 'The browser evaluates the injected event handler, triggering execution and exposing simulated session data.',
      },
      {
        id: 's4',
        title: 'Enable Output Encoding & CSP',
        body: 'Activate Output Encoding or Content Security Policy (CSP) in the Defense Controls panel to neutralize the attack.',
      },
    ],
    hints: [
      "Try standard script tags: `<script>alert(document.cookie)</script>`.",
      "If script tags are filtered, try image error handlers: `<img src=x onerror=alert(1)>`.",
      "Output encoding converts `<` into `&lt;` so the browser treats it as inert text.",
      "A strict CSP directive (`script-src 'self'`) prevents inline script execution entirely.",
    ],
    glossary: {
      'Reflected XSS': 'An attack where malicious code from an HTTP request is reflected in the immediate response.',
      'Stored XSS': 'An attack where the payload is stored on the server and served to future visitors.',
      'Context-Aware Encoding': 'Escaping data specifically for the context it appears in (HTML body, attribute, JS variable).',
      'Content Security Policy (CSP)': 'An HTTP header allowing site operators to restrict resources browsers are allowed to execute.',
    },
    caseStudy: {
      title: 'Samy MySpace Worm (2005)',
      summary:
        'Samy Kamkar exploited a stored XSS flaw in MySpace profile fields. The payload forced any user viewing his profile to add him as a hero and replicate the code into their own profile, spreading to over 1 million users within 20 hours.',
    },
  },
  target: {
    type: 'web',
    config: {
      endpoint: '/api/v1/comments',
      context: 'Sandboxed HTML preview',
    },
  },
  attack: {
    inputs: [
      {
        id: 'payload',
        label: 'Injected HTML/JS Payload',
        type: 'text',
        placeholder: "e.g. <script>alert(document.cookie)</script>",
        defaultValue: "<script>alert(document.cookie)</script>",
      },
    ],
    run: (input, defenses) => simulateXss(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'output-encoding',
      name: 'Context-Aware Output Encoding',
      description: 'Converts HTML metacharacters (<, >, &, ", \') into harmless entity representations before rendering.',
      effect: 'Forces the browser engine to treat injected payloads purely as literal string text instead of executable HTML tags.',
    },
    {
      id: 'csp',
      name: 'Content Security Policy (CSP)',
      description: 'Emits HTTP header Content-Security-Policy: default-src \'self\'; script-src \'self\'.',
      effect: 'Blocks the execution of all inline scripts and disallows unauthorized external script origins.',
    },
    {
      id: 'input-sanitization',
      name: 'HTML Input Sanitization (DOMPurify)',
      description: 'Strips dangerous tags (<script>, <iframe>) and dangerous event attributes (onload, onerror) before storage.',
      effect: 'Permits safe formatting tags (<b>, <i>) while stripping all executable JavaScript attributes.',
    },
  ],
  codeCompare: {
    language: 'typescript',
    vulnerable: `// VULNERABLE: Direct innerHTML injection
function renderUserComment(comment: string) {
  const container = document.getElementById('comments');
  // DANGEROUS SINK (CWE-79):
  // Untrusted user input written directly to innerHTML.
  // Injected <script> and <img onerror=...> will execute!
  container.innerHTML = \`<div class="comment">\${comment}</div>\`;
}`,
    fixed: `// DEFENDED: Safe DOM textContent or context-aware encoding
function renderUserComment(comment: string) {
  const container = document.getElementById('comments');
  const div = document.createElement('div');
  div.className = 'comment';
  
  // SECURE: textContent ensures browser treats input strictly as string literal
  div.textContent = comment;
  container.appendChild(div);
  
  // Or sanitize if rich HTML formatting is required:
  // container.innerHTML = DOMPurify.sanitize(comment);
}`,
  },
  explainer: {
    whyItWorked:
      "The vulnerable application assigned raw untrusted user input directly to the DOM's `innerHTML` sink. The browser's HTML parser identified the `<script>` tag and executed the contained JavaScript code within the context of the user's active session.",
    howDefenseHelps:
      "Output encoding transforms characters like `<` and `>` into `&lt;` and `&gt;`. The HTML parser renders them on screen as visible characters without interpreting them as markup tags. Combined with CSP, the browser enforces strict policy bounds against inline script execution.",
  },
  quiz: [
    {
      question: "Which of the following is the most effective primary defense against Cross-Site Scripting (XSS)?",
      options: [
        "Hashing passwords with bcrypt",
        "Context-aware output encoding of untrusted data before rendering in the DOM",
        "Disabling cookies entirely",
        "Running the web server on a Unix operating system",
      ],
      answer: 1,
      explanation: "Context-aware output encoding ensures that data characters cannot be interpreted as executable HTML markup by the browser.",
    },
    {
      question: "What does the Content-Security-Policy directive `script-src 'self'` enforce?",
      options: [
        "Allows scripts from any external domain as long as HTTPS is used",
        "Only permits scripts loaded from the same origin as the document, blocking inline scripts",
        "Disables CSS styling on the page",
        "Encrypts JavaScript files using AES-256",
      ],
      answer: 1,
      explanation: "The directive `script-src 'self'` prevents inline `<script>` blocks and event handlers from executing unless a valid nonce/hash is provided.",
    },
    {
      question: "What attribute should always be set on sensitive session cookies to prevent theft via XSS?",
      options: ["SameSite=None", "HttpOnly", "Domain=localhost", "Max-Age=0"],
      answer: 1,
      explanation: "The HttpOnly flag forbids client-side JavaScript (e.g. document.cookie) from accessing the cookie, mitigating cookie theft via XSS.",
    },
  ],
};
