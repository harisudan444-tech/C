import { Scenario } from '@/engine/types';
import { simulateBruteForce } from '@/simulators/webSim';

export const bruteForceScenario: Scenario = {
  id: 'brute-force',
  title: 'Brute Force & Credential Stuffing',
  category: 'web',
  difficulty: 'beginner',
  mode: 'H',
  tags: {
    owasp: 'A07:2021-Auth Failures',
    mitre: 'T1110',
    cwe: 'CWE-307',
  },
  summary:
    'Simulate rapid automated dictionary attacks against an unthrottled login endpoint to crack administrative passwords and observe live request velocity.',
  lesson: {
    concept: `
### What is a Brute Force & Credential Stuffing Attack?
Brute Force (CWE-307) is an attack where an automated script systematically submits large numbers of password guesses against an authentication endpoint until a match is found.

When combined with breach dumps from other services, this is known as **Credential Stuffing**—exploiting password reuse across multiple websites.

---

### Why Web Endpoints Are Vulnerable
Without protective controls:
- An attacker can submit **hundreds or thousands of login requests per second**.
- Common passwords (like \`123456\`, \`admin123\`, or \`Welcome2024!\`) are guessed within seconds.
- Lack of rate limiting or account lockout leaves the door open indefinitely.

---

### Core Defensive Mitigations
1. **Rate Limiting**: Enforcing a strict cap (e.g. max 5 login attempts per minute per IP address).
2. **Account Lockout**: Temporarily disabling access after a set threshold of consecutive failed attempts.
3. **Multi-Factor Authentication (MFA)**: Requiring a second, out-of-band factor (TOTP) that automated dictionary scripts cannot supply.
    `,
    steps: [
      {
        id: 's1',
        title: 'Review Unthrottled Login Target',
        body: 'The target administrator login endpoint accepts authentication requests without velocity limits.',
      },
      {
        id: 's2',
        title: 'Launch Automated Dictionary Attack',
        body: 'Configure the attack velocity in the Payload Console to test 50 password candidates per second.',
      },
      {
        id: 's3',
        title: 'Observe Live Metrics & Password Crack',
        body: 'Watch the live requests/sec metric spike. At attempt #14, the password `admin123` is cracked and session access is granted.',
      },
      {
        id: 's4',
        title: 'Apply Rate Limiting, Lockout, and MFA Defenses',
        body: 'Activate Rate Limiting, Account Lockout, or MFA Enforcement in the Defense Controls panel to throttle or block the attack.',
      },
    ],
    hints: [
      "Brute force attacks succeed because computers can test thousands of guesses per second.",
      "Rate limiting returns HTTP 429 (Too Many Requests) when velocity thresholds are breached.",
      "Account lockout freezes the account after 3 to 5 failed attempts.",
      "Even if a password is breached, Multi-Factor Authentication (MFA) stops automated account takeover.",
    ],
    glossary: {
      'Credential Stuffing': 'Automated injection of stolen username/password pairs across multiple web applications.',
      'Rate Limiting': 'Controlling the rate of traffic sent or received by a network interface or service.',
      'Account Lockout': 'A security mechanism that disables an account after a specified number of failed authentication attempts.',
      'TOTP': 'Time-based One-Time Password algorithm generating temporary 6-digit codes.',
    },
    caseStudy: {
      title: '23andMe Credential Stuffing Breach (2023)',
      summary:
        'Attackers used credential stuffing against users who reused passwords across other leaked databases. Due to lack of mandatory MFA and rate-limiting thresholds, threat actors compromised 6.9 million user profiles and sensitive ancestry data.',
    },
  },
  target: {
    type: 'web',
    config: {
      endpoint: '/api/v1/auth/login',
      targetAccount: 'admin',
    },
  },
  attack: {
    inputs: [
      {
        id: 'attempts',
        label: 'Automated Attempts / Velocity',
        type: 'text',
        placeholder: 'e.g. 50 (Dictionary candidate batch)',
        defaultValue: '50',
      },
    ],
    run: (input, defenses) => simulateBruteForce(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'rate-limiting',
      name: 'IP-Based Rate Limiting (Token Bucket)',
      description: 'Limits login attempts to 5 per minute per IP address using a token bucket algorithm.',
      effect: 'Returns HTTP 429 Too Many Requests after 5 attempts, throttling automated scripts.',
    },
    {
      id: 'account-lockout',
      name: 'Account Lockout Policy',
      description: 'Freezes the target account for 15 minutes after 3 consecutive failed password attempts.',
      effect: 'Stops further credential guesses against the account and notifies security administrators.',
    },
    {
      id: 'mfa',
      name: 'Multi-Factor Authentication (MFA / TOTP)',
      description: 'Enforces a 6-digit Time-based One-Time Password challenge on every login.',
      effect: 'Prevents account takeover even when the password guess is completely correct.',
    },
  ],
  codeCompare: {
    language: 'typescript',
    vulnerable: `// VULNERABLE: Unthrottled login endpoint
app.post('/api/v1/auth/login', async (req, res) => {
  const { username, password } = req.body;
  
  // CRITICAL VULNERABILITY (CWE-307):
  // No rate limiting, no lockout, no MFA.
  // Attackers can test 1,000 passwords per second!
  const user = await db.findUser(username);
  if (user && await bcrypt.compare(password, user.passwordHash)) {
    return res.json({ token: generateToken(user) });
  }
  
  return res.status(401).json({ error: "Invalid credentials" });
});`,
    fixed: `// DEFENDED: Rate-limiting, account lockout, and MFA verification
import rateLimit from 'express-rate-limit';

const loginLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 5,              // Limit each IP to 5 login requests per minute
  message: { error: "Too many login attempts. Please try again later." }
});

app.post('/api/v1/auth/login', loginLimiter, async (req, res) => {
  const { username, password, totpCode } = req.body;
  
  const user = await db.findUser(username);
  if (!user || user.isLocked) {
    return res.status(403).json({ error: "Account locked. Contact support." });
  }
  
  // Verify password & MFA token
  const validPass = await bcrypt.compare(password, user.passwordHash);
  const validMfa = verifyTotp(user.mfaSecret, totpCode);
  
  if (validPass && validMfa) {
    user.failedAttempts = 0;
    return res.json({ token: generateToken(user) });
  }
  
  // Track consecutive failures for lockout
  user.failedAttempts += 1;
  if (user.failedAttempts >= 3) user.isLocked = true;
  return res.status(401).json({ error: "Authentication failed" });
});`,
  },
  explainer: {
    whyItWorked:
      "Because the endpoint had no rate limiting or velocity controls, an automated bot was able to submit dozens of password attempts in rapid succession until it hit upon the correct password `admin123`.",
    howDefenseHelps:
      "Rate limiting restricts the speed of incoming attempts to a crawl (e.g. 5/min), making dictionary attacks practically impossible. MFA adds a cryptographic one-time factor that cannot be guessed through credential dumps.",
  },
  quiz: [
    {
      question: "What HTTP status code is the standard response for rate-limited requests?",
      options: ["404 Not Found", "429 Too Many Requests", "500 Internal Error", "302 Redirect"],
      answer: 1,
      explanation: "HTTP 429 Too Many Requests indicates that the user has sent too many requests in a given amount of time.",
    },
  ],
};
