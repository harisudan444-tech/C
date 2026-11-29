import { Scenario } from '@/engine/types';
import { simulateFakeLogin } from '@/simulators/socialSim';

export const fakeLoginScenario: Scenario = {
  id: 'fake-login',
  title: 'Fake Login Page (Credential Harvesting)',
  category: 'social',
  difficulty: 'beginner',
  mode: 'H',
  tags: {
    owasp: 'A07:2021-Identification and Authentication Failures',
    mitre: 'T1556',
    cwe: 'CWE-287',
  },
  summary:
    'Identify replica single sign-on portals hosted on lookalike domains designed to harvest employee credentials, and apply origin-bound FIDO2 and password manager defenses.',
  lesson: {
    concept: `
### What is Credential Harvesting via Fake Login?
Adversaries clone legitimate corporate single sign-on (SSO) login screens and host them on lookalike domains (e.g. \`auth.company-login.internal\`). 

When an unsuspecting victim enters their username and password, the replica site logs the plaintext credentials to an attacker database and immediately redirects the user to the real website, leaving the victim unaware of the breach.

---

### Why Passwords & SMS OTP Fail Here
Traditional passwords and time-based one-time passcodes (TOTP/SMS) are vulnerable to real-time proxy tools (like Evilginx). If the user types their 6-digit code into the fake site, the proxy forwards it to the real site and captures the resulting authenticated session cookie!

---

### The Cure: Origin-Bound Authentication (FIDO2)
FIDO2 / WebAuthn hardware keys (YubiKey, Windows Hello, Touch ID) sign a cryptographic challenge containing the exact origin domain reported by the browser. If the user is on \`fake-login.com\`, the signature is generated for \`fake-login.com\`—which the real \`company.com\` server will mathematically reject!
    `,
    steps: [
      {
        id: 's1',
        title: 'Compare Legitimate vs. Replica Portal',
        body: 'Observe the visual clone in the Simulation Stage. The branding and layout match the legitimate portal perfectly.',
      },
      {
        id: 's2',
        title: 'Examine Domain Origin in Address Bar',
        body: 'Check the browser address bar. The fake site is hosted on a typosquatted domain instead of the verified enterprise SSO URL.',
      },
      {
        id: 's3',
        title: 'Submit Harvested Credentials',
        body: 'Click Submit in the Payload Console without defenses enabled to observe cleartext credential capture.',
      },
      {
        id: 's4',
        title: 'Enable FIDO2 / WebAuthn & Password Manager Defenses',
        body: 'Activate FIDO2 / WebAuthn MFA, Password Manager Autofill Protection, or Strict URL Verification in Defense Controls.',
      },
    ],
    hints: [
      'Visual appearance alone is never sufficient to trust a website; always verify the address bar domain.',
      'Modern password managers refuse to autofill saved credentials if the domain name does not match exactly.',
      'FIDO2 / WebAuthn hardware keys mathematically defeat phishing through cryptographic origin binding.',
    ],
    glossary: {
      'Credential Harvester': 'A replica web application designed specifically to capture user authentication secrets.',
      'Origin Binding': 'A security property where cryptographic assertions are valid only for the exact domain origin verified by the browser.',
      'FIDO2 / WebAuthn': 'An open standard for passwordless authentication using public key cryptography.',
    },
    caseStudy: {
      title: 'Twilio & Cloudflare Employee Phishing (2022)',
      summary:
        'Attackers sent SMS alerts linking to cloned Okta login pages. Twilio employees who entered SMS MFA codes had accounts breached, while Cloudflare employees were protected because they used mandatory FIDO2 hardware keys that refused to authenticate on the fake domain.',
    },
  },
  target: {
    type: 'web',
    config: {
      portalType: 'Corporate Single Sign-On (SSO)',
      genuineDomain: 'https://auth.company.internal',
      replicaDomain: 'http://auth.c0mpany-login.internal',
    },
  },
  attack: {
    inputs: [
      {
        id: 'username',
        label: 'Victim Username',
        type: 'text',
        placeholder: 'e.g. employee@company.internal',
        defaultValue: 'employee@company.internal',
      },
      {
        id: 'password',
        label: 'Password Input',
        type: 'password',
        placeholder: 'Password (e.g. Hunter2!Secret)',
        defaultValue: 'Hunter2!Secret',
      },
    ],
    run: (input, defenses) => simulateFakeLogin(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'url-verification',
      name: 'Strict URL & SSL Certificate Verification',
      description: 'User checks browser address bar and refuses credential entry on non-whitelisted domains.',
      effect: 'Prevents user from typing credentials into replica portals.',
    },
    {
      id: 'password-manager',
      name: 'Password Manager Domain-Bound Autofill',
      description: 'Browser password managers automatically withhold credentials when visiting lookalike domains.',
      effect: 'Blocks credential autofill on non-matching origin domains.',
    },
    {
      id: 'fido2-mfa',
      name: 'FIDO2 / WebAuthn Cryptographic Origin Binding',
      description: 'Hardware security keys sign challenges using public-key cryptography bound to the verified browser origin.',
      effect: 'Renders harvested passwords and session replays mathematically invalid.',
    },
  ],
  codeCompare: {
    language: 'javascript',
    vulnerable: `// VULNERABLE: Passwords and OTP codes are easily replayed by replica proxies
async function handleLogin(username, password, otpCode) {
  const user = await verifyPassword(username, password);
  if (!user || !verifyTotp(user.secret, otpCode)) {
    return { success: false };
  }
  return { token: createSession(user.id) };
}`,
    fixed: `// DEFENDED: FIDO2 / WebAuthn challenge strictly verified against expected RP ID (Origin)
async function verifyWebAuthnAssertion(assertion, user) {
  const verification = await verifyRegistrationResponse({
    response: assertion,
    expectedRPID: "auth.company.internal", // Rejects fake-login.com!
    expectedOrigin: "https://auth.company.internal",
  });
  return verification.verified;
}`,
  },
  explainer: {
    whyItWorked:
      'The replica portal looked visually identical to the legitimate login screen. The victim typed their credentials without verifying the domain address, and the server stored the plaintext username and password.',
    howDefenseHelps:
      'FIDO2 / WebAuthn keys bind authentication directly to the legitimate browser origin. Even if a user visits a replica site, the browser supplies the replica domain in the cryptographic clientData, which fails verification on the genuine server.',
  },
  quiz: [
    {
      question: 'Why does FIDO2 / WebAuthn protect users against credential harvesting even when they fall for a lookalike domain?',
      options: [
        'Because FIDO2 keys change the user password every 30 seconds',
        'Because the browser passes the active origin domain into the cryptographic challenge, and replica domains produce invalid signatures',
        'Because FIDO2 blocks users from opening phishing emails',
        'Because hardware keys encrypt the computer hard drive',
      ],
      answer: 1,
      explanation: 'WebAuthn incorporates the browser-verified origin into the signed assertion, ensuring credentials cannot be proxied or used on fraudulent domains.',
    },
  ],
};
