import { Scenario } from '@/engine/types';
import { simulatePhishing } from '@/simulators/socialSim';

export const phishingScenario: Scenario = {
  id: 'phishing',
  title: 'Spear Phishing & Email Spoofing',
  category: 'social',
  difficulty: 'beginner',
  mode: 'H',
  tags: {
    owasp: 'A07:2021-Identification and Authentication Failures',
    mitre: 'T1566.002',
    cwe: 'CWE-287',
  },
  summary:
    'Inspect spoofed email headers, typosquatted sender domains, and deceptive urgency lures designed to coerce employees into clicking malicious links.',
  lesson: {
    concept: `
### What is Spear Phishing?
Phishing is a social engineering attack where an adversary masquerades as a trusted entity (such as a bank, IT helpdesk, or corporate vendor) to deceive victims into opening malicious attachments or visiting credential harvesting portals.

Spear phishing is a highly targeted variation where attackers research specific individuals, referencing real colleague names, projects, or recent corporate events to build high initial trust.

---

### Core Attack Vectors
1. **Domain Typosquatting / Lookalikes**: Registering visually similar domains like \`paypa1-update.com\` or \`micros0ft-support.internal\`.
2. **Sender Header Spoofing**: Taking advantage of SMTP's lack of built-in sender verification to forge the \`From:\` display address.
3. **Psychological Pretexting**: Fabricating high urgency ("Account will be suspended in 2 hours") or fear ("Unauthorized withdrawal detected") to impair rational analysis.
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Email Inbox & Header',
        body: 'Examine the incoming message in the Inbox stage. Notice the displayed sender says "Security Alerts" but the actual RFC 5321 Return-Path differs.',
      },
      {
        id: 's2',
        title: 'Analyze Embedded Destination Link',
        body: 'Hover over the verification button in the Payload Console to observe the target URL pointing to a typosquatted domain.',
      },
      {
        id: 's3',
        title: 'Execute Phishing Click',
        body: 'Submit the lure without defenses. The unauthenticated victim clicks the link and is routed to the credential harvester.',
      },
      {
        id: 's4',
        title: 'Activate SPF / DKIM / DMARC Enforcement',
        body: 'Toggle DMARC Enforcement, Link Inspection, or Awareness Training in Defense Controls to neutralize the lure.',
      },
    ],
    hints: [
      'Look closely at the sender domain: numbers often replace letters (e.g. "1" for "l").',
      'SMTP by itself does not authenticate the From: header; DMARC is required to enforce verification.',
      'DMARC with p=reject instructs receiving mail servers to drop forged emails before delivery.',
    ],
    glossary: {
      'Spear Phishing': 'A targeted phishing campaign tailored to a specific organization or individual.',
      'DMARC': 'Domain-based Message Authentication, Reporting, and Conformance protocol verifying SPF and DKIM.',
      'Typosquatting': 'Registering common misspellings or lookalike variations of popular domains to deceive users.',
    },
    caseStudy: {
      title: 'Target Corporation HVAC Phishing Breach (2013)',
      summary:
        'Attackers sent spear phishing emails with malware to an HVAC vendor contractor. Once inside the vendor system, attackers obtained VPN credentials to Target’s network, eventually stealing 40 million payment cards.',
    },
  },
  target: {
    type: 'web',
    config: {
      client: 'Corporate Webmail Gateway',
      mailbox: 'victim-employee@corporate.internal',
    },
  },
  attack: {
    inputs: [
      {
        id: 'sender',
        label: 'Spoofed Sender Email',
        type: 'text',
        placeholder: 'e.g. security-alerts@paypa1-update.com',
        defaultValue: 'security-alerts@paypa1-update.com',
      },
      {
        id: 'targetLink',
        label: 'Deceptive Lure Link',
        type: 'text',
        placeholder: 'e.g. http://login.paypa1-update.com/verify-account',
        defaultValue: 'http://login.paypa1-update.com/verify-account',
      },
    ],
    run: (input, defenses) => simulatePhishing(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'dmarc-enforcement',
      name: 'SPF / DKIM / DMARC (p=reject)',
      description: 'Enforces cryptographically signed mail headers and rejects unauthenticated spoofed senders.',
      effect: 'Drops the spoofed email at the mail transfer agent boundary.',
    },
    {
      id: 'link-inspection',
      name: 'Link Hover & Homoglyph Inspection',
      description: 'Flags homoglyph and lookalike domains with visual warning banners in the email client.',
      effect: 'Warns the user before navigation occurs.',
    },
    {
      id: 'awareness-training',
      name: 'Security Awareness & Phish Reporting',
      description: 'Simulates trained employee behavior who identify psychological urgency triggers.',
      effect: 'Employee reports lure directly to internal SOC.',
    },
  ],
  codeCompare: {
    language: 'dns-zone',
    vulnerable: `; Vulnerable DNS: Missing SPF and DMARC enforcement records
example.com.      IN TXT "v=spf1 ?all"
; No _dmarc.example.com TXT record configured!`,
    fixed: `; Hardened DNS: Strict SPF, DKIM, and DMARC enforcement
example.com.          IN TXT "v=spf1 ip4:198.51.100.1 -all"
_dmarc.example.com.   IN TXT "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-reports@example.com"`,
  },
  explainer: {
    whyItWorked:
      'Because the target domain lacked a strict DMARC rejection policy (p=reject), the receiving mail server accepted the unauthenticated email and placed it in the employee inbox, where deceptive urgency coerced a click.',
    howDefenseHelps:
      'DMARC requires emails to align with verified SPF IP ranges and valid cryptographic DKIM signatures. When p=reject is active, spoofed messages are discarded automatically by mail gateways with zero user exposure.',
  },
  quiz: [
    {
      question: 'Which DMARC policy directive instructs receiving mail servers to discard unauthenticated emails outright?',
      options: ['p=none', 'p=quarantine', 'p=reject', 'p=monitor'],
      answer: 2,
      explanation: 'p=reject directs the receiving MTA to completely reject and drop messages failing SPF/DKIM authentication.',
    },
  ],
};
