import { Scenario } from '@/engine/types';
import { simulateSslStripping } from '@/simulators/networkSim';

export const sslStrippingScenario: Scenario = {
  id: 'ssl-stripping',
  title: 'SSL Stripping & HTTPS Downgrade',
  category: 'network',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    mitre: 'T1557',
    cwe: 'CWE-319',
    owasp: 'A02:2021-Cryptographic Failures',
  },
  summary:
    'Position an active MITM proxy (sslstrip) to transparently downgrade encrypted HTTPS connections to cleartext HTTP, intercepting session cookies and banking transactions.',
  lesson: {
    concept: `
### What is SSL Stripping?
SSL Stripping (introduced by Moxie Marlinspike in 2009) is a cryptographic downgrade attack that intercepts a user's web connection before it is secured with HTTPS.

Most users type domain names without protocol schemes into their browser address bar (e.g. typing \`secure-portal.internal\` rather than \`https://secure-portal.internal\`).
1. The browser initiates an unencrypted **HTTP request on Port 80**.
2. The web server normally responds with an HTTP 301/302 redirect: \`Location: https://secure-portal.internal\`.

---

### The SSLStrip Proxy Interception
If an attacker has positioned themselves as a Man-In-The-Middle (via ARP spoofing or rogue Wi-Fi):
- The attacker's proxy intercepts the client's initial HTTP request.
- The proxy establishes an encrypted **HTTPS connection to the real server** on behalf of the victim.
- The proxy rewrites all \`https://\` links in the server's HTML response into \`http://\` and serves plaintext HTTP back to the victim!
- The victim sees a normal web page without browser certificate warnings, but their entire communication with the proxy is completely unencrypted.

---

### The Definitive Remedy: HSTS
**HTTP Strict Transport Security (HSTS)** tells the browser that a domain must **only** be accessed via HTTPS.
When HSTS is active (especially with HSTS Preload), the browser never sends an initial HTTP request on Port 80; it automatically rewrites the URL to \`https://\` internally before putting a single packet on the wire!
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Client Initial HTTP Request',
        body: 'Client attempts to visit `http://secure-portal.internal` without typing `https://`.',
      },
      {
        id: 's2',
        title: 'Activate SSLStrip Proxy Interception',
        body: 'Execute the SSL downgrade proxy from the Payload Console.',
      },
      {
        id: 's3',
        title: 'Review Intercepted Plaintext Session',
        body: 'Observe the proxy intercepting cleartext HTTP cookies (`secret_auth_token=8f921a`) while maintaining upstream HTTPS.',
      },
      {
        id: 's4',
        title: 'Enable HTTP Strict Transport Security (HSTS)',
        body: 'Toggle HSTS in the Defense Controls panel to instruct the browser to force internal HTTPS upgrades.',
      },
    ],
    hints: [
      "SSL stripping targets the initial unencrypted HTTP redirect before HTTPS is established.",
      "Check the Packet Inspector to observe the stripped plaintext HTTP response headers.",
      "HSTS headers tell browsers to never connect to a site over unencrypted HTTP.",
    ],
    glossary: {
      'SSL Stripping': 'A technique that downgrades HTTPS connections to unencrypted HTTP by intercepting 301/302 redirects.',
      'HSTS': 'HTTP Strict Transport Security response header instructing user agents to enforce HTTPS.',
      'HSTS Preload': 'A browser-embedded hardcoded list of domains that are guaranteed to use HTTPS on the very first connection.',
    },
    caseStudy: {
      title: 'Black Hat Demonstration of SSLStrip (2009)',
      summary:
        'Moxie Marlinspike demonstrated SSLStrip at Black Hat DC 2009 by running it on a live public network, harvesting 117 email credentials, 16 credit card numbers, and dozens of banking passwords in 24 hours without triggering a single browser SSL warning.',
    },
  },
  target: {
    type: 'network',
    config: {
      targetUrl: 'http://secure-portal.internal',
      proxyMode: 'sslstrip',
    },
  },
  attack: {
    inputs: [
      {
        id: 'targetSite',
        label: 'Target Host URL',
        type: 'text',
        placeholder: 'e.g. http://secure-portal.internal',
        defaultValue: 'http://secure-portal.internal',
      },
    ],
    run: (input, defenses) => simulateSslStripping(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'hsts',
      name: 'HTTP Strict Transport Security (HSTS)',
      description: 'Emits header Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.',
      effect: 'Forces the client browser to rewrite all requests to https:// internally, preventing unencrypted HTTP traffic.',
    },
  ],
  codeCompare: {
    language: 'nginx',
    vulnerable: `# VULNERABLE: Standard HTTP redirect without HSTS header
server {
    listen 80;
    server_name secure-portal.internal;

    # DANGEROUS: Simple 301 redirect is intercepted and stripped by MITM proxy!
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name secure-portal.internal;
    # Missing Strict-Transport-Security header!
}`,
    fixed: `# DEFENDED: HSTS with 1-year max-age and preload directive
server {
    listen 80;
    server_name secure-portal.internal;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name secure-portal.internal;

    # SECURE: HSTS header instructs browser to refuse unencrypted HTTP
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
    
    # Cookie flags
    add_header Set-Cookie "session_id=...; Secure; HttpOnly; SameSite=Strict";
}`,
  },
  explainer: {
    whyItWorked:
      "Because the victim machine initially sent an unencrypted HTTP request on port 80 and the server did not employ HSTS, the attacker’s proxy intercepted the cleartext connection, established a private HTTPS tunnel to the server, and served unencrypted HTTP back to the victim.",
    howDefenseHelps:
      "The `Strict-Transport-Security` header instructs browsers to never make an unencrypted HTTP connection to the domain for the specified `max-age`. When combined with HSTS preloading, the browser automatically upgrades `http://` to `https://` internally before sending the initial packet.",
  },
  quiz: [
    {
      question: "What does the browser do when visiting a domain included in the HSTS Preload list?",
      options: [
        "It prompts the user to download an SSL certificate file",
        "It automatically rewrites the URL to https:// internally before transmitting any packets on the network",
        "It opens the website in an incognito window",
        "It caches the entire website offline",
      ],
      answer: 1,
      explanation: "HSTS preload causes the browser to automatically transform all requests to https://, neutralizing SSL stripping.",
    },
  ],
};
