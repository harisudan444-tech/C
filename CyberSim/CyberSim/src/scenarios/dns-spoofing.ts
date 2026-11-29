import { Scenario } from '@/engine/types';
import { simulateDnsSpoofing } from '@/simulators/networkSim';

export const dnsSpoofingScenario: Scenario = {
  id: 'dns-spoofing',
  title: 'DNS Spoofing & Cache Poisoning',
  category: 'network',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    mitre: 'T1557.001',
    cwe: 'CWE-348',
    owasp: 'A08:2021-Software and Data Integrity Failures',
  },
  summary:
    'Inject fraudulent DNS responses into local recursive resolvers to redirect domain names like secure-bank.internal to an attacker-controlled web host.',
  lesson: {
    concept: `
### What is DNS Spoofing & Cache Poisoning?
The Domain Name System (DNS) maps human-readable domain names (like \`secure-bank.internal\`) to numerical IP addresses.

Traditional DNS operates over unencrypted UDP on port 53 without cryptographic verification:
- An attacker can forge UDP packets with matching transaction IDs.
- By racing the legitimate authoritative nameserver to deliver a reply, the attacker’s poisoned record is saved into the recursive resolver's cache.
- Future clients querying that domain receive the attacker's IP address and are transparently redirected to phishing or credential-harvesting servers.

---

### The Kaminsky DNS Cache Poisoning Attack
In 2008, Dan Kaminsky revealed how attackers could query random subdomains (\`1234.bank.com\`, \`5678.bank.com\`) and spam forged answers including an authoritative NS record redirecting the entire domain to rogue nameservers.

---

### DNSSEC & DoH Defenses
- **DNSSEC**: Cryptographically signs DNS resource records (RRSIG) chained up to the root zone trust anchor. Forged responses without valid signatures are rejected with \`SERVFAIL\`.
- **DoH / DoT**: Encrypts DNS traffic over TLS, preventing local network eavesdropping or packet tampering.
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Target Domain Name Resolution',
        body: 'Client attempts to resolve `secure-bank.internal` via recursive resolver `192.168.1.53`.',
      },
      {
        id: 's2',
        title: 'Inject Spoofed UDP DNS Response',
        body: 'Transmit a forged DNS response packet from the Payload Console pointing the domain to `192.168.1.100` (Attacker).',
      },
      {
        id: 's3',
        title: 'Verify Resolver Cache Poisoning',
        body: 'The client cache is poisoned; browser navigations to `secure-bank.internal` now load the attacker phishing clone.',
      },
      {
        id: 's4',
        title: 'Activate DNSSEC Validation & Pinned DoH Resolvers',
        body: 'Enable DNSSEC Validation or Trusted Resolver Pinning in Defense Controls to reject forged responses.',
      },
    ],
    hints: [
      "Traditional DNS uses unauthenticated UDP datagrams on port 53.",
      "DNSSEC signs records with cryptographic keys (RRSIG / DNSKEY).",
      "DNS-over-HTTPS (DoH) uses TLS encryption and certificate validation, eliminating unencrypted local UDP attacks.",
    ],
    glossary: {
      'DNS Cache Poisoning': 'Corrupting an internet recursive DNS resolver cache with fraudulent resource records.',
      'DNSSEC': 'A suite of extension specifications for securing DNS information with cryptographic digital signatures.',
      'DoH (DNS over HTTPS)': 'A protocol for performing remote Domain Name System resolution via the HTTPS protocol.',
    },
    caseStudy: {
      title: 'Brazilian Bank Complete Domain Hijack (2016)',
      summary:
        'Attackers poisoned DNS records for all 36 domains of a major Brazilian bank, directing all desktop and mobile banking customers to exact replica phishing servers with valid SSL certificates, capturing bank logins and ATM credentials.',
    },
  },
  target: {
    type: 'network',
    config: {
      dnsResolverIp: '192.168.1.53',
      targetDomain: 'secure-bank.internal',
    },
  },
  attack: {
    inputs: [
      {
        id: 'targetDomain',
        label: 'Target Domain to Poison',
        type: 'text',
        placeholder: 'e.g. secure-bank.internal',
        defaultValue: 'secure-bank.internal',
      },
    ],
    run: (input, defenses) => simulateDnsSpoofing(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'dnssec',
      name: 'DNSSEC Validation (Cryptographic RRSIG)',
      description: 'Validates cryptographic digital signatures on resource records against root zone trust anchors.',
      effect: 'Detects unsigned or forged UDP responses and returns SERVFAIL, protecting the client.',
    },
    {
      id: 'trusted-resolvers',
      name: 'Trusted Resolver Pinning & DNS-over-HTTPS (DoH)',
      description: 'Routes all name resolution requests through TLS-encrypted DoH endpoints.',
      effect: 'Ignores local unencrypted UDP spoofing attempts; enforces TLS server certificate verification.',
    },
  ],
  codeCompare: {
    language: 'named',
    vulnerable: `// VULNERABLE: BIND9 configuration without DNSSEC validation
options {
    directory "/var/cache/bind";
    recursion yes;
    allow-query { any; };

    # DANGEROUS: DNSSEC validation disabled!
    dnssec-validation no;
    dnssec-enable no;
};`,
    fixed: `// DEFENDED: BIND9 configuration with strict DNSSEC enforcement
options {
    directory "/var/cache/bind";
    recursion yes;
    allow-query { 192.168.1.0/24; localhost; };

    # SECURE: Strict cryptographic validation enabled
    dnssec-validation auto;
    dnssec-enable yes;
    
    # Randomize source ports to mitigate Kaminsky spoofing
    use-v4-udp-ports { range 1024 65535; };
};`,
  },
  explainer: {
    whyItWorked:
      "Because the recursive resolver did not enforce cryptographic signature verification (DNSSEC) and accepted UDP packets blindly on port 53, the attacker won the race condition by delivering a forged response with matching query parameters.",
    howDefenseHelps:
      "DNSSEC establishes a chain of trust from the root domain down to the queried domain. Each record is paired with an `RRSIG` cryptographic signature. If an attacker injects a false IP without knowing the domain's private signing key, the resolver flags a signature mismatch and discards the record.",
  },
  quiz: [
    {
      question: "What cryptographic record type in DNSSEC contains the digital signature of a resource record set?",
      options: ["RRSIG", "CNAME", "PTR", "MX"],
      answer: 0,
      explanation: "RRSIG (Resource Record Signature) holds the cryptographic signature used by validating resolvers to verify DNS data authenticity.",
    },
  ],
};
