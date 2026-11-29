import { Scenario } from '@/engine/types';
import { simulatePacketSniffing } from '@/simulators/networkSim';

export const packetSniffingScenario: Scenario = {
  id: 'packet-sniffing',
  title: 'Network Packet Sniffing & Eavesdropping',
  category: 'network',
  difficulty: 'beginner',
  mode: 'H',
  tags: {
    mitre: 'T1040',
    cwe: 'CWE-319',
    owasp: 'A02:2021-Cryptographic Failures',
  },
  summary:
    'Capture transit network frames in promiscuous mode to reconstruct cleartext HTTP credentials, session tokens, and unencrypted API calls.',
  lesson: {
    concept: `
### What is Network Packet Sniffing?
Packet sniffing (MITRE ATT&CK T1040) is the passive interception of network packets as they travel across a physical or virtual communication medium.

By placing a network interface card into **promiscuous mode**, a sniffer captures all packets transmitted across the local broadcast domain or routed through the attacker, regardless of destination address.

---

### The Risk of Unencrypted Cleartext Protocols
Whenever traffic uses unencrypted protocols (HTTP, Telnet, FTP, unencrypted LDAP):
- HTTP request headers and authorization credentials are transmitted in plaintext.
- Anyone with access to the local hub, compromised switch, or unencrypted Wi-Fi can view passwords directly.
- Tools like Wireshark and tcpdump can effortlessly extract credentials with basic filters like \`http.request.method == "POST"\`.

---

### End-to-End Encryption Defense
Enforcing **TLS 1.3 (HTTPS)** encrypts the entire Layer 7 application payload. Eavesdroppers only capture high-entropy pseudorandom ciphertext bytes, rendering sniffed traffic unreadable.
    `,
    steps: [
      {
        id: 's1',
        title: 'Review Network Traffic Channel',
        body: 'Client `192.168.1.10` communicates with Web Server `192.168.1.50` over standard HTTP port 80.',
      },
      {
        id: 's2',
        title: 'Activate Promiscuous Sniffer',
        body: 'Run the packet capture on interface `eth0` from the Payload Console.',
      },
      {
        id: 's3',
        title: 'Inspect Intercepted Credentials',
        body: 'Click "Inspect Active Packet" to open the Packet Inspector and view the captured plaintext HTTP Basic Auth credentials.',
      },
      {
        id: 's4',
        title: 'Enforce End-to-End TLS Encryption',
        body: 'Enable Enforce TLS / HTTPS Encryption in Defense Controls to encrypt all application payload data.',
      },
    ],
    hints: [
      "Unencrypted HTTP sends passwords in plain Base64 or cleartext text strings.",
      "Click on any packet or node to inspect Layer 2–7 headers in the Packet Inspector drawer.",
      "Enforcing TLS 1.3 completely encrypts application layer data, rendering sniffing useless.",
    ],
    glossary: {
      'Promiscuous Mode': 'A network card configuration that passes all received frames to the operating system, not just those addressed to it.',
      'TLS (Transport Layer Security)': 'A cryptographic protocol providing end-to-end data encryption and integrity over IP networks.',
      'Cleartext Transmission': 'Sending unencrypted data over a network, making it vulnerable to passive wiretapping.',
    },
    caseStudy: {
      title: 'TJX Companies Wi-Fi Sniffing Breach (2007)',
      summary:
        'Attackers parked outside Marshalls and TJ Maxx stores used directional antennas to sniff unencrypted WEP/HTTP transactions from wireless barcode scanners, capturing 45 million customer credit card numbers.',
    },
  },
  target: {
    type: 'network',
    config: {
      monitoredSubnet: '192.168.1.0/24',
      port: 80,
    },
  },
  attack: {
    inputs: [
      {
        id: 'interfaceName',
        label: 'Sniffer Network Interface',
        type: 'text',
        placeholder: 'e.g. eth0 or any',
        defaultValue: 'eth0',
      },
    ],
    run: (input, defenses) => simulatePacketSniffing(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'enforce-tls',
      name: 'Enforce TLS 1.3 / HTTPS Encryption',
      description: 'Redirects port 80 to port 443 and requires modern cipher suites (AES-256-GCM).',
      effect: 'Encrypts all application payload data; captured packets appear as random high-entropy ciphertext.',
    },
  ],
  codeCompare: {
    language: 'nginx',
    vulnerable: `# VULNERABLE: Cleartext HTTP web server configuration
server {
    listen 80;
    server_name internal.local;

    # DANGEROUS (CWE-319):
    # Passwords, cookies, and tokens sent in cleartext across the network!
    location / {
        proxy_pass http://app_upstream;
    }
}`,
    fixed: `# DEFENDED: Strict TLS 1.3 termination with automatic HTTP-to-HTTPS redirect
server {
    listen 80;
    server_name internal.local;
    return 301 https://$host$request_uri; # Force immediate HTTPS upgrade
}

server {
    listen 443 ssl http2;
    server_name internal.local;

    ssl_certificate /etc/ssl/certs/internal.crt;
    ssl_certificate_key /etc/ssl/private/internal.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    location / {
        proxy_pass http://app_upstream;
    }
}`,
  },
  explainer: {
    whyItWorked:
      "Because the application communicated over unencrypted HTTP (Port 80), the network card in promiscuous mode captured the raw ASCII stream containing the user’s `Authorization` header and cleartext credentials.",
    howDefenseHelps:
      "TLS performs asymmetric key exchange to negotiate an ephemeral session key. All subsequent application data is encrypted with authenticated symmetric ciphers (AES-GCM), preventing third parties from reading or tampering with transmitted information.",
  },
  quiz: [
    {
      question: "Why is Base64 encoding in HTTP Basic Authentication NOT considered encryption?",
      options: [
        "Base64 requires a private RSA key to read",
        "Base64 is a reversible encoding scheme designed for transport formatting, not a cryptographic cipher",
        "Base64 only works on images",
        "Base64 is an outdated operating system kernel parameter",
      ],
      answer: 1,
      explanation: "Base64 is an encoding format without any secret key. Anyone who intercepts Base64 can decode it instantly.",
    },
  ],
};
