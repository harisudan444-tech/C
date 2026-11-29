import { Scenario } from '@/engine/types';
import { simulateSynFlood } from '@/simulators/networkSim';

export const synFloodScenario: Scenario = {
  id: 'syn-flood',
  title: 'TCP SYN Flood Denial-of-Service (DoS)',
  category: 'network',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    mitre: 'T1498.001',
    cwe: 'CWE-400',
    owasp: 'A05:2021-Security Misconfiguration',
  },
  summary:
    'Saturate the target TCP half-open connection backlog table by flooding spoofed SYN packets without completing the 3-way handshake, exhausting kernel memory.',
  lesson: {
    concept: `
### What is a TCP SYN Flood Denial-of-Service (DoS)?
A TCP SYN flood (MITRE ATT&CK T1498.001) is a transport-layer denial-of-service attack that exploits the design of the standard TCP three-way handshake.

When a server receives a \`SYN\` packet:
1. It allocates a transmission control block (TCB) entry in its internal **TCP connection backlog queue** (\`SYN_RECV\` state).
2. It sends back a \`SYN-ACK\`.
3. It waits for the client to send the final \`ACK\`.

---

### The Exhaustion Mechanism
In a SYN flood attack:
- The attacker transmits thousands of SYN packets per second from spoofed, unreachable IP addresses.
- The server replies with SYN-ACK to fake destinations that never respond.
- The server's half-open connection backlog table quickly becomes 100% full.
- Legitimate users attempting to connect are dropped because the kernel cannot allocate new connection state slots!

---

### Defensive Countermeasures
- **Kernel SYN Cookies**: When the backlog table fills, the server stops allocating memory. Instead, it encodes the connection state into the TCP Initial Sequence Number (ISN) sent in the SYN-ACK. When the client returns the final ACK, the server reconstructs the connection state mathematically without having stored anything in memory!
- **Ingress Rate Limiting**: The firewall or edge load balancer drops SYN packets when arrival rates exceed legitimate thresholds.
    `,
    steps: [
      {
        id: 's1',
        title: 'Review Target Server TCP Stack',
        body: 'Web Server `192.168.1.50` operates with a default TCP backlog size of 1024 entries.',
      },
      {
        id: 's2',
        title: 'Launch High-Volume SYN Flood',
        body: 'Transmit 10,000 SYN packets per second from the Payload Console.',
      },
      {
        id: 's3',
        title: 'Observe Resource Exhaustion on Metrics Chart',
        body: 'Check the Metrics Chart in the Visualizer: backlog saturation hits 100% and latency spikes to 4,500ms, triggering Denial of Service.',
      },
      {
        id: 's4',
        title: 'Activate Kernel SYN Cookies & Ingress Rate Limiting',
        body: 'Enable SYN Cookies or Ingress Rate Limiting in Defense Controls to neutralize resource starvation.',
      },
    ],
    hints: [
      "SYN floods exhaust server memory by leaving TCP connections in the half-open `SYN_RECV` state.",
      "Check the real-time throughput and backlog charts in the Visualizer panel.",
      "SYN Cookies allow a server to handle connections without allocating kernel backlog state.",
    ],
    glossary: {
      'TCP Backlog Queue': 'A kernel data structure holding connection state for half-open sockets awaiting completion of the 3-way handshake.',
      'SYN Cookie': 'A technique where initial sequence numbers are computed as a cryptographic hash of connection parameters, avoiding server memory allocation.',
      'Denial of Service (DoS)': 'An attack aimed at making a machine or network resource unavailable to its intended users.',
    },
    caseStudy: {
      title: 'Panix First Commercial ISP SYN Flood (1996)',
      summary:
        'In September 1996, the world’s oldest commercial ISP (Panix in New York) was crippled for over a week by a barrage of 150 SYN packets per second. This historic attack prompted the invention of SYN Cookies by D. J. Bernstein.',
    },
  },
  target: {
    type: 'network',
    config: {
      targetIp: '192.168.1.50',
      backlogLimit: 1024,
    },
  },
  attack: {
    inputs: [
      {
        id: 'packetRate',
        label: 'SYN Flood Velocity (pkts/sec)',
        type: 'text',
        placeholder: 'e.g. 10000',
        defaultValue: '10000',
      },
    ],
    run: (input, defenses) => simulateSynFlood(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'syn-cookies',
      name: 'Kernel SYN Cookies (net.ipv4.tcp_syncookies)',
      description: 'Encodes connection state into initial sequence numbers (ISNs), eliminating connection table memory allocation.',
      effect: 'Server handles unlimited half-open connections without allocating kernel backlog memory.',
    },
    {
      id: 'rate-limiting',
      name: 'Ingress SYN Rate Limiting & Filter',
      description: 'Limits incoming TCP SYN packets at the firewall to 500 packets/sec per subnet.',
      effect: 'Drops abusive SYN packets at the network edge before they reach the server operating system.',
    },
  ],
  codeCompare: {
    language: 'sysctl',
    vulnerable: `# VULNERABLE: Default Linux kernel networking configuration
# SYN cookies disabled; small backlog limits
net.ipv4.tcp_syncookies = 0
net.ipv4.tcp_max_syn_backlog = 1024
net.ipv4.tcp_synack_retries = 5`,
    fixed: `# DEFENDED: Hardened kernel network parameters
# Enable SYN cookies to eliminate backlog memory exhaustion
net.ipv4.tcp_syncookies = 1

# Increase half-open connection table capacity
net.ipv4.tcp_max_syn_backlog = 65536

# Reduce SYN-ACK retry timeout to drop dead half-open sockets faster
net.ipv4.tcp_synack_retries = 2`,
  },
  explainer: {
    whyItWorked:
      "Because the target server allocated a dedicated Transmission Control Block (TCB) for every incoming SYN packet and retained it while waiting for an ACK, transmitting thousands of spoofed SYNs saturated the 1024-entry queue in under a tenth of a second.",
    howDefenseHelps:
      "SYN Cookies discard the requirement to store half-open state in RAM. The server constructs the initial sequence number from a cryptographic hash of the client IP, client port, and secret key. Only when the client returns a valid ACK is the socket allocated.",
  },
  quiz: [
    {
      question: "How do SYN Cookies prevent server memory exhaustion during a SYN flood?",
      options: [
        "They drop all incoming TCP traffic permanently",
        "They encode connection parameters into the SYN-ACK initial sequence number without storing state in memory",
        "They require users to solve a visual CAPTCHA at the router",
        "They convert TCP packets into UDP datagrams",
      ],
      answer: 1,
      explanation: "SYN cookies compute the initial sequence number mathematically, delaying connection state memory allocation until the 3-way handshake completes.",
    },
  ],
};
