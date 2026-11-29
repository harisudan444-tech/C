import { Scenario } from '@/engine/types';
import { simulatePortScan } from '@/simulators/networkSim';

export const portScanScenario: Scenario = {
  id: 'port-scan',
  title: 'Port Scanning & Network Reconnaissance',
  category: 'network',
  difficulty: 'beginner',
  mode: 'H',
  tags: {
    mitre: 'T1046',
    cwe: 'CWE-200',
    owasp: 'A05:2021-Security Misconfiguration',
  },
  summary:
    'Probe target IP addresses with half-open TCP SYN sequences to map active services, exposed database listeners, and unhardened management daemons.',
  lesson: {
    concept: `
### What is Port Scanning & Network Reconnaissance?
Port scanning (MITRE ATT&CK T1046) is the foundational discovery phase of almost every network cyberattack.

An attacker transmits sequence packets (typically TCP SYN or UDP probes) to a range of port numbers on a target host or subnet. By observing the responses:
- **SYN/ACK received**: The port is **OPEN** and listening for connections.
- **RST received**: The port is **CLOSED** (no service listening, but the host is live).
- **No response / Timeout**: The port is **FILTERED** by a stateful firewall or packet filter dropping the traffic.

---

### The TCP SYN "Half-Open" Stealth Scan
In a standard 3-way handshake:
1. Client sends \`SYN\`.
2. Server responds \`SYN-ACK\`.
3. Client sends \`ACK\` (connection established and logged by application).

In a **SYN scan (nmap \`-sS\`)**, the scanner sends \`RST\` immediately after receiving \`SYN-ACK\`. Because the connection was never fully established, many legacy services and application logs fail to record the interaction!
    `,
    steps: [
      {
        id: 's1',
        title: 'Review Target Host & Subnet',
        body: 'Examine target web server `192.168.1.50` on the network topology diagram.',
      },
      {
        id: 's2',
        title: 'Execute TCP SYN Scan',
        body: 'Scan default high-risk ports (`21, 22, 80, 443, 3306, 8080`) from the Payload Console.',
      },
      {
        id: 's3',
        title: 'Inspect Discovered Services',
        body: 'Notice that without a firewall, MySQL (3306), vsftpd (21), and Admin (8080) are exposed to the subnet.',
      },
      {
        id: 's4',
        title: 'Activate Stateful Firewall Filtering',
        body: 'Enable Firewall Port Filtering or Close Unused Ports in Defense Controls to drop unauthorized probes.',
      },
    ],
    hints: [
      "SYN scans send TCP SYN packets and wait for SYN-ACK to determine if a port is open.",
      "Ports 21 (FTP), 22 (SSH), 80 (HTTP), and 3306 (MySQL) are common reconnaissance targets.",
      "A default-deny firewall rule drops unauthorized probe packets with zero reply.",
    ],
    glossary: {
      'TCP 3-Way Handshake': 'The SYN -> SYN-ACK -> ACK protocol negotiation establishing a TCP connection.',
      'Half-Open Scan': 'A port scan that tears down the connection with RST before completing the final ACK.',
      'Default-Deny Rule': 'A firewall configuration that blocks all traffic unless explicitly permitted.',
    },
    caseStudy: {
      title: 'Target Corporation Breach Reconnaissance (2013)',
      summary:
        'Attackers used port scanning across Target’s internal network to discover unsegmented HVAC control systems and point-of-sale terminal management servers, eventually compromising 40 million credit card records.',
    },
  },
  target: {
    type: 'network',
    config: {
      targetIp: '192.168.1.50',
      subnet: '192.168.1.0/24',
    },
  },
  attack: {
    inputs: [
      {
        id: 'ports',
        label: 'Target Ports to Scan',
        type: 'text',
        placeholder: 'e.g. 21,22,80,443,3306,8080',
        defaultValue: '21,22,80,443,3306,8080',
      },
    ],
    run: (input, defenses) => simulatePortScan(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'firewall-filtering',
      name: 'Stateful Firewall Port Filtering (Default-Deny)',
      description: 'Enforces ingress firewall rules dropping unsolicited SYN packets on non-public ports.',
      effect: 'Probes timeout with 0 response; all non-public ports appear stealth filtered.',
    },
    {
      id: 'closed-ports',
      name: 'Service Hardening & Port Minimization',
      description: 'Disables unneeded daemon services (FTP, remote MySQL, debug ports).',
      effect: 'Closes non-essential ports, minimizing exposed surface to only essential web ports (80/443).',
    },
  ],
  codeCompare: {
    language: 'bash',
    vulnerable: `# VULNERABLE: Permissive default-allow iptables configuration
# All incoming TCP connections accepted on all ports!
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT

# Database and FTP exposed to entire local network
systemctl start vsftpd
systemctl start mysql`,
    fixed: `# DEFENDED: Hardened default-deny firewall with strict port whitelisting
# Set default drop policy on incoming connections
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# Allow established connections & loopback
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT

# Allow strictly HTTP and HTTPS public web traffic
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT

# Restrict SSH (22) to administrative bastion jump host
iptables -A INPUT -p tcp -s 10.0.50.5 --dport 22 -j ACCEPT`,
  },
  explainer: {
    whyItWorked:
      "Because the target host lacked ingress firewall access control lists (ACLs) and ran unnecessary background daemons, the scanner’s TCP SYN packets received SYN-ACK responses on ports 21, 3306, and 8080, exposing the internal software stack.",
    howDefenseHelps:
      "A default-deny firewall rule silently discards SYN packets destined for unauthorized ports. The attacker receives no acknowledgment, leaving them blind to what services run on the machine.",
  },
  quiz: [
    {
      question: "In a TCP SYN half-open port scan, what response from the target indicates that a port is OPEN?",
      options: ["TCP RST (Reset)", "TCP SYN-ACK", "ICMP Destination Unreachable", "HTTP 200 OK"],
      answer: 1,
      explanation: "A TCP SYN-ACK response confirms that a listening daemon accepted the initial synchronization request.",
    },
    {
      question: "What security principle recommends closing all ports and services not strictly required for business operations?",
      options: ["Defense in Depth", "Principle of Least Privilege / Attack Surface Reduction", "Symmetric Encryption", "Port Forwarding"],
      answer: 1,
      explanation: "Attack Surface Reduction mandates disabling unused network listeners to eliminate vectors of potential compromise.",
    },
  ],
};
