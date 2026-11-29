import { DefenseState, VizEvent, SimulationResult } from '@/engine/types';

export interface PacketDetail {
  id: string;
  timestamp: number;
  from: string;
  to: string;
  protocol: 'TCP' | 'UDP' | 'ARP' | 'ICMP' | 'DNS' | 'HTTP' | 'HTTPS';
  srcIp: string;
  dstIp: string;
  srcMac: string;
  dstMac: string;
  srcPort?: number;
  dstPort?: number;
  tcpFlags?: string[];
  payload: string;
  malicious?: boolean;
  blocked?: boolean;
}

export interface NetworkSimulationResult extends SimulationResult {
  packets: PacketDetail[];
  metricsData: { time: string; throughput: number; latency: number; dropped: number }[];
}

// -------------------------------------------------------------
// 1. Port Scanning & Reconnaissance Simulator
// -------------------------------------------------------------
export function simulatePortScan(
  input: { ports?: string } | unknown,
  defenses: DefenseState = {}
): NetworkSimulationResult {
  const { ports = '21,22,80,443,3306,8080' } = (input as { ports?: string }) || {};

  const isFirewallFiltering = !!defenses['firewall-filtering'];
  const isCloseUnusedPorts = !!defenses['closed-ports'];

  const logs: string[] = [
    `[RECON] Attacker initiating TCP SYN half-open port scan against 192.168.1.50`,
    `[PROBES] Target ports specified: ${ports}`,
  ];
  const events: VizEvent[] = [];
  const packets: PacketDetail[] = [];

  const portList = ports
    .split(',')
    .map((p) => parseInt(p.trim(), 10))
    .filter((p) => !isNaN(p));

  if (isFirewallFiltering) {
    logs.push(`[DEFENSE: Firewall Filtering] Stateful packet inspection dropping incoming unsolicited SYN probes.`);
    logs.push(`[STATUS] All probe packets dropped with 0 response. Target appears invisible (Stealth Filtered).`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'firewall', label: 'TCP SYN Scan Probes', malicious: true },
      { t: 1, type: 'node-state', node: 'firewall', state: 'protected' },
      { t: 2, type: 'node-state', node: 'web-server', state: 'protected' },
      { t: 3, type: 'metric', name: 'Dropped Packets', value: portList.length },
      { t: 4, type: 'log', level: 'alert', message: 'Port scan blocked: Ingress ACL dropped all SYN probes.' }
    );

    packets.push({
      id: 'pkt-scan-blocked',
      timestamp: Date.now(),
      from: 'attacker',
      to: 'firewall',
      protocol: 'TCP',
      srcIp: '192.168.1.100',
      dstIp: '192.168.1.50',
      srcMac: '00:0c:29:aa:bb:cc',
      dstMac: '00:50:56:01:02:03',
      srcPort: 49152,
      dstPort: 80,
      tcpFlags: ['SYN'],
      payload: 'TCP SYN Probe (Stealth Scan)',
      malicious: true,
      blocked: true,
    });

    return {
      success: false,
      summary: 'Blocked: Stateful firewall silently dropped port scan probes. No open services revealed.',
      logs,
      events,
      packets,
      metricsData: [
        { time: '0s', throughput: 10, latency: 2, dropped: 0 },
        { time: '1s', throughput: 85, latency: 15, dropped: portList.length },
        { time: '2s', throughput: 5, latency: 2, dropped: portList.length },
      ],
    };
  }

  if (isCloseUnusedPorts) {
    logs.push(`[DEFENSE: Port Hardening] Non-essential services disabled. Only Ports 80 & 443 active.`);
    logs.push(`[STATUS] Exposed surface restricted to hardened web ports.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'firewall', label: 'TCP SYN Scan', malicious: true },
      { t: 1, type: 'packet', from: 'firewall', to: 'web-server', label: 'Allowed Web Ports (80/443)', malicious: false },
      { t: 2, type: 'node-state', node: 'web-server', state: 'normal' },
      { t: 3, type: 'log', level: 'info', message: 'Hardened ports minimized attack surface.' }
    );

    return {
      success: false,
      summary: 'Mitigated: Unused ports (21, 3306, 8080) were closed. Only authorized web ports responded.',
      logs,
      events,
      packets,
      metricsData: [
        { time: '0s', throughput: 10, latency: 2, dropped: 0 },
        { time: '1s', throughput: 40, latency: 5, dropped: 4 },
        { time: '2s', throughput: 10, latency: 2, dropped: 4 },
      ],
    };
  }

  // Vulnerable Execution
  logs.push(`[VULNERABLE RECON] Target firewall permits all incoming TCP connections without filtering.`);
  logs.push(`[EXPOSED] Discovered open ports on 192.168.1.50:`);
  logs.push(` - Port 21/tcp: Open (vsftpd 2.3.4 - backdoor vulnerable)`);
  logs.push(` - Port 22/tcp: Open (OpenSSH 7.4)`);
  logs.push(` - Port 80/tcp: Open (Apache/2.4.29)`);
  logs.push(` - Port 3306/tcp: Open (MySQL 5.7 - exposed to subnet!)`);
  logs.push(` - Port 8080/tcp: Open (Admin Management Console)`);

  events.push(
    { t: 0, type: 'packet', from: 'attacker', to: 'firewall', label: 'SYN Scan Probes (21,22,80,3306)', malicious: true },
    { t: 1, type: 'packet', from: 'firewall', to: 'web-server', label: 'Forwarded SYN Probes', malicious: true },
    { t: 2, type: 'node-state', node: 'firewall', state: 'suspicious' },
    { t: 3, type: 'node-state', node: 'web-server', state: 'compromised' },
    { t: 4, type: 'metric', name: 'Open Ports Discovered', value: 5 },
    { t: 5, type: 'log', level: 'alert', message: 'Reconnaissance successful: 5 open ports including MySQL and FTP exposed!' }
  );

  packets.push({
    id: 'pkt-scan-open',
    timestamp: Date.now(),
    from: 'attacker',
    to: 'web-server',
    protocol: 'TCP',
    srcIp: '192.168.1.100',
    dstIp: '192.168.1.50',
    srcMac: '00:0c:29:aa:bb:cc',
    dstMac: '00:50:56:01:02:03',
    srcPort: 54321,
    dstPort: 3306,
    tcpFlags: ['SYN', 'ACK'],
    payload: 'MySQL 5.7 Protocol Handshake Greeting',
    malicious: true,
  });

  return {
    success: true,
    summary: 'Exploit Successful: Port scan exposed 5 open services (MySQL 3306, FTP 21, Admin 8080) on 192.168.1.50!',
    logs,
    events,
    packets,
    metricsData: [
      { time: '0s', throughput: 15, latency: 2, dropped: 0 },
      { time: '1s', throughput: 95, latency: 22, dropped: 0 },
      { time: '2s', throughput: 110, latency: 28, dropped: 0 },
    ],
  };
}

// -------------------------------------------------------------
// 2. Packet Sniffing Simulator
// -------------------------------------------------------------
export function simulatePacketSniffing(
  input: { interfaceName?: string } | unknown,
  defenses: DefenseState = {}
): NetworkSimulationResult {
  const isTls = !!defenses['enforce-tls'];

  const logs: string[] = [
    `[SNIFFER] Attacker monitoring network interface eth0 in promiscuous mode`,
    `[TRAFFIC] Capturing local broadcast & unencrypted subnet transit packets...`,
  ];
  const events: VizEvent[] = [];
  const packets: PacketDetail[] = [];

  if (isTls) {
    logs.push(`[DEFENSE: TLS Encryption] Traffic encrypted with TLS 1.3 (Cipher: TLS_AES_256_GCM_SHA384).`);
    logs.push(`[SNIFFER OUTPUT] Packet captured: 1420 bytes of high-entropy binary ciphertext.`);
    logs.push(`[SECURITY] Plaintext credentials completely hidden from eavesdroppers.`);

    events.push(
      { t: 0, type: 'packet', from: 'client', to: 'switch', label: 'TLS 1.3 Encrypted Packet', malicious: false },
      { t: 1, type: 'packet', from: 'switch', to: 'web-server', label: 'HTTPS Flow (Port 443)', malicious: false },
      { t: 2, type: 'node-state', node: 'web-server', state: 'protected' },
      { t: 3, type: 'log', level: 'info', message: 'End-to-end TLS encryption defeated packet sniffing.' }
    );

    packets.push({
      id: 'pkt-tls-enc',
      timestamp: Date.now(),
      from: 'client',
      to: 'web-server',
      protocol: 'HTTPS',
      srcIp: '192.168.1.10',
      dstIp: '192.168.1.50',
      srcMac: '00:11:22:33:44:55',
      dstMac: '00:50:56:01:02:03',
      srcPort: 52140,
      dstPort: 443,
      tcpFlags: ['PSH', 'ACK'],
      payload: '17 03 03 00 80 (Encrypted TLS Application Data: c3 a8 91 42 09...)',
      malicious: false,
    });

    return {
      success: false,
      summary: 'Blocked: End-to-end TLS 1.3 encryption prevented plaintext credential extraction.',
      logs,
      events,
      packets,
      metricsData: [
        { time: '0s', throughput: 25, latency: 3, dropped: 0 },
        { time: '1s', throughput: 45, latency: 4, dropped: 0 },
      ],
    };
  }

  // Vulnerable Execution
  logs.push(`[VULNERABLE TRAFFIC] Client communicating over unencrypted HTTP (Port 80).`);
  logs.push(`[SNIFFER EXFIL] Reconstructed HTTP POST /api/v1/login:`);
  logs.push(`  > Host: internal.local`);
  logs.push(`  > Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQh`);
  logs.push(`  > Decoded Credentials: Username="admin", Password="SuperSecretPassword!"`);

  events.push(
    { t: 0, type: 'packet', from: 'client', to: 'switch', label: 'Plaintext HTTP POST', malicious: true },
    { t: 1, type: 'packet', from: 'switch', to: 'attacker', label: 'Promiscuous Copy to Sniffer', malicious: true },
    { t: 2, type: 'node-state', node: 'client', state: 'suspicious' },
    { t: 3, type: 'node-state', node: 'attacker', state: 'compromised' },
    { t: 4, type: 'log', level: 'alert', message: 'Cleartext HTTP credentials intercepted via promiscuous sniffing!' }
  );

  packets.push({
    id: 'pkt-http-sniff',
    timestamp: Date.now(),
    from: 'client',
    to: 'web-server',
    protocol: 'HTTP',
    srcIp: '192.168.1.10',
    dstIp: '192.168.1.50',
    srcMac: '00:11:22:33:44:55',
    dstMac: '00:50:56:01:02:03',
    srcPort: 51234,
    dstPort: 80,
    tcpFlags: ['PSH', 'ACK'],
    payload: 'POST /login HTTP/1.1\\r\\nAuthorization: Basic YWRtaW46U3VwZXJTZWNyZXQh\\r\\n\\r\\nusername=admin&password=SuperSecretPassword!',
    malicious: true,
  });

  return {
    success: true,
    summary: 'Exploit Successful: Sniffed plaintext HTTP credentials (admin:SuperSecretPassword!) on port 80!',
    logs,
    events,
    packets,
    metricsData: [
      { time: '0s', throughput: 30, latency: 2, dropped: 0 },
      { time: '1s', throughput: 60, latency: 3, dropped: 0 },
    ],
  };
}

// -------------------------------------------------------------
// 3. ARP Spoofing & MITM Simulator
// -------------------------------------------------------------
export function simulateArpSpoofing(
  input: { targetIp?: string } | unknown,
  defenses: DefenseState = {}
): NetworkSimulationResult {
  const isStaticArp = !!defenses['static-arp'];
  const isDai = !!defenses['dai'];

  const logs: string[] = [
    `[ARP ATTACK] Attacker transmitting unsolicited gratuitous ARP replies:`,
    `  "192.168.1.1 (Gateway) is-at 00:0c:29:aa:bb:cc (Attacker MAC)"`,
  ];
  const events: VizEvent[] = [];
  const packets: PacketDetail[] = [];

  if (isDai) {
    logs.push(`[DEFENSE: Dynamic ARP Inspection] Switch checking ARP reply against DHCP Snooping database.`);
    logs.push(`[SWITCH SECURITY] REJECTED: IP 192.168.1.1 is already bound to legitimate Gateway MAC.`);
    logs.push(`[ACTION] Rogue ARP packet dropped at Switch Port 3. Port security alert logged.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'switch', label: 'Gratuitous ARP (Spoofed)', malicious: true },
      { t: 1, type: 'node-state', node: 'switch', state: 'protected' },
      { t: 2, type: 'log', level: 'alert', message: 'Dynamic ARP Inspection (DAI) dropped spoofed ARP reply.' }
    );

    return {
      success: false,
      summary: 'Blocked: Dynamic ARP Inspection (DAI) on switch dropped spoofed ARP packets.',
      logs,
      events,
      packets,
      metricsData: [{ time: '0s', throughput: 5, latency: 1, dropped: 1 }],
    };
  }

  if (isStaticArp) {
    logs.push(`[DEFENSE: Static ARP Table] Client has static mapping: 192.168.1.1 -> 00:50:56:01:02:03.`);
    logs.push(`[CLIENT OS] Dynamic ARP update ignored. Static binding immutable.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'client', label: 'Spoofed ARP Reply', malicious: true },
      { t: 1, type: 'node-state', node: 'client', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'Static ARP table configuration prevented cache poisoning.' }
    );

    return {
      success: false,
      summary: 'Blocked: Static ARP entries prevented client cache poison.',
      logs,
      events,
      packets,
      metricsData: [{ time: '0s', throughput: 5, latency: 1, dropped: 0 }],
    };
  }

  // Vulnerable Execution
  logs.push(`[VULNERABLE PROTOCOL] Client and Gateway accept unauthenticated ARP reply.`);
  logs.push(`[POISONED] Client ARP cache updated: 192.168.1.1 -> 00:0c:29:aa:bb:cc (Attacker).`);
  logs.push(`[MITM ACTIVE] All outbound traffic from Client now routes through Attacker machine!`);

  events.push(
    { t: 0, type: 'packet', from: 'attacker', to: 'switch', label: 'Gratuitous ARP Reply', malicious: true },
    { t: 1, type: 'packet', from: 'switch', to: 'client', label: 'Poisoned ARP Cache Update', malicious: true },
    { t: 2, type: 'node-state', node: 'switch', state: 'suspicious' },
    { t: 3, type: 'node-state', node: 'client', state: 'compromised' },
    { t: 4, type: 'node-state', node: 'attacker', state: 'compromised' },
    { t: 5, type: 'log', level: 'alert', message: 'ARP poisoning successful: Man-In-The-Middle established!' }
  );

  packets.push({
    id: 'pkt-arp-poison',
    timestamp: Date.now(),
    from: 'attacker',
    to: 'client',
    protocol: 'ARP',
    srcIp: '192.168.1.1',
    dstIp: '192.168.1.10',
    srcMac: '00:0c:29:aa:bb:cc',
    dstMac: '00:11:22:33:44:55',
    payload: 'ARP Reply: 192.168.1.1 is at 00:0c:29:aa:bb:cc',
    malicious: true,
  });

  return {
    success: true,
    summary: 'Exploit Successful: Client ARP cache poisoned. Attacker positioned as Man-In-The-Middle!',
    logs,
    events,
    packets,
    metricsData: [
      { time: '0s', throughput: 20, latency: 2, dropped: 0 },
      { time: '1s', throughput: 80, latency: 18, dropped: 0 },
    ],
  };
}

// -------------------------------------------------------------
// 4. DNS Spoofing / Cache Poisoning Simulator
// -------------------------------------------------------------
export function simulateDnsSpoofing(
  input: { targetDomain?: string } | unknown,
  defenses: DefenseState = {}
): NetworkSimulationResult {
  const isDnssec = !!defenses['dnssec'];
  const isTrustedResolvers = !!defenses['trusted-resolvers'];

  const logs: string[] = [
    `[DNS QUERY] Client querying recursive resolver for "secure-bank.internal"`,
    `[FORGED RESPONSE] Attacker racing to inject spoofed UDP DNS response:`,
    `  "secure-bank.internal -> 192.168.1.100 (Attacker IP)"`,
  ];
  const events: VizEvent[] = [];
  const packets: PacketDetail[] = [];

  if (isDnssec) {
    logs.push(`[DEFENSE: DNSSEC] Resolver checking RRSIG cryptographic signature against root trust anchor.`);
    logs.push(`[VALIDATION FAILED] Forged UDP response lacks valid cryptographic DNSSEC signature.`);
    logs.push(`[SECURITY ACTION] Response rejected with SERVFAIL; client spared from malicious redirection.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'dns-server', label: 'Spoofed DNS UDP Response', malicious: true },
      { t: 1, type: 'node-state', node: 'dns-server', state: 'protected' },
      { t: 2, type: 'log', level: 'alert', message: 'DNSSEC cryptographic signature mismatch: Spoofed record dropped.' }
    );

    return {
      success: false,
      summary: 'Blocked: DNSSEC cryptographic signature verification rejected spoofed record.',
      logs,
      events,
      packets,
      metricsData: [{ time: '0s', throughput: 10, latency: 5, dropped: 1 }],
    };
  }

  if (isTrustedResolvers) {
    logs.push(`[DEFENSE: DoH/DoT Pinning] Client queries encrypted via DNS-over-HTTPS (DoH).`);
    logs.push(`[NETWORK] Local unencrypted UDP DNS packets ignored by client stub resolver.`);

    events.push(
      { t: 0, type: 'packet', from: 'client', to: 'dns-server', label: 'Encrypted DoH Query', malicious: false },
      { t: 1, type: 'node-state', node: 'dns-server', state: 'protected' },
      { t: 2, type: 'log', level: 'info', message: 'Encrypted DNS-over-HTTPS ignored spoofed local UDP response.' }
    );

    return {
      success: false,
      summary: 'Blocked: Pinned DNS-over-HTTPS ignored unencrypted local spoofing attempts.',
      logs,
      events,
      packets,
      metricsData: [{ time: '0s', throughput: 8, latency: 4, dropped: 0 }],
    };
  }

  // Vulnerable Execution
  logs.push(`[VULNERABLE RESOLVER] Standard UDP DNS without DNSSEC accepted.`);
  logs.push(`[CACHE POISONED] Client DNS cache updated: secure-bank.internal -> 192.168.1.100.`);
  logs.push(`[REDIRECTED] Client browser redirected to Attacker phishing gateway!`);

  events.push(
    { t: 0, type: 'packet', from: 'client', to: 'dns-server', label: 'Standard DNS Query (UDP 53)', malicious: false },
    { t: 1, type: 'packet', from: 'attacker', to: 'client', label: 'Spoofed DNS Response (192.168.1.100)', malicious: true },
    { t: 2, type: 'node-state', node: 'dns-server', state: 'suspicious' },
    { t: 3, type: 'node-state', node: 'client', state: 'compromised' },
    { t: 4, type: 'log', level: 'alert', message: 'DNS cache poisoned: Client redirected to malicious host!' }
  );

  packets.push({
    id: 'pkt-dns-spoof',
    timestamp: Date.now(),
    from: 'attacker',
    to: 'client',
    protocol: 'DNS',
    srcIp: '192.168.1.1',
    dstIp: '192.168.1.10',
    srcMac: '00:0c:29:aa:bb:cc',
    dstMac: '00:11:22:33:44:55',
    srcPort: 53,
    dstPort: 49812,
    payload: 'Standard query response: secure-bank.internal A 192.168.1.100',
    malicious: true,
  });

  return {
    success: true,
    summary: 'Exploit Successful: Client DNS cache poisoned. Traffic redirected to 192.168.1.100!',
    logs,
    events,
    packets,
    metricsData: [
      { time: '0s', throughput: 12, latency: 3, dropped: 0 },
      { time: '1s', throughput: 55, latency: 6, dropped: 0 },
    ],
  };
}

// -------------------------------------------------------------
// 5. SYN Flood DoS Simulator
// -------------------------------------------------------------
export function simulateSynFlood(
  input: { packetRate?: number } | unknown,
  defenses: DefenseState = {}
): NetworkSimulationResult {
  const isSynCookies = !!defenses['syn-cookies'];
  const isRateLimiting = !!defenses['rate-limiting'];

  const logs: string[] = [
    `[DOS ATTACK] Attacker transmitting high-volume TCP SYN flood (10,000 pkts/sec)`,
    `[SPOOFED SOURCES] Randomized source IP addresses (203.0.113.0/24)`,
  ];
  const events: VizEvent[] = [];
  const packets: PacketDetail[] = [];

  if (isSynCookies) {
    logs.push(`[DEFENSE: SYN Cookies] Kernel SYN Cookies active.`);
    logs.push(`[KERNEL MEMORY] No state allocated in TCP connection backlog table.`);
    logs.push(`[RESILIENCE] Legitimate clients continue to complete 3-way handshake with 0 degradation.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'firewall', label: '10,000 SYN/sec Flood', malicious: true },
      { t: 1, type: 'node-state', node: 'firewall', state: 'normal' },
      { t: 2, type: 'node-state', node: 'web-server', state: 'protected' },
      { t: 3, type: 'metric', name: 'SYN Backlog Usage (%)', value: 8 },
      { t: 4, type: 'log', level: 'info', message: 'SYN Cookies encoded connection state into sequence numbers; DoS defeated.' }
    );

    return {
      success: false,
      summary: 'Blocked: Kernel SYN Cookies prevented TCP connection backlog table exhaustion.',
      logs,
      events,
      packets,
      metricsData: [
        { time: '0s', throughput: 200, latency: 4, dropped: 0 },
        { time: '1s', throughput: 850, latency: 6, dropped: 0 },
        { time: '2s', throughput: 900, latency: 6, dropped: 0 },
      ],
    };
  }

  if (isRateLimiting) {
    logs.push(`[DEFENSE: Ingress Rate Limiting] SYN rate limit threshold: 500 pkts/sec.`);
    logs.push(`[FIREWALL ACTION] Dropping 9,500 abusive SYN packets per second.`);

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'firewall', label: '10,000 SYN/sec Flood', malicious: true },
      { t: 1, type: 'node-state', node: 'firewall', state: 'protected' },
      { t: 2, type: 'metric', name: 'Dropped Packets/sec', value: 9500 },
      { t: 3, type: 'log', level: 'warn', message: 'Ingress rate limiting throttled SYN flood traffic.' }
    );

    return {
      success: false,
      summary: 'Blocked: Ingress rate limiting dropped abusive SYN packets at the firewall boundary.',
      logs,
      events,
      packets,
      metricsData: [
        { time: '0s', throughput: 150, latency: 5, dropped: 50 },
        { time: '1s', throughput: 500, latency: 8, dropped: 9500 },
      ],
    };
  }

  // Vulnerable Execution
  logs.push(`[VULNERABLE STACK] Standard TCP backlog size = 1024 entries.`);
  logs.push(`[RESOURCE EXHAUSTION] TCP backlog queue completely filled in 82 milliseconds!`);
  logs.push(`[DENIAL OF SERVICE] Server unable to accept connections; legitimate users receive Connection Timed Out.`);

  events.push(
    { t: 0, type: 'packet', from: 'attacker', to: 'firewall', label: 'SYN Flood', malicious: true },
    { t: 1, type: 'packet', from: 'firewall', to: 'web-server', label: 'Saturating SYN Flood', malicious: true },
    { t: 2, type: 'node-state', node: 'web-server', state: 'compromised' },
    { t: 3, type: 'metric', name: 'SYN Backlog Usage (%)', value: 100 },
    { t: 4, type: 'metric', name: 'Network Latency', value: 4500 },
    { t: 5, type: 'log', level: 'alert', message: 'Denial of Service achieved: TCP connection backlog exhausted!' }
  );

  packets.push({
    id: 'pkt-syn-flood',
    timestamp: Date.now(),
    from: 'attacker',
    to: 'web-server',
    protocol: 'TCP',
    srcIp: '203.0.113.88',
    dstIp: '192.168.1.50',
    srcMac: '00:0c:29:aa:bb:cc',
    dstMac: '00:50:56:01:02:03',
    srcPort: 38291,
    dstPort: 80,
    tcpFlags: ['SYN'],
    payload: 'Raw TCP SYN without completion ACK',
    malicious: true,
  });

  return {
    success: true,
    summary: 'Exploit Successful: TCP backlog queue exhausted. Server dropped 100% of new connections!',
    logs,
    events,
    packets,
    metricsData: [
      { time: '0s', throughput: 100, latency: 5, dropped: 0 },
      { time: '1s', throughput: 1200, latency: 850, dropped: 450 },
      { time: '2s', throughput: 1400, latency: 4500, dropped: 3800 },
    ],
  };
}

// -------------------------------------------------------------
// 6. SSL Stripping Simulator
// -------------------------------------------------------------
export function simulateSslStripping(
  input: { targetSite?: string } | unknown,
  defenses: DefenseState = {}
): NetworkSimulationResult {
  const isHsts = !!defenses['hsts'];

  const logs: string[] = [
    `[SSL STRIP] Attacker MITM proxy intercepting initial HTTP request from victim`,
    `[TARGET] Requesting http://secure-portal.internal`,
  ];
  const events: VizEvent[] = [];
  const packets: PacketDetail[] = [];

  if (isHsts) {
    logs.push(`[DEFENSE: HSTS Enforced] Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.`);
    logs.push(`[BROWSER INTERNAL REWRITE] Browser forces automatic internal rewrite to https:// before sending traffic.`);
    logs.push(`[PROTECTED] No unencrypted HTTP packet ever placed on the wire.`);

    events.push(
      { t: 0, type: 'packet', from: 'client', to: 'firewall', label: 'Strict HTTPS Request (HSTS)', malicious: false },
      { t: 1, type: 'node-state', node: 'client', state: 'protected' },
      { t: 2, type: 'node-state', node: 'web-server', state: 'protected' },
      { t: 3, type: 'log', level: 'info', message: 'HSTS header forced automatic browser upgrade to HTTPS; stripping prevented.' }
    );

    return {
      success: false,
      summary: 'Blocked: HSTS forced browser to use HTTPS only, preventing SSL downgrade.',
      logs,
      events,
      packets,
      metricsData: [{ time: '0s', throughput: 20, latency: 3, dropped: 0 }],
    };
  }

  // Vulnerable Execution
  logs.push(`[VULNERABLE PROTOCOL] Target site does not emit HSTS header.`);
  logs.push(`[STRIP SUCCESSFUL] Proxy communicates with server via HTTPS, but feeds plaintext HTTP to victim!`);
  logs.push(`[LEAK] Intercepted session cookie in cleartext over unencrypted HTTP!`);

  events.push(
    { t: 0, type: 'packet', from: 'client', to: 'attacker', label: 'Plaintext HTTP (Stripped)', malicious: true },
    { t: 1, type: 'packet', from: 'attacker', to: 'web-server', label: 'Upstream HTTPS Proxy', malicious: false },
    { t: 2, type: 'node-state', node: 'client', state: 'compromised' },
    { t: 3, type: 'node-state', node: 'attacker', state: 'compromised' },
    { t: 4, type: 'log', level: 'alert', message: 'SSL Stripping successful: Encrypted session downgraded to plaintext HTTP!' }
  );

  packets.push({
    id: 'pkt-ssl-strip',
    timestamp: Date.now(),
    from: 'client',
    to: 'attacker',
    protocol: 'HTTP',
    srcIp: '192.168.1.10',
    dstIp: '192.168.1.100',
    srcMac: '00:11:22:33:44:55',
    dstMac: '00:0c:29:aa:bb:cc',
    srcPort: 54123,
    dstPort: 80,
    payload: 'GET /account HTTP/1.1\\r\\nHost: secure-portal.internal\\r\\nCookie: secret_auth_token=8f921a',
    malicious: true,
  });

  return {
    success: true,
    summary: 'Exploit Successful: HTTPS downgraded to cleartext HTTP via MITM proxy (SSL Strip)!',
    logs,
    events,
    packets,
    metricsData: [
      { time: '0s', throughput: 15, latency: 3, dropped: 0 },
      { time: '1s', throughput: 45, latency: 12, dropped: 0 },
    ],
  };
}
