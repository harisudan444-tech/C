import { Scenario } from '@/engine/types';

/**
 * Dummy Demo Scenario for Engine, Stepping, and Defense Verification
 * Conforms to PROJECT_SPEC.md Sections 5 & 10 (Phase 2)
 */
export const dummyDemoScenario: Scenario = {
  id: 'dummy-demo',
  title: 'Engine Step & Defense Verification Lab',
  category: 'network',
  difficulty: 'beginner',
  mode: 'G',
  tags: {
    mitre: 'T1046',
    cwe: 'CWE-200',
    owasp: 'A05:2021-Security Misconfiguration',
  },
  summary: 'A reference multi-step lab designed to prove deterministic step-forward, step-back, replay, and real-time defense state remediation.',

  lesson: {
    concept: `
### Scenario Engine Verification
This sandbox scenario verifies the deterministic event bus and step controller engine:

1. **Step Controller**: Advance step-by-step or press Play to watch steps cycle deterministically.
2. **Event Bus Timeline**: Each step emits typed visualization events with discrete timestamps.
3. **Defense Re-evaluation**: Toggling a defense switch immediately re-runs the attack model, changing the outcome from **Attacker Compromise** to **Defender Blocked**.
    `,
    steps: [
      {
        id: 'step-1',
        title: 'Reconnaissance Ping Sweep',
        body: 'Attacker node broadcasts ICMP echo requests to identify active network interfaces.',
      },
      {
        id: 'step-2',
        title: 'Port Enumeration & SYN Probe',
        body: 'Attacker transmits half-open TCP SYN packets targeting service ports 80 and 443.',
      },
      {
        id: 'step-3',
        title: 'Perimeter Rule Interception',
        body: 'Gateway inspects incoming packets against configured access control lists (ACLs).',
      },
      {
        id: 'step-4',
        title: 'Target Ingress & Inspection',
        body: 'Packets traverse the perimeter and reach the target application container.',
      },
      {
        id: 'step-5',
        title: 'Breach / Remediation State',
        body: 'Target evaluates packet payload: either security compromise or defensive quarantine.',
      },
    ],
    hints: [
      'Click the Play (▶) button in the Step Controls bar to watch the timeline advance automatically.',
      'Use the Speed buttons (0.5x, 1x, 2x) to change playback velocity.',
      'Toggle the Strict Ingress ACL defense switch to observe immediate attack remediation.',
    ],
    glossary: {
      'Step Controller': 'Engine component governing discrete temporal navigation across simulation phases.',
      'Deterministic Replay': 'Replaying recorded events yields the exact same state and ordering every time.',
      'Defense State': 'Reactive boolean toggles that immediately re-execute the simulation model.',
    },
    caseStudy: {
      title: 'Stateful Firewall Verification Benchmark',
      summary: 'Automated test scenarios simulate adversarial progression across state machines to validate firewall and IPS drop logic.',
    },
  },

  target: {
    type: 'network',
    config: {
      subnet: '192.168.1.0/24',
      gateway: '192.168.1.1',
      targetHost: '192.168.1.50',
    },
  },

  attack: {
    inputs: [
      {
        id: 'probeSpeed',
        label: 'Scan Velocity (packets/sec)',
        type: 'number',
        placeholder: '100',
        defaultValue: '100',
      },
      {
        id: 'targetPort',
        label: 'Target Destination Port',
        type: 'select',
        defaultValue: '80',
        options: [
          { label: 'HTTP (Port 80)', value: '80' },
          { label: 'HTTPS (Port 443)', value: '443' },
          { label: 'SSH (Port 22)', value: '22' },
        ],
      },
    ],
    run: (_input, defenses) => {
      const isAclActive = !!defenses['strict-acl'];
      const isIpsActive = !!defenses['anomaly-ips'];
      const isDefended = isAclActive || isIpsActive;

      if (isDefended) {
        return {
          success: false,
          summary: isAclActive
            ? 'Blocked: Strict Ingress ACL dropped unauthorized SYN probe at Gateway.'
            : 'Blocked: Behavioral Anomaly IPS detected rate spike and quarantined host.',
          logs: [
            '[STEP 1] Attacker ICMP sweep detected.',
            '[STEP 2] TCP SYN probe received at perimeter gateway.',
            isAclActive
              ? '[DEFENSE] Strict Ingress ACL rule matched: Packet DROP. No socket established.'
              : '[DEFENSE] Behavioral IPS threshold exceeded: Host 192.168.1.100 isolated.',
            '[INFO] Target 192.168.1.50 remains completely uncompromised.',
          ],
          events: [
            { t: 0, type: 'packet', from: 'attacker', to: 'gateway', label: 'ICMP Sweep', malicious: true },
            { t: 1, type: 'packet', from: 'attacker', to: 'gateway', label: 'TCP SYN:80', malicious: true },
            { t: 2, type: 'node-state', node: 'gateway', state: 'protected' },
            { t: 3, type: 'log', level: 'info', message: 'Defensive rule dropped probe packet.' },
            { t: 4, type: 'node-state', node: 'target', state: 'normal' },
          ],
        };
      }

      // Attack succeeds without defenses
      return {
        success: true,
        summary: 'Breach Succeeded: Open perimeter permitted SYN probe traversal. Target compromised.',
        logs: [
          '[STEP 1] Attacker ping sweep identified live host 192.168.1.50.',
          '[STEP 2] TCP SYN scan discovered port 80/TCP listening.',
          '[STEP 3] Perimeter ACL is default-allow: Forwarding packet to target.',
          '[STEP 4] TCP 3-way handshake established with target application.',
          '[ALERT] Target node breached: Unauthorized command execution.',
        ],
        events: [
          { t: 0, type: 'packet', from: 'attacker', to: 'gateway', label: 'ICMP Sweep', malicious: true },
          { t: 1, type: 'packet', from: 'attacker', to: 'gateway', label: 'TCP SYN:80', malicious: true },
          { t: 2, type: 'node-state', node: 'gateway', state: 'suspicious' },
          { t: 3, type: 'packet', from: 'gateway', to: 'target', label: 'Forwarded Stream', malicious: true },
          { t: 4, type: 'node-state', node: 'target', state: 'compromised' },
          { t: 5, type: 'metric', name: 'Gateway Connections', value: 250 },
          { t: 6, type: 'log', level: 'alert', message: 'Target node breached: Administrator shell spawned.' },
        ],
      };
    },
    successCondition: (res) => res.success,
    events: [
      { t: 0, type: 'packet', from: 'attacker', to: 'gateway', label: 'Baseline Ping', malicious: false },
      { t: 1, type: 'node-state', node: 'gateway', state: 'normal' },
      { t: 2, type: 'log', level: 'info', message: 'Engine ready. Run attack or advance step controller.' },
    ],
  },

  defenses: [
    {
      id: 'strict-acl',
      name: 'Strict Ingress ACL & Drop Unsolicited SYN',
      description: 'Enforces default-deny on unlisted ports at the gateway firewall boundary.',
      effect: 'Silently drops unauthorized inbound connection requests.',
    },
    {
      id: 'anomaly-ips',
      name: 'Behavioral Anomaly IPS Inspection',
      description: 'Monitors packet frequency and rate-limits scanning velocity.',
      effect: 'Automatically adds attacking IP to dynamic drop table for 60 seconds.',
    },
  ],

  codeCompare: {
    language: 'bash',
    vulnerable: `# VULNERABLE: Default Allow Gateway Rules
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
# All incoming packets traverse unimpeded`,
    fixed: `# DEFENDED: Stateful Drop & Default-Deny ACL
iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -p tcp --dport 443 -j ACCEPT
# Unsolicited SYN sweeps are immediately dropped`,
  },

  explainer: {
    whyItWorked: 'Without an active stateful firewall or ingress access control list, the gateway forwarded unverified connection probes directly to internal application services.',
    howDefenseHelps: 'Stateful ingress filtering enforces zero-trust default-deny rules, terminating unauthorized probe sequences before packets ever reach target internal hosts.',
  },

  quiz: [
    {
      question: 'What is the primary benefit of stateful packet inspection over stateless filtering?',
      options: [
        'It tracks connection state (SYN/ACK sequence) to distinguish legitimate replies from unsolicited probes',
        'It encrypts all cleartext traffic across the entire subnet',
        'It runs faster than stateless filtering in all circumstances',
        'It replaces the need for user passwords',
      ],
      answer: 0,
      explanation: 'Stateful inspection monitors active TCP sessions so it can automatically permit return traffic while dropping unsolicited inbound connection attempts.',
    },
  ],
};
