import { VizEvent } from '@/engine/types';

export interface RangeNodeData {
  id: string;
  label: string;
  role: string;
  ip: string;
  type: 'attacker' | 'client' | 'switch' | 'router' | 'firewall' | 'dns' | 'web' | 'db';
  status: 'normal' | 'suspicious' | 'compromised' | 'protected';
}

export interface RangeAclRule {
  id: string;
  action: 'ALLOW' | 'DENY';
  srcIp: string; // e.g. "192.168.1.100" or "*"
  dstPort: string; // e.g. "80", "22", or "*"
  protocol: 'TCP' | 'UDP' | 'ICMP' | 'ANY';
  description?: string;
}

export type RangeAttackType = 'port-scan' | 'syn-flood' | 'arp-spoof' | 'brute-force' | 'sqli';

export interface RangeSimulationResult {
  blocked: boolean;
  blockReason?: string;
  packetsSent: number;
  packetsDropped: number;
  events: VizEvent[];
  logs: string[];
  metricsData: { time: string; throughput: number; latency: number; dropped: number }[];
}

export const defaultAclRules: RangeAclRule[] = [
  { id: 'rule-1', action: 'ALLOW', srcIp: '*', dstPort: '443', protocol: 'TCP', description: 'Permit secure HTTPS traffic' },
  { id: 'rule-2', action: 'ALLOW', srcIp: '192.168.1.10', dstPort: '22', protocol: 'TCP', description: 'Permit management SSH from Client PC' },
  { id: 'rule-3', action: 'DENY', srcIp: '192.168.1.100', dstPort: '*', protocol: 'ANY', description: 'Quarantine known adversary IP' },
];

export const rangePresets = {
  enterprise: {
    name: 'Enterprise DMZ Network',
    nodes: [
      { id: 'att-1', label: 'External Attacker', role: 'Adversary Node', ip: '198.51.100.44', type: 'attacker', status: 'normal' },
      { id: 'rtr-1', label: 'Edge Router', role: 'BGP Gateway', ip: '198.51.100.1', type: 'router', status: 'normal' },
      { id: 'fw-1', label: 'Perimeter Firewall', role: 'Stateful Guard', ip: '192.168.1.1', type: 'firewall', status: 'protected' },
      { id: 'sw-1', label: 'DMZ Switch', role: 'VLAN 10 DMZ', ip: '192.168.1.2', type: 'switch', status: 'normal' },
      { id: 'web-1', label: 'Corp Web Server', role: 'NGINX App Host', ip: '192.168.1.50', type: 'web', status: 'normal' },
      { id: 'db-1', label: 'Database Cluster', role: 'Internal MySQL', ip: '192.168.1.80', type: 'db', status: 'normal' },
      { id: 'cli-1', label: 'Admin Workstation', role: 'SecOps Client', ip: '192.168.1.10', type: 'client', status: 'normal' },
    ] as RangeNodeData[],
    edges: [
      { id: 'e1', source: 'att-1', target: 'rtr-1' },
      { id: 'e2', source: 'rtr-1', target: 'fw-1' },
      { id: 'e3', source: 'fw-1', target: 'sw-1' },
      { id: 'e4', source: 'sw-1', target: 'web-1' },
      { id: 'e5', source: 'sw-1', target: 'db-1' },
      { id: 'e6', source: 'sw-1', target: 'cli-1' },
    ],
  },
  flat: {
    name: 'Flat Unsegmented Network',
    nodes: [
      { id: 'att-1', label: 'Attacker Laptop', role: 'Local Malicious Host', ip: '192.168.1.100', type: 'attacker', status: 'normal' },
      { id: 'sw-1', label: 'Office Switch', role: 'Unmanaged Switch', ip: '192.168.1.2', type: 'switch', status: 'normal' },
      { id: 'cli-1', label: 'Client Workstation', role: 'HR PC', ip: '192.168.1.10', type: 'client', status: 'normal' },
      { id: 'web-1', label: 'Internal Intranet', role: 'Web Server', ip: '192.168.1.50', type: 'web', status: 'normal' },
    ] as RangeNodeData[],
    edges: [
      { id: 'e1', source: 'att-1', target: 'sw-1' },
      { id: 'e2', source: 'cli-1', target: 'sw-1' },
      { id: 'e3', source: 'web-1', target: 'sw-1' },
    ],
  },
};

/**
 * Executes a simulated attack across the user's custom cyber range topology,
 * evaluating packet flows against active Firewall ACL rules.
 */
export function runRangeSimulation(
  sourceNode: RangeNodeData,
  targetNode: RangeNodeData,
  attackType: RangeAttackType,
  aclRules: RangeAclRule[]
): RangeSimulationResult {
  const events: VizEvent[] = [];
  const logs: string[] = [];

  // Determine attack target port and protocol
  let targetPort = '80';
  let protocol: 'TCP' | 'UDP' | 'ICMP' = 'TCP';

  if (attackType === 'port-scan') {
    targetPort = '80,22,443';
    protocol = 'TCP';
  } else if (attackType === 'syn-flood') {
    targetPort = '80';
    protocol = 'TCP';
  } else if (attackType === 'arp-spoof') {
    targetPort = '0';
    protocol = 'ICMP';
  } else if (attackType === 'brute-force') {
    targetPort = '22';
    protocol = 'TCP';
  } else if (attackType === 'sqli') {
    targetPort = '80';
    protocol = 'TCP';
  }

  logs.push(`[SIMULATION START] ${sourceNode.label} (${sourceNode.ip}) -> ${targetNode.label} (${targetNode.ip})`);
  logs.push(`[ATTACK TYPE] ${attackType.toUpperCase()} targeting port ${targetPort} (${protocol})`);

  // Check matching ACL rules
  let isBlocked = false;
  let matchingRule: RangeAclRule | undefined;

  for (const rule of aclRules) {
    const srcMatch = rule.srcIp === '*' || rule.srcIp === sourceNode.ip;
    const portMatch = rule.dstPort === '*' || rule.dstPort === targetPort || targetPort.includes(rule.dstPort);
    const protoMatch = rule.protocol === 'ANY' || rule.protocol === protocol;

    if (srcMatch && portMatch && protoMatch) {
      if (rule.action === 'DENY') {
        isBlocked = true;
        matchingRule = rule;
        break;
      }
    }
  }

  const baseMetrics = [
    { time: '14:00', throughput: 12, latency: 1.2, dropped: 0 },
    { time: '14:01', throughput: 45, latency: 2.1, dropped: 0 },
  ];

  if (isBlocked && matchingRule) {
    logs.push(`[FIREWALL GUARD] Traffic DROPPED by ACL Rule: DENY Source=${matchingRule.srcIp} Port=${matchingRule.dstPort} Proto=${matchingRule.protocol}`);
    logs.push(`[RESULT] Attack packets neutralized at security perimeter. Target ${targetNode.label} remained secure.`);

    events.push(
      { t: 0, type: 'packet', from: sourceNode.id, to: 'fw-1', label: `${attackType.toUpperCase()} Probes`, malicious: true },
      { t: 1, type: 'node-state', node: sourceNode.id, state: 'compromised' },
      { t: 2, type: 'node-state', node: targetNode.id, state: 'protected' },
      { t: 3, type: 'metric', name: 'Packets Dropped', value: 120 },
      { t: 4, type: 'log', level: 'alert', message: `ACL drop: ${matchingRule.description || 'Prohibited by policy'}` }
    );

    baseMetrics.push(
      { time: '14:02', throughput: 85, latency: 4.8, dropped: 65 },
      { time: '14:03', throughput: 15, latency: 1.5, dropped: 120 }
    );

    return {
      blocked: true,
      blockReason: `Matched ACL Deny Rule (${matchingRule.description || matchingRule.srcIp})`,
      packetsSent: 120,
      packetsDropped: 120,
      events,
      logs,
      metricsData: baseMetrics,
    };
  }

  // Attack allowed / successful
  logs.push(`[FIREWALL PASS] No matching DENY rules. Attack packets routed directly to ${targetNode.ip}.`);
  logs.push(`[COMPROMISE] ${attackType.toUpperCase()} payload executed successfully against ${targetNode.label}.`);

  events.push(
    { t: 0, type: 'packet', from: sourceNode.id, to: targetNode.id, label: `${attackType.toUpperCase()} Exploit Payload`, malicious: true },
    { t: 1, type: 'node-state', node: sourceNode.id, state: 'compromised' },
    { t: 2, type: 'node-state', node: targetNode.id, state: 'compromised' },
    { t: 3, type: 'metric', name: 'Adversary Throughput', value: 340 },
    { t: 4, type: 'log', level: 'alert', message: `Host compromised by ${attackType} exploit` }
  );

  baseMetrics.push(
    { time: '14:02', throughput: 280, latency: 12.4, dropped: 0 },
    { time: '14:03', throughput: 340, latency: 18.2, dropped: 0 }
  );

  return {
    blocked: false,
    packetsSent: 340,
    packetsDropped: 0,
    events,
    logs,
    metricsData: baseMetrics,
  };
}
