import type { AttackTopologyPreset } from '@/data/attackTopologies';
import {
  AclRule,
  NetworkSimulationState,
  PacketProtocol,
  updateNodeProperties,
} from './networkEngine';
import { MAX_EXFIL_MB } from './telemetryMetrics';

export type SocSeverity = 'info' | 'anomaly' | 'high' | 'critical';
export type SocGrade = 'S' | 'A' | 'B' | 'C';

export interface SocEventRecord {
  id: string;
  timestamp: string;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  protocol: PacketProtocol;
  summary: string;
  payload: string;
  entropyBits: number;
  riskScore: number;
  severity: SocSeverity;
  mitreId?: string;
  isMalicious: boolean;
}

export interface SocHuntSessionState {
  active: boolean;
  slaRemainingSec: number;
  elapsedSec: number;
  events: SocEventRecord[];
  quarantinedIps: string[];
  falsePositives: number;
  contained: boolean;
  mttcSec: number | null;
  dataSavedPercent: number;
  grade: SocGrade | null;
}

export const INITIAL_SLA_SECONDS = 120;

const BENIGN_TEMPLATES = [
  {
    srcIp: '10.20.4.15',
    dstPort: 443,
    protocol: 'HTTPS' as PacketProtocol,
    summary: '200 OK /api/v1/health (K8s liveness probe)',
    payload: 'GET /api/v1/health HTTP/1.1 | User-Agent: kube-probe/1.29',
    entropyBits: 3.4,
    riskScore: 8,
  },
  {
    srcIp: '10.20.4.42',
    dstPort: 443,
    protocol: 'HTTPS' as PacketProtocol,
    summary: 'TLS 1.3 Employee Auth (Okta OIDC)',
    payload: 'POST /oauth2/v1/token HTTP/1.1 | grant_type=authorization_code',
    entropyBits: 4.1,
    riskScore: 14,
  },
  {
    srcIp: '10.20.8.19',
    dstPort: 53,
    protocol: 'HTTPS' as PacketProtocol,
    summary: 'Internal DNS A-Record (artifacts.cybersim.local)',
    payload: 'DNS QUERY A artifacts.cybersim.local -> 10.0.10.20',
    entropyBits: 3.2,
    riskScore: 6,
  },
  {
    srcIp: '10.20.12.88',
    dstPort: 5432,
    protocol: 'HTTPS' as PacketProtocol,
    summary: 'DB Read Replica Sync (WAL streaming)',
    payload: 'PG_REPLICATION_WAL LSN=0/16B4A20 status=OK',
    entropyBits: 3.8,
    riskScore: 12,
  },
];

export function createInitialSocSession(): SocHuntSessionState {
  return {
    active: false,
    slaRemainingSec: INITIAL_SLA_SECONDS,
    elapsedSec: 0,
    events: [],
    quarantinedIps: [],
    falsePositives: 0,
    contained: false,
    mttcSec: null,
    dataSavedPercent: 100,
    grade: null,
  };
}

export function generateSocEvent(
  simState: NetworkSimulationState,
  preset?: AttackTopologyPreset,
  forceMalicious?: boolean
): SocEventRecord {
  const attNode = simState.nodes.find((n) => n.type === 'attacker');
  const targetNode =
    simState.nodes.find((n) => n.type === 'web-server') ||
    simState.nodes.find((n) => n.type === 'database') ||
    simState.nodes[simState.nodes.length - 1];

  const isMalicious =
    forceMalicious !== undefined ? forceMalicious : Math.random() < 0.34;
  const id = `soc-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  const timestamp = new Date().toISOString().slice(11, 19);

  if (!isMalicious) {
    const tpl =
      BENIGN_TEMPLATES[Math.floor(Math.random() * BENIGN_TEMPLATES.length)];
    return {
      id,
      timestamp,
      srcIp: tpl.srcIp,
      dstIp: targetNode?.ip || '10.0.10.20',
      dstPort: tpl.dstPort,
      protocol: tpl.protocol,
      summary: tpl.summary,
      payload: tpl.payload,
      entropyBits: tpl.entropyBits,
      riskScore: tpl.riskScore,
      severity: 'info',
      isMalicious: false,
    };
  }

  const maliciousVariants: Omit<SocEventRecord, 'id' | 'timestamp'>[] = [
    {
      srcIp: attNode?.ip || '203.0.113.50',
      dstIp: targetNode?.ip || '10.0.10.20',
      dstPort: 53,
      protocol: 'DNS_TUNNEL',
      summary: 'High-entropy DNS C2 beacon (7.8 bits)',
      payload:
        'DIG @10.0.0.1 9f8a7c6e4b2d1f0a9c8e7d6b5a4f3e2d.exfil.c2.evil.local',
      entropyBits: 7.8,
      riskScore: 94,
      severity: 'critical',
      mitreId: preset?.mitreId || 'T1071.004',
      isMalicious: true,
    },
    {
      srcIp: attNode?.ip || '203.0.113.50',
      dstIp: targetNode?.ip || '10.0.10.20',
      dstPort: 443,
      protocol: 'SQLI',
      summary: 'Anomalous X-Forwarded-For SQLi probe',
      payload: `POST /api/v1/auth/login | X-Forwarded-For: 127.0.0.1 | body="${preset?.killChain[1]?.payload || "admin' OR 1=1--"}"`,
      entropyBits: 6.4,
      riskScore: 89,
      severity: 'high',
      mitreId: preset?.mitreId || 'T1190',
      isMalicious: true,
    },
    {
      srcIp: attNode?.ip || '203.0.113.50',
      dstIp: '169.254.169.254',
      dstPort: 80,
      protocol: 'SSRF',
      summary: 'Unauthorized IMDSv1 169.254.169.254 metadata call',
      payload: 'GET /api/fetch?url=http://169.254.169.254/latest/meta-data/iam/',
      entropyBits: 6.1,
      riskScore: 91,
      severity: 'anomaly',
      mitreId: preset?.mitreId || 'T1552.005',
      isMalicious: true,
    },
  ];

  const pick =
    maliciousVariants[Math.floor(Math.random() * maliciousVariants.length)];
  return {
    id,
    timestamp,
    ...pick,
  };
}

export function computeSocGrade(mttcSec: number, falsePositives: number): SocGrade {
  if (mttcSec <= 30 && falsePositives === 0) return 'S';
  if (mttcSec <= 60 && falsePositives <= 1) return 'A';
  if (mttcSec <= 95) return 'B';
  return 'C';
}

export function quarantineSocSourceIp(
  session: SocHuntSessionState,
  simState: NetworkSimulationState,
  targetIp: string,
  exfiltratedMb = 0
): {
  nextSession: SocHuntSessionState;
  nextSimState: NetworkSimulationState;
  wasFalsePositive: boolean;
} {
  const attNode = simState.nodes.find((n) => n.type === 'attacker');
  const matchesMaliciousEvent = session.events.some(
    (e) => e.srcIp === targetIp && e.isMalicious
  );
  const isTrueThreat =
    matchesMaliciousEvent || (attNode ? attNode.ip === targetIp : false);

  const quarantinedIps = session.quarantinedIps.includes(targetIp)
    ? session.quarantinedIps
    : [...session.quarantinedIps, targetIp];

  if (!isTrueThreat) {
    return {
      wasFalsePositive: true,
      nextSession: {
        ...session,
        quarantinedIps,
        falsePositives: session.falsePositives + 1,
      },
      nextSimState: simState,
    };
  }

  // Apply live SOAR DENY rule on perimeter firewall / WAF / router
  const perimeterNode =
    simState.nodes.find((n) => n.type === 'waf' || n.type === 'firewall') ||
    simState.nodes.find((n) => n.type === 'router') ||
    simState.nodes[1];

  let nextSimState = simState;
  if (perimeterNode) {
    const soarRule: AclRule = {
      id: `soar-block-${Date.now().toString(36)}`,
      srcIp: targetIp,
      dstPort: '*',
      protocol: 'ANY',
      action: 'DENY',
      description: `SOAR Quarantine ${targetIp}`,
    };
    nextSimState = updateNodeProperties(simState, perimeterNode.id, {
      policies: {
        ...perimeterNode.policies,
        customAclRules: [soarRule, ...perimeterNode.policies.customAclRules],
      },
    });
  }

  const mttcSec = Math.max(1, session.elapsedSec);
  const dataSavedPercent = Math.max(
    0,
    Math.min(100, Number((((MAX_EXFIL_MB - exfiltratedMb) / MAX_EXFIL_MB) * 100).toFixed(1)))
  );
  const grade = computeSocGrade(mttcSec, session.falsePositives);

  return {
    wasFalsePositive: false,
    nextSession: {
      ...session,
      quarantinedIps,
      contained: true,
      mttcSec,
      dataSavedPercent,
      grade,
    },
    nextSimState,
  };
}
