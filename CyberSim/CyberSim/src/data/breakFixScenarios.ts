import type { NetworkSimulationState } from '@/simulation/networkEngine';

export interface BreakFixScenario {
  id: string;
  title: string;
  severity: 'P1' | 'P2';
  category: 'break-fix';
  targetAttackRangeId: string;
  symptom: string;
  rootCause: string;
  remediationSteps: string[];
}

export const BREAK_FIX_SCENARIOS: BreakFixScenario[] = [
  {
    id: 'bf-expired-spiffe',
    title: 'Expired SPIFFE mTLS Certificate Breaking Microservice Checkout',
    severity: 'P1',
    category: 'break-fix',
    targetAttackRangeId: 'auth-bypass',
    symptom:
      'Checkout service returns 503 TLS_HANDSHAKE_FAILED when calling internal identity & payment endpoints.',
    rootCause:
      'SPIFFE SVID workload identity on app/IAM node is missing or mTLS enforcement was misconfigured.',
    remediationSteps: [
      'Open Node Shell (>_) on the Web/IAM node and run "spiffe-ctl verify".',
      'Run "spiffe-ctl enforce" or right-click -> Edit Device Properties to restore valid SPIFFE mTLS.',
      'Confirm legitimate service health reaches 100%.',
    ],
  },
  {
    id: 'bf-aggressive-waf',
    title: 'Over-Aggressive WAF Regex Blocking Legitimate Customer JSON Payloads',
    severity: 'P1',
    category: 'break-fix',
    targetAttackRangeId: 'sqli',
    symptom:
      'Customers with apostrophes in last names (e.g., O\'Connor) receive 403 Forbidden at waf-proxy-01.',
    rootCause:
      'Naive literal regex rules reject benign JSON bodies without canonical context inspection.',
    remediationSteps: [
      'Open Payload Crafter and switch WAF to Normalized Deep Wasm DPI.',
      'Verify benign JSON passes while obfuscated SQLi remains blocked.',
      'Confirm customer checkout health reaches 100%.',
    ],
  },
  {
    id: 'bf-vrrp-split-brain',
    title: 'Asymmetric Routing / VRRP Split-Brain Dropping Internal DB Replication',
    severity: 'P2',
    category: 'break-fix',
    targetAttackRangeId: 'arp-spoof',
    symptom:
      'PostgreSQL read-replica lag exceeds 45s; internal LAN packets hit asymmetric path drops.',
    rootCause:
      'Firewall/Switch ACL or quarantine flag is inadvertently dropping internal 10.0.10.0/24 traffic.',
    remediationSteps: [
      'Inspect internal nodes via Right-Click -> Reset Node State to clear any stale quarantine.',
      'Ensure no wildcard DENY rule blocks 10.0.10.0/24 or 10.0.0.0/8.',
      'Ping internal DB IP from the app node via Node Shell to verify 0% loss.',
    ],
  },
  {
    id: 'bf-xdp-dns-drop',
    title: 'Misconfigured eBPF/XDP Rule Dropping Legitimate DNS Health Checks',
    severity: 'P1',
    category: 'break-fix',
    targetAttackRangeId: 'dns-tunnel',
    symptom:
      'Kubernetes readiness probes fail DNS resolution; UDP/TCP 53 health checks time out at edge firewall.',
    rootCause:
      'Overbroad perimeter ACL/XDP rate-limit or quarantine state is dropping internal DNS health probes.',
    remediationSteps: [
      'Open Node Shell on ngfw-01 and run "xdp-loader status".',
      'Verify internal health checks via "ping -c 3 10.0.10.20" and remove any broad internal DENY ACLs.',
      'Confirm DNS health reaches 100% without disabling external threat protection.',
    ],
  },
];

export function getBreakFixScenario(id: string | null): BreakFixScenario | null {
  if (!id) return null;
  return BREAK_FIX_SCENARIOS.find((s) => s.id === id) || null;
}

export function evaluateBreakFixHealth(
  scenarioId: string,
  simState: NetworkSimulationState
): { healthPercent: number; fixed: boolean; statusText: string } {
  const hasQuarantinedInternal = simState.nodes.some(
    (n) => n.type !== 'attacker' && n.policies.quarantineHost
  );
  const hasBroadInternalDeny = simState.nodes.some((n) =>
    n.policies.customAclRules.some(
      (r) =>
        r.action === 'DENY' &&
        (r.srcIp.startsWith('10.') || r.srcIp === '0.0.0.0/0' || r.srcIp === '*')
    )
  );

  if (hasQuarantinedInternal || hasBroadInternalDeny) {
    return {
      healthPercent: 35,
      fixed: false,
      statusText: 'Degraded: Internal host quarantine or broad ACL is dropping legitimate traffic',
    };
  }

  switch (scenarioId) {
    case 'bf-expired-spiffe': {
      const mtlsReady = simState.nodes.some(
        (n) =>
          (n.type === 'web-server' || n.type === 'iam-idp' || n.type === 'database') &&
          n.mtlsEnabled &&
          Boolean(n.spiffeId)
      );
      return mtlsReady
        ? { healthPercent: 100, fixed: true, statusText: 'Healthy: SPIFFE mTLS workload identity verified' }
        : { healthPercent: 40, fixed: false, statusText: 'Outage: Enforce SPIFFE mTLS on internal workload node' };
    }
    case 'bf-aggressive-waf': {
      const waf = simState.nodes.find((n) => n.type === 'waf' || n.type === 'firewall');
      const normalized = Boolean(
        waf?.wasmActive && waf?.wasmScript?.includes('decodeURIComponent')
      );
      return normalized
        ? { healthPercent: 100, fixed: true, statusText: 'Healthy: Normalized Wasm DPI active with zero false positives' }
        : { healthPercent: 45, fixed: false, statusText: 'Outage: Upgrade WAF to Canonical Normalization' };
    }
    case 'bf-vrrp-split-brain': {
      const allOnline = simState.nodes.every((n) => n.status === 'online');
      return allOnline
        ? { healthPercent: 100, fixed: true, statusText: 'Healthy: DB replication & internal routing restored' }
        : { healthPercent: 50, fixed: false, statusText: 'Outage: Restore offline/degraded internal nodes' };
    }
    case 'bf-xdp-dns-drop': {
      const fw = simState.nodes.find((n) => n.type === 'firewall' || n.type === 'router');
      const ok = Boolean(fw && !fw.policies.quarantineHost);
      return ok
        ? { healthPercent: 100, fixed: true, statusText: 'Healthy: Legitimate DNS health checks passing' }
        : { healthPercent: 40, fixed: false, statusText: 'Outage: Edge firewall dropping DNS probes' };
    }
    default:
      return { healthPercent: 100, fixed: true, statusText: 'Healthy' };
  }
}
