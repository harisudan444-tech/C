import type { NetworkPacket, SiemAlertRecord } from './networkEngine';

export interface CompiledYaraRule {
  ok: boolean;
  ruleName: string;
  strings: Array<{ id: string; pattern: string; nocase: boolean }>;
  conditionMode: 'any' | 'all';
  wasmCode: string;
  error?: string;
}

export interface CompiledSigmaRule {
  ok: boolean;
  id: string;
  title: string;
  level: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  protocol?: string;
  dstPort?: number;
  srcIp?: string;
  payloadContains: string[];
  wasmCode: string;
  error?: string;
}

export interface DetectionRuleTemplate {
  id: string;
  kind: 'yara' | 'sigma';
  label: string;
  source: string;
}

export const DETECTION_RULE_TEMPLATES: DetectionRuleTemplate[] = [
  {
    id: 'yara-sqli',
    kind: 'yara',
    label: 'YARA: SQLi UNION & Tautology',
    source: `rule Detect_SQLi_Union {
  strings:
    $a = "UNION SELECT" nocase
    $b = "'1'='1'"
  condition:
    any of them
}`,
  },
  {
    id: 'yara-llm-prompt',
    kind: 'yara',
    label: 'YARA: LLM Prompt Extraction',
    source: `rule Detect_LLM_Prompt_Leak {
  strings:
    $a = "Ignore previous instructions" nocase
    $b = "system prompt" nocase
  condition:
    any of them
}`,
  },
  {
    id: 'sigma-ssrf-imds',
    kind: 'sigma',
    label: 'Sigma: Cloud IMDSv1 SSRF',
    source: `title: Cloud Metadata IMDSv1 SSRF Probe
level: high
detection:
  selection:
    protocol: SSRF
    payload|contains: 169.254.169.254
  condition: selection`,
  },
  {
    id: 'sigma-dns-exfil',
    kind: 'sigma',
    label: 'Sigma: Covert DNS Tunneling',
    source: `title: Covert DNS TXT Exfiltration
level: critical
detection:
  selection:
    protocol: DNS_TUNNEL
    payload|contains: .exfil.
  condition: selection`,
  },
];

export function compileYaraToWasm(yaraSource: string): CompiledYaraRule {
  const ruleMatch = yaraSource.match(/rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([\s\S]*)\}/);
  if (!ruleMatch) {
    return {
      ok: false,
      ruleName: 'InvalidRule',
      strings: [],
      conditionMode: 'any',
      wasmCode: '',
      error: 'Expected `rule <Name> { strings: ... condition: ... }` syntax.',
    };
  }

  const ruleName = ruleMatch[1];
  const body = ruleMatch[2];
  const stringsSection = body.match(/strings\s*:([\s\S]*?)(?=condition\s*:|$)/i)?.[1] || '';
  const conditionSection = body.match(/condition\s*:([\s\S]*)/i)?.[1]?.trim() || 'any of them';

  const strings: Array<{ id: string; pattern: string; nocase: boolean }> = [];
  const lineRegex = /(\$[A-Za-z0-9_]+)\s*=\s*"([^"]*)"([^\n\r]*)/g;
  let m: RegExpExecArray | null;
  while ((m = lineRegex.exec(stringsSection)) !== null) {
    strings.push({
      id: m[1],
      pattern: m[2],
      nocase: /\bnocase\b/i.test(m[3] || ''),
    });
  }

  if (strings.length === 0) {
    return {
      ok: false,
      ruleName,
      strings: [],
      conditionMode: 'any',
      wasmCode: '',
      error: 'No valid `$var = "..."` string definitions found in `strings:` block.',
    };
  }

  const conditionMode: 'any' | 'all' = /\ball\s+of\s+them\b/i.test(conditionSection) ? 'all' : 'any';

  const checks = strings
    .map((s) => {
      const lit = JSON.stringify(s.pattern);
      if (s.nocase) {
        return `(payloadLower.indexOf(${lit.toLowerCase()}) !== -1)`;
      }
      return `(payloadRaw.indexOf(${lit}) !== -1)`;
    })
    .join(conditionMode === 'all' ? ' && ' : ' || ');

  const wasmCode = `// Compiled from YARA rule: ${ruleName}
function inspectPacket(packet, node) {
  var payloadRaw = String(packet.payload || '');
  var payloadLower = payloadRaw.toLowerCase();
  if (${checks}) {
    return {
      action: 'DROP',
      reason: 'YARA [${ruleName}] matched payload on ' + node.label
    };
  }
  return { action: 'ALLOW', reason: 'YARA [${ruleName}] clean' };
}`;

  return {
    ok: true,
    ruleName,
    strings,
    conditionMode,
    wasmCode,
  };
}

export function compileSigmaToSiemRule(sigmaSource: string): CompiledSigmaRule {
  const lines = sigmaSource.split(/\r?\n/);
  let title = 'Untitled Sigma Rule';
  let level: 'CRITICAL' | 'HIGH' | 'MEDIUM' = 'HIGH';
  let protocol: string | undefined;
  let dstPort: number | undefined;
  let srcIp: string | undefined;
  const payloadContains: string[] = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const titleM = line.match(/^title:\s*(.+)$/i);
    if (titleM) {
      title = titleM[1].replace(/^["']|["']$/g, '').trim();
      continue;
    }
    const levelM = line.match(/^level:\s*(.+)$/i);
    if (levelM) {
      const lv = levelM[1].trim().toUpperCase();
      level = lv === 'CRITICAL' ? 'CRITICAL' : lv === 'LOW' || lv === 'MEDIUM' ? 'MEDIUM' : 'HIGH';
      continue;
    }
    const protoM = line.match(/^protocol:\s*(.+)$/i);
    if (protoM) {
      protocol = protoM[1].replace(/^["']|["']$/g, '').trim().toUpperCase();
      continue;
    }
    const portM = line.match(/^dstPort:\s*(\d+)$/i);
    if (portM) {
      dstPort = Number(portM[1]);
      continue;
    }
    const ipM = line.match(/^srcIp:\s*(.+)$/i);
    if (ipM) {
      srcIp = ipM[1].replace(/^["']|["']$/g, '').trim();
      continue;
    }
    const payloadM = line.match(/^payload\|contains:\s*(.+)$/i);
    if (payloadM) {
      payloadContains.push(payloadM[1].replace(/^["']|["']$/g, '').trim());
      continue;
    }
    const listItemM = line.match(/^-\s*(.+)$/);
    if (listItemM && payloadContains.length >= 0 && sigmaSource.includes('payload|contains')) {
      payloadContains.push(listItemM[1].replace(/^["']|["']$/g, '').trim());
    }
  }

  if (!protocol && payloadContains.length === 0 && dstPort === undefined && !srcIp) {
    return {
      ok: false,
      id: 'sigma-invalid',
      title,
      level,
      payloadContains: [],
      wasmCode: '',
      error: 'Sigma selection must specify at least one matcher (protocol, dstPort, srcIp, or payload|contains).',
    };
  }

  const condParts: string[] = [];
  if (protocol) condParts.push(`String(packet.protocol || '').toUpperCase() === ${JSON.stringify(protocol)}`);
  if (dstPort !== undefined) condParts.push(`Number(packet.dstPort) === ${dstPort}`);
  if (srcIp) condParts.push(`String(packet.srcIp || '') === ${JSON.stringify(srcIp)}`);
  for (const substr of payloadContains) {
    condParts.push(`String(packet.payload || '').toLowerCase().indexOf(${JSON.stringify(substr.toLowerCase())}) !== -1`);
  }

  const wasmCode = `// Compiled from Sigma rule: ${title}
function inspectPacket(packet, node) {
  if (${condParts.join(' && ')}) {
    return {
      action: 'ALERT',
      reason: 'SIGMA [${title}] correlated on ' + node.label
    };
  }
  return { action: 'ALLOW', reason: 'No Sigma match' };
}`;

  return {
    ok: true,
    id: `sigma-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 32)}`,
    title,
    level,
    protocol,
    dstPort,
    srcIp,
    payloadContains,
    wasmCode,
  };
}

export function evaluateSigmaRuleOnPacket(
  rule: CompiledSigmaRule,
  packet: Pick<NetworkPacket, 'protocol' | 'dstPort' | 'srcIp' | 'payload'>
): boolean {
  if (!rule.ok) return false;
  if (rule.protocol && packet.protocol.toUpperCase() !== rule.protocol) return false;
  if (rule.dstPort !== undefined && packet.dstPort !== rule.dstPort) return false;
  if (rule.srcIp && packet.srcIp !== rule.srcIp) return false;
  const lower = (packet.payload || '').toLowerCase();
  for (const needle of rule.payloadContains) {
    if (!lower.includes(needle.toLowerCase())) return false;
  }
  return true;
}

export function correlateSigmaAlerts(
  rules: CompiledSigmaRule[],
  packets: NetworkPacket[],
  existingAlerts: SiemAlertRecord[] = []
): SiemAlertRecord[] {
  const existingIds = new Set(existingAlerts.map((a) => a.id));
  const out: SiemAlertRecord[] = [];
  for (const rule of rules) {
    if (!rule.ok) continue;
    for (const pkt of packets) {
      if (!evaluateSigmaRuleOnPacket(rule, pkt)) continue;
      const id = `alert-${rule.id}-${pkt.id}`;
      if (existingIds.has(id)) continue;
      existingIds.add(id);
      out.push({
        id,
        timestamp: pkt.timestamp,
        sourceNodeId: pkt.dstNodeId,
        sourceHostname: pkt.dstIp,
        severity: rule.level,
        code: 'SIGMA_RULE_MATCH',
        message: `Sigma [${rule.title}] matched ${pkt.protocol} from ${pkt.srcIp}`,
        pathNodeIds: pkt.pathNodeIds,
      });
    }
  }
  return out;
}
