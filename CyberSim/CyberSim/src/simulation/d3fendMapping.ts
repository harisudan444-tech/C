export interface D3fendTechnique {
  id: 'D3-NTF' | 'D3-ITF' | 'D3-DNSAL' | 'D3-DNSDL' | 'D3-ET' | 'D3-BDI';
  name: string;
  tactic: 'Isolate';
  mitreAttackIds: string[];
  description: string;
  url: string;
}

export const D3FEND_TECHNIQUES: Record<D3fendTechnique['id'], D3fendTechnique> = {
  'D3-NTF': {
    id: 'D3-NTF',
    name: 'Network Traffic Filtering',
    tactic: 'Isolate',
    mitreAttackIds: ['T1190', 'T1071', 'T1498'],
    description:
      'Restricting network traffic between network segments or hosts based on L3–L7 packet attributes and signatures.',
    url: 'https://d3fend.mitre.org/technique/d3f:NetworkTrafficFiltering/',
  },
  'D3-ITF': {
    id: 'D3-ITF',
    name: 'Inbound Traffic Filtering',
    tactic: 'Isolate',
    mitreAttackIds: ['T1190', 'T1498'],
    description:
      'Restricting inbound network traffic at perimeter gateways, WAFs, and load balancers before reaching internal services.',
    url: 'https://d3fend.mitre.org/technique/d3f:InboundTrafficFiltering/',
  },
  'D3-DNSAL': {
    id: 'D3-DNSAL',
    name: 'DNS Allowlisting',
    tactic: 'Isolate',
    mitreAttackIds: ['T1071.004'],
    description:
      'Allowing DNS resolution only for explicitly authorized domains to defeat covert DNS tunneling.',
    url: 'https://d3fend.mitre.org/technique/d3f:DNSAllowlisting/',
  },
  'D3-DNSDL': {
    id: 'D3-DNSDL',
    name: 'DNS Denylisting',
    tactic: 'Isolate',
    mitreAttackIds: ['T1071.004', 'T1071'],
    description:
      'Blocking DNS queries to known malicious, high-entropy, or C2-associated domains.',
    url: 'https://d3fend.mitre.org/technique/d3f:DNSDenylisting/',
  },
  'D3-ET': {
    id: 'D3-ET',
    name: 'Encrypted Tunnels',
    tactic: 'Isolate',
    mitreAttackIds: ['T1557', 'T1040'],
    description:
      'Encapsulating network traffic inside authenticated encrypted tunnels to neutralize ARP spoofing and MitM sniffing.',
    url: 'https://d3fend.mitre.org/technique/d3f:EncryptedTunnels/',
  },
  'D3-BDI': {
    id: 'D3-BDI',
    name: 'Broadcast Domain Isolation',
    tactic: 'Isolate',
    mitreAttackIds: ['T1021', 'T1557'],
    description:
      'Segmenting VLANs and broadcast domains to contain east-west lateral movement pivots and ARP poisoning.',
    url: 'https://d3fend.mitre.org/technique/d3f:BroadcastDomainIsolation/',
  },
};

export function resolveD3fendForProtocol(
  protocol: string,
  mitreId?: string | null,
  blockReason?: string
): D3fendTechnique[] {
  const proto = protocol.toUpperCase();
  const reason = (blockReason || '').toUpperCase();

  if (proto === 'DNS_TUNNEL' || mitreId === 'T1071.004') {
    return [D3FEND_TECHNIQUES['D3-DNSAL'], D3FEND_TECHNIQUES['D3-DNSDL']];
  }
  if (proto === 'ARP_SPOOF' || mitreId === 'T1557' || reason.includes('ARP')) {
    return [D3FEND_TECHNIQUES['D3-ET'], D3FEND_TECHNIQUES['D3-BDI']];
  }
  if (proto === 'LATERAL_MOVE' || mitreId === 'T1021' || reason.includes('VLAN')) {
    return [D3FEND_TECHNIQUES['D3-BDI'], D3FEND_TECHNIQUES['D3-NTF']];
  }
  if (proto === 'C2_BEACON' || mitreId === 'T1071') {
    return [D3FEND_TECHNIQUES['D3-NTF'], D3FEND_TECHNIQUES['D3-DNSDL']];
  }
  if (
    proto === 'SQLI' ||
    proto === 'SSRF' ||
    proto === 'SYN_FLOOD' ||
    proto === 'PROMPT_INJECTION' ||
    mitreId === 'T1190'
  ) {
    return [D3FEND_TECHNIQUES['D3-NTF'], D3FEND_TECHNIQUES['D3-ITF']];
  }
  return [D3FEND_TECHNIQUES['D3-NTF']];
}

export function resolveD3fendForPolicyPreset(presetKey: string): D3fendTechnique[] {
  switch (presetKey) {
    case 'blockOwaspSqliXss':
    case 'blockCloudMetadata':
      return [D3FEND_TECHNIQUES['D3-NTF'], D3FEND_TECHNIQUES['D3-ITF']];
    case 'dropExternal5432':
      return [D3FEND_TECHNIQUES['D3-ITF'], D3FEND_TECHNIQUES['D3-NTF']];
    case 'enableDpi':
      return [D3FEND_TECHNIQUES['D3-DNSAL'], D3FEND_TECHNIQUES['D3-ET'], D3FEND_TECHNIQUES['D3-NTF']];
    case 'quarantineHost':
      return [D3FEND_TECHNIQUES['D3-BDI']];
    default:
      return [D3FEND_TECHNIQUES['D3-NTF']];
  }
}

export function resolveD3fendForAclRule(rule: {
  protocol: string;
  action?: string;
}): D3fendTechnique[] {
  if (rule.protocol === 'ANY') {
    return [D3FEND_TECHNIQUES['D3-NTF'], D3FEND_TECHNIQUES['D3-ITF']];
  }
  return resolveD3fendForProtocol(rule.protocol);
}

export function resolveD3fendForWasmTemplate(templateId: string): D3fendTechnique[] {
  switch (templateId) {
    case 'dns-entropy':
      return [D3FEND_TECHNIQUES['D3-DNSAL'], D3FEND_TECHNIQUES['D3-DNSDL']];
    case 'vpn-cipher-enforce':
      return [D3FEND_TECHNIQUES['D3-ET']];
    case 'iam-jwt-guard':
    case 'honeypot-canary':
      return [D3FEND_TECHNIQUES['D3-NTF'], D3FEND_TECHNIQUES['D3-BDI']];
    default:
      return [D3FEND_TECHNIQUES['D3-NTF'], D3FEND_TECHNIQUES['D3-ITF']];
  }
}

export function collectActiveD3fendCoverage(
  nodes: Array<{
    xdpActive?: boolean;
    wasmActive?: boolean;
    policies: {
      blockOwaspSqliXss: boolean;
      dropExternal5432: boolean;
      blockCloudMetadata: boolean;
      enableDpi: boolean;
      quarantineHost: boolean;
      customAclRules: Array<{ protocol: string; action: string }>;
    };
  }>,
  packetHistory: Array<{
    verdict: string;
    protocol: string;
    mitreId: string | null;
    blockReason?: string;
  }>
): D3fendTechnique[] {
  const seen = new Map<D3fendTechnique['id'], D3fendTechnique>();
  const addAll = (list: D3fendTechnique[]) => {
    for (const t of list) seen.set(t.id, t);
  };

  for (const node of nodes) {
    if (node.policies.blockOwaspSqliXss) addAll(resolveD3fendForPolicyPreset('blockOwaspSqliXss'));
    if (node.policies.dropExternal5432) addAll(resolveD3fendForPolicyPreset('dropExternal5432'));
    if (node.policies.blockCloudMetadata) addAll(resolveD3fendForPolicyPreset('blockCloudMetadata'));
    if (node.policies.enableDpi) addAll(resolveD3fendForPolicyPreset('enableDpi'));
    if (node.policies.quarantineHost) addAll(resolveD3fendForPolicyPreset('quarantineHost'));
    if (node.xdpActive || node.wasmActive) {
      addAll([D3FEND_TECHNIQUES['D3-NTF'], D3FEND_TECHNIQUES['D3-ITF']]);
    }
    for (const acl of node.policies.customAclRules) {
      if (acl.action === 'DENY' || acl.action === 'ALERT') {
        addAll(resolveD3fendForAclRule(acl));
      }
    }
  }

  for (const pkt of packetHistory) {
    if (pkt.verdict === 'blocked') {
      addAll(resolveD3fendForProtocol(pkt.protocol, pkt.mitreId, pkt.blockReason));
    }
  }

  return Array.from(seen.values());
}
