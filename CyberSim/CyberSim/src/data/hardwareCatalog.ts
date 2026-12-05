import type { HardwareType } from '@/simulation/networkEngine';

export interface HardwareKnowledgeEntry {
  type: HardwareType;
  displayName: string;
  osiLayer: string;
  oneLineSubtitle: string;
  whatItDoes: string;
  securityPurpose: string;
  keyPortsAndProtocols: string;
}

export const HARDWARE_KNOWLEDGE_BASE: Record<HardwareType, HardwareKnowledgeEntry> = {
  attacker: {
    type: 'attacker',
    displayName: 'Red Team Threat Actor',
    osiLayer: 'L3–L7 (Adversary)',
    oneLineSubtitle: 'External WAN adversary & exploit generator',
    whatItDoes:
      'Crafts and transmits reconnaissance probes, L7 exploit payloads (SQLi, XSS, SSRF, Prompt Injection), and volumetric floods across the perimeter.',
    securityPurpose:
      'Placed in the External WAN zone to simulate realistic external threat vectors and validate perimeter defenses.',
    keyPortsAndProtocols: 'TCP/UDP Ephemeral → :80, :443, :53, :8080, :5432',
  },
  router: {
    type: 'router',
    displayName: 'Core Edge Router',
    osiLayer: 'L3 (Network)',
    oneLineSubtitle: 'L3 BGP/OSPF routing & TTL boundary',
    whatItDoes:
      'Forwards IP packets between WAN, DMZ, and Internal LAN subnets using lowest-cost UP routes, decrementing TTL by 1 and applying perimeter NAT.',
    securityPurpose:
      'Placed at the External WAN border to isolate internal addressing, enforce VRRP high-availability failover, and drop TTL-expired loops.',
    keyPortsAndProtocols: 'TCP 22 (SSH), TCP 179 (BGP), IPv4, OSPF, TLS 1.3',
  },
  firewall: {
    type: 'firewall',
    displayName: 'Next-Gen Firewall (NGFW)',
    osiLayer: 'L3–L7 (Stateful + DPI)',
    oneLineSubtitle: 'Stateful zone ACLs, eBPF/XDP & DPI',
    whatItDoes:
      'Enforces stateful L3/L4 access control lists, Stage 1 eBPF/XDP line-rate flood drops, and Stage 2 QuickJS Wasm deep packet inspection.',
    securityPurpose:
      'Anchored between External WAN, DMZ, and Internal LAN to block unauthorized ports (e.g., :5432), C2 beacons, and DNS tunneling.',
    keyPortsAndProtocols: 'TCP 443, TCP 22, Stateful NAT, eBPF/XDP, Wasm DPI',
  },
  waf: {
    type: 'waf',
    displayName: 'Layer-7 Edge WAF',
    osiLayer: 'L7 (Application)',
    oneLineSubtitle: 'HTTP/HTTPS reverse proxy & OWASP CRS',
    whatItDoes:
      'Terminates inbound HTTP/HTTPS requests and inspects headers, URLs, and JSON bodies using OWASP signatures and custom QuickJS Wasm filters.',
    securityPurpose:
      'Positioned in front of DMZ web and API servers to stop SQL injection, XSS, SSRF, and path traversal before traffic reaches compute nodes.',
    keyPortsAndProtocols: 'TCP 80/443, HTTP/1.1, HTTP/2, SQLi/XSS/SSRF Inspection',
  },
  'load-balancer': {
    type: 'load-balancer',
    displayName: 'L7 Load Balancer / API VIP',
    osiLayer: 'L4 / L7 (Application)',
    oneLineSubtitle: 'VIP traffic distribution & SYN burst shield',
    whatItDoes:
      'Distributes client connections across backend server pools, terminates TLS (Classical or Post-Quantum ML-KEM-768), and rate-limits volumetric bursts.',
    securityPurpose:
      'Deployed in the DMZ to absorb SYN_FLOOD bursts via eBPF/XDP and shield backend application nodes from direct WAN exposure.',
    keyPortsAndProtocols: 'TCP 80/443, TLS 1.3 (X25519MLKEM768), SYN Rate-Limit',
  },
  switch: {
    type: 'switch',
    displayName: 'Managed Core Switch',
    osiLayer: 'L2 / L3 (Data Link)',
    oneLineSubtitle: '802.1Q VLAN segmentation & L2 switching',
    whatItDoes:
      'Switches Ethernet frames between internal hosts using MAC tables and 802.1Q VLAN tags, isolating broadcast domains.',
    securityPurpose:
      'Placed in the Internal LAN to enforce Broadcast Domain Isolation (D3-BDI) and contain ARP spoofing or east-west lateral movement.',
    keyPortsAndProtocols: '802.1Q VLANs, ARP, Ethernet II, TCP 22, UDP 161',
  },
  'vpn-gateway': {
    type: 'vpn-gateway',
    displayName: 'VPN Concentrator',
    osiLayer: 'L3 / L4 (Encrypted Tunnel)',
    oneLineSubtitle: 'IPsec / WireGuard encrypted tunnel gateway',
    whatItDoes:
      'Encapsulates remote traffic inside authenticated encrypted tunnels (supporting Classical or Hybrid Post-Quantum X25519MLKEM768 key exchange).',
    securityPurpose:
      'Placed at the DMZ perimeter to reject unauthenticated WAN probes and prevent MitM sniffing (D3-ET Encrypted Tunnels).',
    keyPortsAndProtocols: 'UDP 500/4500 (IPsec), UDP 51820 (WireGuard), ML-KEM-768',
  },
  'llm-gateway': {
    type: 'llm-gateway',
    displayName: 'AI / LLM Guardrail Gateway',
    osiLayer: 'L7 (AI / Inference)',
    oneLineSubtitle: 'Prompt-injection & model exfil firewall',
    whatItDoes:
      'Inspects inbound LLM prompts and outbound model responses to block prompt injection, system-prompt leaks, PII exposure, and weight exfiltration.',
    securityPurpose:
      'Positioned in the DMZ in front of AI inference backends and vector/SQL vaults to enforce OWASP LLM Top-10 guardrails.',
    keyPortsAndProtocols: 'TCP 443/8080, JSON Inference APIs, AML.T0051/T0024',
  },
  'web-server': {
    type: 'web-server',
    displayName: 'Production App Server',
    osiLayer: 'L7 (Application)',
    oneLineSubtitle: 'DMZ application runtime & SPIFFE workload',
    whatItDoes:
      'Processes application business logic over HTTP/HTTPS and initiates authenticated east-west queries to internal databases using its SPIFFE SVID.',
    securityPurpose:
      'Isolated in the DMZ so external clients never directly reach the Restricted Vault; enforces mTLS identity for backend calls.',
    keyPortsAndProtocols: 'TCP 80/443/8080, HTTP/HTTPS, SPIFFE mTLS',
  },
  'iam-idp': {
    type: 'iam-idp',
    displayName: 'IAM / Identity Provider',
    osiLayer: 'L7 (Identity)',
    oneLineSubtitle: 'OIDC/SAML SSO & JWT token authority',
    whatItDoes:
      'Issues signed JWT/SAML identity assertions, validates MFA, and verifies SPIFFE trust domains for internal service-to-service authentication.',
    securityPurpose:
      'Protected in the Internal LAN as a crown-jewel identity authority; mitigates forged alg:none JWTs and credential-stuffing pivots.',
    keyPortsAndProtocols: 'TCP 443 (OIDC/SAML), TCP 389/636 (LDAP/LDAPS)',
  },
  database: {
    type: 'database',
    displayName: 'Core Database Cluster',
    osiLayer: 'L7 (Data Vault)',
    oneLineSubtitle: 'Crown-jewel SQL vault & mTLS data store',
    whatItDoes:
      'Stores sensitive application credentials and customer records; enforces SPIFFE/mTLS peer verification before accepting east-west queries.',
    securityPurpose:
      'Segmented inside the Restricted Vault zone to prevent direct WAN access and reject compromised lateral pivots (MTLS_HANDSHAKE_FAILED).',
    keyPortsAndProtocols: 'TCP 5432 (PostgreSQL), TCP 3306 (MySQL), SPIFFE mTLS',
  },
  siem: {
    type: 'siem',
    displayName: 'SIEM & SOC Collector',
    osiLayer: 'L7 (Telemetry)',
    oneLineSubtitle: 'Alert correlation, Sigma & SOAR telemetry',
    whatItDoes:
      'Ingests mirrored firewall, WAF, XDP, mTLS, and honeypot alerts, correlating live packets against Sigma rules and SOAR playbooks.',
    securityPurpose:
      'Placed in the Internal LAN to provide centralized threat visibility, MTTD/MTTR tracking, and clickable alert-to-node path highlighting.',
    keyPortsAndProtocols: 'UDP/TCP 514 (Syslog), TCP 9200 (Elastic), Sigma',
  },
  honeypot: {
    type: 'honeypot',
    displayName: 'Deception Honeypot',
    osiLayer: 'L4–L7 (Deception)',
    oneLineSubtitle: 'Canary decoy trap & SOAR tripwire',
    whatItDoes:
      'Simulates high-value SSH/SMB/RDP services with zero legitimate traffic; any connection immediately triggers DECEPTION_TRIGGERED and SOAR Playbook 2.',
    securityPurpose:
      'Deployed in the Internal LAN to detect lateral movement early and automatically push dynamic DENY ACLs onto perimeter firewalls.',
    keyPortsAndProtocols: 'TCP 22 (SSH), TCP 445 (SMB), TCP 3389 (RDP)',
  },
};

export function getHardwareKnowledge(type: HardwareType): HardwareKnowledgeEntry {
  return HARDWARE_KNOWLEDGE_BASE[type] || HARDWARE_KNOWLEDGE_BASE.firewall;
}
