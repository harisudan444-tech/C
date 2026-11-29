import { Scenario } from '@/engine/types';
import { simulateArpSpoofing } from '@/simulators/networkSim';

export const arpSpoofingScenario: Scenario = {
  id: 'arp-spoofing',
  title: 'ARP Spoofing & Man-In-The-Middle (MITM)',
  category: 'network',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    mitre: 'T1557.002',
    cwe: 'CWE-300',
    owasp: 'A08:2021-Software and Data Integrity Failures',
  },
  summary:
    'Broadcast fraudulent gratuitous ARP replies across the local subnet to corrupt client ARP caches, intercepting and tampering with all outbound gateway traffic.',
  lesson: {
    concept: `
### What is ARP Spoofing (ARP Poisoning)?
Address Resolution Protocol (ARP) translates Layer 3 IP addresses into Layer 2 physical MAC addresses on a local area network (LAN).

Because the original ARP protocol lacks cryptographic authentication:
- Any host can broadcast unsolicited **gratuitous ARP replies**.
- Devices automatically accept incoming ARP replies and update their internal ARP cache tables—even if they never sent an ARP request!

---

### The Man-In-The-Middle (MITM) Execution
1. Attacker sends a forged ARP reply to Victim Client:
   \`"192.168.1.1 (Gateway IP) is-at 00:0c:29:aa:bb:cc (Attacker MAC)"\`
2. Attacker sends a forged ARP reply to Default Gateway:
   \`"192.168.1.10 (Client IP) is-at 00:0c:29:aa:bb:cc (Attacker MAC)"\`
3. Both machines update their ARP tables.
4. All packets between the Client and the outside world now flow directly through the Attacker's machine!
5. The attacker inspects, modifies, or drops packets before forwarding them along.
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Normal ARP Resolution',
        body: 'Client `192.168.1.10` routes packets to Default Gateway `192.168.1.1` via legitimate MAC `00:50:56:01:02:03`.',
      },
      {
        id: 's2',
        title: 'Transmit Forged Gratuitous ARP Packet',
        body: 'Broadcast fraudulent ARP replies from the Payload Console claiming the gateway IP belongs to the attacker MAC.',
      },
      {
        id: 's3',
        title: 'Verify Man-In-The-Middle Interception',
        body: 'The client ARP cache is poisoned; outbound client traffic redirects through the attacker node.',
      },
      {
        id: 's4',
        title: 'Activate Dynamic ARP Inspection (DAI) & Static ARP',
        body: 'Toggle Dynamic ARP Inspection (DAI) or Static ARP Entries in Defense Controls to drop forged ARP packets.',
      },
    ],
    hints: [
      "ARP is stateless and unauthenticated by design on legacy IPv4 subnets.",
      "Gratuitous ARP replies overwrite existing cache entries without verification.",
      "Dynamic ARP Inspection (DAI) on managed switches validates ARP packets against the DHCP snooping table.",
    ],
    glossary: {
      'ARP Cache': 'An operating system table mapping recently resolved IP addresses to hardware MAC addresses.',
      'Gratuitous ARP': 'An unsolicited ARP reply broadcasted to announce or update an IP-to-MAC mapping.',
      'Dynamic ARP Inspection (DAI)': 'A switch security feature that inspects ARP packets and drops invalid or conflicting bindings.',
    },
    caseStudy: {
      title: 'DigiNotar CA Compromise via MITM (2011)',
      summary:
        'Iranian state-sponsored threat actors used ARP spoofing and DNS manipulation to position themselves as a MITM, issuing hundreds of rogue SSL certificates for Google domains and intercepting communications of 300,000 citizens.',
    },
  },
  target: {
    type: 'network',
    config: {
      gatewayIp: '192.168.1.1',
      clientIp: '192.168.1.10',
      subnet: '192.168.1.0/24',
    },
  },
  attack: {
    inputs: [
      {
        id: 'targetIp',
        label: 'Target IP to Impersonate',
        type: 'text',
        placeholder: 'e.g. 192.168.1.1 (Gateway)',
        defaultValue: '192.168.1.1',
      },
    ],
    run: (input, defenses) => simulateArpSpoofing(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'dai',
      name: 'Dynamic ARP Inspection (DAI)',
      description: 'Configures switch-level packet inspection against the trusted DHCP snooping database.',
      effect: 'Drops fraudulent ARP replies on untrusted switch ports with an automatic port security violation.',
    },
    {
      id: 'static-arp',
      name: 'Static ARP Entries',
      description: 'Locks critical gateway IP-to-MAC mappings permanently into client ARP tables.',
      effect: 'Prevents dynamic operating system cache updates from overwriting the gateway hardware address.',
    },
  ],
  codeCompare: {
    language: 'cisco',
    vulnerable: `! VULNERABLE: Standard unmanaged switch / router configuration
! Switch trusts all connected ports; no ARP inspection enabled
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 10
!
interface GigabitEthernet0/2
 switchport mode access
 switchport access vlan 10`,
    fixed: `! DEFENDED: Cisco Dynamic ARP Inspection (DAI) & DHCP Snooping
ip dhcp snooping
ip dhcp snooping vlan 10
!
! Trust legitimate uplink port to router
interface GigabitEthernet0/24
 description Uplink to Default Gateway
 ip dhcp snooping trust
 ip arp inspection trust
!
! Enable DAI inspection on client access ports
ip arp inspection vlan 10
ip arp inspection validate src-mac dst-mac ip`,
  },
  explainer: {
    whyItWorked:
      "Because the IPv4 ARP protocol has no signature verification or authentication mechanism, the client machine unconditionally trusted the attacker's gratuitous ARP reply and updated its local ARP cache table with the attacker's hardware MAC address.",
    howDefenseHelps:
      "Dynamic ARP Inspection (DAI) intercepts all ARP packets on untrusted switch ports. The switch inspects the packet against its internal DHCP snooping database. Any packet claiming an IP assigned to another MAC address is immediately dropped at Layer 2 before reaching the victim.",
  },
  quiz: [
    {
      question: "At which layer of the OSI model does Address Resolution Protocol (ARP) operate?",
      options: ["Layer 7 (Application)", "Layer 4 (Transport)", "Layer 2 / Layer 3 (Data Link / Network)", "Layer 1 (Physical)"],
      answer: 2,
      explanation: "ARP bridges Layer 3 logical IP addresses to Layer 2 physical hardware MAC addresses on a local broadcast segment.",
    },
  ],
};
