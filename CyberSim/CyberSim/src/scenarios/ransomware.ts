import { Scenario } from '@/engine/types';
import { simulateRansomware } from '@/simulators/systemSim';

export const ransomwareScenario: Scenario = {
  id: 'ransomware',
  title: 'Ransomware Infection & Lateral Spread',
  category: 'system',
  difficulty: 'intermediate',
  mode: 'G',
  tags: {
    owasp: 'A01:2021-Broken Access',
    mitre: 'T1486',
    cwe: 'CWE-732',
  },
  summary:
    'Simulate fast hybrid asymmetric file encryption and lateral network propagation across unsegmented SMB shares, and verify remediation through microsegmentation and immutable backups.',
  lesson: {
    concept: `
### What is Ransomware?
Ransomware is malicious software designed to deny access to computer systems or files until an extortion fee is paid to the attacker.

Modern ransomware families (such as LockBit, BlackCat, and Conti) do not merely infect a single computer; they rapidly scan the internal network to locate shared network drives, Active Directory domain controllers, and backup repositories before detonating the encryption payload.

---

### Encryption Mechanics
1. **Asymmetric Public Key (RSA-4096 / ECC)**: Embedded inside the ransomware binary; used to encrypt unique per-file symmetric keys.
2. **Symmetric File Key (AES-256 / ChaCha20)**: Generated in memory on the victim host; used to encrypt files at speeds exceeding several gigabytes per second.
3. Without the attacker's private decryption key, mathematical recovery of files is virtually impossible without backups!
    `,
    steps: [
      {
        id: 's1',
        title: 'Initial Host Detonation',
        body: 'The simulated payload executes on patient-zero workstation 192.168.1.105, immediately encrypting local user documents.',
      },
      {
        id: 's2',
        title: 'Lateral Subnet Discovery',
        body: 'The ransomware queries Active Directory and scans subnet ports 445 (SMB) and 3389 (RDP) for accessible network shares.',
      },
      {
        id: 's3',
        title: 'Observe Lateral Spread Across Shares',
        body: 'Without network segmentation, files on \\\\CORP_FS01\\finance and central file servers are encrypted simultaneously.',
      },
      {
        id: 's4',
        title: 'Enable Microsegmentation & Immutable Backups',
        body: 'Toggle Network Segmentation or Immutable Offline Backups in Defense Controls to restrict the infection blast radius.',
      },
    ],
    hints: [
      'Ransomware relies on flat networks to propagate laterally between workstations and servers.',
      'Immutable backups cannot be altered or deleted by ransomware, guaranteeing clean recovery.',
      'Disabling legacy SMBv1 eliminates automated worm propagation exploits like EternalBlue.',
    ],
    glossary: {
      'Ransomware': 'Malware that encrypts files and demands an extortion payment for decryption keys.',
      'Microsegmentation': 'Dividing network infrastructure into small, isolated security zones to restrict lateral traffic.',
      'Immutable Backup': 'Data storage configured with Write-Once-Read-Many (WORM) policies that cannot be encrypted or deleted.',
    },
    caseStudy: {
      title: 'WannaCry Global Outbreak (2017)',
      summary:
        'WannaCry combined ransomware with the EternalBlue SMBv1 remote code execution exploit (MS17-010), infecting over 200,000 systems in 150 countries in hours, halting operations at UK National Health Service (NHS) hospitals.',
    },
  },
  target: {
    type: 'network',
    config: {
      initialHost: '192.168.1.105',
      shares: ['\\\\CORP_FS01\\docs', '\\\\CORP_FS01\\finance', '\\\\HR_SHARE'],
    },
  },
  attack: {
    inputs: [
      {
        id: 'encryptionSpeed',
        label: 'Encryption Thread Velocity',
        type: 'text',
        placeholder: 'e.g. High (Multi-threaded AES)',
        defaultValue: 'High (Multi-threaded AES)',
      },
    ],
    run: (input, defenses) => simulateRansomware(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'network-segmentation',
      name: 'Network Microsegmentation (Port 445 ACL)',
      description: 'Blocks peer-to-peer SMB and RDP traffic between workstations using switch ACLs.',
      effect: 'Prevents lateral spread, isolating the infection strictly to patient zero.',
    },
    {
      id: 'immutable-backups',
      name: 'Immutable Write-Once Backups (WORM)',
      description: 'Maintains air-gapped immutable backup snapshots that cannot be encrypted or deleted.',
      effect: 'Enables 100% data recovery without paying extortion demands.',
    },
    {
      id: 'endpoint-patching',
      name: 'Legacy Protocol Hardening & Patching',
      description: 'Disables SMBv1 and patches known remote code execution vulnerabilities.',
      effect: 'Blocks unauthenticated lateral worm exploitation.',
    },
  ],
  codeCompare: {
    language: 'powershell',
    vulnerable: `# VULNERABLE: Flat network, SMBv1 enabled, and standard writable backup shares
Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
# Open peer-to-peer file sharing between workstations
New-NetFirewallRule -Name "SMB-AllowAll" -Direction Inbound -LocalPort 445 -Action Allow`,
    fixed: `# DEFENDED: Disable SMBv1, isolate workstation-to-workstation traffic, enforce WORM backups
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
# Block lateral SMB traffic between client workstations
New-NetFirewallRule -Name "Block-Workstation-SMB" -Direction Inbound -LocalPort 445 -RemoteAddress 192.168.1.0/24 -Action Block`,
  },
  explainer: {
    whyItWorked:
      'Because the corporate network was flat and workstations could communicate directly with internal file shares over port 445 without microsegmentation, the ransomware traversed shares laterally and encrypted enterprise records.',
    howDefenseHelps:
      'Network microsegmentation drops inter-workstation SMB packets, containing the infection to a single machine. Immutable backups ensure data can be restored immediately without negotiation.',
  },
  quiz: [
    {
      question: 'What makes an immutable backup immune to ransomware encryption?',
      options: [
        'It is stored on an SSD instead of a hard drive',
        'It uses Write-Once-Read-Many (WORM) policies that physically prevent alteration or deletion during the retention period',
        'It requires a 4-digit PIN code to access',
        'It runs on a Linux operating system',
      ],
      answer: 1,
      explanation: 'WORM immutable backups enforce strict access controls preventing files from being modified or overwritten by ransomware.',
    },
  ],
};
