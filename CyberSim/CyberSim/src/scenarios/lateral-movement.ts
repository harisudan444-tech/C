import { Scenario } from '@/engine/types';
import { simulateLateralMovement } from '@/simulators/systemSim';

export const lateralMovementScenario: Scenario = {
  id: 'lateral-movement',
  title: 'Lateral Movement & Pass-the-Hash',
  category: 'system',
  difficulty: 'advanced',
  mode: 'G',
  tags: {
    owasp: 'A01:2021-Broken Access',
    mitre: 'T1550.002',
    cwe: 'CWE-287',
  },
  summary:
    'Simulate Pass-the-Hash credential reuse where harvested local administrator NTLM hashes are replayed across an enterprise network to compromise domain controllers.',
  lesson: {
    concept: `
### What is Lateral Movement?
Lateral movement refers to the techniques cyber adversaries use to extend their access across a network after establishing an initial beachhead on a single compromised workstation.

Once inside, attackers typically extract credentials from the Windows Local Security Authority Subsystem Service (LSASS) and replay them against adjacent machines until reaching high-value targets like Domain Controllers.

---

### The Pass-the-Hash (PtH) Technique
Under the legacy NTLM authentication protocol, a user's plaintext password is converted into an NTLM hash. 

During network authentication over SMB or RPC, the client proves identity using the hash itself—meaning **the attacker does not need to crack the password back to plaintext**! The raw hash can be passed directly to authenticate as the user on any system sharing that credential.
    `,
    steps: [
      {
        id: 's1',
        title: 'Dump Local Machine Credentials',
        body: 'The adversary dumps LSASS memory on WS-101, recovering the NTLM hash of the built-in Local Administrator account.',
      },
      {
        id: 's2',
        title: 'Replay Hash Across Internal Subnet',
        body: 'The attacker replays the harvested hash over SMB (Port 445) against adjacent workstations WS-102 through WS-110.',
      },
      {
        id: 's3',
        title: 'Escalate to Domain Controller',
        body: 'Because machines share the same local admin password, authentication succeeds, granting domain administrator access.',
      },
      {
        id: 's4',
        title: 'Apply LAPS, VLAN Segmentation, or Disable NTLM',
        body: 'Activate Local Administrator Password Solution (LAPS) or Disable NTLM in Defense Controls to defeat credential reuse.',
      },
    ],
    hints: [
      'Pass-the-Hash works because the NTLM protocol accepts the raw hash for network authentication.',
      'LAPS ensures every single endpoint on the domain has a unique, randomized local administrator password.',
      'Disabling NTLM forces machines to use Kerberos, which binds authentication tickets to specific hosts.',
    ],
    glossary: {
      'Pass-the-Hash (PtH)': 'An attack where an adversary uses an NTLM hash directly to authenticate over the network without cracking the plaintext password.',
      'LAPS': 'Local Administrator Password Solution, a Microsoft tool that randomizes and rotates local admin passwords per computer.',
      'LSASS': 'Local Security Authority Subsystem Service, the Windows process responsible for enforcing security policies and storing credential secrets in RAM.',
    },
    caseStudy: {
      title: 'NotPetya Cyberweapon Attack (2017)',
      summary:
        'NotPetya paired the EternalBlue exploit with automated Pass-the-Hash tools (Mimikatz), sweeping through enterprise networks in minutes and inflicting over $10 billion in damage across global shipping companies like Maersk.',
    },
  },
  target: {
    type: 'network',
    config: {
      sourceHost: 'WS-101 (192.168.1.101)',
      targetDomain: 'CORP.INTERNAL',
    },
  },
  attack: {
    inputs: [
      {
        id: 'ntlmHash',
        label: 'Harvested NTLM Hash',
        type: 'text',
        placeholder: 'e.g. 31d6cfe0d16ae931b73c59d7e0c089c0',
        defaultValue: 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0',
      },
    ],
    run: (input, defenses) => simulateLateralMovement(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'least-privilege',
      name: 'Tiered Administration & LAPS',
      description: 'Enforces unique randomized local administrator passwords on every workstation via LAPS.',
      effect: 'Prevents stolen local admin hashes from authenticating on adjacent machines.',
    },
    {
      id: 'disable-ntlm',
      name: 'Disable NTLM / Enforce Kerberos Only',
      description: 'Restricts legacy NTLM authentication across the domain, requiring Kerberos with PAC validation.',
      effect: 'Blocks Pass-the-Hash by refusing raw NTLM token negotiation.',
    },
    {
      id: 'vlan-segmentation',
      name: 'VLAN Workstation Isolation',
      description: 'Disables direct peer-to-peer network routing between client workstations.',
      effect: 'Prevents direct inter-workstation SMB connection attempts.',
    },
  ],
  codeCompare: {
    language: 'powershell',
    vulnerable: `# VULNERABLE: Shared local administrator password across all workstations
net user Administrator "CompanyAdmin2024!" /domain:no
# NTLM enabled on all domain workstations
Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa" -Name "LmCompatibilityLevel" -Value 3`,
    fixed: `# DEFENDED: Deploy Microsoft LAPS and disable NTLM authentication
# Enforce unique per-computer randomized passwords
Set-AdmPwdComputerSelfPermission -Identity "OU=Workstations,DC=corp,DC=internal"
# Restrict NTLM: Outgoing NTLM traffic to remote servers is blocked
Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0" -Name "RestrictSendingNTLMTraffic" -Value 2`,
  },
  explainer: {
    whyItWorked:
      'Because all corporate workstations shared the same built-in local administrator password and NTLM was enabled, the attacker replayed the raw hash harvested from memory on WS-101 to authenticate on WS-102 and the Domain Controller without ever discovering the plaintext password.',
    howDefenseHelps:
      'LAPS generates a unique, complex password for every individual machine, ensuring that a credential compromised on one workstation is useless against all other endpoints. Disabling NTLM prevents hash-passing attacks altogether.',
  },
  quiz: [
    {
      question: 'How does Microsoft LAPS prevent lateral movement via Pass-the-Hash?',
      options: [
        'It prevents users from connecting to the internet',
        'It automatically rotates and randomizes the local administrator password so each machine has a unique secret',
        'It encrypts the entire hard drive with BitLocker',
        'It disables the Windows firewall',
      ],
      answer: 1,
      explanation: 'LAPS ensures every machine has a unique random local administrator password, preventing attackers from using a single stolen hash to pivot across multiple hosts.',
    },
  ],
};
