export interface IRStepOption {
  id: string;
  action: string;
  impact: string;
  isCorrectOrder: boolean;
  orderIndex: number; // 0, 1, 2, 3
  feedback: string;
}

export interface IRScenario {
  id: string;
  title: string;
  framework: string; // e.g. NIST SP 800-61 / SANS
  threatLevel: 'HIGH' | 'CRITICAL';
  initialState: {
    description: string;
    affectedHosts: string[];
    threatActorActive: boolean;
    containmentPercentage: number;
  };
  steps: {
    phaseName: string;
    description: string;
    options: IRStepOption[];
  }[];
}

export const irScenarios: IRScenario[] = [
  {
    id: 'ir-ransomware',
    title: 'Active Ransomware Outbreak Containment',
    framework: 'NIST SP 800-61 (Incident Handling Lifecycle)',
    threatLevel: 'CRITICAL',
    initialState: {
      description:
        'Patient-zero host WS-105 (Finance) executed ransomware. Lateral SMB probes are targeting central file servers (FS-01) and backup repositories.',
      affectedHosts: ['WS-105 (Infected)', 'FS-01 (Probed)', 'BACKUP-01 (Targeted)'],
      threatActorActive: true,
      containmentPercentage: 0,
    },
    steps: [
      {
        phaseName: 'Step 1: Immediate Network Containment',
        description: 'Lateral encryption probes are actively transmitting across subnet 192.168.1.0/24. What is your immediate containment action?',
        options: [
          {
            id: 'opt-isolate',
            action: 'Isolate WS-105 immediately from the network switch port / quarantine VLAN',
            impact: 'Cuts off lateral network packets instantly while preserving machine RAM for forensics.',
            isCorrectOrder: true,
            orderIndex: 0,
            feedback: 'CORRECT: Immediate host isolation stops lateral SMB spread to file servers without destroying memory evidence.',
          },
          {
            id: 'opt-reboot',
            action: 'Pull the power plug from the wall on WS-105 immediately',
            impact: 'Destroys volatile RAM containing encryption keys and running process telemetry.',
            isCorrectOrder: false,
            orderIndex: 0,
            feedback: 'INCORRECT: Powering down destroys volatile memory containing malware artifacts and in-memory decryption keys.',
          },
          {
            id: 'opt-pay',
            action: 'Initiate communication with the attacker via the dark web ransom portal',
            impact: 'Signals organizational vulnerability and violates security compliance policies.',
            isCorrectOrder: false,
            orderIndex: 0,
            feedback: 'INCORRECT: Extortion payments should never be made during initial containment.',
          },
        ],
      },
      {
        phaseName: 'Step 2: Identity & Credential Neutralization',
        description: 'WS-105 is isolated. Forensic telemetry indicates local administrator hashes were cached in LSASS. What is the next critical action?',
        options: [
          {
            id: 'opt-revoke-tokens',
            action: 'Revoke active Kerberos tickets and rotate all compromised service and local admin passwords',
            impact: 'Invalidates any stolen tickets before they can be replayed from alternate compromised hosts.',
            isCorrectOrder: true,
            orderIndex: 1,
            feedback: 'CORRECT: Invalidating compromised credentials neutralizes any harvested tokens or Pass-the-Hash persistence.',
          },
          {
            id: 'opt-ignore-creds',
            action: 'Leave credentials untouched until Monday morning maintenance window',
            impact: 'Leaves harvested credentials valid for attacker reuse.',
            isCorrectOrder: false,
            orderIndex: 1,
            feedback: 'INCORRECT: Attackers move within minutes using harvested domain credentials.',
          },
        ],
      },
      {
        phaseName: 'Step 3: Perimeter Egress Blackhole',
        description: 'Malware attempts to contact external C2 infrastructure (c2-ransom.xyz:8443) to retrieve public keys. What is the perimeter action?',
        options: [
          {
            id: 'opt-block-c2',
            action: 'Deploy perimeter firewall egress drop rules and DNS blackhole for c2-ransom.xyz and 203.0.113.88',
            impact: 'Prevents any remaining local malware threads from completing cryptographic key exchange.',
            isCorrectOrder: true,
            orderIndex: 2,
            feedback: 'CORRECT: Egress blackholing blocks C2 communication and halts further payload instructions.',
          },
          {
            id: 'opt-allow-c2',
            action: 'Allow the outbound C2 connection to proceed to monitor where it connects',
            impact: 'Permits the ransomware to successfully acquire encryption keys.',
            isCorrectOrder: false,
            orderIndex: 2,
            feedback: 'INCORRECT: Permitting C2 communication allows the ransomware to complete encryption and data exfiltration.',
          },
        ],
      },
      {
        phaseName: 'Step 4: Clean Recovery & Eradication',
        description: 'Threat is contained and C2 blocked. How do you recover encrypted files on corporate file shares?',
        options: [
          {
            id: 'opt-restore-worm',
            action: 'Restore file shares from immutable air-gapped WORM snapshots taken prior to patient-zero detonation',
            impact: '100% data restored cleanly with verified zero integrity tampering.',
            isCorrectOrder: true,
            orderIndex: 3,
            feedback: 'CORRECT: Immutable WORM snapshots guarantee clean data restoration without paying extortion.',
          },
          {
            id: 'opt-decrypt-tool',
            action: 'Search public GitHub repositories for experimental unverified decrypter scripts',
            impact: 'Risks secondary malware infection and irreversible file corruption.',
            isCorrectOrder: false,
            orderIndex: 3,
            feedback: 'INCORRECT: Untrusted third-party decrypters can corrupt encrypted files permanently.',
          },
        ],
      },
    ],
  },
  {
    id: 'ir-credential-stuffing',
    title: 'Live Credential Stuffing & Account Takeover Mitigation',
    framework: 'SANS Incident Response Methodology',
    threatLevel: 'HIGH',
    initialState: {
      description:
        'A distributed botnet is submitting 500 authentication requests per second to /api/v1/auth/login. Threat actors successfully replayed a stolen admin session cookie.',
      affectedHosts: ['Gateway API (Overloaded)', 'Customer Accounts (At Risk)'],
      threatActorActive: true,
      containmentPercentage: 0,
    },
    steps: [
      {
        phaseName: 'Step 1: Traffic Throttling & Perimeter Rate Limiting',
        description: 'Authentication velocity is spiking server CPU to 98% with 401 Unauthorized bursts. What is the immediate perimeter defense?',
        options: [
          {
            id: 'opt-rate-limit',
            action: 'Apply dynamic edge rate limiting (5 req/min per IP) and challenge suspicious ASNs with CAPTCHA',
            impact: 'Instantly drops automated bot velocity from 500 req/s to normal human thresholds (under 5 req/s).',
            isCorrectOrder: true,
            orderIndex: 0,
            feedback: 'CORRECT: Edge rate limiting mitigates automated credential stuffing immediately without disrupting legitimate human traffic.',
          },
          {
            id: 'opt-shut-down',
            action: 'Take the entire web application and database offline for 48 hours',
            impact: 'Inflicts self-imposed Denial of Service (DoS) on all legitimate customers.',
            isCorrectOrder: false,
            orderIndex: 0,
            feedback: 'INCORRECT: Total service shutdown is excessive when targeted rate limiting can throttle the attack.',
          },
        ],
      },
      {
        phaseName: 'Step 2: Session Invalidation & Key Rotation',
        description: 'The threat actor holds an active stolen session token. How do you invalidate all adversary sessions instantly?',
        options: [
          {
            id: 'opt-rotate-keys',
            action: 'Rotate the backend JWT signing secret and purge active Redis session cache entries',
            impact: 'Instantly invalidates all stolen tokens, forcing all users to re-authenticate with credentials.',
            isCorrectOrder: true,
            orderIndex: 1,
            feedback: 'CORRECT: Rotating the JWT secret invalidates every existing token cryptographically, locking out the intruder.',
          },
          {
            id: 'opt-ask-logout',
            action: 'Display a banner asking the user to click logout if they are not the legitimate owner',
            impact: 'Zero security effect on an active malicious adversary.',
            isCorrectOrder: false,
            orderIndex: 1,
            feedback: 'INCORRECT: Attackers will never voluntarily log out of stolen sessions.',
          },
        ],
      },
      {
        phaseName: 'Step 3: Phishing-Resistant Authentication Policy',
        description: 'To permanently prevent future account takeovers, what authentication policy should be enforced for administrative accounts?',
        options: [
          {
            id: 'opt-enforce-fido2',
            action: 'Enforce mandatory FIDO2 / WebAuthn hardware keys and disable legacy password-only auth',
            impact: 'Eliminates credential stuffing and phishing takeovers completely through cryptographic origin binding.',
            isCorrectOrder: true,
            orderIndex: 2,
            feedback: 'CORRECT: FIDO2 hardware keys defeat credential stuffing because passwords alone cannot authenticate.',
          },
          {
            id: 'opt-sms-otp',
            action: 'Switch all users to SMS-based 4-digit text message codes',
            impact: 'Vulnerable to SIM swapping and automated SMS interception.',
            isCorrectOrder: false,
            orderIndex: 2,
            feedback: 'INCORRECT: SMS OTP is vulnerable to SIM swapping and real-time phishing proxies.',
          },
        ],
      },
    ],
  },
];
