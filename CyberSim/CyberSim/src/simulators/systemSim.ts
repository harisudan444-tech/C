import { SimulationResult, VizEvent, DefenseState } from '@/engine/types';

export function simulateRansomware(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const hasSegmentation = !!defenses['network-segmentation'];
  const hasBackups = !!defenses['immutable-backups'];
  const hasPatching = !!defenses['endpoint-patching'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[EXECUTION] Ransomware payload executed on initial endpoint 192.168.1.105.`);
  logs.push(`[LOCAL] Rapid asymmetric AES-256 encryption initiated for local user documents.`);

  events.push({
    t: 0,
    type: 'node-state',
    node: 'workstation-1',
    state: 'compromised',
  });

  if (hasPatching) {
    logs.push(`[DEFENSE] Endpoint Patching: SMBv1 is disabled; MS17-010 exploit vector rejected.`);
    logs.push(`[CONTAINED] Infection cannot auto-propagate via unauthenticated remote exploits.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Patched SMB stack prevented automated lateral infection.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Endpoint patching neutralized automated network lateral propagation.',
    };
  }

  logs.push(`[LATERAL DISCOVERY] Scanning internal subnet for open SMB shares on port 445...`);

  if (hasSegmentation) {
    logs.push(`[MICROSEGMENTATION] Switch ACL blocked peer-to-peer SMB traffic on port 445.`);
    logs.push(`[ISOLATION] Threat contained strictly to the patient-zero machine.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Network segmentation prevented lateral SMB propagation across shares.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Network microsegmentation prevented ransomware spread across corporate shares.',
    };
  }

  if (hasBackups) {
    logs.push(`[PROPAGATION] Ransomware encrypted files on unsegmented share \\\\CORP_FS01\\docs.`);
    logs.push(`[DEFENSE] Immutable Backups detected anomalous file entropy spike.`);
    logs.push(`[RESTORE] Immutable snapshot restored in 120 seconds. Zero extortion paid.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Immutable backups restored affected shares without data loss or ransom.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Immutable write-once backups allowed immediate recovery without paying extortion.',
    };
  }

  logs.push(`[CRITICAL] Lateral propagation to \\\\CORP_FS01\\finance, \\\\HR_SHARE, and backup repository.`);
  logs.push(`[EXTORTION] 250,000 files encrypted with .locked extension. Ransom note dropped.`);
  events.push({
    t: 1,
    type: 'log',
    level: 'alert',
    message: 'Corporate file shares encrypted! Organization-wide outage.',
  });
  return {
    success: true,
    events,
    logs,
    summary: 'Ransomware spread laterally across unsegmented shares, encrypting critical corporate assets.',
  };
}

export function simulateLateralMovement(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const hasVlan = !!defenses['vlan-segmentation'];
  const hasLeastPriv = !!defenses['least-privilege'];
  const hasKerberos = !!defenses['disable-ntlm'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[INITIAL FOOTHOLD] Compromised standard workstation (WS-101, user: jdoe).`);
  logs.push(`[CREDENTIAL HARVEST] DUMPING LSASS memory space for cached credentials.`);
  logs.push(`[HASH EXTRACTED] Recovered local admin NTLM hash: aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0`);

  if (hasLeastPriv) {
    logs.push(`[DEFENSE] Local Administrator Password Solution (LAPS) is active.`);
    logs.push(`[REJECTION] Every workstation has a unique, randomized local admin password.`);
    logs.push(`[FAILED] Harvested hash on WS-101 does not match adjacent machines (WS-102..WS-110).`);
    return {
      success: false,
      events,
      logs,
      summary: 'Tiered administration and unique LAPS passwords blocked lateral Pass-the-Hash pivot.',
    };
  }

  if (hasKerberos) {
    logs.push(`[DEFENSE] NTLM authentication disabled organization-wide.`);
    logs.push(`[KERBEROS ONLY] Server rejected raw NTLM token negotiation. Requires Kerberos ticket.`);
    return {
      success: false,
      events,
      logs,
      summary: 'Disabling NTLM and enforcing Kerberos prevented Pass-the-Hash authentication.',
    };
  }

  if (hasVlan) {
    logs.push(`[DEFENSE] VLAN segmentation active: Host-to-host workstation routing disabled by ACL.`);
    logs.push(`[BLOCKED] WS-101 cannot establish direct TCP/445 connection to WS-102.`);
    return {
      success: false,
      events,
      logs,
      summary: 'VLAN segmentation prevented direct inter-workstation network pivot.',
    };
  }

  logs.push(`[PASS-THE-HASH] Replaying local admin NTLM hash across subnet over SMB (Port 445)...`);
  logs.push(`[PIVOT SUCCESS] Authenticated as Admin on Domain Controller (192.168.1.5) and Core Database.`);
  logs.push(`[PERSISTENCE] Golden Ticket generated. Total enterprise compromise.`);
  return {
    success: true,
    events,
    logs,
    summary: 'Lateral movement succeeded: Reused local admin NTLM hash compromised adjacent systems.',
  };
}

export function simulatePrivilegeEscalation(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const hasLeastPriv = !!defenses['least-privilege'];
  const hasPatching = !!defenses['kernel-patching'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[SHELL ACTIVE] Connected as unprivileged user: uid=1001(webuser) gid=1001(webuser)`);
  logs.push(`[AUDIT] Scanning system for misconfigured SUID binaries and sudoers grants...`);

  if (hasLeastPriv) {
    logs.push(`[DEFENSE] Least privilege audit: Stripped unnecessary SUID bits from binaries.`);
    logs.push(`[DEFENSE] Sudoers configuration: No unauthenticated wildcards (NOPASSWD: ALL).`);
    logs.push(`[ACCESS DENIED] User webuser cannot execute root administrative utilities.`);
    return {
      success: false,
      events,
      logs,
      summary: 'Principle of least privilege and hardened SUID permissions blocked escalation.',
    };
  }

  if (hasPatching) {
    logs.push(`[DEFENSE] Operating system kernel updated to latest LTS with CVE-2021-3156 / DirtyPipe patches.`);
    logs.push(`[FAILED] Kernel exploit payload safely trapped and neutralized.`);
    return {
      success: false,
      events,
      logs,
      summary: 'Kernel and sudo patching eliminated known local privilege escalation exploit vectors.',
    };
  }

  logs.push(`[DISCOVERY] Found SUID binary /usr/bin/find owned by root with mode 4755.`);
  logs.push(`[EXPLOIT] Executing: /usr/bin/find . -exec /bin/sh -p \\; -quit`);
  logs.push(`[ELEVATION] Effective UID switched to 0 (root).`);
  logs.push(`[ROOT SHELL] uid=0(root) gid=0(root) groups=0(root). Complete host takeover.`);
  return {
    success: true,
    events,
    logs,
    summary: 'Privilege escalation succeeded: Misconfigured SUID binary granted root shell.',
  };
}

export function simulateKeyloggerTrojan(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const hasEdr = !!defenses['edr-monitoring'];
  const hasEgressFilter = !!defenses['egress-filtering'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[PROCESS LAUNCH] update_helper.exe spawned from %AppData%\\Roaming\\`);
  logs.push(`[HOOK] Process registered global Windows keyboard hook via SetWindowsHookExW(WH_KEYBOARD_LL).`);

  if (hasEdr) {
    logs.push(`[EDR DETECT] Behavioral EDR rule triggered: Unsigned binary registering global low-level keyboard hook.`);
    logs.push(`[EDR REMEDIATE] Process update_helper.exe (PID 4820) killed and quarantined.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'alert',
      message: 'EDR behavioral engine detected keylogger hook. Process terminated.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'EDR process monitoring detected anomalous API hook and terminated the trojan.',
    };
  }

  logs.push(`[RECORDING] Keystrokes captured into encrypted local buffer: "Admin123$!SecretPass"`);
  logs.push(`[C2 BEACON] Attempting outbound beacon to command-and-control server c2-bad.internal:8443...`);

  if (hasEgressFilter) {
    logs.push(`[FIREWALL DEFENSE] Egress firewall policy dropped outbound connection to unauthorized port 8443.`);
    logs.push(`[FIREWALL DEFENSE] C2 domain blocked by threat intelligence DNS feed.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Firewall egress rules dropped outbound C2 communication.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Egress filtering prevented stolen keystrokes from exfiltrating to the C2 server.',
    };
  }

  logs.push(`[EXFILTRATION] Outbound TLS beacon established to c2-bad.internal:8443.`);
  logs.push(`[EXFILTRATION] Harvested keystrokes and credentials successfully transmitted to attacker.`);
  return {
    success: true,
    events,
    logs,
    summary: 'Keylogger trojan operated undetected and exfiltrated captured credentials to C2.',
  };
}
