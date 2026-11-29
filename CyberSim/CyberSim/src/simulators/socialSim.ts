import { SimulationResult, VizEvent, DefenseState } from '@/engine/types';

export interface PhishingSimInput {
  sender?: string;
  subject?: string;
  targetLink?: string;
}

export function simulatePhishing(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const params = (input && typeof input === 'object' ? input : {}) as PhishingSimInput;
  const sender = params.sender || 'security-alerts@paypa1-update.com';
  const targetLink = params.targetLink || 'http://login.paypa1-update.com/verify-account';

  const hasDmarc = !!defenses['dmarc-enforcement'];
  const hasLinkInspection = !!defenses['link-inspection'];
  const hasTraining = !!defenses['awareness-training'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[INBOUND MAIL] Received SMTP delivery from ${sender}`);
  logs.push(`[SUBJECT] Urgent: Unauthorized withdrawal detected. Verify account immediately.`);
  logs.push(`[PAYLOAD LINK] Embedded anchor text directs victim to ${targetLink}`);

  events.push({
    t: 0,
    type: 'packet',
    from: 'attacker-mailserver',
    to: 'victim-mta',
    label: 'SMTP DATA (Phish Lure)',
    malicious: true,
  });

  if (hasDmarc) {
    logs.push(`[SPF/DKIM CHECK] SPF: Softfail (IP not authorized in TXT record).`);
    logs.push(`[SPF/DKIM CHECK] DKIM: None / Unsigned header.`);
    logs.push(`[DMARC POLICY] Policy p=reject active. Inbound message discarded by mail gateway.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'alert',
      message: 'DMARC validation failed: Spoofed email rejected by gateway.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'DMARC rejected the spoofed email at the mail transfer agent boundary.',
    };
  }

  logs.push(`[MAILBOX] Email delivered to victim inbox.`);

  if (hasLinkInspection) {
    logs.push(`[MAIL CLIENT] Link inspection active: Mismatched domain highlighted (target: ${targetLink}).`);
    logs.push(`[WARNING BANNER] Injected "Suspicious Sender" banner atop email body.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'warn',
      message: 'Mail client detected deceptive link domain. User warned.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Link hover and domain inspection alerted user to homoglyph typosquatted URL.',
    };
  }

  if (hasTraining) {
    logs.push(`[HUMAN DEFENSE] Employee recognizes artificial urgency lure and flags to internal SOC.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Security awareness training: Employee reported lure without clicking.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Trained employee recognized social engineering cues and safely reported the email.',
    };
  }

  // Attack succeeds: victim clicks link
  logs.push(`[CLICKED] Victim clicked the deceptive lure link and navigated to fake credential portal.`);
  events.push({
    t: 1,
    type: 'log',
    level: 'alert',
    message: 'Victim deceived! Navigation initiated to credential harvester.',
  });
  return {
    success: true,
    events,
    logs,
    summary: 'Spear phishing lure succeeded: Victim clicked typosquatted credential harvesting link.',
  };
}

export function simulateFakeLogin(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const hasUrlVerify = !!defenses['url-verification'];
  const hasPasswordManager = !!defenses['password-manager'];
  const hasFido2 = !!defenses['fido2-mfa'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[PORTAL] Replica authentication portal rendered at http://paypa1-secure-auth.internal/`);
  logs.push(`[STATUS] Replica visual fidelity: 99% identical to corporate SSO.`);

  if (hasUrlVerify) {
    logs.push(`[USER CHECK] User examined browser address bar and noticed typosquatted domain.`);
    logs.push(`[USER CHECK] Expected domain: https://auth.company.internal. Refused credential entry.`);
    return {
      success: false,
      events,
      logs,
      summary: 'Strict URL verification prevented user from typing credentials into replica portal.',
    };
  }

  if (hasPasswordManager) {
    logs.push(`[PASSWORD MANAGER] Stored credentials bound strictly to https://auth.company.internal.`);
    logs.push(`[PASSWORD MANAGER] Autofill refused! Domain mismatch detected.`);
    return {
      success: false,
      events,
      logs,
      summary: 'Password manager autofill protection refused to supply credentials on replica domain.',
    };
  }

  if (hasFido2) {
    logs.push(`[CREDENTIALS ENTERED] Victim submitted username and password to replica server.`);
    logs.push(`[MFA CHALLENGE] Server prompted for secondary FIDO2 / WebAuthn cryptographic response.`);
    logs.push(`[FIDO2 TOKEN] Browser signed WebAuthn assertion with clientDataJSON origin.`);
    logs.push(`[REJECTION] Signature rejected by legitimate backend: Origin mismatch (FIDO2 anti-phishing guarantee).`);
    return {
      success: false,
      events,
      logs,
      summary: 'FIDO2 / WebAuthn origin-binding defeated credential replay on the fake portal.',
    };
  }

  logs.push(`[BREACH] Cleartext username and password captured by attacker credential listener.`);
  logs.push(`[EXFILTRATION] Stolen credentials dumped to attacker database.`);
  return {
    success: true,
    events,
    logs,
    summary: 'Fake login portal successfully harvested user credentials.',
  };
}
