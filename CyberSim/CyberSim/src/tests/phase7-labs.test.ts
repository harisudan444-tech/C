import { describe, it, expect } from 'vitest';
import {
  phishingScenario,
  fakeLoginScenario,
  bufferOverflowScenario,
  ransomwareScenario,
  lateralMovementScenario,
  privilegeEscalationScenario,
  keyloggerTrojanScenario,
  passwordCrackingScenario,
  hashCrackingScenario,
  paddingOracleScenario,
  scenarioCatalog,
} from '@/scenarios/catalog';

describe('Phase 7: Social Engineering, System Concepts & Crypto Labs', () => {
  it('registers all 24 catalog scenarios without duplicates', () => {
    const ids = scenarioCatalog.map((s) => s.id);
    const uniqueIds = new Set(ids);
    expect(ids.length).toBe(uniqueIds.size);
    expect(ids.length).toBe(24);
  });

  describe('Social Engineering Labs', () => {
    describe('1. Spear Phishing (phishing)', () => {
      it('succeeds without defenses', () => {
        const res = phishingScenario.attack.run({}, {});
        expect(res.success).toBe(true);
        expect(phishingScenario.attack.successCondition(res)).toBe(true);
      });

      it('is blocked by DMARC enforcement', () => {
        const res = phishingScenario.attack.run({}, { 'dmarc-enforcement': true });
        expect(res.success).toBe(false);
        expect(res.summary).toContain('DMARC');
      });

      it('is blocked by link hover inspection', () => {
        const res = phishingScenario.attack.run({}, { 'link-inspection': true });
        expect(res.success).toBe(false);
      });

      it('is blocked by security awareness training', () => {
        const res = phishingScenario.attack.run({}, { 'awareness-training': true });
        expect(res.success).toBe(false);
      });
    });

    describe('2. Fake Login (fake-login)', () => {
      it('succeeds without defenses', () => {
        const res = fakeLoginScenario.attack.run({}, {});
        expect(res.success).toBe(true);
      });

      it('is blocked by strict URL verification', () => {
        const res = fakeLoginScenario.attack.run({}, { 'url-verification': true });
        expect(res.success).toBe(false);
      });

      it('is blocked by password manager domain binding', () => {
        const res = fakeLoginScenario.attack.run({}, { 'password-manager': true });
        expect(res.success).toBe(false);
      });

      it('is blocked by FIDO2 / WebAuthn origin-bound keys', () => {
        const res = fakeLoginScenario.attack.run({}, { 'fido2-mfa': true });
        expect(res.success).toBe(false);
      });
    });
  });

  describe('System Concepts & Malware Behavior Labs', () => {
    describe('3. Buffer Overflow (buffer-overflow)', () => {
      it('succeeds with 56-byte input without defenses', () => {
        const res = bufferOverflowScenario.attack.run({ inputLength: 56 }, {});
        expect(res.success).toBe(true);
        expect(res.events.some((e) => e.type === 'memory')).toBe(true);
      });

      it('is blocked by compiler Stack Canaries', () => {
        const res = bufferOverflowScenario.attack.run({ inputLength: 56 }, { 'stack-canary': true });
        expect(res.success).toBe(false);
        expect(res.summary).toContain('Stack Canary');
      });

      it('is blocked by strict Bounds Checking', () => {
        const res = bufferOverflowScenario.attack.run({ inputLength: 56 }, { 'bounds-checking': true });
        expect(res.success).toBe(false);
        expect(res.summary).toContain('Bounds checking');
      });

      it('is neutralized by ASLR', () => {
        const res = bufferOverflowScenario.attack.run({ inputLength: 56 }, { aslr: true });
        expect(res.success).toBe(false);
        expect(res.summary).toContain('ASLR');
      });
    });

    describe('4. Ransomware Spread (ransomware)', () => {
      it('succeeds without defenses', () => {
        const res = ransomwareScenario.attack.run({}, {});
        expect(res.success).toBe(true);
      });

      it('is blocked by Network Segmentation', () => {
        const res = ransomwareScenario.attack.run({}, { 'network-segmentation': true });
        expect(res.success).toBe(false);
      });

      it('is remediated by Immutable Backups', () => {
        const res = ransomwareScenario.attack.run({}, { 'immutable-backups': true });
        expect(res.success).toBe(false);
      });

      it('is blocked by Endpoint Patching', () => {
        const res = ransomwareScenario.attack.run({}, { 'endpoint-patching': true });
        expect(res.success).toBe(false);
      });
    });

    describe('5. Lateral Movement (lateral-movement)', () => {
      it('succeeds with Pass-the-Hash without defenses', () => {
        const res = lateralMovementScenario.attack.run({}, {});
        expect(res.success).toBe(true);
      });

      it('is blocked by Tiered Admin / LAPS', () => {
        const res = lateralMovementScenario.attack.run({}, { 'least-privilege': true });
        expect(res.success).toBe(false);
      });

      it('is blocked by disabling NTLM', () => {
        const res = lateralMovementScenario.attack.run({}, { 'disable-ntlm': true });
        expect(res.success).toBe(false);
      });

      it('is blocked by VLAN workstation isolation', () => {
        const res = lateralMovementScenario.attack.run({}, { 'vlan-segmentation': true });
        expect(res.success).toBe(false);
      });
    });

    describe('6. Privilege Escalation (privilege-escalation)', () => {
      it('succeeds with SUID root binary without defenses', () => {
        const res = privilegeEscalationScenario.attack.run({}, {});
        expect(res.success).toBe(true);
      });

      it('is blocked by SUID hardening (chmod u-s)', () => {
        const res = privilegeEscalationScenario.attack.run({}, { 'least-privilege': true });
        expect(res.success).toBe(false);
      });

      it('is blocked by Kernel and Sudo patching', () => {
        const res = privilegeEscalationScenario.attack.run({}, { 'kernel-patching': true });
        expect(res.success).toBe(false);
      });
    });

    describe('7. Keylogger & Trojan Behavior (keylogger-trojan)', () => {
      it('succeeds without defenses', () => {
        const res = keyloggerTrojanScenario.attack.run({}, {});
        expect(res.success).toBe(true);
      });

      it('is blocked by EDR process behavioral monitoring', () => {
        const res = keyloggerTrojanScenario.attack.run({}, { 'edr-monitoring': true });
        expect(res.success).toBe(false);
      });

      it('is blocked by Firewall egress C2 filtering', () => {
        const res = keyloggerTrojanScenario.attack.run({}, { 'egress-filtering': true });
        expect(res.success).toBe(false);
      });
    });
  });

  describe('Applied Cryptography Labs', () => {
    describe('8. Password Cracking (password-cracking)', () => {
      it('succeeds against unsalted MD5 without defenses', () => {
        const res = passwordCrackingScenario.attack.run({}, {});
        expect(res.success).toBe(true);
      });

      it('is defeated by memory-hard Argon2id slow hashing', () => {
        const res = passwordCrackingScenario.attack.run({}, { 'salted-slow-hashing': true });
        expect(res.success).toBe(false);
      });

      it('is defeated by long 14-char passphrase policy', () => {
        const res = passwordCrackingScenario.attack.run({}, { 'long-passphrase': true });
        expect(res.success).toBe(false);
      });
    });

    describe('9. Hash Cracking & Rainbow Tables (hash-cracking)', () => {
      it('reverses unsalted MD5 in constant time without defenses', () => {
        const res = hashCrackingScenario.attack.run({}, {});
        expect(res.success).toBe(true);
      });

      it('is neutralized by unique per-user cryptographic salt', () => {
        const res = hashCrackingScenario.attack.run({}, { 'per-user-salt': true });
        expect(res.success).toBe(false);
      });

      it('is neutralized by Argon2id work factor', () => {
        const res = hashCrackingScenario.attack.run({}, { 'argon2id-work-factor': true });
        expect(res.success).toBe(false);
      });
    });

    describe('10. Padding Oracle (padding-oracle)', () => {
      it('succeeds against CBC padding errors without defenses', () => {
        const res = paddingOracleScenario.attack.run({}, {});
        expect(res.success).toBe(true);
      });

      it('is eliminated by Authenticated Encryption (AES-GCM)', () => {
        const res = paddingOracleScenario.attack.run({}, { 'authenticated-encryption': true });
        expect(res.success).toBe(false);
      });
    });
  });
});
