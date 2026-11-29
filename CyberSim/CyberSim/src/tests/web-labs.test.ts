import { describe, it, expect } from 'vitest';
import { loadScenario } from '@/engine/scenarioLoader';
import { xssScenario } from '@/scenarios/xss';
import { csrfScenario } from '@/scenarios/csrf';
import { sessionHijackingScenario } from '@/scenarios/session-hijacking';
import { idorScenario } from '@/scenarios/idor';
import { commandInjectionScenario } from '@/scenarios/command-injection';
import { pathTraversalScenario } from '@/scenarios/path-traversal';
import { bruteForceScenario } from '@/scenarios/brute-force';

describe('Phase 4: Web Labs Batch (Attack & Defense Verification)', () => {
  const webScenarios = [
    { name: 'XSS', scenario: xssScenario },
    { name: 'CSRF', scenario: csrfScenario },
    { name: 'Session Hijacking', scenario: sessionHijackingScenario },
    { name: 'IDOR', scenario: idorScenario },
    { name: 'Command Injection', scenario: commandInjectionScenario },
    { name: 'Path Traversal', scenario: pathTraversalScenario },
    { name: 'Brute Force', scenario: bruteForceScenario },
  ];

  describe('Schema & Curriculum Validation', () => {
    webScenarios.forEach(({ name, scenario }) => {
      it(`validates ${name} strictly against Section 5 Scenario schema`, () => {
        const validated = loadScenario(scenario);
        expect(validated.id).toBeDefined();
        expect(validated.category).toBe('web');
        expect(validated.lesson.concept.length).toBeGreaterThan(50);
        expect(validated.lesson.steps.length).toBeGreaterThanOrEqual(4);
        expect(validated.lesson.hints.length).toBeGreaterThanOrEqual(3);
        expect(validated.codeCompare?.vulnerable).toBeDefined();
        expect(validated.codeCompare?.fixed).toBeDefined();
        expect(validated.explainer.whyItWorked).toBeDefined();
        expect(validated.explainer.howDefenseHelps).toBeDefined();
        expect(validated.quiz.length).toBeGreaterThanOrEqual(1);
        expect(validated.defenses.length).toBeGreaterThanOrEqual(2);
      });
    });
  });

  // 1. Cross-Site Scripting (XSS)
  describe('Lab 1: XSS (Reflected & Stored)', () => {
    const payload = '<script>alert(document.cookie)</script>';

    it('succeeds when defenses are OFF', () => {
      const res = xssScenario.attack.run({ payload }, {});
      expect(res.success).toBe(true);
      expect(xssScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Exploit Successful');
    });

    it('fails when "Output Encoding" defense is ON', () => {
      const res = xssScenario.attack.run({ payload }, { 'output-encoding': true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Output Encoding');
    });

    it('fails when "Content Security Policy (CSP)" defense is ON', () => {
      const res = xssScenario.attack.run({ payload }, { csp: true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Content Security Policy');
    });

    it('fails when "Input Sanitization" defense is ON', () => {
      const res = xssScenario.attack.run({ payload }, { 'input-sanitization': true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Input Sanitization');
    });
  });

  // 2. Cross-Site Request Forgery (CSRF)
  describe('Lab 2: CSRF', () => {
    it('succeeds when defenses are OFF', () => {
      const res = csrfScenario.attack.run({ amount: '5000', recipient: 'attacker_mallory' }, {});
      expect(res.success).toBe(true);
      expect(csrfScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Exploit Successful');
    });

    it('fails when "Anti-CSRF Tokens" defense is ON', () => {
      const res = csrfScenario.attack.run(
        { amount: '5000', recipient: 'attacker_mallory' },
        { 'csrf-tokens': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('CSRF token');
    });

    it('fails when "SameSite=Strict Cookies" defense is ON', () => {
      const res = csrfScenario.attack.run(
        { amount: '5000', recipient: 'attacker_mallory' },
        { 'samesite-strict': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('SameSite');
    });
  });

  // 3. Session Hijacking & Cookie Theft
  describe('Lab 3: Session Hijacking & Cookie Theft', () => {
    it('succeeds when defenses are OFF', () => {
      const res = sessionHijackingScenario.attack.run({ stolenToken: 'sess_admin_98234a' }, {});
      expect(res.success).toBe(true);
      expect(sessionHijackingScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Exploit Successful');
    });

    it('fails when "HttpOnly & Secure Flags" defense is ON', () => {
      const res = sessionHijackingScenario.attack.run(
        { stolenToken: 'sess_admin_98234a' },
        { httponly: true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('HttpOnly');
    });

    it('fails when "Session ID Rotation" defense is ON', () => {
      const res = sessionHijackingScenario.attack.run(
        { stolenToken: 'sess_admin_98234a' },
        { 'session-rotation': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Session rotation');
    });
  });

  // 4. Insecure Direct Object Reference (IDOR)
  describe('Lab 4: IDOR (Insecure Direct Object Reference)', () => {
    it('succeeds when defenses are OFF (accessing Alice ID #102 as Bob #101)', () => {
      const res = idorScenario.attack.run({ targetId: '102' }, {});
      expect(res.success).toBe(true);
      expect(idorScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Exploit Successful');
    });

    it('fails when "Server-Side Ownership Check" defense is ON', () => {
      const res = idorScenario.attack.run({ targetId: '102' }, { 'ownership-check': true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('ownership check');
    });

    it('fails when "Non-Sequential UUIDs" defense is ON', () => {
      const res = idorScenario.attack.run({ targetId: '102' }, { 'uuid-identifiers': true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('UUID');
    });
  });

  // 5. Command Injection
  describe('Lab 5: OS Command Injection', () => {
    const payload = '8.8.8.8; cat /etc/passwd';

    it('succeeds when defenses are OFF', () => {
      const res = commandInjectionScenario.attack.run({ host: payload }, {});
      expect(res.success).toBe(true);
      expect(commandInjectionScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Exploit Successful');
    });

    it('fails when "Input Allowlisting" defense is ON', () => {
      const res = commandInjectionScenario.attack.run({ host: payload }, { 'input-allowlist': true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Input validation');
    });

    it('fails when "Parameterized Exec / No Shell" defense is ON', () => {
      const res = commandInjectionScenario.attack.run({ host: payload }, { 'no-shell': true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Parameterized execution');
    });
  });

  // 6. Path Traversal
  describe('Lab 6: Directory & Path Traversal', () => {
    const payload = '../../../../etc/passwd';

    it('succeeds when defenses are OFF', () => {
      const res = pathTraversalScenario.attack.run({ filepath: payload }, {});
      expect(res.success).toBe(true);
      expect(pathTraversalScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Exploit Successful');
    });

    it('fails when "Path Normalization & Base-Dir Jail" defense is ON', () => {
      const res = pathTraversalScenario.attack.run(
        { filepath: payload },
        { 'path-normalization': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Path normalization');
    });

    it('fails when "File ID Allowlist" defense is ON', () => {
      const res = pathTraversalScenario.attack.run(
        { filepath: payload },
        { 'file-allowlist': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('allowlist');
    });
  });

  // 7. Brute Force / Credential Stuffing
  describe('Lab 7: Brute Force & Credential Stuffing', () => {
    it('succeeds when defenses are OFF', () => {
      const res = bruteForceScenario.attack.run({ attempts: 50 }, {});
      expect(res.success).toBe(true);
      expect(bruteForceScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Exploit Successful');
    });

    it('fails when "Rate Limiting" defense is ON', () => {
      const res = bruteForceScenario.attack.run({ attempts: 50 }, { 'rate-limiting': true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Rate limiting');
    });

    it('fails when "Account Lockout" defense is ON', () => {
      const res = bruteForceScenario.attack.run({ attempts: 50 }, { 'account-lockout': true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Account lockout');
    });

    it('fails when "MFA Enforcement" defense is ON', () => {
      const res = bruteForceScenario.attack.run({ attempts: 50 }, { mfa: true });
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Multi-Factor Authentication');
    });
  });
});
