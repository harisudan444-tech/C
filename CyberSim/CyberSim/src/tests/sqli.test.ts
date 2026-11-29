import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { sqliScenario } from '@/scenarios/sqli';
import { loadScenario } from '@/engine/scenarioLoader';
import {
  initSqlSimulator,
  resetSqlDatabase,
  executeSqlLogin,
} from '@/simulators/sqlSim';

describe('SQL Injection Scenario & Simulator (Phase 3 Reference Lab)', () => {
  beforeAll(async () => {
    // Ensure in-browser SQLite (sql.js WASM) is initialized locally
    await initSqlSimulator();
  });

  beforeEach(() => {
    // Reset database tables to clean state
    resetSqlDatabase();
  });

  describe('Scenario Schema & Metadata', () => {
    it('validates strictly against the Scenario schema', () => {
      const validated = loadScenario(sqliScenario);
      expect(validated.id).toBe('sqli');
      expect(validated.category).toBe('web');
      expect(validated.difficulty).toBe('beginner');
      expect(validated.mode).toBe('H');
      expect(validated.tags.owasp).toBe('A03:2021-Injection');
      expect(validated.tags.cwe).toBe('CWE-89');
      expect(validated.tags.mitre).toBe('T1190');
    });

    it('contains all required curriculum elements: lesson, explainer, codeCompare, and quiz', () => {
      expect(sqliScenario.lesson.concept).toContain('SQL Injection');
      expect(sqliScenario.lesson.steps.length).toBeGreaterThanOrEqual(4);
      expect(sqliScenario.lesson.hints.length).toBeGreaterThanOrEqual(3);
      expect(sqliScenario.lesson.caseStudy?.title).toBeDefined();

      expect(sqliScenario.codeCompare?.vulnerable).toContain('SELECT');
      expect(sqliScenario.codeCompare?.fixed).toContain('$1');

      expect(sqliScenario.explainer.whyItWorked).toBeDefined();
      expect(sqliScenario.explainer.howDefenseHelps).toBeDefined();

      expect(sqliScenario.quiz.length).toBeGreaterThanOrEqual(3);
      sqliScenario.quiz.forEach((q) => {
        expect(q.options.length).toBeGreaterThanOrEqual(3);
        expect(q.answer).toBeGreaterThanOrEqual(0);
        expect(q.answer).toBeLessThan(q.options.length);
      });
    });

    it('defines the three essential defenses: parameterized queries, input validation, and least privilege', () => {
      const defenseIds = sqliScenario.defenses.map((d) => d.id);
      expect(defenseIds).toContain('param-queries');
      expect(defenseIds).toContain('input-validation');
      expect(defenseIds).toContain('least-privilege');
    });
  });

  describe('Attack Execution with Defenses OFF (Vulnerable Path)', () => {
    it('successfully bypasses authentication using comment payload "admin\' --"', () => {
      const result = executeSqlLogin({ username: "admin' --", password: 'anypassword' }, {});

      expect(result.success).toBe(true);
      expect(result.user).not.toBeNull();
      expect(result.user?.username).toBe('admin');
      expect(result.user?.role).toBe('administrator');
      expect(result.summary).toContain('Exploit Successful');
    });

    it('successfully bypasses authentication using tautology payload "\' OR \'1\'=\'1\' --"', () => {
      const result = executeSqlLogin({ username: "' OR '1'='1' --", password: 'wrongpassword' }, {});

      expect(result.success).toBe(true);
      expect(result.user).not.toBeNull();
      expect(result.user?.username).toBe('admin');
      expect(result.summary).toContain('Exploit Successful');
    });

    it('allows valid administrative login with legitimate credentials', () => {
      const result = executeSqlLogin(
        { username: 'admin', password: 'sup3r_s3cr3t_p@ss' },
        {}
      );

      expect(result.success).toBe(true);
      expect(result.user?.username).toBe('admin');
    });

    it('rejects invalid login when no injection is attempted', () => {
      const result = executeSqlLogin(
        { username: 'admin', password: 'wrong_password_123' },
        {}
      );

      expect(result.success).toBe(false);
      expect(result.user).toBeNull();
      expect(result.summary).toContain('Authentication Failed');
    });

    it('emits query events highlighting injected tokens in red', () => {
      const payload = "admin' --";
      const result = executeSqlLogin({ username: payload, password: 'password123' }, {});

      const queryEvent = result.events.find((e) => e.type === 'query') as
        | { type: 'query'; parts: { text: string; injected?: boolean }[] }
        | undefined;

      expect(queryEvent).toBeDefined();
      const injectedPart = queryEvent?.parts.find((p) => p.injected);
      expect(injectedPart).toBeDefined();
      expect(injectedPart?.text).toBe(payload);

      // Node state for database should show compromised
      const dbNode = result.events.find((e) => e.type === 'node-state' && (e as { node: string }).node === 'database');
      expect(dbNode).toBeDefined();
      expect((dbNode as { state: string }).state).toBe('compromised');
    });
  });

  describe('Attack Execution with Defenses ON (Mitigation Verification)', () => {
    it('blocks SQL injection when "Parameterized Queries" defense is enabled', () => {
      const result = executeSqlLogin(
        { username: "admin' --", password: 'anypassword' },
        { 'param-queries': true }
      );

      expect(result.success).toBe(false);
      expect(result.user).toBeNull();
      expect(result.summary).toContain('Blocked: Parameterized query');

      // Database node state should be protected
      const dbNode = result.events.find((e) => e.type === 'node-state' && (e as { node: string }).node === 'database');
      expect(dbNode).toBeDefined();
      expect((dbNode as { state: string }).state).toBe('protected');

      // Tautology also blocked
      const tautologyResult = executeSqlLogin(
        { username: "' OR '1'='1' --", password: 'wrong' },
        { 'param-queries': true }
      );
      expect(tautologyResult.success).toBe(false);
    });

    it('still allows legitimate credentials when Parameterized Queries is active', () => {
      const result = executeSqlLogin(
        { username: 'alice', password: 'wonderland123' },
        { 'param-queries': true }
      );

      expect(result.success).toBe(true);
      expect(result.user?.username).toBe('alice');
      expect(result.user?.role).toBe('analyst');
    });

    it('blocks SQL injection when "Input Validation" allowlist defense is enabled', () => {
      const result = executeSqlLogin(
        { username: "admin' --", password: 'anypassword' },
        { 'input-validation': true }
      );

      expect(result.success).toBe(false);
      expect(result.user).toBeNull();
      expect(result.summary).toContain('Input validation');

      // WAF/firewall protected node event
      const firewallNode = result.events.find(
        (e) => e.type === 'node-state' && (e as { node: string }).node === 'firewall'
      );
      expect(firewallNode).toBeDefined();
      expect((firewallNode as { state: string }).state).toBe('protected');
    });

    it('blocks SQL injection when "Least Privilege" defense is enabled', () => {
      const result = executeSqlLogin(
        { username: "admin' --", password: 'anypassword' },
        { 'least-privilege': true }
      );

      expect(result.success).toBe(false);
      expect(result.summary).toContain('Least-privilege');
    });

    it('scenario attack.run wrapper matches direct simulator execution', () => {
      const scenarioResult = sqliScenario.attack.run(
        { username: "admin' --", password: '123' },
        {}
      );
      expect(scenarioResult.success).toBe(true);
      expect(sqliScenario.attack.successCondition(scenarioResult)).toBe(true);

      const defendedResult = sqliScenario.attack.run(
        { username: "admin' --", password: '123' },
        { 'param-queries': true }
      );
      expect(defendedResult.success).toBe(false);
      expect(sqliScenario.attack.successCondition(defendedResult)).toBe(false);
    });
  });
});
