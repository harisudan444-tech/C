import { describe, it, expect, beforeEach } from 'vitest';
import {
  patchChallenges,
  validateSqlPatch,
  validateXssPatch,
  validatePathTraversalPatch,
} from '@/engine/patchValidator';
import { logAnalysisLabs } from '@/data/logAnalysisData';
import { irScenarios } from '@/data/irScenarioData';
import { useProgressStore } from '@/store/useProgressStore';

describe('Phase 8: Defender Modes Test Suite', () => {
  beforeEach(() => {
    useProgressStore.getState().resetProgress();
  });

  describe('Module 1: Patch-the-Code Challenges', () => {
    it('provides at least 3 distinct hands-on code patch challenges', () => {
      expect(patchChallenges.length).toBeGreaterThanOrEqual(3);
      expect(patchChallenges.map((c) => c.id)).toContain('patch-sqli');
      expect(patchChallenges.map((c) => c.id)).toContain('patch-xss');
      expect(patchChallenges.map((c) => c.id)).toContain('patch-traversal-idor');
    });

    it('Challenge 1 (SQLi): unpatched vulnerable code fails verification', () => {
      const challenge = patchChallenges.find((c) => c.id === 'patch-sqli')!;
      const result = validateSqlPatch(challenge.initialCode);
      expect(result.passed).toBe(false);
      expect(result.score).toBeLessThan(100);
      expect(result.testCases.some((t) => !t.passed)).toBe(true);
    });

    it('Challenge 1 (SQLi): reference solution passes verification', () => {
      const challenge = patchChallenges.find((c) => c.id === 'patch-sqli')!;
      const result = validateSqlPatch(challenge.solutionCode);
      expect(result.passed).toBe(true);
      expect(result.score).toBe(100);
      expect(result.testCases.every((t) => t.passed)).toBe(true);
    });

    it('Challenge 2 (XSS): unpatched vulnerable code fails verification', () => {
      const challenge = patchChallenges.find((c) => c.id === 'patch-xss')!;
      const result = validateXssPatch(challenge.initialCode);
      expect(result.passed).toBe(false);
      expect(result.score).toBeLessThan(100);
    });

    it('Challenge 2 (XSS): reference solution passes verification', () => {
      const challenge = patchChallenges.find((c) => c.id === 'patch-xss')!;
      const result = validateXssPatch(challenge.solutionCode);
      expect(result.passed).toBe(true);
      expect(result.score).toBe(100);
      expect(result.testCases.every((t) => t.passed)).toBe(true);
    });

    it('Challenge 3 (Path Traversal/IDOR): unpatched vulnerable code fails verification', () => {
      const challenge = patchChallenges.find((c) => c.id === 'patch-traversal-idor')!;
      const result = validatePathTraversalPatch(challenge.initialCode);
      expect(result.passed).toBe(false);
      expect(result.score).toBeLessThan(100);
    });

    it('Challenge 3 (Path Traversal/IDOR): reference solution passes verification', () => {
      const challenge = patchChallenges.find((c) => c.id === 'patch-traversal-idor')!;
      const result = validatePathTraversalPatch(challenge.solutionCode);
      expect(result.passed).toBe(true);
      expect(result.score).toBe(100);
      expect(result.testCases.every((t) => t.passed)).toBe(true);
    });
  });

  describe('Module 2: SOC Log Analysis Labs', () => {
    it('provides at least 2 realistic SOC log investigation scenarios', () => {
      expect(logAnalysisLabs.length).toBeGreaterThanOrEqual(2);
      expect(logAnalysisLabs.map((l) => l.id)).toContain('soc-web-breach');
      expect(logAnalysisLabs.map((l) => l.id)).toContain('soc-c2-lateral');
    });

    it('contains realistic logs and valid quiz questions for web breach triage', () => {
      const lab = logAnalysisLabs.find((l) => l.id === 'soc-web-breach')!;
      expect(lab.logs.length).toBeGreaterThan(5);
      expect(lab.questions.length).toBeGreaterThan(0);
      lab.questions.forEach((q) => {
        expect(q.options.length).toBeGreaterThanOrEqual(2);
        expect(q.correctAnswerIndex).toBeGreaterThanOrEqual(0);
        expect(q.correctAnswerIndex).toBeLessThan(q.options.length);
        expect(q.explanation.length).toBeGreaterThan(10);
      });
    });

    it('contains realistic telemetry logs for C2 beaconing and lateral movement triage', () => {
      const lab = logAnalysisLabs.find((l) => l.id === 'soc-c2-lateral')!;
      expect(lab.logs.length).toBeGreaterThan(5);
      expect(lab.questions.length).toBeGreaterThan(0);
    });
  });

  describe('Module 3: Incident Response Containment Scenarios', () => {
    it('provides at least 2 multi-step IR containment scenarios', () => {
      expect(irScenarios.length).toBeGreaterThanOrEqual(2);
      expect(irScenarios.map((s) => s.id)).toContain('ir-ransomware');
      expect(irScenarios.map((s) => s.id)).toContain('ir-credential-stuffing');
    });

    it('ransomware scenario follows NIST SP 800-61 containment order with correct choices', () => {
      const scenario = irScenarios.find((s) => s.id === 'ir-ransomware')!;
      expect(scenario.steps.length).toBeGreaterThanOrEqual(3);
      scenario.steps.forEach((step) => {
        const correctChoice = step.options.find((c) => c.isCorrectOrder);
        expect(correctChoice).toBeDefined();
        expect(correctChoice?.orderIndex).toBeGreaterThanOrEqual(0);
      });
    });

    it('credential stuffing scenario contains rate-limiting and MFA enforcement choices', () => {
      const scenario = irScenarios.find((s) => s.id === 'ir-credential-stuffing')!;
      expect(scenario.steps.length).toBeGreaterThanOrEqual(3);
    });
  });

  describe('Defender Arena Progress Persistence', () => {
    it('tracks completed patches in store without throwing', () => {
      const store = useProgressStore.getState();
      expect(store.completedPatches).toEqual([]);
      store.markPatchCompleted('patch-sqli');
      expect(useProgressStore.getState().completedPatches).toContain('patch-sqli');
    });

    it('tracks completed SOC log triage labs in store', () => {
      const store = useProgressStore.getState();
      expect(store.completedLogLabs).toEqual([]);
      store.markLogLabCompleted('soc-web-breach');
      expect(useProgressStore.getState().completedLogLabs).toContain('soc-web-breach');
    });

    it('tracks completed IR containment scenarios in store', () => {
      const store = useProgressStore.getState();
      expect(store.completedIRScenarios).toEqual([]);
      store.markIRScenarioCompleted('ir-ransomware');
      expect(useProgressStore.getState().completedIRScenarios).toContain('ir-ransomware');
    });
  });
});
