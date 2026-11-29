import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { useLabStore } from '@/store/useLabStore';
import { useProgressStore } from '@/store/useProgressStore';
import { useUIStore } from '@/store/useUIStore';
import { CyberSimApiClient } from '@/services/apiClient';
import { sqliScenario } from '@/scenarios/sqli';
import { scenarioCatalog } from '@/scenarios/catalog';
import { generateCheatSheetMarkdown } from '@/utils/cheatSheetGenerator';
import { generateCompletionReportMarkdown } from '@/utils/completionReportGenerator';
import {
  AssignmentBundle,
  encodeAssignmentBundle,
  decodeAssignmentBundle,
  generateAssignmentShareUrl,
} from '@/utils/assignmentBundle';
import { ReplayPackage } from '@/engine/types';

describe('Phase 9: Polish and Platform Test Suite', () => {
  beforeEach(() => {
    useProgressStore.getState().resetProgress();
    useLabStore.getState().setCurrentScenario(null);
  });

  describe('1. Replay Export and Import System', () => {
    it('exports a valid, deterministic ReplayPackage conforming to schema', () => {
      const store = useLabStore.getState();
      store.setCurrentScenario(sqliScenario);
      store.runAttack({ username: "' OR '1'='1' --", password: 'x' });

      const pkg = store.exportReplay();
      expect(pkg).not.toBeNull();
      expect(pkg?.version).toBe('1.0');
      expect(pkg?.scenarioId).toBe(sqliScenario.id);
      expect(pkg?.scenarioTitle).toBe(sqliScenario.title);
      expect(pkg?.timestamp).toBeDefined();
      expect(pkg?.inputs).toEqual({ username: "' OR '1'='1' --", password: 'x' });
      expect(Array.isArray(pkg?.events)).toBe(true);
      expect(pkg!.events.length).toBeGreaterThan(0);
      expect(pkg?.simulationResult).not.toBeNull();
    });

    it('imports and restores a recorded simulation run offline', () => {
      const store = useLabStore.getState();
      store.setCurrentScenario(sqliScenario);
      store.runAttack({ username: "' OR '1'='1' --", password: 'x' });
      const pkg = store.exportReplay()!;

      // Reset the store to empty state
      store.setCurrentScenario(null);
      expect(useLabStore.getState().currentScenario).toBeNull();

      // Import the exported package
      const success = useLabStore.getState().importReplay(pkg);
      expect(success).toBe(true);

      const restored = useLabStore.getState();
      expect(restored.currentScenario?.id).toBe(sqliScenario.id);
      expect(restored.events.length).toBe(pkg.events.length);
      expect(restored.simulationResult?.success).toBe(pkg.simulationResult?.success);
      expect(restored.currentStep).toBe(1);
    });

    it('rejects corrupted or unsupported replay packages gracefully', () => {
      const store = useLabStore.getState();
      const corruptedPkg = {
        version: '99.0',
        scenarioId: 'unknown',
        events: 'invalid-events-not-array',
      } as unknown as ReplayPackage;

      const success = store.importReplay(corruptedPkg);
      expect(success).toBe(false);
    });
  });

  describe('2. Cheat Sheet Markdown Generator', () => {
    it('generates rich, complete Markdown containing all required sections', () => {
      const md = generateCheatSheetMarkdown(sqliScenario);

      // Verify title & taxonomy
      expect(md).toContain(`# CyberSim Cheat Sheet: ${sqliScenario.title}`);
      expect(md).toContain('WEB');
      expect(md).toContain(sqliScenario.tags.owasp || 'A03');
      expect(md).toContain(sqliScenario.tags.cwe || 'CWE-89');

      // Verify core sections
      expect(md).toContain('## 📌 Executive Summary');
      expect(md).toContain('## 📖 Core Attack Concept');
      expect(md).toContain('## 🎯 Tested Payloads & Parameters');
      expect(md).toContain('## 🛡️ Defensive Remediations');
      expect(md).toContain('## 🔍 Deep Dive Analysis');

      // Verify code diff inclusion
      expect(md).toContain('## 💻 Code Remediation Diff');
      expect(md).toContain('### ❌ Vulnerable Implementation');
      expect(md).toContain('### ✅ Defended / Remediated Implementation');

      // Verify explainer inclusion
      expect(md).toContain(sqliScenario.explainer.whyItWorked);
      expect(md).toContain(sqliScenario.explainer.howDefenseHelps);
    });
  });

  describe('3. Completion Report Generator (/progress)', () => {
    it('produces an objective, non-gamified completion report (no points)', () => {
      const progress = useProgressStore.getState();
      progress.markAttackCompleted('sqli');
      progress.markDefenseCompleted('sqli');
      progress.markQuizCompleted('sqli');
      progress.markPatchCompleted('patch-sqli');

      const report = generateCompletionReportMarkdown(progress, scenarioCatalog);

      expect(report).toContain('# CyberSim Cybersecurity Training Completion Report');
      expect(report).toContain('Offensive Attack Simulations Executed');
      expect(report).toContain('Defensive Remediations Verified');
      expect(report).toContain('Interactive Knowledge Quizzes Passed');
      expect(report).toContain('Source Code Patching Challenges');

      // Strict Section 2 compliance: no points or leaderboard references
      expect(report.toLowerCase()).not.toContain('points');
      expect(report.toLowerCase()).not.toContain('leaderboard');
      expect(report.toLowerCase()).not.toContain('xp');
      expect(report).toContain(sqliScenario.title);
    });
  });

  describe('4. Instructor Assignment Bundles', () => {
    const sampleBundle: AssignmentBundle = {
      id: 'assign-sec101',
      title: 'Web & Network Fundamentals',
      instructor: 'Dr. Turing',
      instructions: 'Complete SQLi and XSS before Friday',
      dueDate: '2026-12-01',
      labIds: ['sqli', 'xss', 'port-scan'],
      createdAt: '2026-11-24T00:00:00Z',
    };

    it('encodes and decodes assignment bundles with complete fidelity', () => {
      const encoded = encodeAssignmentBundle(sampleBundle);
      expect(encoded.length).toBeGreaterThan(10);

      const decoded = decodeAssignmentBundle(encoded);
      expect(decoded).not.toBeNull();
      expect(decoded?.id).toBe(sampleBundle.id);
      expect(decoded?.title).toBe(sampleBundle.title);
      expect(decoded?.instructor).toBe(sampleBundle.instructor);
      expect(decoded?.instructions).toBe(sampleBundle.instructions);
      expect(decoded?.labIds).toEqual(sampleBundle.labIds);
    });

    it('generates a valid shareable student URL with query parameter', () => {
      const url = generateAssignmentShareUrl(sampleBundle, 'https://cybersim.local');
      expect(url).toContain('https://cybersim.local/?bundle=');
    });

    it('returns null on invalid or corrupted bundle input', () => {
      expect(decodeAssignmentBundle('')).toBeNull();
      expect(decodeAssignmentBundle('invalid-non-base64-random-text')).toBeNull();
    });
  });

  describe('5. Accessibility & Motion Reduction', () => {
    it('allows toggling motion reduction in UI store with persistence', () => {
      const uiStore = useUIStore.getState();
      uiStore.setReducedMotion(true);
      expect(useUIStore.getState().reducedMotion).toBe(true);

      uiStore.toggleReducedMotion();
      expect(useUIStore.getState().reducedMotion).toBe(false);

      uiStore.toggleReducedMotion();
      expect(useUIStore.getState().reducedMotion).toBe(true);
    });
  });

  describe('6. Personal Lab Notes Persistence', () => {
    it('persists and retrieves student notes per scenario', () => {
      const progress = useProgressStore.getState();
      expect(progress.getLabNote('sqli')).toBe('');

      progress.setLabNote('sqli', 'Tested SQL payload admin -- successfully bypassed authentication');
      expect(useProgressStore.getState().getLabNote('sqli')).toBe(
        'Tested SQL payload admin -- successfully bypassed authentication'
      );

      // Verify other scenario note remains empty
      expect(useProgressStore.getState().getLabNote('xss')).toBe('');

      // Verify reset clears notes
      progress.resetProgress();
      expect(useProgressStore.getState().getLabNote('sqli')).toBe('');
    });
  });

  describe('7. Full-Stack API Client Integration & Offline Fallback', () => {
    let client: CyberSimApiClient;

    beforeEach(() => {
      localStorage.clear();
      client = new CyberSimApiClient('http://localhost:8000/api');
    });

    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it('authenticates via register/login, stores JWT & role, and clears on logout', async () => {
      const fetchMock = vi.fn(async (url: string) => {
        if (url.endsWith('/auth/register')) {
          return new Response(
            JSON.stringify({
              token: 'jwt-reg-token',
              user: { id: 'u1', email: 's@cybersim.edu', username: 'stu1', role: 'student', cohort: 'SEC-401' },
            }),
            { status: 201 }
          );
        }
        if (url.endsWith('/auth/login')) {
          return new Response(
            JSON.stringify({
              token: 'jwt-login-token',
              user: { id: 'u1', email: 's@cybersim.edu', username: 'stu1', role: 'student', cohort: 'SEC-401' },
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
      });
      vi.stubGlobal('fetch', fetchMock);

      const reg = await client.register('s@cybersim.edu', 'stu1', 'secret123', 'student', 'SEC-401');
      expect(reg.success).toBe(true);
      expect(client.getToken()).toBe('jwt-reg-token');
      expect(client.getCurrentUser()?.role).toBe('student');

      const login = await client.login('s@cybersim.edu', 'secret123');
      expect(login.success).toBe(true);
      expect(client.getToken()).toBe('jwt-login-token');

      client.logout();
      expect(client.getToken()).toBeNull();
      expect(client.getCurrentUser()).toBeNull();
    });

    it('syncs and fetches progress via /api/progress when online and falls back to localStorage offline', async () => {
      client.setAuth('jwt-token-123', {
        id: 'u2',
        email: 'bob@cybersim.edu',
        username: 'bob',
        role: 'student',
      });

      const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith('/health')) {
          return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
        }
        if (url.endsWith('/progress') && init?.method === 'PUT') {
          const headers = init.headers as Record<string, string>;
          expect(headers.Authorization).toBe('Bearer jwt-token-123');
          return new Response(
            JSON.stringify({
              progress: {
                completedAttacks: ['sqli'],
                completedDefenses: ['sqli'],
                completedQuizzes: [],
                completedPatches: [],
                completedLogLabs: [],
                completedIRScenarios: [],
                labNotes: { sqli: 'Use parameterized queries' },
              },
            }),
            { status: 200 }
          );
        }
        if (url.endsWith('/progress') && init?.method === 'GET') {
          return new Response(
            JSON.stringify({
              progress: {
                completedAttacks: ['sqli'],
                completedDefenses: ['sqli'],
                completedQuizzes: ['sqli'],
                completedPatches: [],
                completedLogLabs: [],
                completedIRScenarios: [],
                labNotes: { sqli: 'Synced note' },
              },
            }),
            { status: 200 }
          );
        }
        return new Response('{}', { status: 404 });
      });
      vi.stubGlobal('fetch', fetchMock);

      const syncRes = await client.syncProgress('u2', {
        completedAttacks: ['sqli'],
        completedDefenses: ['sqli'],
        labNotes: { sqli: 'Use parameterized queries' },
      });
      expect(syncRes.source).toBe('remote-api');

      const fetchRes = await client.fetchProgress();
      expect(fetchRes.source).toBe('remote-api');
      expect((fetchRes.data as { completedQuizzes: string[] }).completedQuizzes).toContain('sqli');

      // Simulate offline mode
      vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('Network down'); }));
      const offlineSync = await client.syncProgress('u2', {
        completedAttacks: ['sqli', 'xss'],
      });
      expect(offlineSync.source).toBe('offline-local');

      const offlineFetch = await client.fetchProgress();
      expect(offlineFetch.source).toBe('offline-local');
      expect((offlineFetch.data as { completedAttacks: string[] }).completedAttacks).toContain('xss');
    });

    it('saves and fetches ReplayPackage timelines online and offline', async () => {
      const store = useLabStore.getState();
      store.setCurrentScenario(sqliScenario);
      store.runAttack({ username: "' OR '1'='1' --", password: 'x' });
      const pkg = store.exportReplay()!;

      const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith('/health')) {
          return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
        }
        if (url.endsWith('/replays') && init?.method === 'POST') {
          return new Response(
            JSON.stringify({ id: 'replay-abc', replay: { id: 'replay-abc', package: pkg } }),
            { status: 201 }
          );
        }
        if (url.endsWith('/replays/replay-abc') && init?.method === 'GET') {
          return new Response(
            JSON.stringify({ replay: { id: 'replay-abc', package: pkg } }),
            { status: 200 }
          );
        }
        return new Response('{}', { status: 404 });
      });
      vi.stubGlobal('fetch', fetchMock);

      const saved = await client.saveReplay(pkg);
      expect(saved.success).toBe(true);
      expect(saved.source).toBe('remote-api');

      const fetched = await client.fetchReplay('replay-abc');
      expect(fetched.success).toBe(true);
      expect((fetched.data as ReplayPackage).scenarioId).toBe('sqli');

      // Offline replay fallback
      vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('Offline'); }));
      const offlineSaved = await client.saveReplay(pkg);
      expect(offlineSaved.source).toBe('offline-local');
      const localId = (offlineSaved.data as { id: string }).id;

      const offlineFetched = await client.fetchReplay(localId);
      expect(offlineFetched.success).toBe(true);
      expect(offlineFetched.source).toBe('offline-local');
      expect((offlineFetched.data as ReplayPackage).scenarioId).toBe('sqli');
    });
  });
});
