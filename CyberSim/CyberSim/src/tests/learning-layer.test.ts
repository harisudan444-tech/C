import { describe, it, expect, beforeEach } from 'vitest';
import { scenarioCatalog } from '@/scenarios/catalog';
import { useProgressStore } from '@/store/useProgressStore';

describe('Phase 6: Learning Layer Scenario Metadata', () => {
  // Filter out internal test scenario
  const publicScenarios = scenarioCatalog.filter((s) => s.id !== 'dummy-demo');

  it('contains at least 14 fully-featured attack and defense scenarios', () => {
    expect(publicScenarios.length).toBeGreaterThanOrEqual(14);
  });

  describe('Educational Metadata Completeness (All Scenarios)', () => {
    publicScenarios.forEach((sc) => {
      describe(`Scenario: ${sc.title} (${sc.id})`, () => {
        it('has valid OWASP, MITRE, and CWE classification tags', () => {
          expect(sc.tags).toBeDefined();
          expect(typeof sc.tags.owasp).toBe('string');
          expect(sc.tags.owasp!.length).toBeGreaterThan(0);
          expect(typeof sc.tags.mitre).toBe('string');
          expect(sc.tags.mitre!.length).toBeGreaterThan(0);
          expect(typeof sc.tags.cwe).toBe('string');
          expect(sc.tags.cwe!.length).toBeGreaterThan(0);
        });

        it('contains non-empty progressive hints', () => {
          expect(Array.isArray(sc.lesson.hints)).toBe(true);
          expect(sc.lesson.hints.length).toBeGreaterThanOrEqual(2);
          sc.lesson.hints.forEach((hint, idx) => {
            expect(typeof hint).toBe('string');
            expect(hint.trim().length, `Hint ${idx} should not be empty`).toBeGreaterThan(5);
          });
        });

        it('contains non-empty explainer fields (whyItWorked & howDefenseHelps)', () => {
          expect(sc.explainer).toBeDefined();
          expect(typeof sc.explainer.whyItWorked).toBe('string');
          expect(sc.explainer.whyItWorked.trim().length).toBeGreaterThan(15);
          expect(typeof sc.explainer.howDefenseHelps).toBe('string');
          expect(sc.explainer.howDefenseHelps.trim().length).toBeGreaterThan(15);
        });

        it('contains at least one valid quiz question with answer and explanation', () => {
          expect(Array.isArray(sc.quiz)).toBe(true);
          expect(sc.quiz.length).toBeGreaterThanOrEqual(1);

          sc.quiz.forEach((q, qIdx) => {
            expect(typeof q.question, `Quiz question ${qIdx} text`).toBe('string');
            expect(q.question.trim().length).toBeGreaterThan(5);

            expect(Array.isArray(q.options), `Quiz question ${qIdx} options`).toBe(true);
            expect(q.options.length).toBeGreaterThanOrEqual(2);

            expect(typeof q.answer).toBe('number');
            expect(q.answer).toBeGreaterThanOrEqual(0);
            expect(q.answer).toBeLessThan(q.options.length);

            expect(typeof q.explanation, `Quiz question ${qIdx} explanation`).toBe('string');
            expect(q.explanation.trim().length).toBeGreaterThan(10);
          });
        });

        it('contains a glossary with defined terminology', () => {
          expect(sc.lesson.glossary).toBeDefined();
          const glossaryKeys = Object.keys(sc.lesson.glossary || {});
          expect(glossaryKeys.length).toBeGreaterThanOrEqual(2);
          glossaryKeys.forEach((key) => {
            expect(sc.lesson.glossary![key].trim().length).toBeGreaterThan(5);
          });
        });

        it('contains a historical case study summary', () => {
          expect(sc.lesson.caseStudy).toBeDefined();
          expect(sc.lesson.caseStudy?.title).toBeDefined();
          expect(sc.lesson.caseStudy?.title.trim().length).toBeGreaterThan(5);
          expect(sc.lesson.caseStudy?.summary).toBeDefined();
          expect(sc.lesson.caseStudy?.summary.trim().length).toBeGreaterThan(15);
        });
      });
    });
  });
});

describe('Phase 6: Progress Store & LocalStorage Persistence', () => {
  beforeEach(() => {
    localStorage.clear();
    useProgressStore.getState().resetProgress();
  });

  it('starts with empty progress arrays when localStorage is clean', () => {
    const state = useProgressStore.getState();
    expect(state.completedAttacks).toEqual([]);
    expect(state.completedDefenses).toEqual([]);
    expect(state.completedQuizzes).toEqual([]);
    expect(state.isCompleted('sqli')).toBe(false);
  });

  it('records attack completion and persists to localStorage', () => {
    useProgressStore.getState().markAttackCompleted('sqli');
    expect(useProgressStore.getState().completedAttacks).toContain('sqli');

    const stored = JSON.parse(localStorage.getItem('cybersim_completed_attacks') || '[]');
    expect(stored).toContain('sqli');
  });

  it('records defense completion and persists to localStorage', () => {
    useProgressStore.getState().markDefenseCompleted('sqli');
    expect(useProgressStore.getState().completedDefenses).toContain('sqli');

    const stored = JSON.parse(localStorage.getItem('cybersim_completed_defenses') || '[]');
    expect(stored).toContain('sqli');
  });

  it('records quiz completion and persists to localStorage', () => {
    useProgressStore.getState().markQuizCompleted('sqli');
    expect(useProgressStore.getState().completedQuizzes).toContain('sqli');

    const stored = JSON.parse(localStorage.getItem('cybersim_completed_quizzes') || '[]');
    expect(stored).toContain('sqli');
  });

  it('isCompleted returns true only when both attack and defense are finished', () => {
    expect(useProgressStore.getState().isCompleted('csrf')).toBe(false);

    useProgressStore.getState().markAttackCompleted('csrf');
    expect(useProgressStore.getState().isCompleted('csrf')).toBe(false);

    useProgressStore.getState().markDefenseCompleted('csrf');
    expect(useProgressStore.getState().isCompleted('csrf')).toBe(true);
  });

  it('does not duplicate items when marked multiple times', () => {
    useProgressStore.getState().markAttackCompleted('xss');
    useProgressStore.getState().markAttackCompleted('xss');
    expect(useProgressStore.getState().completedAttacks.filter((x) => x === 'xss').length).toBe(1);
  });

  it('resets progress cleanly across store and localStorage', () => {
    useProgressStore.getState().markAttackCompleted('syn-flood');
    useProgressStore.getState().markDefenseCompleted('syn-flood');
    useProgressStore.getState().markQuizCompleted('syn-flood');

    useProgressStore.getState().resetProgress();
    expect(useProgressStore.getState().completedAttacks).toEqual([]);
    expect(useProgressStore.getState().completedDefenses).toEqual([]);
    expect(useProgressStore.getState().completedQuizzes).toEqual([]);
    expect(JSON.parse(localStorage.getItem('cybersim_completed_attacks') || '[]')).toEqual([]);
  });
});
