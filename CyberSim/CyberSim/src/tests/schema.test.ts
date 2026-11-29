import { describe, it, expect } from 'vitest';
import { scenarioCatalog, sqliScenario } from '@/scenarios/catalog';
import { Scenario } from '@/engine/types';

describe('PROJECT_SPEC Section 5 Scenario Schema Validation', () => {
  it('validates that SQLi reference scenario adheres strictly to schema', () => {
    expect(sqliScenario.id).toBe('sqli');
    expect(sqliScenario.category).toBe('web');
    expect(sqliScenario.difficulty).toBe('beginner');
    expect(sqliScenario.lesson.steps.length).toBeGreaterThan(0);
    expect(sqliScenario.defenses.length).toBeGreaterThan(0);
    expect(sqliScenario.explainer.whyItWorked).toBeTruthy();
    expect(sqliScenario.explainer.howDefenseHelps).toBeTruthy();
  });

  it('runs SQLi attack without defenses and succeeds', () => {
    const input = { username: "admin' --" };
    const defenses = {};
    const result = sqliScenario.attack.run(input, defenses);
    expect(result.success).toBe(true);
    expect(result.events.length).toBeGreaterThan(0);
  });

  it('runs SQLi attack with defenses active and fails safely', () => {
    const input = { username: "admin' --" };
    const defenses = { 'param-queries': true };
    const result = sqliScenario.attack.run(input, defenses);
    expect(result.success).toBe(false);
  });

  it('confirms every scenario in catalog has valid ID, title, category and difficulty', () => {
    scenarioCatalog.forEach((sc: Scenario) => {
      expect(sc.id).toBeTruthy();
      expect(sc.title).toBeTruthy();
      expect(['web', 'network', 'social', 'system', 'crypto']).toContain(sc.category);
      expect(['beginner', 'intermediate', 'advanced']).toContain(sc.difficulty);
    });
  });

  it('confirms all scenario IDs in catalog are strictly unique (no duplicates)', () => {
    const ids = scenarioCatalog.map((s) => s.id);
    const uniqueIds = new Set(ids);
    expect(uniqueIds.size).toBe(ids.length);
  });
});
