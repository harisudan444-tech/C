import { Scenario, CategoryType, DifficultyType } from './types';

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

const VALID_CATEGORIES: CategoryType[] = ['web', 'network', 'social', 'system', 'crypto'];
const VALID_DIFFICULTIES: DifficultyType[] = ['beginner', 'intermediate', 'advanced'];
const VALID_TARGET_TYPES = ['web', 'network', 'memory', 'traffic'];

/**
 * Validates a Scenario object against the PROJECT_SPEC.md Section 5 schema.
 */
export function validateScenario(scenario: unknown): ValidationResult {
  const errors: string[] = [];

  if (!scenario || typeof scenario !== 'object') {
    return { valid: false, errors: ['Scenario must be a non-null object.'] };
  }

  const sc = scenario as Partial<Scenario>;

  // Basic metadata
  if (!sc.id || typeof sc.id !== 'string') errors.push('Scenario "id" is required and must be a string.');
  if (!sc.title || typeof sc.title !== 'string') errors.push('Scenario "title" is required and must be a string.');
  if (!sc.category || !VALID_CATEGORIES.includes(sc.category)) {
    errors.push(`Scenario "category" must be one of: ${VALID_CATEGORIES.join(', ')}.`);
  }
  if (!sc.difficulty || !VALID_DIFFICULTIES.includes(sc.difficulty)) {
    errors.push(`Scenario "difficulty" must be one of: ${VALID_DIFFICULTIES.join(', ')}.`);
  }
  if (!sc.summary || typeof sc.summary !== 'string') errors.push('Scenario "summary" is required and must be a string.');

  // Tags
  if (!sc.tags || typeof sc.tags !== 'object') errors.push('Scenario "tags" must be an object.');

  // Lesson
  if (!sc.lesson || typeof sc.lesson !== 'object') {
    errors.push('Scenario "lesson" must be an object.');
  } else {
    if (!sc.lesson.concept || typeof sc.lesson.concept !== 'string') {
      errors.push('Scenario "lesson.concept" is required.');
    }
    if (!Array.isArray(sc.lesson.steps) || sc.lesson.steps.length === 0) {
      errors.push('Scenario "lesson.steps" must be a non-empty array.');
    } else {
      sc.lesson.steps.forEach((step, idx) => {
        if (!step.id || !step.title || !step.body) {
          errors.push(`Scenario "lesson.steps[${idx}]" must include id, title, and body.`);
        }
      });
    }
    if (!Array.isArray(sc.lesson.hints)) {
      errors.push('Scenario "lesson.hints" must be an array.');
    }
  }

  // Target
  if (!sc.target || typeof sc.target !== 'object') {
    errors.push('Scenario "target" must be an object.');
  } else {
    if (!sc.target.type || !VALID_TARGET_TYPES.includes(sc.target.type)) {
      errors.push(`Scenario "target.type" must be one of: ${VALID_TARGET_TYPES.join(', ')}.`);
    }
    if (sc.target.config === undefined) {
      errors.push('Scenario "target.config" must be defined.');
    }
  }

  // Attack
  if (!sc.attack || typeof sc.attack !== 'object') {
    errors.push('Scenario "attack" must be an object.');
  } else {
    if (!Array.isArray(sc.attack.inputs)) errors.push('Scenario "attack.inputs" must be an array.');
    if (typeof sc.attack.run !== 'function') errors.push('Scenario "attack.run" must be an executable function.');
    if (typeof sc.attack.successCondition !== 'function') {
      errors.push('Scenario "attack.successCondition" must be an executable function.');
    }
    if (!Array.isArray(sc.attack.events)) errors.push('Scenario "attack.events" must be an array.');
  }

  // Defenses
  if (!Array.isArray(sc.defenses)) {
    errors.push('Scenario "defenses" must be an array.');
  } else {
    sc.defenses.forEach((def, idx) => {
      if (!def.id || !def.name || !def.description || !def.effect) {
        errors.push(`Scenario "defenses[${idx}]" must contain id, name, description, and effect.`);
      }
    });
  }

  // Explainer
  if (!sc.explainer || typeof sc.explainer !== 'object') {
    errors.push('Scenario "explainer" must be an object.');
  } else {
    if (typeof sc.explainer.whyItWorked !== 'string') errors.push('Scenario "explainer.whyItWorked" is required.');
    if (typeof sc.explainer.howDefenseHelps !== 'string') errors.push('Scenario "explainer.howDefenseHelps" is required.');
  }

  // Quiz
  if (!Array.isArray(sc.quiz)) {
    errors.push('Scenario "quiz" must be an array.');
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Loads and validates a scenario. Throws an Error if schema validation fails.
 */
export function loadScenario(scenario: unknown): Scenario {
  const result = validateScenario(scenario);
  if (!result.valid) {
    throw new Error(`Scenario Validation Error:\n - ${result.errors.join('\n - ')}`);
  }
  return scenario as Scenario;
}
