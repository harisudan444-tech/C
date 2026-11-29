import { z } from 'zod';

const PLACEHOLDER_SECRETS = new Set([
  'change-me-in-production-use-at-least-32-random-chars',
  'change-me-in-production-use-a-long-random-secret',
  'cybersim-dev-secret-change-in-production',
]);

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(8000),
  DB_PATH: z.string().min(1).default('./cybersim.db'),
  JWT_SECRET: z.string().optional(),
  JWT_EXPIRES_IN: z.string().min(1).default('24h'),
  CORS_ORIGINS: z.string().default('http://localhost:5173'),
  AUTH_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(900000),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().int().positive().default(20),
});

export function loadEnvConfig(overrides = {}) {
  const merged = { ...process.env, ...overrides };
  const parsed = envSchema.safeParse(merged);
  if (!parsed.success) {
    throw new Error(
      `Invalid environment configuration: ${JSON.stringify(parsed.error.flatten().fieldErrors)}`
    );
  }

  const env = parsed.data;
  const jwtSecret = env.JWT_SECRET || 'cybersim-dev-secret-change-in-production';

  if (env.NODE_ENV === 'production') {
    if (!env.JWT_SECRET || env.JWT_SECRET.length < 32 || PLACEHOLDER_SECRETS.has(env.JWT_SECRET)) {
      throw new Error(
        'FATAL: JWT_SECRET must be set to a strong secret (>= 32 chars, non-placeholder) in production.'
      );
    }
  }

  return {
    nodeEnv: env.NODE_ENV,
    port: env.PORT,
    dbPath: env.DB_PATH,
    jwtSecret,
    jwtExpiresIn: env.JWT_EXPIRES_IN,
    corsOrigins: env.CORS_ORIGINS.split(',')
      .map((s) => s.trim())
      .filter(Boolean),
    authRateLimitWindowMs: env.AUTH_RATE_LIMIT_WINDOW_MS,
    authRateLimitMax: env.AUTH_RATE_LIMIT_MAX,
  };
}

export const registerSchema = z.object({
  email: z.string().trim().email().max(255).transform((v) => v.toLowerCase()),
  username: z.string().trim().min(2).max(100),
  password: z.string().min(6).max(128),
  role: z.enum(['student', 'instructor', 'admin']).default('student'),
  cohort: z.string().trim().max(100).optional().nullable(),
});

export const loginSchema = z.object({
  email: z.string().trim().email().max(255).transform((v) => v.toLowerCase()),
  password: z.string().min(1).max(128),
});

const stringIdList = z.array(z.string().trim().min(1).max(120)).max(200);

export const progressPutSchema = z.object({
  completedAttacks: stringIdList.optional(),
  completedDefenses: stringIdList.optional(),
  completedQuizzes: stringIdList.optional(),
  completedPatches: stringIdList.optional(),
  completedLogLabs: stringIdList.optional(),
  completedIRScenarios: stringIdList.optional(),
  labNotes: z.record(z.string().min(1).max(120), z.string().max(10000)).optional(),
});

export const assignmentPostSchema = z.object({
  id: z.string().trim().min(1).max(64).optional(),
  title: z.string().trim().min(1).max(255),
  instructor: z.string().trim().max(255).optional().nullable(),
  instructions: z.string().max(5000).optional().nullable(),
  dueDate: z.string().max(64).optional().nullable(),
  labIds: z.array(z.string().trim().min(1).max(100)).min(1).max(100),
  cohort: z.string().trim().max(100).optional().nullable(),
});

export const assignmentCompleteSchema = z.object({
  completedLabs: z.array(z.string().trim().min(1).max(100)).max(100),
  cohort: z.string().trim().max(100).optional().nullable(),
});

export const replayPostSchema = z
  .object({
    version: z.string().optional(),
    scenarioId: z.string().trim().min(1).max(100),
    scenarioTitle: z.string().trim().min(1).max(255),
    events: z.array(z.record(z.unknown())).max(2000),
  })
  .passthrough();

export function validateBody(schema) {
  return (req, res, next) => {
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: 'Validation failed',
        details: parsed.error.flatten().fieldErrors,
      });
    }
    req.validatedBody = parsed.data;
    return next();
  };
}
