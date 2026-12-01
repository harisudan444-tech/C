import { z } from 'zod';

export const SUPPORTED_SCENARIO_IDS = [
  'sqli',
  'xss',
  'csrf',
  'session-hijacking',
  'idor',
  'command-injection',
  'path-traversal',
  'brute-force',
  'port-scan',
  'packet-sniffing',
  'arp-spoofing',
  'dns-spoofing',
  'syn-flood',
  'ssl-stripping',
  'phishing',
  'fake-login',
  'buffer-overflow',
  'ransomware',
  'lateral-movement',
  'privilege-escalation',
  'keylogger-trojan',
  'password-cracking',
  'hash-cracking',
  'padding-oracle',
  'dummy-demo',
];

const scenarioIdSchema = z.enum(SUPPORTED_SCENARIO_IDS);
const defenderOrSandboxIdSchema = z.string().trim().min(1).max(120);

export const registerSchema = z.object({
  email: z.string().trim().email('Valid email is required').max(255).transform((v) => v.toLowerCase()),
  username: z
    .string()
    .trim()
    .min(2, 'Username must be at least 2 characters')
    .max(50, 'Username must be at most 50 characters')
    .regex(/^[a-zA-Z0-9_-]+$/, 'Username must be alphanumeric (letters, numbers, _ or -)'),
  password: z
    .string()
    .min(6, 'Password must be at least 6 characters')
    .max(128, 'Password must be at most 128 characters'),
  role: z.enum(['student', 'instructor']).default('student'),
  cohort: z.string().trim().max(100).optional().nullable(),
});

export const loginSchema = z.object({
  email: z.string().trim().email('Valid email is required').max(255).transform((v) => v.toLowerCase()),
  password: z.string().min(1, 'Password is required').max(128),
});

export const progressPutSchema = z.object({
  completedAttacks: z.array(scenarioIdSchema).max(100).optional(),
  completedDefenses: z.array(scenarioIdSchema).max(100).optional(),
  completedQuizzes: z.array(scenarioIdSchema).max(100).optional(),
  completedPatches: z.array(defenderOrSandboxIdSchema).max(100).optional(),
  completedLogLabs: z.array(defenderOrSandboxIdSchema).max(100).optional(),
  completedIRScenarios: z.array(defenderOrSandboxIdSchema).max(100).optional(),
  labNotes: z.record(z.string().min(1).max(120), z.string().max(10000)).optional(),
});

export const progressSyncSchema = z.object({
  scenarioId: scenarioIdSchema,
  attackCompleted: z.boolean().optional(),
  defenseVerified: z.boolean().optional(),
  quizPassed: z.boolean().optional(),
  timestamp: z.string().datetime({ offset: true }).optional(),
  defenderMetrics: z
    .object({
      completedPatches: z.array(defenderOrSandboxIdSchema).max(100).optional(),
      completedLogLabs: z.array(defenderOrSandboxIdSchema).max(100).optional(),
      completedIRScenarios: z.array(defenderOrSandboxIdSchema).max(100).optional(),
    })
    .optional(),
});

export const assignmentPostSchema = z
  .object({
    id: z.string().trim().min(1).max(64).optional(),
    title: z.string().trim().min(1, 'Assignment title is required').max(255),
    instructor: z.string().trim().max(255).optional().nullable(),
    instructions: z.string().max(5000).optional().nullable(),
    dueDate: z.string().trim().max(64).optional().nullable(),
    labIds: z.array(scenarioIdSchema).min(1).max(100).optional(),
    scenarioIds: z.array(scenarioIdSchema).min(1).max(100).optional(),
    cohort: z.string().trim().max(100).optional().nullable(),
    createdAt: z.string().optional(),
  })
  .refine(
    (data) =>
      (Array.isArray(data.labIds) && data.labIds.length > 0) ||
      (Array.isArray(data.scenarioIds) && data.scenarioIds.length > 0),
    {
      message: 'A non-empty array of valid labIds or scenarioIds is required',
      path: ['labIds'],
    }
  );

export const assignmentCompleteSchema = z.object({
  completedLabs: z.array(scenarioIdSchema).max(100),
  cohort: z.string().trim().max(100).optional().nullable(),
});

export const assignmentIdParamsSchema = z.object({
  id: z.string().trim().min(1).max(64),
});

const replayEventSchema = z
  .object({
    t: z.number().finite().min(0),
    type: z.string().trim().min(1).max(64),
  })
  .passthrough();

export const replayPostSchema = z
  .object({
    version: z.string().optional(),
    scenarioId: z.string().trim().min(1).max(100),
    scenarioTitle: z.string().trim().min(1).max(255),
    scenarioType: z.enum(['lab', 'defender', 'sandbox']).default('lab'),
    timestamp: z.string().optional(),
    events: z.array(replayEventSchema).max(2000),
  })
  .passthrough()
  .refine((data) => Buffer.byteLength(JSON.stringify(data), 'utf8') <= 262144, {
    message: 'Replay payload exceeds maximum allowed size of 256 KB',
    path: ['events'],
  });

export const replayIdParamsSchema = z.object({
  id: z.string().trim().min(1).max(64),
});

export const aiMentorSchema = z.object({
  mode: z.enum(['attack', 'defend', 'patch', 'triage', 'sandbox']),
  scenarioId: z.string().trim().min(1, 'scenarioId is required').max(120),
  scenarioTitle: z.string().trim().min(1).max(255).optional(),
  mitreId: z.string().trim().max(64).optional().nullable(),
  cweId: z.string().trim().max(64).optional().nullable(),
  hintLevel: z.union([z.literal(1), z.literal(2), z.literal(3)]).default(1),
  userInput: z.unknown().optional(),
  userCode: z.string().max(30000).optional().nullable(),
  simulationResult: z.unknown().optional().nullable(),
  conversationHistory: z
    .array(
      z.object({
        role: z.enum(['user', 'assistant']),
        content: z.string().trim().min(1).max(4000),
      })
    )
    .max(20)
    .optional()
    .default([]),
});

const forensicArtifactsSchema = z
  .object({
    siemLogs: z.array(z.string().max(1000)).max(20).optional(),
    packetHexOrSummary: z.string().max(4000).optional(),
    sourceCodeSnippet: z.string().max(8000).optional(),
  })
  .optional();

const attackStageSchema = z.object({
  title: z.string().trim().min(2).max(160),
  objective: z.string().trim().min(3).max(500),
  expectedPattern: z.string().trim().min(1).max(500),
  simulatedResponse: z.string().max(4000).default(''),
  hint: z.string().max(1000).optional(),
  xp: z.number().int().min(5).max(500).optional(),
});

const remediationCheckSchema = z
  .object({
    title: z.string().trim().min(2).max(160),
    prompt: z.string().trim().min(3).max(1000),
    placeholder: z.string().max(500).optional(),
    expectedPattern: z.string().trim().min(1).max(500),
    successMessage: z.string().max(500).optional(),
  })
  .optional()
  .nullable();

export const customScenarioPostSchema = z
  .object({
    title: z.string().trim().min(3, 'Title must be at least 3 characters').max(255),
    category: z.enum(['web', 'network', 'social', 'system', 'crypto', 'cloud', 'malware']),
    difficulty: z.enum(['beginner', 'intermediate', 'advanced']),
    mitreId: z.string().trim().min(2).max(64),
    cweId: z.string().trim().min(2).max(64),
    description: z.string().trim().min(10).max(5000),
    scenarioType: z
      .enum(['wasm-code', 'attack-lab', 'arena-battle', 'network-range'])
      .default('wasm-code'),
    starterCode: z.string().max(30000).optional(),
    solutionHint: z.string().trim().max(2000).optional(),
    benignTests: z.array(z.string().trim().min(1).max(2000)).max(20).optional(),
    adversarialTests: z.array(z.string().trim().min(1).max(2000)).max(20).optional(),
    cvssScore: z.number().min(0).max(10).optional(),
    cvssVector: z.string().trim().max(120).optional(),
    forensicArtifacts: forensicArtifactsSchema,
    stages: z.array(attackStageSchema).max(6).optional(),
    remediationCheck: remediationCheckSchema,
    configJson: z
      .record(z.unknown())
      .superRefine((cfg, ctx) => {
        if (cfg.cvssScore !== undefined && (typeof cfg.cvssScore !== 'number' || cfg.cvssScore < 0 || cfg.cvssScore > 10)) {
          ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['cvssScore'], message: 'cvssScore must be between 0.0 and 10.0' });
        }
        if (cfg.cvssVector !== undefined && typeof cfg.cvssVector !== 'string') {
          ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['cvssVector'], message: 'cvssVector must be a string' });
        }
        if (cfg.forensicArtifacts !== undefined) {
          const parsed = forensicArtifactsSchema.safeParse(cfg.forensicArtifacts);
          if (!parsed.success) {
            ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['forensicArtifacts'], message: 'Invalid forensicArtifacts format' });
          }
        }
        if (cfg.stages !== undefined) {
          const parsed = z.array(attackStageSchema).max(6).safeParse(cfg.stages);
          if (!parsed.success) {
            ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['stages'], message: 'Invalid stages[] format' });
          }
        }
        if (cfg.remediationCheck !== undefined) {
          const parsed = remediationCheckSchema.safeParse(cfg.remediationCheck);
          if (!parsed.success) {
            ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['remediationCheck'], message: 'Invalid remediationCheck format' });
          }
        }
      })
      .optional(),
  })
  .superRefine((data, ctx) => {
    const cfg = data.configJson || {};
    if (data.scenarioType === 'wasm-code') {
      const code = data.starterCode || cfg.starterCode;
      const benign = data.benignTests || cfg.benignTests;
      const adv = data.adversarialTests || cfg.adversarialTests;
      if (typeof code !== 'string' || code.trim().length < 5) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['starterCode'], message: 'starterCode is required for wasm-code' });
      }
      if (!Array.isArray(benign) || benign.length === 0) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['benignTests'], message: 'At least one benign test is required' });
      }
      if (!Array.isArray(adv) || adv.length === 0) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['adversarialTests'], message: 'At least one adversarial test is required' });
      }
    } else if (data.scenarioType === 'attack-lab') {
      if (typeof cfg.targetEndpoint !== 'string' || !cfg.targetEndpoint.trim()) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['configJson', 'targetEndpoint'], message: 'targetEndpoint is required for attack-lab' });
      }
      const stages = data.stages ?? cfg.stages;
      const hasStages = Array.isArray(stages) && stages.length > 0;
      const hasPattern = typeof cfg.expectedPayloadPattern === 'string' && cfg.expectedPayloadPattern.trim().length > 0;
      if (!hasStages && !hasPattern) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['configJson', 'expectedPayloadPattern'], message: 'expectedPayloadPattern or stages[] is required for attack-lab' });
      }
      if (!hasStages && (!Array.isArray(cfg.objectives) || cfg.objectives.length === 0)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['configJson', 'objectives'], message: 'objectives[] or stages[] is required for attack-lab' });
      }
    } else if (data.scenarioType === 'arena-battle') {
      if (!Array.isArray(cfg.nodes) || cfg.nodes.length !== 4) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['configJson', 'nodes'], message: 'Exactly 4 nodes are required for arena-battle' });
      }
      if (!Array.isArray(cfg.redAttacks) || cfg.redAttacks.length === 0) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['configJson', 'redAttacks'], message: 'redAttacks[] is required for arena-battle' });
      }
      if (!Array.isArray(cfg.blueDefenses) || cfg.blueDefenses.length === 0) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['configJson', 'blueDefenses'], message: 'blueDefenses[] is required for arena-battle' });
      }
    } else if (data.scenarioType === 'network-range') {
      if (!Array.isArray(cfg.nodes) || cfg.nodes.length === 0) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['configJson', 'nodes'], message: 'nodes[] is required for network-range' });
      }
      if (!Array.isArray(cfg.links)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['configJson', 'links'], message: 'links[] is required for network-range' });
      }
    }
  });

export const customScenarioIdParamsSchema = z.object({
  id: z.string().trim().min(1).max(64),
});

export function validate(schemas = {}, onValidationError = null) {
  return (req, res, next) => {
    const issues = [];

    if (schemas.params) {
      const parsed = schemas.params.safeParse(req.params);
      if (!parsed.success) {
        issues.push(
          ...parsed.error.issues.map((i) => ({
            location: 'params',
            path: i.path.join('.'),
            message: i.message,
          }))
        );
      } else {
        req.validatedParams = parsed.data;
      }
    }

    if (schemas.query) {
      const parsed = schemas.query.safeParse(req.query);
      if (!parsed.success) {
        issues.push(
          ...parsed.error.issues.map((i) => ({
            location: 'query',
            path: i.path.join('.'),
            message: i.message,
          }))
        );
      } else {
        req.validatedQuery = parsed.data;
      }
    }

    if (schemas.body) {
      const parsed = schemas.body.safeParse(req.body);
      if (!parsed.success) {
        issues.push(
          ...parsed.error.issues.map((i) => ({
            location: 'body',
            path: i.path.join('.'),
            message: i.message,
          }))
        );
      } else {
        req.validatedBody = parsed.data;
      }
    }

    if (issues.length > 0) {
      if (typeof onValidationError === 'function') {
        onValidationError(req, issues);
      }
      return res.status(400).json({
        error: 'Validation failed',
        traceId: req.traceId || null,
        issues,
      });
    }

    return next();
  };
}
