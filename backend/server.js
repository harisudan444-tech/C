import crypto from 'node:crypto';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import 'dotenv/config';

import { loadEnvConfig } from './validators.js';
import { createTelemetryTracker } from './telemetry/otel.js';
import { runMentorEngine } from './ai/mentorEngine.js';
import { attachArenaWebSocket } from './arena/arenaManager.js';
import {
  aiMentorSchema,
  assignmentCompleteSchema,
  assignmentIdParamsSchema,
  assignmentPostSchema,
  customScenarioIdParamsSchema,
  customScenarioPostSchema,
  loginSchema,
  progressPutSchema,
  progressSyncSchema,
  registerSchema,
  replayIdParamsSchema,
  replayPostSchema,
  validate,
} from './middleware/validate.js';

const PROGRESS_FIELDS = [
  ['completedAttacks', 'completed_attacks'],
  ['completedDefenses', 'completed_defenses'],
  ['completedQuizzes', 'completed_quizzes'],
  ['completedPatches', 'completed_patches'],
  ['completedLogLabs', 'completed_log_labs'],
  ['completedIRScenarios', 'completed_ir_scenarios'],
];

function dedupeStrArray(val) {
  if (!Array.isArray(val)) return [];
  const out = [];
  for (const item of val) {
    if (typeof item === 'string' && item && !out.includes(item)) {
      out.push(item);
    }
  }
  return out;
}

function initDatabase(dbPath) {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      username TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'student',
      cohort TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS user_progress (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      completed_attacks TEXT NOT NULL DEFAULT '[]',
      completed_defenses TEXT NOT NULL DEFAULT '[]',
      completed_quizzes TEXT NOT NULL DEFAULT '[]',
      completed_patches TEXT NOT NULL DEFAULT '[]',
      completed_log_labs TEXT NOT NULL DEFAULT '[]',
      completed_ir_scenarios TEXT NOT NULL DEFAULT '[]',
      lab_notes TEXT NOT NULL DEFAULT '{}',
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS assignments (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      instructor TEXT,
      instructions TEXT,
      due_date TEXT,
      lab_ids TEXT NOT NULL DEFAULT '[]',
      cohort TEXT,
      created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS assignment_completions (
      id TEXT PRIMARY KEY,
      assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      cohort TEXT,
      completed_labs TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL DEFAULT 'in_progress',
      updated_at TEXT NOT NULL,
      UNIQUE(assignment_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS replays (
      id TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      scenario_id TEXT NOT NULL,
      scenario_title TEXT NOT NULL,
      package_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      trace_id TEXT,
      user_id TEXT,
      event_type TEXT NOT NULL,
      route TEXT NOT NULL,
      status_code INTEGER NOT NULL,
      ip_address TEXT,
      metadata_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS custom_scenarios (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      difficulty TEXT NOT NULL,
      mitre_id TEXT NOT NULL,
      cwe_id TEXT NOT NULL,
      description TEXT NOT NULL,
      scenario_type TEXT NOT NULL DEFAULT 'wasm-code',
      config_json TEXT NOT NULL DEFAULT '{}',
      starter_code TEXT NOT NULL DEFAULT '',
      solution_hint TEXT NOT NULL DEFAULT '',
      benign_tests_json TEXT NOT NULL DEFAULT '[]',
      adversarial_tests_json TEXT NOT NULL DEFAULT '[]',
      created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      creator_name TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS forensic_evidence_ledger (
      id TEXT PRIMARY KEY,
      sha256 TEXT NOT NULL UNIQUE,
      artifact_type TEXT NOT NULL,
      filename TEXT NOT NULL,
      topology_hash TEXT,
      operator_id TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);
  try { db.exec("ALTER TABLE custom_scenarios ADD COLUMN scenario_type TEXT NOT NULL DEFAULT 'wasm-code'"); } catch {}
  try { db.exec("ALTER TABLE custom_scenarios ADD COLUMN config_json TEXT NOT NULL DEFAULT '{}'"); } catch {}
  return db;
}

function formatUser(row) {
  return {
    id: row.id,
    email: row.email,
    username: row.username,
    role: row.role,
    cohort: row.cohort ?? null,
    createdAt: row.created_at,
  };
}

function formatProgress(row) {
  return {
    completedAttacks: JSON.parse(row.completed_attacks || '[]'),
    completedDefenses: JSON.parse(row.completed_defenses || '[]'),
    completedQuizzes: JSON.parse(row.completed_quizzes || '[]'),
    completedPatches: JSON.parse(row.completed_patches || '[]'),
    completedLogLabs: JSON.parse(row.completed_log_labs || '[]'),
    completedIRScenarios: JSON.parse(row.completed_ir_scenarios || '[]'),
    labNotes: JSON.parse(row.lab_notes || '{}'),
    updatedAt: row.updated_at,
  };
}

function formatCompletion(row) {
  return {
    id: row.id,
    assignmentId: row.assignment_id,
    userId: row.user_id,
    cohort: row.cohort ?? null,
    completedLabs: JSON.parse(row.completed_labs || '[]'),
    status: row.status,
    updatedAt: row.updated_at,
  };
}

function formatAssignment(row, completions = null) {
  const data = {
    id: row.id,
    title: row.title,
    instructor: row.instructor ?? null,
    instructions: row.instructions ?? null,
    dueDate: row.due_date ?? null,
    labIds: JSON.parse(row.lab_ids || '[]'),
    cohort: row.cohort ?? null,
    createdBy: row.created_by ?? null,
    createdAt: row.created_at,
  };
  if (completions !== null) {
    data.completions = completions;
  }
  return data;
}

function formatReplay(row) {
  return {
    id: row.id,
    userId: row.user_id ?? null,
    scenarioId: row.scenario_id,
    scenarioTitle: row.scenario_title,
    package: JSON.parse(row.package_json),
    createdAt: row.created_at,
  };
}

function formatAuditLog(row) {
  return {
    id: row.id,
    traceId: row.trace_id ?? null,
    userId: row.user_id ?? null,
    eventType: row.event_type,
    route: row.route,
    statusCode: row.status_code,
    ipAddress: row.ip_address ?? null,
    metadata: JSON.parse(row.metadata_json || '{}'),
    createdAt: row.created_at,
  };
}

function formatCustomScenario(row) {
  return {
    id: row.id,
    title: row.title,
    category: row.category,
    difficulty: row.difficulty,
    mitreId: row.mitre_id,
    cweId: row.cwe_id,
    description: row.description,
    scenarioType: row.scenario_type || 'wasm-code',
    configJson: JSON.parse(row.config_json || '{}'),
    starterCode: row.starter_code || '',
    solutionHint: row.solution_hint || '',
    benignTests: JSON.parse(row.benign_tests_json || '[]'),
    adversarialTests: JSON.parse(row.adversarial_tests_json || '[]'),
    createdBy: row.created_by ?? null,
    creatorName: row.creator_name ?? null,
    createdAt: row.created_at,
  };
}

export function createApp(options = {}) {
  const config = loadEnvConfig({
    ...(options.nodeEnv ? { NODE_ENV: options.nodeEnv } : {}),
    ...(options.dbPath ? { DB_PATH: options.dbPath } : {}),
    ...(options.jwtSecret ? { JWT_SECRET: options.jwtSecret } : {}),
    ...(options.jwtExpiresIn ? { JWT_EXPIRES_IN: options.jwtExpiresIn } : {}),
    ...(options.authRateLimitMax ? { AUTH_RATE_LIMIT_MAX: options.authRateLimitMax } : {}),
  });

  const db = initDatabase(config.dbPath);
  const app = express();
  const { tracingMiddleware, getMetrics } = createTelemetryTracker();

  app.use(tracingMiddleware);
  app.use(helmet());
  app.use(
    cors({
      origin: config.corsOrigins,
      credentials: true,
      exposedHeaders: ['X-Trace-Id'],
    })
  );
  app.use(express.json({ limit: '512kb' }));

  function logAuditEvent({ req, userId = null, eventType, statusCode, metadata = {} }) {
    try {
      db.prepare(
        `INSERT INTO audit_logs (id, trace_id, user_id, event_type, route, status_code, ip_address, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        crypto.randomUUID(),
        req?.traceId || null,
        userId ?? req?.user?.id ?? null,
        eventType,
        `${req?.method || 'UNKNOWN'} ${req?.originalUrl || req?.path || ''}`,
        statusCode,
        req?.ip || req?.socket?.remoteAddress || null,
        JSON.stringify(metadata),
        new Date().toISOString()
      );
    } catch {
      // Never crash request flow on audit write failure
    }
  }

  const validateWithAudit = (schemas) =>
    validate(schemas, (req, issues) => {
      logAuditEvent({
        req,
        eventType: 'VALIDATION_REJECTED',
        statusCode: 400,
        metadata: { issues },
      });
    });

  const authLimiter = rateLimit({
    windowMs: config.authRateLimitWindowMs,
    max: config.authRateLimitMax,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
      logAuditEvent({
        req,
        eventType: 'RATE_LIMIT_HIT',
        statusCode: 429,
        metadata: { limit: config.authRateLimitMax },
      });
      res.status(429).json({
        error: 'Too many authentication attempts, please try again later.',
        traceId: req.traceId || null,
      });
    },
  });
  app.use('/api/auth', authLimiter);

  function signToken(user) {
    return jwt.sign(
      {
        sub: user.id,
        email: user.email,
        role: user.role,
        cohort: user.cohort ?? null,
      },
      config.jwtSecret,
      { expiresIn: config.jwtExpiresIn }
    );
  }

  function extractBearerToken(req) {
    const header = req.headers.authorization || '';
    if (header.startsWith('Bearer ')) {
      return header.slice(7).trim();
    }
    return null;
  }

  function getOptionalUserId(req) {
    const token = extractBearerToken(req);
    if (!token) return null;
    try {
      const payload = jwt.verify(token, config.jwtSecret);
      return typeof payload.sub === 'string' ? payload.sub : null;
    } catch {
      return null;
    }
  }

  function requireAuth(req, res, next) {
    const token = extractBearerToken(req);
    if (!token) {
      logAuditEvent({
        req,
        eventType: 'AUTH_UNAUTHORIZED',
        statusCode: 401,
        metadata: { reason: 'missing_token' },
      });
      return res
        .status(401)
        .json({ error: 'Missing or invalid Authorization header', traceId: req.traceId || null });
    }
    try {
      const payload = jwt.verify(token, config.jwtSecret);
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
      if (!user) {
        logAuditEvent({
          req,
          eventType: 'AUTH_UNAUTHORIZED',
          statusCode: 401,
          metadata: { reason: 'user_not_found' },
        });
        return res.status(401).json({ error: 'User not found', traceId: req.traceId || null });
      }
      req.user = user;
      return next();
    } catch (err) {
      const reason = err.name === 'TokenExpiredError' ? 'token_expired' : 'invalid_token';
      logAuditEvent({
        req,
        eventType: 'AUTH_UNAUTHORIZED',
        statusCode: 401,
        metadata: { reason },
      });
      return res.status(401).json({
        error: reason === 'token_expired' ? 'Token has expired' : 'Invalid authentication token',
        traceId: req.traceId || null,
      });
    }
  }

  function requireRoles(...allowedRoles) {
    return (req, res, next) => {
      requireAuth(req, res, () => {
        if (!allowedRoles.includes(req.user.role)) {
          logAuditEvent({
            req,
            userId: req.user.id,
            eventType: 'RBAC_FORBIDDEN',
            statusCode: 403,
            metadata: { requiredRoles: allowedRoles, currentRole: req.user.role },
          });
          return res.status(403).json({
            error: 'Forbidden: insufficient role permissions',
            requiredRoles: allowedRoles,
            currentRole: req.user.role,
            traceId: req.traceId || null,
          });
        }
        return next();
      });
    };
  }

  // Health
  app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', service: 'cybersim-backend', traceId: req.traceId || null });
  });

  // Auth
  app.post('/api/auth/register', validateWithAudit({ body: registerSchema }), (req, res) => {
    const { email, username, password, role, cohort } = req.validatedBody;

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return res
        .status(409)
        .json({ error: 'An account with this email already exists', traceId: req.traceId || null });
    }

    const now = new Date().toISOString();
    const userId = crypto.randomUUID();
    const passwordHash = bcrypt.hashSync(password, 10);

    db.prepare(
      'INSERT INTO users (id, email, username, password_hash, role, cohort, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(userId, email, username, passwordHash, role, cohort || null, now);

    db.prepare('INSERT INTO user_progress (user_id, updated_at) VALUES (?, ?)').run(userId, now);

    logAuditEvent({
      req,
      userId,
      eventType: 'AUTH_REGISTER',
      statusCode: 201,
      metadata: { role, cohort: cohort || null },
    });

    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    const token = signToken(userRow);
    return res.status(201).json({ token, user: formatUser(userRow), traceId: req.traceId || null });
  });

  app.post('/api/auth/login', validateWithAudit({ body: loginSchema }), (req, res) => {
    const { email, password } = req.validatedBody;

    const userRow = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!userRow || !bcrypt.compareSync(password, userRow.password_hash)) {
      logAuditEvent({
        req,
        userId: userRow?.id || null,
        eventType: 'AUTH_LOGIN_FAILED',
        statusCode: 401,
        metadata: { email },
      });
      return res
        .status(401)
        .json({ error: 'Invalid email or password', traceId: req.traceId || null });
    }

    const token = signToken(userRow);
    return res.json({ token, user: formatUser(userRow), traceId: req.traceId || null });
  });

  app.get('/api/auth/me', requireAuth, (req, res) => {
    res.json({ user: formatUser(req.user), traceId: req.traceId || null });
  });

  // Progress
  app.get('/api/progress', requireAuth, (req, res) => {
    let record = db.prepare('SELECT * FROM user_progress WHERE user_id = ?').get(req.user.id);
    if (!record) {
      const now = new Date().toISOString();
      db.prepare('INSERT INTO user_progress (user_id, updated_at) VALUES (?, ?)').run(
        req.user.id,
        now
      );
      record = db.prepare('SELECT * FROM user_progress WHERE user_id = ?').get(req.user.id);
    }
    res.json({ progress: formatProgress(record), traceId: req.traceId || null });
  });

  app.put(
    '/api/progress',
    requireAuth,
    validateWithAudit({ body: progressPutSchema }),
    (req, res) => {
      const body = req.validatedBody;
      const now = new Date().toISOString();

      let record = db.prepare('SELECT * FROM user_progress WHERE user_id = ?').get(req.user.id);
      if (!record) {
        db.prepare('INSERT INTO user_progress (user_id, updated_at) VALUES (?, ?)').run(
          req.user.id,
          now
        );
        record = db.prepare('SELECT * FROM user_progress WHERE user_id = ?').get(req.user.id);
      }

      const nextValues = {};
      for (const [camelKey, colName] of PROGRESS_FIELDS) {
        if (camelKey in body && body[camelKey] !== undefined) {
          nextValues[colName] = JSON.stringify(dedupeStrArray(body[camelKey]));
        } else {
          nextValues[colName] = record[colName];
        }
      }

      const nextNotes =
        body.labNotes !== undefined ? JSON.stringify(body.labNotes) : record.lab_notes;

      db.prepare(
        `UPDATE user_progress
         SET completed_attacks = ?,
             completed_defenses = ?,
             completed_quizzes = ?,
             completed_patches = ?,
             completed_log_labs = ?,
             completed_ir_scenarios = ?,
             lab_notes = ?,
             updated_at = ?
         WHERE user_id = ?`
      ).run(
        nextValues.completed_attacks,
        nextValues.completed_defenses,
        nextValues.completed_quizzes,
        nextValues.completed_patches,
        nextValues.completed_log_labs,
        nextValues.completed_ir_scenarios,
        nextNotes,
        now,
        req.user.id
      );

      const updated = db.prepare('SELECT * FROM user_progress WHERE user_id = ?').get(req.user.id);
      res.json({ progress: formatProgress(updated), traceId: req.traceId || null });
    }
  );

  app.post(
    '/api/progress/sync',
    requireAuth,
    validateWithAudit({ body: progressSyncSchema }),
    (req, res) => {
      const { scenarioId, attackCompleted, defenseVerified, quizPassed, defenderMetrics } =
        req.validatedBody;
      const now = new Date().toISOString();

      let record = db.prepare('SELECT * FROM user_progress WHERE user_id = ?').get(req.user.id);
      if (!record) {
        db.prepare('INSERT INTO user_progress (user_id, updated_at) VALUES (?, ?)').run(
          req.user.id,
          now
        );
        record = db.prepare('SELECT * FROM user_progress WHERE user_id = ?').get(req.user.id);
      }

      const attacks = JSON.parse(record.completed_attacks || '[]');
      const defenses = JSON.parse(record.completed_defenses || '[]');
      const quizzes = JSON.parse(record.completed_quizzes || '[]');
      const patches = JSON.parse(record.completed_patches || '[]');
      const logLabs = JSON.parse(record.completed_log_labs || '[]');
      const irScenarios = JSON.parse(record.completed_ir_scenarios || '[]');

      if (attackCompleted && !attacks.includes(scenarioId)) attacks.push(scenarioId);
      if (defenseVerified && !defenses.includes(scenarioId)) defenses.push(scenarioId);
      if (quizPassed && !quizzes.includes(scenarioId)) quizzes.push(scenarioId);

      const mergedPatches = dedupeStrArray([
        ...patches,
        ...(defenderMetrics?.completedPatches || []),
      ]);
      const mergedLogLabs = dedupeStrArray([
        ...logLabs,
        ...(defenderMetrics?.completedLogLabs || []),
      ]);
      const mergedIR = dedupeStrArray([
        ...irScenarios,
        ...(defenderMetrics?.completedIRScenarios || []),
      ]);

      db.prepare(
        `UPDATE user_progress
         SET completed_attacks = ?,
             completed_defenses = ?,
             completed_quizzes = ?,
             completed_patches = ?,
             completed_log_labs = ?,
             completed_ir_scenarios = ?,
             updated_at = ?
         WHERE user_id = ?`
      ).run(
        JSON.stringify(attacks),
        JSON.stringify(defenses),
        JSON.stringify(quizzes),
        JSON.stringify(mergedPatches),
        JSON.stringify(mergedLogLabs),
        JSON.stringify(mergedIR),
        now,
        req.user.id
      );

      const updated = db.prepare('SELECT * FROM user_progress WHERE user_id = ?').get(req.user.id);
      res.json({ progress: formatProgress(updated), traceId: req.traceId || null });
    }
  );

  // Assignments
  app.post(
    '/api/assignments',
    requireRoles('instructor', 'admin'),
    validateWithAudit({ body: assignmentPostSchema }),
    (req, res) => {
      const body = req.validatedBody;
      const assignmentId = body.id || `assign-${Date.now()}`;
      const instructor = body.instructor ?? req.user.username;
      const instructions = body.instructions ?? null;
      const dueDate = body.dueDate ?? null;
      const cohort = body.cohort ?? null;
      const labIds = body.labIds || body.scenarioIds || [];
      const labIdsJson = JSON.stringify(labIds);
      const now = new Date().toISOString();

      const existing = db.prepare('SELECT * FROM assignments WHERE id = ?').get(assignmentId);
      if (existing) {
        db.prepare(
          `UPDATE assignments
           SET title = ?, instructor = ?, instructions = ?, due_date = ?, lab_ids = ?, cohort = ?
           WHERE id = ?`
        ).run(body.title, instructor, instructions, dueDate, labIdsJson, cohort, assignmentId);
      } else {
        db.prepare(
          `INSERT INTO assignments (id, title, instructor, instructions, due_date, lab_ids, cohort, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          assignmentId,
          body.title,
          instructor,
          instructions,
          dueDate,
          labIdsJson,
          cohort,
          req.user.id,
          now
        );
      }

      const saved = db.prepare('SELECT * FROM assignments WHERE id = ?').get(assignmentId);
      return res
        .status(201)
        .json({ assignment: formatAssignment(saved), traceId: req.traceId || null });
    }
  );

  app.get('/api/assignments', requireAuth, (req, res) => {
    const cohortFilter = req.query.cohort ? String(req.query.cohort).trim() : null;
    const isStaff = req.user.role === 'instructor' || req.user.role === 'admin';

    let rows;
    if (cohortFilter) {
      rows = db
        .prepare('SELECT * FROM assignments WHERE cohort = ? ORDER BY created_at DESC')
        .all(cohortFilter);
    } else if (!isStaff && req.user.cohort) {
      rows = db
        .prepare(
          'SELECT * FROM assignments WHERE cohort = ? OR cohort IS NULL ORDER BY created_at DESC'
        )
        .all(req.user.cohort);
    } else {
      rows = db.prepare('SELECT * FROM assignments ORDER BY created_at DESC').all();
    }

    const assignments = rows.map((row) => {
      const compRows = db
        .prepare('SELECT * FROM assignment_completions WHERE assignment_id = ?')
        .all(row.id);

      if (isStaff) {
        const filtered = cohortFilter
          ? compRows.filter((c) => c.cohort === cohortFilter)
          : compRows;
        const formatted = filtered.map(formatCompletion);
        const item = formatAssignment(row, formatted);
        item.completionSummary = {
          totalTracked: formatted.length,
          totalCompleted: formatted.filter((c) => c.status === 'completed').length,
        };
        return item;
      }

      const item = formatAssignment(row);
      const mine = compRows.find((c) => c.user_id === req.user.id);
      item.myCompletion = mine ? formatCompletion(mine) : null;
      return item;
    });

    res.json({ assignments, traceId: req.traceId || null });
  });

  app.post(
    '/api/assignments/:id/complete',
    requireAuth,
    validateWithAudit({ params: assignmentIdParamsSchema, body: assignmentCompleteSchema }),
    (req, res) => {
      const assignmentId = req.validatedParams.id;
      const body = req.validatedBody;

      const assignment = db.prepare('SELECT * FROM assignments WHERE id = ?').get(assignmentId);
      if (!assignment) {
        return res.status(404).json({ error: 'Assignment not found', traceId: req.traceId || null });
      }

      const cleanedLabs = dedupeStrArray(body.completedLabs);
      const requiredLabs = JSON.parse(assignment.lab_ids || '[]');
      const status =
        requiredLabs.length > 0 && requiredLabs.every((id) => cleanedLabs.includes(id))
          ? 'completed'
          : 'in_progress';
      const cohort = body.cohort ?? req.user.cohort ?? null;
      const now = new Date().toISOString();

      const existing = db
        .prepare(
          'SELECT * FROM assignment_completions WHERE assignment_id = ? AND user_id = ?'
        )
        .get(assignmentId, req.user.id);

      if (existing) {
        db.prepare(
          `UPDATE assignment_completions
           SET completed_labs = ?, status = ?, cohort = ?, updated_at = ?
           WHERE id = ?`
        ).run(JSON.stringify(cleanedLabs), status, cohort, now, existing.id);
      } else {
        db.prepare(
          `INSERT INTO assignment_completions (id, assignment_id, user_id, cohort, completed_labs, status, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).run(
          crypto.randomUUID(),
          assignmentId,
          req.user.id,
          cohort,
          JSON.stringify(cleanedLabs),
          status,
          now
        );
      }

      const saved = db
        .prepare(
          'SELECT * FROM assignment_completions WHERE assignment_id = ? AND user_id = ?'
        )
        .get(assignmentId, req.user.id);
      return res.json({ completion: formatCompletion(saved), traceId: req.traceId || null });
    }
  );

  // Replays
  app.post('/api/replays', validateWithAudit({ body: replayPostSchema }), (req, res) => {
    const body = req.validatedBody;
    const id = crypto.randomUUID();
    const userId = getOptionalUserId(req);
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO replays (id, user_id, scenario_id, scenario_title, package_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(id, userId, body.scenarioId, body.scenarioTitle, JSON.stringify(body), now);

    logAuditEvent({
      req,
      userId,
      eventType: 'REPLAY_CREATED',
      statusCode: 201,
      metadata: { replayId: id, scenarioId: body.scenarioId, scenarioType: body.scenarioType },
    });

    const saved = db.prepare('SELECT * FROM replays WHERE id = ?').get(id);
    return res.status(201).json({ id, replay: formatReplay(saved), traceId: req.traceId || null });
  });

  app.get('/api/replays/:id', validateWithAudit({ params: replayIdParamsSchema }), (req, res) => {
    const row = db.prepare('SELECT * FROM replays WHERE id = ?').get(req.validatedParams.id);
    if (!row) {
      return res.status(404).json({ error: 'Replay not found', traceId: req.traceId || null });
    }
    return res.json({ replay: formatReplay(row), traceId: req.traceId || null });
  });

  // AI SOC Co-Pilot (Sprint 3) - 20 req/min per user
  const aiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: options.aiRateLimitMax || 20,
    keyGenerator: (req) => req.user?.id || req.ip,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
      logAuditEvent({
        req,
        userId: req.user?.id || null,
        eventType: 'RATE_LIMIT_HIT',
        statusCode: 429,
        metadata: { scope: 'ai_mentor' },
      });
      res.status(429).json({
        error: 'AI Co-Pilot rate limit exceeded (max 20 requests/minute).',
        traceId: req.traceId || null,
      });
    },
  });

  app.post(
    '/api/ai/mentor',
    requireAuth,
    aiLimiter,
    validateWithAudit({ body: aiMentorSchema }),
    async (req, res) => {
      const result = await runMentorEngine(req.validatedBody);
      logAuditEvent({
        req,
        userId: req.user.id,
        eventType: 'AI_MENTOR_QUERY',
        statusCode: 200,
        metadata: {
          mode: req.validatedBody.mode,
          scenarioId: req.validatedBody.scenarioId,
          hintLevel: req.validatedBody.hintLevel,
          engineMode: result.engineMode,
        },
      });
      return res.json({ ...result, traceId: req.traceId || null });
    }
  );

  // Custom Scenarios Studio (Sprint 6)
  app.get('/api/scenarios/custom', requireAuth, (req, res) => {
    const rows = db
      .prepare('SELECT * FROM custom_scenarios ORDER BY created_at DESC')
      .all();
    res.json({
      scenarios: rows.map(formatCustomScenario),
      traceId: req.traceId || null,
    });
  });

  app.post(
    '/api/scenarios/custom',
    requireAuth,
    validateWithAudit({ body: customScenarioPostSchema }),
    (req, res) => {
      const body = req.validatedBody;
      const id = `custom-${crypto.randomUUID().slice(0, 8)}`;
      const now = new Date().toISOString();
      const cfg = {
        ...(body.configJson || {}),
        ...(body.cvssScore !== undefined ? { cvssScore: body.cvssScore } : {}),
        ...(body.cvssVector !== undefined ? { cvssVector: body.cvssVector } : {}),
        ...(body.forensicArtifacts !== undefined ? { forensicArtifacts: body.forensicArtifacts } : {}),
        ...(body.stages !== undefined ? { stages: body.stages } : {}),
        ...(body.remediationCheck !== undefined ? { remediationCheck: body.remediationCheck } : {}),
      };
      const starterCode = body.starterCode ?? String(cfg.starterCode || '');
      const solutionHint = body.solutionHint ?? String(cfg.solutionHint || '');
      const benignTests = body.benignTests ?? (Array.isArray(cfg.benignTests) ? cfg.benignTests : []);
      const adversarialTests =
        body.adversarialTests ?? (Array.isArray(cfg.adversarialTests) ? cfg.adversarialTests : []);

      db.prepare(
        `INSERT INTO custom_scenarios (
          id, title, category, difficulty, mitre_id, cwe_id, description,
          scenario_type, config_json, starter_code, solution_hint, benign_tests_json, adversarial_tests_json,
          created_by, creator_name, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        id,
        body.title,
        body.category,
        body.difficulty,
        body.mitreId,
        body.cweId,
        body.description,
        body.scenarioType,
        JSON.stringify(cfg),
        starterCode,
        solutionHint,
        JSON.stringify(benignTests),
        JSON.stringify(adversarialTests),
        req.user.id,
        req.user.username,
        now
      );

      logAuditEvent({
        req,
        userId: req.user.id,
        eventType: 'CUSTOM_SCENARIO_CREATED',
        statusCode: 201,
        metadata: {
          scenarioId: id,
          scenarioType: body.scenarioType,
          title: body.title,
          mitreId: body.mitreId,
        },
      });

      const saved = db.prepare('SELECT * FROM custom_scenarios WHERE id = ?').get(id);
      return res
        .status(201)
        .json({ scenario: formatCustomScenario(saved), traceId: req.traceId || null });
    }
  );

  app.delete(
    '/api/scenarios/custom/:id',
    requireAuth,
    validateWithAudit({ params: customScenarioIdParamsSchema }),
    (req, res) => {
      const existing = db
        .prepare('SELECT * FROM custom_scenarios WHERE id = ?')
        .get(req.validatedParams.id);
      if (!existing) {
        return res
          .status(404)
          .json({ error: 'Custom scenario not found', traceId: req.traceId || null });
      }

      const isCreator = existing.created_by === req.user.id;
      const isInstructor = req.user.role === 'instructor' || req.user.role === 'admin';
      if (!isCreator && !isInstructor) {
        logAuditEvent({
          req,
          userId: req.user.id,
          eventType: 'RBAC_FORBIDDEN',
          statusCode: 403,
          metadata: { resource: 'custom_scenarios', id: existing.id },
        });
        return res
          .status(403)
          .json({ error: 'Forbidden: only creator or instructor can delete', traceId: req.traceId || null });
      }

      db.prepare('DELETE FROM custom_scenarios WHERE id = ?').run(existing.id);
      return res.json({ deleted: true, id: existing.id, traceId: req.traceId || null });
    }
  );

  // Cohort Mastery Analytics & Gradebook (Sprint 6)
  app.get('/api/instructor/analytics', requireRoles('instructor', 'admin'), (req, res) => {
    const studentUsers = db
      .prepare("SELECT * FROM users WHERE role = 'student' ORDER BY username ASC")
      .all();
    const progressRows = db.prepare('SELECT * FROM user_progress').all();
    const replayRows = db.prepare('SELECT * FROM replays').all();
    const auditRows = db
      .prepare("SELECT * FROM audit_logs WHERE event_type IN ('ARENA_MATCH_END', 'VALIDATION_REJECTED')")
      .all();

    const progressByUser = new Map(progressRows.map((p) => [p.user_id, p]));
    const totalLabsBaseline = 24;

    const mitreMap = new Map([
      ['T1190', { mitre: 'T1190 (Initial Access / SQLi)', category: 'web', failureCount: 0, completionCount: 0 }],
      ['T1059', { mitre: 'T1059 (Execution / XSS & Cmd)', category: 'web', failureCount: 0, completionCount: 0 }],
      ['T1557', { mitre: 'T1557 (MitM / ARP & DNS)', category: 'network', failureCount: 0, completionCount: 0 }],
      ['T1110', { mitre: 'T1110 (Brute Force / Crypto)', category: 'crypto', failureCount: 0, completionCount: 0 }],
      ['T1068', { mitre: 'T1068 (Privilege Escalation)', category: 'system', failureCount: 0, completionCount: 0 }],
    ]);

    const students = studentUsers.map((u) => {
      const p = progressByUser.get(u.id);
      const attacks = p ? JSON.parse(p.completed_attacks || '[]') : [];
      const defenses = p ? JSON.parse(p.completed_defenses || '[]') : [];
      const patches = p ? JSON.parse(p.completed_patches || '[]') : [];
      const completedBoth = attacks.filter((id) => defenses.includes(id)).length;
      const completionRate = Math.min(100, Math.round((completedBoth / totalLabsBaseline) * 100));
      const wasmScore = Math.min(100, patches.length * 25);

      const userReplays = replayRows.filter((r) => r.user_id === u.id);
      let arenaWins = 0;
      let arenaLosses = 0;
      for (const r of userReplays) {
        try {
          const pkg = JSON.parse(r.package_json);
          if (pkg.simulationResult?.winner) {
            if (pkg.simulationResult.success) arenaWins += 1;
            else arenaLosses += 1;
          }
        } catch {
          // Ignore malformed replay
        }
      }

      // Track MITRE strengths/gaps
      const hasWeb = defenses.includes('sqli') || defenses.includes('xss');
      const hasNet = defenses.includes('arp-spoofing') || defenses.includes('syn-flood');
      const hasCrypto = defenses.includes('password-cracking') || defenses.includes('padding-oracle');
      const hasSys = defenses.includes('buffer-overflow') || defenses.includes('privilege-escalation');

      if (hasWeb) mitreMap.get('T1190').completionCount += 1;
      else mitreMap.get('T1190').failureCount += 1;

      if (defenses.includes('xss') || defenses.includes('command-injection')) mitreMap.get('T1059').completionCount += 1;
      else mitreMap.get('T1059').failureCount += 1;

      if (hasNet) mitreMap.get('T1557').completionCount += 1;
      else mitreMap.get('T1557').failureCount += 1;

      if (hasCrypto) mitreMap.get('T1110').completionCount += 1;
      else mitreMap.get('T1110').failureCount += 1;

      if (hasSys) mitreMap.get('T1068').completionCount += 1;
      else mitreMap.get('T1068').failureCount += 1;

      const weakestMitre = !hasWeb
        ? 'T1190'
        : !hasNet
        ? 'T1557'
        : !hasCrypto
        ? 'T1110'
        : !hasSys
        ? 'T1068'
        : 'None';

      return {
        id: u.id,
        username: u.username,
        email: u.email,
        cohort: u.cohort ?? 'Unassigned',
        completionRate,
        completedCount: completedBoth,
        wasmScore,
        arenaWins,
        arenaLosses,
        weakestMitre,
      };
    });

    const totalStudents = students.length;
    const avgCompletionRate = totalStudents
      ? Math.round(students.reduce((acc, s) => acc + s.completionRate, 0) / totalStudents)
      : 0;
    const avgWasmScore = totalStudents
      ? Math.round(students.reduce((acc, s) => acc + s.wasmScore, 0) / totalStudents)
      : 0;
    const totalArenaMatches = auditRows.filter((a) => a.event_type === 'ARENA_MATCH_END').length;

    res.json({
      analytics: {
        summary: {
          totalStudents,
          avgCompletionRate,
          avgWasmScore,
          totalArenaMatches,
        },
        mitreHeatmap: Array.from(mitreMap.values()),
        students,
      },
      traceId: req.traceId || null,
    });
  });

  // Admin & Instructor Telemetry / Audit Feed
  app.get('/api/admin/telemetry', requireRoles('instructor', 'admin'), (req, res) => {
    const limit = Math.min(100, Math.max(1, Number(req.query.limit || 25)));
    const rows = db
      .prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?')
      .all(limit);

    res.json({
      telemetry: getMetrics(),
      auditLogs: rows.map(formatAuditLog),
      traceId: req.traceId || null,
    });
  });

  // Chain-of-Custody Forensic Evidence Ledger Endpoints
  const forensicAttestSchema = z.object({
    sha256: z.string().regex(/^[a-f0-9]{64}$/i, 'sha256 must be a 64-character hex digest'),
    artifactType: z.enum(['pcap', 'noc-report']),
    filename: z.string().min(1).max(200),
    topologyHash: z.string().max(128).optional(),
  });

  app.post('/api/forensics/attest', requireAuth, validateWithAudit({ body: forensicAttestSchema }), (req, res) => {
    const sha256 = req.validatedBody.sha256.toLowerCase();
    const { artifactType, filename, topologyHash = null } = req.validatedBody;
    const now = new Date().toISOString();
    const operatorId = req.user.username || req.user.id;
    const existing = db
      .prepare('SELECT * FROM forensic_evidence_ledger WHERE sha256 = ?')
      .get(sha256);

    if (existing) {
      return res.json({
        attested: true,
        duplicate: true,
        record: existing,
        traceId: req.traceId || null,
      });
    }

    const id = crypto.randomUUID();
    db.prepare(
      `INSERT INTO forensic_evidence_ledger (id, sha256, artifact_type, filename, topology_hash, operator_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(id, sha256, artifactType, filename, topologyHash, operatorId, now);

    const record = db
      .prepare('SELECT * FROM forensic_evidence_ledger WHERE id = ?')
      .get(id);

    logAuditEvent(req, 'FORENSIC_EVIDENCE_ATTESTED', 201, {
      sha256,
      artifactType,
      filename,
    });

    res.status(201).json({
      attested: true,
      record,
      traceId: req.traceId || null,
    });
  });

  app.get('/api/forensics/verify/:sha256', (req, res) => {
    const sha256 = String(req.params.sha256 || '').toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(sha256)) {
      return res.status(400).json({ verified: false, error: 'Invalid SHA-256 format' });
    }
    const record = db
      .prepare('SELECT * FROM forensic_evidence_ledger WHERE sha256 = ?')
      .get(sha256);
    if (!record) {
      return res.status(404).json({
        verified: false,
        error: 'Evidence hash not found in forensic ledger',
        traceId: req.traceId || null,
      });
    }
    res.json({
      verified: true,
      record,
      traceId: req.traceId || null,
    });
  });

  // Global error handler
  app.use((err, req, res, _next) => {
    const status = err.status || 500;
    const message =
      config.nodeEnv === 'production' && status === 500
        ? 'Internal server error'
        : err.message || 'Internal server error';
    res.status(status).json({ error: message, traceId: req.traceId || null });
  });

  return { app, db, config, logAuditEvent };
}

export function createServerWithArena(options = {}) {
  const { app, db, config, logAuditEvent } = createApp(options);
  const httpServer = http.createServer(app);
  const { wss, manager } = attachArenaWebSocket(httpServer, {
    db,
    jwtSecret: config.jwtSecret,
    logAuditEvent,
  });
  return { app, db, httpServer, wss, manager };
}

const isMain =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const config = loadEnvConfig();
  const { httpServer } = createServerWithArena();
  httpServer.listen(config.port, () => {
    console.log(`CyberSim Node.js REST + WS Arena listening on http://localhost:${config.port}`);
  });
}
