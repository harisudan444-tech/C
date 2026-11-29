import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import 'dotenv/config';

import {
  assignmentCompleteSchema,
  assignmentPostSchema,
  loadEnvConfig,
  loginSchema,
  progressPutSchema,
  registerSchema,
  replayPostSchema,
  validateBody,
} from './validators.js';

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
  `);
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

  app.use(helmet());
  app.use(
    cors({
      origin: config.corsOrigins,
      credentials: true,
    })
  );
  app.use(express.json({ limit: '5mb' }));

  const authLimiter = rateLimit({
    windowMs: config.authRateLimitWindowMs,
    max: config.authRateLimitMax,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many authentication attempts, please try again later.' },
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
      return res.status(401).json({ error: 'Missing or invalid Authorization header' });
    }
    try {
      const payload = jwt.verify(token, config.jwtSecret);
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.sub);
      if (!user) {
        return res.status(401).json({ error: 'User not found' });
      }
      req.user = user;
      return next();
    } catch (err) {
      if (err.name === 'TokenExpiredError') {
        return res.status(401).json({ error: 'Token has expired' });
      }
      return res.status(401).json({ error: 'Invalid authentication token' });
    }
  }

  function requireRoles(...allowedRoles) {
    return (req, res, next) => {
      requireAuth(req, res, () => {
        if (!allowedRoles.includes(req.user.role)) {
          return res.status(403).json({
            error: 'Forbidden: insufficient role permissions',
            requiredRoles: allowedRoles,
            currentRole: req.user.role,
          });
        }
        return next();
      });
    };
  }

  // Health
  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'cybersim-backend' });
  });

  // Auth
  app.post('/api/auth/register', validateBody(registerSchema), (req, res) => {
    const { email, username, password, role, cohort } = req.validatedBody;

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }

    const now = new Date().toISOString();
    const userId = crypto.randomUUID();
    const passwordHash = bcrypt.hashSync(password, 10);

    db.prepare(
      'INSERT INTO users (id, email, username, password_hash, role, cohort, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(userId, email, username, passwordHash, role, cohort || null, now);

    db.prepare('INSERT INTO user_progress (user_id, updated_at) VALUES (?, ?)').run(userId, now);

    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    const token = signToken(userRow);
    return res.status(201).json({ token, user: formatUser(userRow) });
  });

  app.post('/api/auth/login', validateBody(loginSchema), (req, res) => {
    const { email, password } = req.validatedBody;

    const userRow = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!userRow || !bcrypt.compareSync(password, userRow.password_hash)) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = signToken(userRow);
    return res.json({ token, user: formatUser(userRow) });
  });

  app.get('/api/auth/me', requireAuth, (req, res) => {
    res.json({ user: formatUser(req.user) });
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
    res.json({ progress: formatProgress(record) });
  });

  app.put('/api/progress', requireAuth, validateBody(progressPutSchema), (req, res) => {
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
    res.json({ progress: formatProgress(updated) });
  });

  // Assignments
  app.post(
    '/api/assignments',
    requireRoles('instructor', 'admin'),
    validateBody(assignmentPostSchema),
    (req, res) => {
      const body = req.validatedBody;
      const assignmentId = body.id || `assign-${Date.now()}`;
      const instructor = body.instructor ?? req.user.username;
      const instructions = body.instructions ?? null;
      const dueDate = body.dueDate ?? null;
      const cohort = body.cohort ?? null;
      const labIdsJson = JSON.stringify(body.labIds);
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
      return res.status(201).json({ assignment: formatAssignment(saved) });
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

    res.json({ assignments });
  });

  app.post(
    '/api/assignments/:id/complete',
    requireAuth,
    validateBody(assignmentCompleteSchema),
    (req, res) => {
      const assignmentId = req.params.id;
      const body = req.validatedBody;

      const assignment = db.prepare('SELECT * FROM assignments WHERE id = ?').get(assignmentId);
      if (!assignment) {
        return res.status(404).json({ error: 'Assignment not found' });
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
      return res.json({ completion: formatCompletion(saved) });
    }
  );

  // Replays
  app.post('/api/replays', validateBody(replayPostSchema), (req, res) => {
    const body = req.validatedBody;
    const id = crypto.randomUUID();
    const userId = getOptionalUserId(req);
    const now = new Date().toISOString();

    db.prepare(
      `INSERT INTO replays (id, user_id, scenario_id, scenario_title, package_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(id, userId, body.scenarioId, body.scenarioTitle, JSON.stringify(body), now);

    const saved = db.prepare('SELECT * FROM replays WHERE id = ?').get(id);
    return res.status(201).json({ id, replay: formatReplay(saved) });
  });

  app.get('/api/replays/:id', (req, res) => {
    const row = db.prepare('SELECT * FROM replays WHERE id = ?').get(req.params.id);
    if (!row) {
      return res.status(404).json({ error: 'Replay not found' });
    }
    return res.json({ replay: formatReplay(row) });
  });

  // Global error handler
  app.use((err, _req, res, _next) => {
    const status = err.status || 500;
    const message =
      config.nodeEnv === 'production' && status === 500
        ? 'Internal server error'
        : err.message || 'Internal server error';
    res.status(status).json({ error: message });
  });

  return { app, db };
}

const isMain =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const config = loadEnvConfig();
  const { app } = createApp();
  app.listen(config.port, () => {
    console.log(`CyberSim Node.js backend listening on http://localhost:${config.port}`);
  });
}
