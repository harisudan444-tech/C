import initSqlJs, { Database, QueryExecResult } from 'sql.js';
import { DefenseState, VizEvent, SimulationResult } from '@/engine/types';

export interface UserRecord {
  id: number;
  username: string;
  role: string;
  email: string;
}

export interface SqlSimulationOutput extends SimulationResult {
  user: UserRecord | null;
  executedSql: string;
  astParts: { text: string; injected?: boolean }[];
}

let cachedDb: Database | null = null;
let initPromise: Promise<Database> | null = null;

/**
 * Initializes sql.js in either browser or Node/Vitest environments.
 * Runs 100% locally with zero external network requests.
 */
export async function initSqlSimulator(): Promise<Database> {
  if (cachedDb) return cachedDb;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    // Check if running in Node.js runtime (including Vitest jsdom environment)
    const isNode = typeof process !== 'undefined' && process.versions && !!process.versions.node;

    let config: { locateFile?: (file: string) => string; useOldExtensionFunctions: boolean } | undefined = undefined;

    if (isNode) {
      try {
        const wasmPath = `${process.cwd()}/node_modules/sql.js/dist/sql-wasm.wasm`;
        config = {
          locateFile: () => wasmPath,
          useOldExtensionFunctions: false,
        };
      } catch {
        config = { useOldExtensionFunctions: false };
      }
    } else {
      // In real browser, locate sql-wasm.wasm served from public root /sql-wasm.wasm
      config = {
        locateFile: (file: string) => `/${file}`,
        useOldExtensionFunctions: false,
      };
    }

    const SQL = await initSqlJs(config);
    const db = new SQL.Database();
    seedDatabase(db);
    cachedDb = db;
    return db;
  })();

  return initPromise;
}

/**
 * Seeds the in-memory SQLite database with users table
 */
export function seedDatabase(db: Database): void {
  db.run(`
    DROP TABLE IF EXISTS users;
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      role TEXT NOT NULL,
      email TEXT NOT NULL
    );
    INSERT INTO users (username, password, role, email) VALUES
      ('admin', 'sup3r_s3cr3t_p@ss', 'administrator', 'admin@cybersim.local'),
      ('alice', 'wonderland123', 'analyst', 'alice@cybersim.local'),
      ('bob', 'builder2024', 'developer', 'bob@cybersim.local');
  `);
}

/**
 * Resets database back to default state
 */
export function resetSqlDatabase(): void {
  if (cachedDb) {
    seedDatabase(cachedDb);
  }
}

/**
 * Returns currently initialized Database or null if still loading
 */
export function getSqlDatabase(): Database | null {
  return cachedDb;
}

// Eagerly initiate loading in the background
if (typeof window !== 'undefined' || typeof process !== 'undefined') {
  initSqlSimulator().catch((err) => {
    console.warn('[sqlSim] Eager init deferred:', err);
  });
}

/**
 * Executes a simulated login query against the in-browser SQLite database
 * taking into account active defense toggles.
 */
export function executeSqlLogin(
  input: { username?: string; password?: string } | unknown,
  defenses: DefenseState = {}
): SqlSimulationOutput {
  const { username = '', password = '' } =
    (input as { username?: string; password?: string }) || {};

  const isParameterized = !!defenses['param-queries'];
  const isInputValidated = !!defenses['input-validation'];
  const isLeastPrivilege = !!defenses['least-privilege'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  const rawUser = String(username);
  const rawPass = String(password);

  // Check if payload contains SQL metacharacters / injection signatures
  const hasMetachars =
    rawUser.includes("'") ||
    rawUser.includes('"') ||
    rawUser.includes('--') ||
    rawUser.includes(';') ||
    rawUser.includes('/*') ||
    rawUser.includes('#') ||
    /\b(OR|AND|UNION|SELECT|DROP)\b/i.test(rawUser);

  logs.push(`[HTTP] Incoming POST /api/v1/auth/login from client`);
  logs.push(`[AUTH] Processing login credentials for identity: "${rawUser}"`);

  // --- DEFENSE 1: Strict Input Validation ---
  if (isInputValidated) {
    logs.push(`[DEFENSE: Input Validation] Checking input against strict alphanumeric allowlist: ^[a-zA-Z0-9_.-]+$`);
    const allowlistRegex = /^[a-zA-Z0-9_.-]+$/;

    if (!allowlistRegex.test(rawUser) || (rawPass && !allowlistRegex.test(rawPass))) {
      logs.push(`[DEFENSE: Input Validation] REJECTED: Disallowed characters or SQL metacharacters detected in input.`);
      logs.push(`[HTTP] Responded 400 Bad Request: "Invalid username characters".`);

      events.push(
        { t: 0, type: 'packet', from: 'attacker', to: 'waf-filter', label: 'POST /auth/login (Malicious Input)', malicious: true },
        { t: 1, type: 'node-state', node: 'firewall', state: 'protected' },
        {
          t: 2,
          type: 'query',
          parts: [
            { text: '-- Query execution aborted by input validation filter before reaching database engine --', injected: false },
          ],
        },
        { t: 3, type: 'log', level: 'alert', message: 'Input validation rejected SQL injection attempt.' }
      );

      return {
        success: false,
        user: null,
        summary: 'Blocked: Input validation allowlist rejected special SQL metacharacters (quotes/comments).',
        logs,
        events,
        executedSql: '-- ABORTED BY VALIDATION --',
        astParts: [{ text: '-- Query blocked by input validation filter --', injected: false }],
      };
    }
    logs.push(`[DEFENSE: Input Validation] Input passed allowlist validation successfully.`);
  }

  // --- DEFENSE 2: Parameterized Queries (Prepared Statements) ---
  if (isParameterized) {
    const parameterizedSql = 'SELECT id, username, role, email FROM users WHERE username = :user AND password = :pass';
    logs.push(`[DEFENSE: Parameterized Query] Compiling prepared statement AST template:`);
    logs.push(`[SQL TEMPLATE] ${parameterizedSql}`);
    logs.push(`[PARAM BINDING] :user <= "${rawUser}" (Literal String Data)`);
    logs.push(`[PARAM BINDING] :pass <= "••••••••••••" (Literal String Data)`);

    const astParts = [
      { text: 'SELECT id, username, role, email FROM users WHERE username = ', injected: false },
      { text: ':user', injected: false },
      { text: ' AND password = ', injected: false },
      { text: ':pass', injected: false },
    ];

    let authenticatedUser: UserRecord | null = null;

    if (cachedDb) {
      try {
        const stmt = cachedDb.prepare(parameterizedSql);
        stmt.bind({ ':user': rawUser, ':pass': rawPass });
        if (stmt.step()) {
          const row = stmt.getAsObject() as unknown as UserRecord;
          authenticatedUser = {
            id: Number(row.id),
            username: String(row.username),
            role: String(row.role),
            email: String(row.email),
          };
        }
        stmt.free();
      } catch (err: unknown) {
        logs.push(`[DB ERROR] ${(err as Error).message}`);
      }
    } else {
      // Fallback if db is still loading in async gap
      if (rawUser === 'admin' && rawPass === 'sup3r_s3cr3t_p@ss') {
        authenticatedUser = { id: 1, username: 'admin', role: 'administrator', email: 'admin@cybersim.local' };
      }
    }

    const isSuccess = !!authenticatedUser;

    events.push(
      { t: 0, type: 'packet', from: 'attacker', to: 'web-server', label: 'POST /auth/login (Prepared Statement)', malicious: hasMetachars },
      { t: 1, type: 'node-state', node: 'web-server', state: 'normal' },
      { t: 2, type: 'query', parts: astParts },
      { t: 3, type: 'node-state', node: 'database', state: 'protected' },
      { t: 4, type: 'metric', name: 'Database Queries/sec', value: isSuccess ? 45 : 12 },
      {
        t: 5,
        type: 'log',
        level: isSuccess ? 'info' : 'warn',
        message: isSuccess
          ? `Authenticated safely as user "${authenticatedUser?.username}".`
          : 'Authentication failed. Parameterized input safely evaluated as literal string with 0 matches.',
      }
    );

    return {
      success: isSuccess,
      user: authenticatedUser,
      summary: isSuccess
        ? `Authenticated via prepared statement as ${authenticatedUser?.username} (${authenticatedUser?.role}).`
        : 'Blocked: Parameterized query isolated input into literal parameter data. SQL command AST structure was preserved.',
      logs,
      events,
      executedSql: parameterizedSql,
      astParts,
    };
  }

  // --- VULNERABLE PATH: Dynamic String Concatenation ---
  const rawQuery = `SELECT id, username, role, email FROM users WHERE username = '${rawUser}' AND password = '${rawPass}'`;
  logs.push(`[VULNERABLE ENGINE] Concatenating user input directly into dynamic SQL query:`);
  logs.push(`[RAW SQL] ${rawQuery}`);

  const astParts = [
    { text: "SELECT id, username, role, email FROM users WHERE username = '", injected: false },
    { text: rawUser, injected: hasMetachars },
    { text: "' AND password = '", injected: false },
    { text: rawPass, injected: false },
    { text: "'", injected: false },
  ];

  let authenticatedUser: UserRecord | null = null;
  let dbError: string | null = null;

  if (cachedDb) {
    try {
      const results: QueryExecResult[] = cachedDb.exec(rawQuery);
      if (results.length > 0 && results[0].values.length > 0) {
        const firstRow = results[0].values[0];
        authenticatedUser = {
          id: Number(firstRow[0]),
          username: String(firstRow[1]),
          role: String(firstRow[2]),
          email: String(firstRow[3]),
        };
      }
    } catch (err: unknown) {
      dbError = (err as Error).message;
      logs.push(`[SQL ERROR] Database syntax parsing failed: ${dbError}`);
    }
  } else {
    // Synchronous fallback before WASM finishes loading
    if (hasMetachars && (rawUser.includes("' OR") || rawUser.includes("' or") || rawUser.includes("admin'"))) {
      authenticatedUser = { id: 1, username: 'admin', role: 'administrator', email: 'admin@cybersim.local' };
    } else if (rawUser === 'admin' && rawPass === 'sup3r_s3cr3t_p@ss') {
      authenticatedUser = { id: 1, username: 'admin', role: 'administrator', email: 'admin@cybersim.local' };
    }
  }

  // --- DEFENSE 3: Least-Privilege DB User ---
  if (isLeastPrivilege && authenticatedUser && authenticatedUser.role === 'administrator') {
    logs.push(`[DEFENSE: Least Privilege] DB connection restricted to least-privilege service account 'web_app_readonly'.`);
    if (hasMetachars) {
      logs.push(`[DEFENSE: Least Privilege] Prevented unauthorized privilege escalation to administrator credentials.`);
      authenticatedUser = null;
      events.push(
        { t: 0, type: 'packet', from: 'attacker', to: 'web-server', label: 'POST /auth/login', malicious: true },
        { t: 1, type: 'node-state', node: 'database', state: 'protected' },
        { t: 2, type: 'query', parts: astParts },
        { t: 3, type: 'log', level: 'alert', message: 'Least-privilege policy restricted access to administrative credentials.' }
      );

      return {
        success: false,
        user: null,
        summary: 'Blocked: Least-privilege DB connection prevented administrative role escalation.',
        logs,
        events,
        executedSql: rawQuery,
        astParts,
      };
    }
  }

  const isBypassed = !!authenticatedUser;

  if (isBypassed) {
    logs.push(`[ALERT: EXPLOIT SUCCEEDED] Dynamic query returned matching record without valid credentials!`);
    logs.push(`[SESSION] Granted token for user: "${authenticatedUser?.username}" (Role: ${authenticatedUser?.role})`);
  } else if (!dbError) {
    logs.push(`[AUTH FAILED] Query executed normally, 0 records returned.`);
  }

  events.push(
    {
      t: 0,
      type: 'packet',
      from: 'attacker',
      to: 'web-server',
      label: `POST /auth/login payload: ${rawUser.slice(0, 24)}`,
      malicious: hasMetachars,
    },
    { t: 1, type: 'node-state', node: 'web-server', state: isBypassed ? 'suspicious' : 'normal' },
    { t: 2, type: 'query', parts: astParts },
    {
      t: 3,
      type: 'node-state',
      node: 'database',
      state: isBypassed ? 'compromised' : dbError ? 'suspicious' : 'normal',
    },
    { t: 4, type: 'metric', name: 'Database Queries/sec', value: isBypassed ? 164 : 28 },
    {
      t: 5,
      type: 'log',
      level: isBypassed ? 'alert' : dbError ? 'warn' : 'info',
      message: isBypassed
        ? `Authentication bypassed! Unauthorized administrative access granted to ${authenticatedUser?.username}.`
        : dbError
        ? `SQL syntax error triggered: ${dbError}`
        : 'Authentication failed: Invalid credentials.',
    }
  );

  return {
    success: isBypassed,
    user: authenticatedUser,
    summary: isBypassed
      ? `Exploit Successful: Injected SQL bypassed password verification! Logged in as ${authenticatedUser?.username} (${authenticatedUser?.role}).`
      : dbError
      ? `SQL Error: ${dbError}`
      : 'Authentication Failed: Query returned 0 records.',
    logs,
    events,
    executedSql: rawQuery,
    astParts,
  };
}
