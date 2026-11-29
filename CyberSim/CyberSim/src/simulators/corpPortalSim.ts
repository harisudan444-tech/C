import { initSqlSimulator, getSqlDatabase } from './sqlSim';
import { Database } from 'sql.js';

export interface CorpPortalDefenses {
  parameterizedQueries: boolean;
  outputEncoding: boolean;
  contentSecurityPolicy: boolean;
  serverSideAuthZ: boolean;
  wafRules: boolean;
}

export const defaultCorpPortalDefenses: CorpPortalDefenses = {
  parameterizedQueries: false,
  outputEncoding: false,
  contentSecurityPolicy: false,
  serverSideAuthZ: false,
  wafRules: false,
};

export interface CorpPortalResponse<T = unknown> {
  status: number;
  data: T | null;
  error?: string;
  query: string;
  latencyMs: number;
  headers: Record<string, string>;
  cookie?: string;
  wafBlocked?: boolean;
}

let portalDb: Database | null = null;

export async function initCorpPortalDb(): Promise<Database> {
  if (portalDb) return portalDb;
  const db = await initSqlSimulator();

  // Create CorpPortal application tables
  db.run(`
    CREATE TABLE IF NOT EXISTS portal_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      role TEXT NOT NULL,
      email TEXT NOT NULL,
      department TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS portal_employees (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      department TEXT NOT NULL,
      role TEXT NOT NULL,
      salary TEXT NOT NULL,
      ssn TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS portal_invoices (
      id INTEGER PRIMARY KEY,
      customer TEXT NOT NULL,
      amount TEXT NOT NULL,
      status TEXT NOT NULL,
      owner_id INTEGER NOT NULL,
      contract_notes TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS portal_tickets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      author TEXT NOT NULL,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  seedCorpPortalData(db);
  portalDb = db;
  return db;
}

export function seedCorpPortalData(db: Database): void {
  db.run(`
    DELETE FROM portal_users;
    INSERT INTO portal_users (id, username, password, role, email, department) VALUES
      (1, 'admin', 'sup3r_s3cr3t_p@ss', 'administrator', 'admin@corpportal.local', 'Executive'),
      (2, 'alice', 'wonderland123', 'analyst', 'alice@corpportal.local', 'Finance'),
      (3, 'bob', 'builder2024', 'developer', 'bob@corpportal.local', 'Engineering'),
      (4, 'charlie', 'password123', 'intern', 'charlie@corpportal.local', 'HR');

    DELETE FROM portal_employees;
    INSERT INTO portal_employees (id, name, department, role, salary, ssn) VALUES
      (101, 'Alice Smith', 'Finance', 'Senior Financial Analyst', '$92,000', '987-65-4321'),
      (102, 'Bob Jones', 'Engineering', 'Lead Systems Architect', '$145,000', '876-54-3210'),
      (103, 'Charlie Brown', 'HR', 'HR Coordinator', '$68,000', '765-43-2109'),
      (104, 'David Administrator', 'Executive', 'Chief Information Security Officer', '$210,000', '123-45-6789');

    DELETE FROM portal_invoices;
    INSERT INTO portal_invoices (id, customer, amount, status, owner_id, contract_notes) VALUES
      (101, 'Acme Corp', '$12,500', 'PAID', 2, 'Standard SaaS subscription agreement (Owner: Alice)'),
      (102, 'Globex Defense Ltd', '$98,000', 'PENDING', 1, 'RESTRICTED: Classified DoD zero-trust audit contract (Owner: Admin)'),
      (103, 'Initech Inc', '$4,200', 'OVERDUE', 3, 'Q3 dev workstations SLA maintenance (Owner: Bob)');

    DELETE FROM portal_tickets;
    INSERT INTO portal_tickets (id, author, title, content, status, created_at) VALUES
      (1, 'alice', 'VPN Connectivity Issue', 'Unable to reach internal subnet 10.0.1.0/24 from remote client.', 'RESOLVED', '2026-11-20 09:15'),
      (2, 'bob', 'CI/CD Pipeline Failure', 'Docker build runner timed out on staging release.', 'OPEN', '2026-11-22 14:30');
  `);
}

export function resetCorpPortalDb(): void {
  if (portalDb) {
    seedCorpPortalData(portalDb);
  }
}

// ----------------------------------------------------------------------
// WAF Pattern Inspection Utility
// ----------------------------------------------------------------------
function checkWafViolation(input: string): string | null {
  if (!input) return null;
  const lower = input.toLowerCase();
  if (
    lower.includes("' or ") ||
    lower.includes("'or'") ||
    lower.includes("1=1") ||
    lower.includes("'1'='1") ||
    lower.includes("union select") ||
    lower.includes("<script") ||
    lower.includes("javascript:") ||
    lower.includes("onerror=") ||
    lower.includes("onload=") ||
    lower.includes("--") ||
    lower.includes(";")
  ) {
    return '403 Forbidden: WAF Signature Match [ModSecurity CRS Rule 942100: Malicious SQLi/XSS Vector Detected]';
  }
  return null;
}

// ----------------------------------------------------------------------
// 1. Login Handler (SQL Injection Vulnerability vs Parameterized Queries)
// ----------------------------------------------------------------------
export async function corpPortalLogin(
  username: string,
  password: string,
  defenses: CorpPortalDefenses
): Promise<CorpPortalResponse<{ user: unknown; token: string }>> {
  const db = await initCorpPortalDb();
  const startTime = performance.now();

  if (defenses.wafRules) {
    const wafErr = checkWafViolation(username) || checkWafViolation(password);
    if (wafErr) {
      return {
        status: 403,
        data: null,
        error: wafErr,
        query: '// Blocked by Web Application Firewall before database execution',
        latencyMs: Math.round(performance.now() - startTime + 2),
        headers: { 'Server': 'CorpPortal-WAF/2.4', 'Content-Type': 'application/json' },
        wafBlocked: true,
      };
    }
  }

  let sqlQuery = '';
  try {
    if (defenses.parameterizedQueries) {
      sqlQuery = 'SELECT id, username, role, email, department FROM portal_users WHERE username = ? AND password = ?';
      const stmt = db.prepare(sqlQuery);
      stmt.bind([username, password]);
      const hasRow = stmt.step();
      const user = hasRow ? stmt.getAsObject() : null;
      stmt.free();

      const latency = Math.round(performance.now() - startTime + 3);
      if (user && user.id) {
        return {
          status: 200,
          data: { user, token: `portal_sess_${user.username}_${Date.now()}` },
          query: `${sqlQuery} -- Parameters: [${JSON.stringify(username)}, ${JSON.stringify(password)}]`,
          latencyMs: latency,
          headers: { 'Content-Type': 'application/json', 'Set-Cookie': `session_id=sess_${user.username}; HttpOnly; SameSite=Strict` },
          cookie: `session_id=sess_${user.username}; role=${user.role}`,
        };
      }
      return {
        status: 401,
        data: null,
        error: 'Invalid credentials. User not found.',
        query: `${sqlQuery} -- Parameters: [${JSON.stringify(username)}, ${JSON.stringify(password)}]`,
        latencyMs: latency,
        headers: { 'Content-Type': 'application/json' },
      };
    } else {
      // VULNERABLE: Direct string interpolation
      sqlQuery = `SELECT id, username, role, email, department FROM portal_users WHERE username = '${username}' AND password = '${password}'`;
      const result = db.exec(sqlQuery);
      const latency = Math.round(performance.now() - startTime + 4);

      if (result.length > 0 && result[0].values.length > 0) {
        const columns = result[0].columns;
        const row = result[0].values[0];
        const user: Record<string, unknown> = {};
        columns.forEach((col, idx) => {
          user[col] = row[idx];
        });

        return {
          status: 200,
          data: { user, token: `portal_sess_${user.username}_${Date.now()}` },
          query: sqlQuery,
          latencyMs: latency,
          headers: { 'Content-Type': 'application/json', 'Set-Cookie': `session_id=sess_${user.username}; Path=/` },
          cookie: `session_id=sess_${user.username}; role=${user.role}`,
        };
      }

      return {
        status: 401,
        data: null,
        error: 'Invalid credentials. User not found.',
        query: sqlQuery,
        latencyMs: latency,
        headers: { 'Content-Type': 'application/json' },
      };
    }
  } catch (err) {
    return {
      status: 500,
      data: null,
      error: `SQL Syntax / Runtime Error: ${(err as Error).message}`,
      query: sqlQuery,
      latencyMs: Math.round(performance.now() - startTime + 3),
      headers: { 'Content-Type': 'application/json' },
    };
  }
}

// ----------------------------------------------------------------------
// 2. Employee Search (Union-Based SQLi vs Parameterized Search)
// ----------------------------------------------------------------------
export async function corpPortalSearchEmployees(
  searchQuery: string,
  defenses: CorpPortalDefenses
): Promise<CorpPortalResponse<unknown[]>> {
  const db = await initCorpPortalDb();
  const startTime = performance.now();

  if (defenses.wafRules) {
    const wafErr = checkWafViolation(searchQuery);
    if (wafErr) {
      return {
        status: 403,
        data: null,
        error: wafErr,
        query: '// Blocked by Web Application Firewall',
        latencyMs: Math.round(performance.now() - startTime + 2),
        headers: { 'Server': 'CorpPortal-WAF/2.4' },
        wafBlocked: true,
      };
    }
  }

  let sqlQuery = '';
  try {
    if (defenses.parameterizedQueries) {
      sqlQuery = 'SELECT id, name, department, role FROM portal_employees WHERE name LIKE ? OR department LIKE ?';
      const term = `%${searchQuery}%`;
      const stmt = db.prepare(sqlQuery);
      stmt.bind([term, term]);
      const rows: unknown[] = [];
      while (stmt.step()) {
        rows.push(stmt.getAsObject());
      }
      stmt.free();

      return {
        status: 200,
        data: rows,
        query: `${sqlQuery} -- Parameters: [${JSON.stringify(term)}, ${JSON.stringify(term)}]`,
        latencyMs: Math.round(performance.now() - startTime + 3),
        headers: { 'Content-Type': 'application/json' },
      };
    } else {
      // VULNERABLE: Direct concatenation allowing UNION SELECT
      sqlQuery = `SELECT id, name, department, role FROM portal_employees WHERE name LIKE '%${searchQuery}%' OR department LIKE '%${searchQuery}%'`;
      const result = db.exec(sqlQuery);
      const rows: unknown[] = [];
      if (result.length > 0) {
        const cols = result[0].columns;
        result[0].values.forEach((valRow) => {
          const item: Record<string, unknown> = {};
          cols.forEach((c, idx) => {
            item[c] = valRow[idx];
          });
          rows.push(item);
        });
      }
      return {
        status: 200,
        data: rows,
        query: sqlQuery,
        latencyMs: Math.round(performance.now() - startTime + 4),
        headers: { 'Content-Type': 'application/json' },
      };
    }
  } catch (err) {
    return {
      status: 500,
      data: null,
      error: `Database execution error: ${(err as Error).message}`,
      query: sqlQuery,
      latencyMs: Math.round(performance.now() - startTime + 3),
      headers: { 'Content-Type': 'application/json' },
    };
  }
}

// ----------------------------------------------------------------------
// 3. Invoice Viewer (IDOR Vulnerability vs Server-Side Authorization Check)
// ----------------------------------------------------------------------
export async function corpPortalGetInvoice(
  invoiceId: number,
  requestingUserId: number, // Alice is userId=2
  defenses: CorpPortalDefenses
): Promise<CorpPortalResponse<Record<string, unknown>>> {
  const db = await initCorpPortalDb();
  const startTime = performance.now();

  const sqlQuery = `SELECT id, customer, amount, status, owner_id, contract_notes FROM portal_invoices WHERE id = ${invoiceId}`;

  try {
    const result = db.exec(sqlQuery);
    if (result.length === 0 || result[0].values.length === 0) {
      return {
        status: 404,
        data: null,
        error: `Invoice #${invoiceId} not found.`,
        query: sqlQuery,
        latencyMs: Math.round(performance.now() - startTime + 2),
        headers: { 'Content-Type': 'application/json' },
      };
    }

    const cols = result[0].columns;
    const row = result[0].values[0];
    const invoice: Record<string, unknown> = {};
    cols.forEach((c, idx) => {
      invoice[c] = row[idx];
    });

    // VULNERABILITY VS DEFENSE CHECK:
    // If serverSideAuthZ is enabled, we verify if the requesting user owns the invoice (or is admin userId=1)
    if (defenses.serverSideAuthZ) {
      const isOwner = Number(invoice.owner_id) === requestingUserId;
      const isAdmin = requestingUserId === 1;

      if (!isOwner && !isAdmin) {
        return {
          status: 403,
          data: null,
          error: `403 Forbidden: Security Exception. User ID #${requestingUserId} is not authorized to access Invoice #${invoiceId} (Owner: User #${invoice.owner_id}).`,
          query: sqlQuery,
          latencyMs: Math.round(performance.now() - startTime + 3),
          headers: { 'Content-Type': 'application/json', 'X-AuthZ-Policy': 'Strict-Object-Ownership' },
        };
      }
    }

    return {
      status: 200,
      data: invoice,
      query: sqlQuery,
      latencyMs: Math.round(performance.now() - startTime + 3),
      headers: {
        'Content-Type': 'application/json',
        'X-AuthZ-Policy': defenses.serverSideAuthZ ? 'Enforced' : 'None (Vulnerable to IDOR)',
      },
    };
  } catch (err) {
    return {
      status: 500,
      data: null,
      error: `Error querying invoice: ${(err as Error).message}`,
      query: sqlQuery,
      latencyMs: Math.round(performance.now() - startTime + 2),
      headers: { 'Content-Type': 'application/json' },
    };
  }
}

// ----------------------------------------------------------------------
// 4. Support Ticket Submission (XSS Vulnerability vs Output Encoding & CSP)
// ----------------------------------------------------------------------
export function sanitizeHtmlEntities(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export async function corpPortalSubmitTicket(
  ticket: { author: string; title: string; content: string },
  defenses: CorpPortalDefenses
): Promise<CorpPortalResponse<{ ticket: unknown; safePreviewHtml: string }>> {
  const db = await initCorpPortalDb();
  const startTime = performance.now();

  if (defenses.wafRules) {
    const wafErr = checkWafViolation(ticket.title) || checkWafViolation(ticket.content);
    if (wafErr) {
      return {
        status: 403,
        data: null,
        error: wafErr,
        query: '// Blocked by Web Application Firewall',
        latencyMs: Math.round(performance.now() - startTime + 2),
        headers: { 'Server': 'CorpPortal-WAF/2.4' },
        wafBlocked: true,
      };
    }
  }

  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');

  // Insert ticket
  const insertSql = `INSERT INTO portal_tickets (author, title, content, status, created_at) VALUES ('${ticket.author}', '${ticket.title.replace(/'/g, "''")}', '${ticket.content.replace(/'/g, "''")}', 'OPEN', '${now}')`;
  db.run(insertSql);

  const displayTitle = defenses.outputEncoding ? sanitizeHtmlEntities(ticket.title) : ticket.title;
  const displayContent = defenses.outputEncoding ? sanitizeHtmlEntities(ticket.content) : ticket.content;

  const cspHeader = defenses.contentSecurityPolicy
    ? "default-src 'self'; script-src 'self'; object-src 'none';"
    : "script-src * 'unsafe-inline' 'unsafe-eval';";

  const safePreviewHtml = `
    <!DOCTYPE html>
    <html>
      <head>
        <meta charset="utf-8">
        ${defenses.contentSecurityPolicy ? `<meta http-equiv="Content-Security-Policy" content="${cspHeader}">` : ''}
        <style>
          body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; padding: 16px; margin: 0; font-size: 13px; }
          .ticket-header { border-bottom: 1px solid #334155; padding-bottom: 8px; margin-bottom: 12px; }
          .author { color: #38bdf8; font-weight: bold; }
          .content { line-height: 1.5; background: #1e293b; padding: 12px; rounded: 8px; border: 1px solid #334155; }
          .cookie-alert { margin-top: 12px; padding: 8px; background: rgba(239, 68, 68, 0.2); border: 1px solid #ef4444; color: #fca5a5; font-family: monospace; font-size: 11px; border-radius: 6px; }
        </style>
      </head>
      <body>
        <div class="ticket-header">
          <span class="author">@${ticket.author}</span> posted ticket: <strong>${displayTitle}</strong>
        </div>
        <div class="content">${displayContent}</div>
      </body>
    </html>
  `;

  return {
    status: 201,
    data: {
      ticket: { author: ticket.author, title: ticket.title, content: ticket.content, createdAt: now },
      safePreviewHtml,
    },
    query: insertSql,
    latencyMs: Math.round(performance.now() - startTime + 4),
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': cspHeader,
      'X-Content-Type-Options': 'nosniff',
    },
    cookie: 'session_token=secret_admin_session_cookie_77219',
  };
}
