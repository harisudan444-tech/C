import { Scenario } from '@/engine/types';
import { executeSqlLogin } from '@/simulators/sqlSim';

/**
 * SQL Injection Scenario — Authentication Bypass (Reference Implementation)
 * Compliant with PROJECT_SPEC.md Sections 3, 5, 8, 10, and 12.
 */
export const sqliScenario: Scenario = {
  id: 'sqli',
  title: 'SQL Injection — Authentication Bypass',
  category: 'web',
  difficulty: 'beginner',
  mode: 'H',
  tags: {
    owasp: 'A03:2021-Injection',
    mitre: 'T1190',
    cwe: 'CWE-89',
  },
  summary:
    'Exploit insecure dynamic SQL concatenation to alter database query logic with tautologies like `\' OR \'1\'=\'1` and comment delimiters (`--`), bypassing authentication without valid credentials.',
  lesson: {
    concept: `
### What is SQL Injection (SQLi)?
SQL Injection (CWE-89 / OWASP Top 10 A03) occurs when untrusted user-supplied input is directly concatenated into a dynamic database query string instead of being isolated into parameterized bindings.

Because SQL commands and user parameters share the same text stream, an attacker can input database syntax characters—such as single quotes (\`'\`), double dashes (\`--\`), or boolean keywords (\`OR\`, \`AND\`)—to prematurely close string literals and inject arbitrary database commands into the query's **Abstract Syntax Tree (AST)**.

---

### The Anatomy of the Attack
Consider a typical vulnerable backend login function:
\`\`\`sql
SELECT * FROM users WHERE username = 'USER_INPUT' AND password = 'PASSWORD_INPUT';
\`\`\`

If an attacker supplies the username:
\`\`\`sql
admin' --
\`\`\`
The resulting query evaluated by SQLite becomes:
\`\`\`sql
SELECT * FROM users WHERE username = 'admin' --' AND password = '...';
\`\`\`

1. The single quote (\`'\`) terminates the literal string for \`username\`.
2. The double hyphen (\`--\`) denotes a single-line comment in SQLite and MySQL.
3. Everything following \`--\` (the entire password check) is discarded by the database parser.
4. The database queries the \`users\` table, finds \`admin\`, and grants administrator access!

---

### Tautology Bypass (\`' OR '1'='1\`)
If the attacker supplies:
\`\`\`sql
' OR '1'='1' --
\`\`\`
The WHERE clause becomes:
\`\`\`sql
WHERE username = '' OR '1'='1'
\`\`\`
Since \`'1'='1'\` is always TRUE (a tautology), the condition evaluates to true for every single record in the database, automatically logging the attacker in as the first returned record (typically the system administrator).
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Target Login Portal',
        body: 'Examine the Corporate Gateway in the Simulation Stage. The login form accepts arbitrary string input and sends it to the backend endpoint /api/v1/auth/login.',
      },
      {
        id: 's2',
        title: 'Execute Tautology / Comment Payload',
        body: "Use a quick-fill payload like `admin' --` or `' OR '1'='1' --` in the Payload Console. Observe how the single quote closes the username string.",
      },
      {
        id: 's3',
        title: 'Analyze Live Query Assembly in Visualizer',
        body: 'Switch to the Query AST tab in the Visualizer panel. The injected SQL tokens are highlighted in red, demonstrating how the query structure was mutated.',
      },
      {
        id: 's4',
        title: 'Activate Parameterized Queries Defense',
        body: 'Enable Parameterized Queries in the Defense Controls panel. Notice that the query AST is pre-compiled and input is safely bound as literal string data.',
      },
      {
        id: 's5',
        title: 'Compare Vulnerable vs. Defended Code',
        body: 'Click the Compare tab at the top of the Lab to review the side-by-side Monaco diff showing vulnerable string interpolation vs. parameterized prepared statements.',
      },
    ],
    hints: [
      "Try the payload `admin' --` in the username field with any password.",
      "The single quote `'` breaks out of the database data context into the command context.",
      "In SQLite and PostgreSQL, `--` comments out the remainder of the query line.",
      "A tautology is a boolean expression that is always true, such as `'1'='1'` or `1=1`.",
      "Toggle 'Parameterized Queries' in the Defense Panel to see the attack safely mitigated.",
    ],
    glossary: {
      'SQL Injection (SQLi)':
        'A vulnerability allowing attackers to interfere with queries made by an application to its database.',
      'Abstract Syntax Tree (AST)':
        'The tree representation of the syntactic structure of source code or SQL queries produced by a parser.',
      'Parameterized Query':
        'A pre-compiled database statement where parameters are transmitted separately from executable SQL commands.',
      'Tautology':
        'A logical statement that is unconditionally true in all interpretations, e.g. 1=1.',
      'Least Privilege':
        'The security principle requiring that an account be granted only the minimum permissions necessary to perform its task.',
    },
    caseStudy: {
      title: 'TalkTalk Telecommunications Breach (2015)',
      summary:
        'A legacy SQL injection vulnerability in a TalkTalk customer portal allowed attackers to extract 156,959 personal customer records and bank account details. The UK Information Commissioner fined TalkTalk a record £400,000 for failing to implement basic prepared statements.',
    },
  },
  target: {
    type: 'web',
    config: {
      endpoint: '/api/v1/auth/login',
      table: 'users',
      dbEngine: 'SQLite 3 (sql.js WebAssembly)',
    },
  },
  attack: {
    inputs: [
      {
        id: 'username',
        label: 'Username / Email',
        type: 'text',
        placeholder: "e.g. admin' -- or ' OR '1'='1' --",
        defaultValue: "admin' --",
      },
      {
        id: 'password',
        label: 'Password',
        type: 'password',
        placeholder: 'Password (e.g. password123)',
        defaultValue: 'password123',
      },
    ],
    run: (input, defenses) => executeSqlLogin(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'param-queries',
      name: 'Parameterized Queries (Prepared Statements)',
      description:
        'Pre-compiles the query AST template and binds incoming user input as isolated data literals.',
      effect:
        'Prevents SQL interpretation of user input; metacharacters and comment symbols are treated strictly as string values.',
    },
    {
      id: 'input-validation',
      name: 'Strict Input Validation (Allowlist)',
      description:
        'Enforces an alphanumeric allowlist (^[a-zA-Z0-9_.-]+$) before query execution.',
      effect:
        'Rejects payloads containing single quotes, hyphens, and semicolons with HTTP 400 Bad Request.',
    },
    {
      id: 'least-privilege',
      name: 'Least-Privilege Database User',
      description:
        'Restricts the database connection account to minimal permissions, denying administrative elevation.',
      effect:
        'Blocks access to administrative credentials and prevents cross-schema privilege escalation.',
    },
  ],
  codeCompare: {
    language: 'typescript',
    vulnerable: `// VULNERABLE: Direct string interpolation into raw SQL query
import { Request, Response } from 'express';
import { db } from './database';

export async function loginUser(req: Request, res: Response) {
  const { username, password } = req.body;

  // CRITICAL VULNERABILITY (CWE-89):
  // Untrusted user input is directly concatenated into the SQL statement.
  // Attackers can inject quotes (') and comment delimiters (--)
  // to manipulate query logic and bypass authentication!
  const query = \`SELECT id, username, role, email FROM users WHERE username = '\${username}' AND password = '\${password}'\`;

  console.log('[AUDIT] Executing raw query:', query);
  const result = await db.raw(query);

  if (result && result.length > 0) {
    const user = result[0];
    return res.json({
      success: true,
      token: generateJwtToken(user),
      user: { username: user.username, role: user.role }
    });
  }

  return res.status(401).json({ error: 'Invalid username or password' });
}`,
    fixed: `// DEFENDED: Parameterized Prepared Statements (Prepared SQL)
import { Request, Response } from 'express';
import { db } from './database';

export async function loginUser(req: Request, res: Response) {
  const { username, password } = req.body;

  // REMEDIATION (Prepared Statement):
  // The query AST template is pre-compiled by the database engine.
  // Input parameters are transmitted separately over the protocol channel.
  // Even if input contains quotes or comments, it CANNOT modify query logic!
  const query = 'SELECT id, username, role, email FROM users WHERE username = $1 AND password = $2';

  const result = await db.query(query, [username, password]);

  if (result.rows && result.rows.length > 0) {
    const user = result.rows[0];
    return res.json({
      success: true,
      token: generateJwtToken(user),
      user: { username: user.username, role: user.role }
    });
  }

  return res.status(401).json({ error: 'Invalid username or password' });
}`,
  },
  explainer: {
    whyItWorked:
      "When dynamic SQL queries use string concatenation, the database treats the entire string as executable syntax. Supplying `admin' --` prematurely terminates the username string with a single quote (`'`), while the double hyphen (`--`) instructs SQLite to treat the entire remainder of the statement as a comment. As a result, the database checks only that the username is `admin` and completely skips password validation.",
    howDefenseHelps:
      "Prepared statements separate the SQL command code from user-supplied data. The database driver first compiles the query template into an Abstract Syntax Tree (AST). When parameter values are bound, the database treats them exclusively as literal data values. Any quotes, hyphens, or SQL keywords within the input are treated as ordinary text characters, making it mathematically impossible for input to alter query execution logic.",
  },
  quiz: [
    {
      question: 'What is the primary root cause of SQL injection vulnerabilities?',
      options: [
        'Using an outdated web framework version',
        'Concatenating untrusted user input directly into dynamic database command strings',
        'Failing to encrypt database passwords with bcrypt or Argon2',
        'Running the web application on a non-standard HTTP port',
      ],
      answer: 1,
      explanation:
        'SQL injection is caused by combining command syntax and user data in the same raw string, allowing user input to manipulate the executed command structure.',
    },
    {
      question: 'How do parameterized queries (prepared statements) fundamentally prevent SQL injection?',
      options: [
        'They escape special characters using client-side JavaScript regex',
        'They pre-compile the SQL query AST so parameters are evaluated strictly as literal data',
        'They encrypt the entire database table using AES-GCM',
        'They block any incoming HTTP request that contains single quotation marks',
      ],
      answer: 1,
      explanation:
        'Prepared statements ensure the query structure is fixed and compiled before user parameters are bound, preventing any input from modifying the query AST.',
    },
    {
      question: 'In SQLite and PostgreSQL, what does the double hyphen `--` delimiter accomplish?',
      options: [
        'Decrements an integer column value by 1',
        'Marks the start of a single-line comment, causing the database to ignore all subsequent text on that line',
        'Separates multiple SQL statements executed in batch',
        'Negates the boolean result of the preceding comparison',
      ],
      answer: 1,
      explanation:
        'In SQL standard syntax, `--` marks the remainder of the line as a comment, allowing attackers to comment out subsequent clauses such as password checks.',
    },
    {
      question: 'Why is the defense-in-depth practice of "Least Privilege" important for database accounts?',
      options: [
        'It makes queries execute twice as fast',
        'It restricts the application account to only the tables and operations it strictly needs, limiting damage if an injection occurs',
        'It automatically updates database software',
        'It prevents users from resetting forgotten passwords',
      ],
      answer: 1,
      explanation:
        'Least privilege ensures that even if an attacker manages to execute unauthorized SQL, they cannot drop tables, read administrative metadata, or access unauthorized databases.',
    },
  ],
};
