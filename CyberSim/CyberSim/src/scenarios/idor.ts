import { Scenario } from '@/engine/types';
import { simulateIdor } from '@/simulators/webSim';

export const idorScenario: Scenario = {
  id: 'idor',
  title: 'Insecure Direct Object Reference (IDOR)',
  category: 'web',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    owasp: 'A01:2021-Broken Access',
    mitre: 'T1078',
    cwe: 'CWE-639',
  },
  summary:
    'Manipulate predictable direct database references in URLs (e.g. ?id=101 to ?id=102) to access private user invoices and records without authorization.',
  lesson: {
    concept: `
### What is Insecure Direct Object Reference (IDOR)?
IDOR (CWE-639) is an access control vulnerability that occurs when an application exposes a reference to an internal implementation object (such as a database primary key, account number, or file ID) in a URL or parameter without verifying whether the requesting user actually owns or has permission to access that resource.

---

### The Parameter Tampering Attack
Suppose a user logs in and navigates to view their invoice:
\`\`\`
GET /api/v1/invoices/101
\`\`\`
The application queries:
\`\`\`sql
SELECT * FROM invoices WHERE id = 101;
\`\`\`
If the application fails to verify that \`invoices.user_id === req.user.id\`, an attacker can simply increment or change the ID:
\`\`\`
GET /api/v1/invoices/102
GET /api/v1/invoices/103
\`\`\`
The server faithfully returns the private invoices, medical records, or account details belonging to other users!
    `,
    steps: [
      {
        id: 's1',
        title: 'Review Authorized Resource Access',
        body: 'You are logged in as User 101 (Bob) and viewing your legitimate invoice at `/api/v1/invoices/101`.',
      },
      {
        id: 's2',
        title: 'Tamper with Target Resource ID',
        body: 'Change the parameter in the Payload Console to `102` (Alice) or `100` (CEO/Admin).',
      },
      {
        id: 's3',
        title: 'Execute Unauthorized Request',
        body: 'Observe the API return Alice\'s confidential purchase order ($42,500.00) without performing an authorization check.',
      },
      {
        id: 's4',
        title: 'Enable Server-Side Ownership Check',
        body: 'Toggle Server-Side Ownership Check in the Defense Controls panel to enforce object-level authorization.',
      },
    ],
    hints: [
      "IDOR occurs when an application uses client-supplied input to access an object directly without authorization checks.",
      "Try changing the `targetId` from `101` to `102`.",
      "Defending against IDOR requires verifying that the authenticated user owns the requested record.",
      "Using non-sequential UUIDs (UUIDv4) also prevents attackers from guessing sequential record numbers.",
    ],
    glossary: {
      'Direct Object Reference': 'A parameter value (such as a database record integer ID) used to identify a system object directly.',
      'Object-Level Authorization': 'Access control policies evaluated at the individual resource/record level rather than the route level.',
      'UUIDv4': 'A 128-bit universally unique identifier generated randomly with negligible collision probability.',
    },
    caseStudy: {
      title: 'First American Financial IDOR Breach (2019)',
      summary:
        'A simple IDOR flaw in the title insurer’s web portal allowed anyone with a valid document link to change the 9-digit document number in the URL, exposing 885 million confidential mortgage records, tax documents, and social security numbers.',
    },
  },
  target: {
    type: 'web',
    config: {
      endpoint: '/api/v1/invoices/:id',
      authenticatedAs: 'User 101 (Bob)',
    },
  },
  attack: {
    inputs: [
      {
        id: 'targetId',
        label: 'Requested Resource ID',
        type: 'text',
        placeholder: 'e.g. 102 (Alice)',
        defaultValue: '102',
      },
    ],
    run: (input, defenses) => simulateIdor(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'ownership-check',
      name: 'Server-Side Ownership Check',
      description: 'Verifies that resource.owner_id matches req.user.id before returning database records.',
      effect: 'Rejects requests for records belonging to other users with HTTP 403 Forbidden.',
    },
    {
      id: 'uuid-identifiers',
      name: 'Non-Sequential Random UUIDs',
      description: 'Replaces predictable sequential integer IDs with cryptographically secure random UUIDv4 strings.',
      effect: 'Prevents automated parameter enumeration across database records.',
    },
  ],
  codeCompare: {
    language: 'typescript',
    vulnerable: `// VULNERABLE: Direct database fetch without ownership verification
app.get('/api/v1/invoices/:id', async (req, res) => {
  const { id } = req.params;
  
  // BROKEN OBJECT LEVEL AUTHORIZATION (CWE-639):
  // User is authenticated, but the app does NOT verify
  // that the current user owns this invoice!
  const invoice = await db.findInvoice(id);
  
  if (!invoice) return res.status(404).send("Not found");
  return res.json(invoice);
});`,
    fixed: `// DEFENDED: Strict object-level authorization verification
app.get('/api/v1/invoices/:id', async (req, res) => {
  const { id } = req.params;
  const currentUser = req.user; // Authenticated identity
  
  const invoice = await db.findInvoice(id);
  if (!invoice) return res.status(404).send("Not found");
  
  // SECURE: Enforce authorization check at the record level
  if (invoice.ownerId !== currentUser.id && !currentUser.isAdmin) {
    return res.status(403).json({ error: "Access Denied: You do not own this resource." });
  }
  
  return res.json(invoice);
});`,
  },
  explainer: {
    whyItWorked:
      "The server authenticated that the user had a valid login session, but completely omitted the authorization check verifying whether the requested invoice record belonged to that authenticated identity. Changing the ID from 101 to 102 returned Alice's record.",
    howDefenseHelps:
      "Object-level access control explicitly validates that `record.userId === session.userId`. If a user attempts to query a record belonging to another account, the server rejects the request with HTTP 403 Forbidden.",
  },
  quiz: [
    {
      question: "What differentiates Authentication (AuthN) from Authorization (AuthZ) in the context of IDOR?",
      options: [
        "Authentication is done in CSS, while Authorization is done in SQL",
        "Authentication verifies who you are; Authorization verifies whether you have permission to access a specific resource",
        "Authentication is only used for admin accounts",
        "Authorization only applies to static HTML files",
      ],
      answer: 1,
      explanation: "IDOR occurs when an application performs Authentication (verifying who you are) but fails to perform Authorization (checking if you own the resource).",
    },
  ],
};
