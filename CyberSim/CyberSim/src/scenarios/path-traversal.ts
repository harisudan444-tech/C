import { Scenario } from '@/engine/types';
import { simulatePathTraversal } from '@/simulators/webSim';

export const pathTraversalScenario: Scenario = {
  id: 'path-traversal',
  title: 'Directory & Path Traversal',
  category: 'web',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    owasp: 'A01:2021-Broken Access',
    mitre: 'T1083',
    cwe: 'CWE-22',
  },
  summary:
    'Manipulate filesystem path parameters using directory traversal sequences (../) to break out of the web document root and access sensitive operating system files.',
  lesson: {
    concept: `
### What is Path Traversal (Directory Traversal)?
Path Traversal (CWE-22) occurs when an application accepts user input representing a file path or filename and concatenates it directly into filesystem API calls (like \`fs.readFile()\` or \`open()\`) without proper path normalization or root jail checks.

---

### The Dot-Dot-Slash Sequence (\`../\`)
In Unix and Windows filesystems, \`..\` denotes the parent directory.
Suppose an application reads documents from:
\`\`\`
/var/app/public/reports/
\`\`\`
When a user requests \`view?file=report.pdf\`, the application accesses:
\`\`\`
/var/app/public/reports/report.pdf
\`\`\`
If an attacker supplies:
\`\`\`
../../../../etc/passwd
\`\`\`
The resulting path resolves to:
\`\`\`
/var/app/public/reports/../../../../etc/passwd  ==>  /etc/passwd
\`\`\`
The traversal sequence steps up through parent directories until it reaches the root directory, completely escaping the intended folder!
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Document Viewing Service',
        body: 'The endpoint `/api/v1/reports/view?file=report_2024.pdf` fetches files from internal storage.',
      },
      {
        id: 's2',
        title: 'Inject Traversal Sequence',
        body: 'Submit `../../../../etc/passwd` or `../../etc/shadow` in the file path field.',
      },
      {
        id: 's3',
        title: 'Observe System Configuration Leak',
        body: 'The filesystem API resolves the relative parent steps and returns sensitive operating system files.',
      },
      {
        id: 's4',
        title: 'Enable Path Normalization & File Allowlist',
        body: 'Activate Path Normalization (Base-Dir Jail) or File ID Allowlist in Defense Controls to restrict accessible files.',
      },
    ],
    hints: [
      "Each `../` climbs up one directory level in the filesystem hierarchy.",
      "Try `../../../../etc/passwd` to climb to the root filesystem.",
      "Use `path.resolve()` and check `resolvedPath.startsWith(BASE_DIR)` to jail file operations.",
      "An immutable allowlist of file IDs completely prevents user input from touching filesystem paths.",
    ],
    glossary: {
      'Path Traversal': 'An attack using relative path sequences to access files and directories stored outside the web root.',
      'Base Directory Jail': 'Verifying that a canonical resolved path begins with the allowed parent directory path.',
      'Canonical Path': 'The absolute, unambiguous filesystem path with all symlinks and relative segments (..) resolved.',
    },
    caseStudy: {
      title: 'SolarWinds Serv-U Path Traversal (2021)',
      summary:
        'A zero-day path traversal vulnerability in SolarWinds Serv-U FTP/MFT allowed remote attackers to read and write arbitrary files anywhere on the host operating system, leading to remote code execution and emergency CISA directives.',
    },
  },
  target: {
    type: 'web',
    config: {
      endpoint: '/api/v1/reports/view',
      baseDir: '/var/app/public/documents/',
    },
  },
  attack: {
    inputs: [
      {
        id: 'filepath',
        label: 'Requested File Path',
        type: 'text',
        placeholder: 'e.g. ../../../../etc/passwd',
        defaultValue: '../../../../etc/passwd',
      },
    ],
    run: (input, defenses) => simulatePathTraversal(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'path-normalization',
      name: 'Path Normalization & Base-Dir Jail',
      description: 'Resolves canonical path and verifies resolvedPath.startsWith(BASE_DIR).',
      effect: 'Blocks any request where resolved relative paths climb outside the authorized document folder.',
    },
    {
      id: 'file-allowlist',
      name: 'Immutable File ID Allowlist',
      description: 'Maps safe public keys to server-side files, ignoring client-provided filesystem paths.',
      effect: 'Rejects all direct path strings; users can only reference predefined document tokens.',
    },
  ],
  codeCompare: {
    language: 'typescript',
    vulnerable: `// VULNERABLE: Direct concatenation of user input into filesystem read
import path from 'path';
import fs from 'fs';

app.get('/api/v1/reports/view', (req, res) => {
  const { file } = req.query;
  
  // CRITICAL VULNERABILITY (CWE-22):
  // User input concatenated directly into path.
  // ../ sequences escape the base folder!
  const targetPath = path.join('/var/app/public/reports', file as string);
  
  fs.readFile(targetPath, 'utf8', (err, data) => {
    if (err) return res.status(404).send("File not found");
    return res.send(data);
  });
});`,
    fixed: `// DEFENDED: Path normalization and base directory jail check
import path from 'path';
import fs from 'fs';

const BASE_DIR = path.resolve('/var/app/public/reports');

app.get('/api/v1/reports/view', (req, res) => {
  const { file } = req.query;
  
  // SECURE: Resolve canonical path and enforce jail constraint
  const safeFilename = path.basename(file as string); // Strips directory separators
  const resolvedPath = path.resolve(BASE_DIR, safeFilename);
  
  if (!resolvedPath.startsWith(BASE_DIR)) {
    return res.status(403).json({ error: "Access Denied: Path escapes document jail." });
  }
  
  fs.readFile(resolvedPath, 'utf8', (err, data) => {
    if (err) return res.status(404).send("File not found");
    return res.send(data);
  });
});`,
  },
  explainer: {
    whyItWorked:
      "Because the application passed the client-supplied path string directly into `fs.readFile()` without checking the canonical resolved path, the `../` traversal tokens walked up the filesystem tree until they reached `/etc/passwd`.",
    howDefenseHelps:
      "`path.resolve()` collapses relative dot-segments. By verifying `canonicalPath.startsWith(BASE_DIR)`, the application guarantees that no file outside the approved folder can ever be opened.",
  },
  quiz: [
    {
      question: "Which Node.js `path` function is useful for stripping directory traversal slashes from a filename?",
      options: ["path.basename()", "path.extname()", "path.delimiter", "path.sep"],
      answer: 0,
      explanation: "`path.basename(filePath)` returns the last portion of a path, stripping leading directory traversal sequences.",
    },
  ],
};
