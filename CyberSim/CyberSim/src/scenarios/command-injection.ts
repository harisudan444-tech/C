import { Scenario } from '@/engine/types';
import { simulateCommandInjection } from '@/simulators/webSim';

export const commandInjectionScenario: Scenario = {
  id: 'command-injection',
  title: 'OS Command Injection',
  category: 'web',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    owasp: 'A03:2021-Injection',
    mitre: 'T1059',
    cwe: 'CWE-78',
  },
  summary:
    'Exploit insecure system shell calls in a network diagnostics tool using command separators (;, &&, |) to execute arbitrary operating system commands and read /etc/passwd.',
  lesson: {
    concept: `
### What is OS Command Injection?
OS Command Injection (CWE-78) occurs when an application passes untrusted user input directly to a system shell command execution function (such as Node’s \`child_process.exec()\`, Python’s \`os.system()\`, or PHP’s \`system()\`).

When the operating system shell (\`/bin/sh\` or \`cmd.exe\`) parses the string, command separator characters allow an attacker to chain arbitrary additional commands!

---

### Shell Separator Syntax
- Semicolon (\`;\`): Executes command 1, then command 2 sequentially.
  \`8.8.8.8; cat /etc/passwd\`
- Logical AND (\`&&\`): Executes command 2 only if command 1 succeeds.
  \`127.0.0.1 && whoami\`
- Pipe (\`|\`): Directs output of command 1 into command 2.
  \`8.8.8.8 | id\`
- Backticks (\`\` \`command\` \`\`) or subshells (\`$(command)\`): Executes inner command.

---

### The Catastrophic Impact
Because the injected commands run with the privileges of the web application server process (e.g. \`www-data\` or \`root\`), attackers can dump system user files, spawn reverse shells, or deploy ransomware directly on the host!
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Network Ping Diagnostics Tool',
        body: 'The web interface executes the host command `ping -c 2 {host}` to check server reachability.',
      },
      {
        id: 's2',
        title: 'Inject Command Separator & Secondary Payload',
        body: 'Submit `8.8.8.8; cat /etc/passwd` or `127.0.0.1 && whoami` in the Payload Console.',
      },
      {
        id: 's3',
        title: 'Review Shell Execution Output',
        body: 'Observe the operating system executing the secondary command and exfiltrating system user accounts.',
      },
      {
        id: 's4',
        title: 'Apply Parameterized Execution & Allowlist Defenses',
        body: 'Toggle Input Allowlisting or Parameterized Exec (No Shell) in the Defense Controls panel to eliminate command concatenation.',
      },
    ],
    hints: [
      "Shell command separators include `;`, `&&`, `|`, and `||`.",
      "Try `8.8.8.8; cat /etc/passwd` in the host parameter.",
      "Defend by using `execFile()` without passing through a shell interpreter.",
      "Enforce strict IP address regex validation to reject shell metacharacters.",
    ],
    glossary: {
      'Shell Metacharacters': 'Characters interpreted by the command shell as syntax rather than arguments (; & | ` $ > <).',
      'Parameterized Execution': 'Invoking a binary directly with an array of arguments, bypassing shell interpolation.',
      'Reverse Shell': 'A connection initiated from the compromised target server back to the attacker\'s listener.',
    },
    caseStudy: {
      title: 'Equifax Apache Struts Breach (2017)',
      summary:
        'Attackers exploited a remote command execution flaw in the Jakarta Multipart parser of Apache Struts, executing operating system commands on internal servers to exfiltrate personal data of 147 million consumers.',
    },
  },
  target: {
    type: 'web',
    config: {
      endpoint: '/api/v1/diagnostics/ping',
      baseCommand: 'ping -c 2',
    },
  },
  attack: {
    inputs: [
      {
        id: 'host',
        label: 'Target Host / IP Address',
        type: 'text',
        placeholder: 'e.g. 8.8.8.8; cat /etc/passwd',
        defaultValue: '8.8.8.8; cat /etc/passwd',
      },
    ],
    run: (input, defenses) => simulateCommandInjection(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'input-allowlist',
      name: 'Strict Input Allowlisting (IP Regex)',
      description: 'Enforces strict regex: ^([0-9]{1,3}\\.){3}[0-9]{1,3}$ matching only valid IP addresses.',
      effect: 'Rejects inputs containing command separators (; & | ` $ ) with HTTP 400 Bad Request.',
    },
    {
      id: 'no-shell',
      name: 'Parameterized Exec / No Shell (execFile)',
      description: 'Uses child_process.execFile("ping", ["-c", "2", host]) directly without /bin/sh.',
      effect: 'Treats the entire input as a single literal argument string to ping; shell metacharacters are not parsed.',
    },
  ],
  codeCompare: {
    language: 'typescript',
    vulnerable: `// VULNERABLE: Direct string interpolation into /bin/sh exec
import { exec } from 'child_process';

app.post('/api/v1/ping', (req, res) => {
  const { host } = req.body;
  
  // DANGEROUS SYSTEM SHELL CALL (CWE-78):
  // exec invokes /bin/sh -c "ping -c 2 ..."
  // Metacharacters like ; and && execute secondary commands!
  exec(\`ping -c 2 \${host}\`, (error, stdout, stderr) => {
    return res.json({ output: stdout || stderr });
  });
});`,
    fixed: `// DEFENDED: Parameterized execFile without shell
import { execFile } from 'child_process';

app.post('/api/v1/ping', (req, res) => {
  const { host } = req.body;
  
  // SECURE 1: Strict input allowlist validation
  const isIp = /^([0-9]{1,3}\\.){3}[0-9]{1,3}$/.test(host);
  if (!isIp) return res.status(400).json({ error: "Invalid IP address" });
  
  // SECURE 2: execFile bypasses shell interpreter entirely
  // Host parameter is treated strictly as an argument value!
  execFile('ping', ['-c', '2', host], (error, stdout, stderr) => {
    return res.json({ output: stdout || stderr });
  });
});`,
  },
  explainer: {
    whyItWorked:
      "Because the application invoked `child_process.exec()`, the command was handed to the system shell (`/bin/sh -c ...`). The shell parsed the semicolon `;` as a statement separator, executing `ping` first and then immediately executing `cat /etc/passwd`.",
    howDefenseHelps:
      "`execFile()` invokes the target binary directly through the operating system kernel (`execve`) rather than passing through a shell interpreter. In addition, regex allowlisting blocks any metacharacters from reaching the execution layer.",
  },
  quiz: [
    {
      question: "Why is `execFile()` safer than `exec()` in Node.js when running external system utilities?",
      options: [
        "execFile runs with lower CPU priority",
        "execFile invokes the binary directly without spawning a system shell (`/bin/sh`), preventing command separator evaluation",
        "execFile encrypts standard input",
        "execFile automatically disables internet access",
      ],
      answer: 1,
      explanation: "`execFile` invokes the binary directly via kernel execve without a shell interpreter, neutralizing shell metacharacters.",
    },
  ],
};
