import { Scenario } from '@/engine/types';
import { simulatePrivilegeEscalation } from '@/simulators/systemSim';

export const privilegeEscalationScenario: Scenario = {
  id: 'privilege-escalation',
  title: 'SUID & Sudo Privilege Escalation',
  category: 'system',
  difficulty: 'intermediate',
  mode: 'G',
  tags: {
    owasp: 'A01:2021-Broken Access',
    mitre: 'T1548.001',
    cwe: 'CWE-250',
  },
  summary:
    'Exploit misconfigured SUID permission bits and sudoers wildcard rules on Linux binaries to escape unprivileged user constraints and spawn an interactive root shell.',
  lesson: {
    concept: `
### What is Privilege Escalation?
Privilege escalation involves techniques adversaries use to gain higher-level permissions on a system, elevating access from a restricted standard user (e.g. \`www-data\` or a contractor account) to full root or SYSTEM authority.

---

### SUID (Set User ID) Binaries
In Unix-like systems, the SUID permission bit (mode 4000) causes an executable file to run with the privileges of the file's owner (often \`root\`) rather than the user running it.

While essential for utilities like \`passwd\` (which needs root to update \`/etc/shadow\`), granting SUID to standard utilities with shell-escape functions (like \`find\`, \`vim\`, \`bash\`, or \`nmap\`) allows any user to break out into a root shell!

---

### GTFOBins
GTFOBins is a curated list of Unix binaries that can be exploited by an attacker to bypass local security restrictions and escalate privileges when granted SUID or sudo rights.
    `,
    steps: [
      {
        id: 's1',
        title: 'Check Current User Privileges',
        body: 'Run `id` to observe current access: uid=1001(webuser) gid=1001(webuser) without root rights.',
      },
      {
        id: 's2',
        title: 'Enumerate Misconfigured SUID Files',
        body: 'Scan for SUID root binaries: `find / -perm -u=s -type f 2>/dev/null` discovers `/usr/bin/find`.',
      },
      {
        id: 's3',
        title: 'Execute Shell Breakout Command',
        body: 'Run `/usr/bin/find . -exec /bin/sh -p \\; -quit` to spawn an interactive shell with effective UID 0 (root).',
      },
      {
        id: 's4',
        title: 'Apply Least Privilege & SUID Hardening',
        body: 'Toggle Least Privilege & SUID Hardening in Defense Controls to strip dangerous permissions and audit sudoers.',
      },
    ],
    hints: [
      'The SUID bit is indicated by an "s" in the owner permissions: -rwsr-xr-x.',
      'Check if binaries listed in GTFOBins have SUID permissions on the host.',
      'Least privilege dictates that no script or editor should ever have the SUID bit set.',
    ],
    glossary: {
      'Privilege Escalation': 'The act of exploiting a bug, design flaw, or configuration oversight to gain unauthorized elevated access.',
      'SUID Bit': 'A special Unix file permission flag that permits users to execute binaries with the file owner\'s permissions.',
      'GTFOBins': 'A repository of Unix binaries that can be abused to bypass local security restrictions in misconfigured environments.',
    },
    caseStudy: {
      title: 'Baron Samedit Sudo Root Vulnerability (2021)',
      summary:
        'A heap-based buffer overflow in sudo (CVE-2021-3156) allowed any local user to gain root privileges on major Linux distributions (Ubuntu, Debian, Fedora) without authentication, affecting installations dating back nearly 10 years.',
    },
  },
  target: {
    type: 'web',
    config: {
      os: 'Ubuntu 22.04 LTS (Simulated Terminal)',
      currentUser: 'webuser (UID 1001)',
      vulnerableBinary: '/usr/bin/find (SUID root)',
    },
  },
  attack: {
    inputs: [
      {
        id: 'command',
        label: 'Terminal Escalation Command',
        type: 'text',
        placeholder: 'e.g. /usr/bin/find . -exec /bin/sh -p \\; -quit',
        defaultValue: '/usr/bin/find . -exec /bin/sh -p \\; -quit',
      },
    ],
    run: (input, defenses) => simulatePrivilegeEscalation(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'least-privilege',
      name: 'SUID Hardening & Audit (chmod u-s)',
      description: 'Audits filesystems to strip SUID bits from non-essential binaries and tightens sudoers rules.',
      effect: 'Removes SUID execution permissions from dangerous system utilities.',
    },
    {
      id: 'kernel-patching',
      name: 'Kernel & Sudo Package Patching',
      description: 'Applies latest operating system security patches to eliminate local privilege escalation vulnerabilities.',
      effect: 'Neutralizes kernel memory corruption and sudo escape flaws.',
    },
  ],
  codeCompare: {
    language: 'bash',
    vulnerable: `# VULNERABLE: Overly permissive SUID bit on utility with shell escape
chmod 4755 /usr/bin/find
# Overly permissive sudoers configuration
webuser ALL=(ALL) NOPASSWD: ALL`,
    fixed: `# DEFENDED: Remove SUID bit and enforce granular sudo restrictions
chmod 0755 /usr/bin/find
# Sudoers restricted to specific binary with no shell escape option
webuser ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx`,
  },
  explainer: {
    whyItWorked:
      'Because /usr/bin/find had the SUID bit set with root ownership, executing the utility with the -exec /bin/sh parameter inherited root user privileges, dropping the unprivileged webuser directly into an elevated root shell.',
    howDefenseHelps:
      'Removing unnecessary SUID bits (chmod u-s) ensures binaries execute strictly with the calling user\'s permissions. Strict sudoers configurations prevent users from invoking tools that provide shell breakout functions.',
  },
  quiz: [
    {
      question: 'What does the SUID bit on a Unix executable file do when executed by a standard user?',
      options: [
        'It encrypts the output of the command',
        'It executes the program with the permissions of the file owner (typically root) rather than the calling user',
        'It forces the program to run in the background as a daemon',
        'It deletes the file after execution',
      ],
      answer: 1,
      explanation: 'The SUID bit allows a user to execute a binary with the permissions of the file owner (often root), which creates severe risk if the binary can spawn a shell.',
    },
  ],
};
