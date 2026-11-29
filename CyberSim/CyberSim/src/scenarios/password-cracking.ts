import { Scenario } from '@/engine/types';
import { simulatePasswordCracking } from '@/simulators/cryptoSim';

export const passwordCrackingScenario: Scenario = {
  id: 'password-cracking',
  title: 'Password Cracking (Dictionary / Brute Force)',
  category: 'crypto',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    owasp: 'A02:2021-Cryptographic Failures',
    mitre: 'T1110.002',
    cwe: 'CWE-328',
  },
  summary:
    'Perform multi-threaded GPU dictionary attacks against weak unsalted MD5 password hashes, and verify how memory-hard Argon2id and long passphrases defeat automated cracking.',
  lesson: {
    concept: `
### What is Password Cracking?
Password cracking is the process of recovering plaintext passwords from their stored cryptographic hash digests through systematic guessing.

---

### Attack Methods
1. **Dictionary Attack**: Tests millions of common words, leaked passwords (e.g. from the \`rockyou.txt\` wordlist), and variations.
2. **Brute Force**: Exhaustively generates and hashes every possible combination of characters across a defined alphabet (e.g. all 8-character alphanumeric strings).
3. **GPU Acceleration**: General-purpose cryptographic hash algorithms like MD5 and SHA-256 were designed for throughput, allowing modern consumer GPUs to calculate tens of billions of guesses per second!

---

### Modern Remediation: Slow Memory-Hard KDFs
Modern password storage functions (Argon2id, bcrypt, scrypt) are intentionally slow and memory-hard. By requiring significant RAM (e.g. 64MB) and processing time per hash, brute-forcing becomes mathematically and economically infeasible for attackers.
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Target Password Hash',
        body: 'Examine the stolen hash in the Crypto Stage: 5ebe2294ecd0e0f08eab7690d2a6ee69 (MD5).',
      },
      {
        id: 's2',
        title: 'Launch GPU Dictionary Cracking',
        body: 'Click Submit in the Payload Console to run the simulated wordlist attack against the hash.',
      },
      {
        id: 's3',
        title: 'Observe Rapid Plaintext Recovery',
        body: 'Without slow hashing, the weak password "secret" is cracked in under a tenth of a second.',
      },
      {
        id: 's4',
        title: 'Activate Argon2id & Long Passphrase Defenses',
        body: 'Toggle Salted Slow Hashing (Argon2id) or Minimum 14-Char Passphrase in Defense Controls to defeat brute forcing.',
      },
    ],
    hints: [
      'Fast algorithms like MD5 and SHA-1 should never be used for password storage.',
      'Memory-hard functions like Argon2id force GPUs to allocate massive RAM, stopping parallel cracking.',
      'Passphrase length provides exponential security against brute-force searches.',
    ],
    glossary: {
      'Dictionary Attack': 'An automated technique testing known dictionary words and leaked passwords against a target hash.',
      'Argon2id': 'The winner of the Password Hashing Competition, combining memory-hardness and side-channel resistance.',
      'Work Factor': 'A configuration parameter in slow hashing functions determining how many iterations or memory cycles are required per hash.',
    },
    caseStudy: {
      title: 'LinkedIn SHA-1 Password Breach (2012)',
      summary:
        'Attackers leaked 6.5 million unsalted SHA-1 hashes from LinkedIn. Because SHA-1 was fast and unsalted, security researchers and attackers cracked over 90% of the passwords within days using dictionary wordlists.',
    },
  },
  target: {
    type: 'memory',
    config: {
      hashAlgorithm: 'MD5 (Unsalted)',
      targetHash: '5ebe2294ecd0e0f08eab7690d2a6ee69',
      wordlist: 'rockyou.txt (14,341,564 entries)',
    },
  },
  attack: {
    inputs: [
      {
        id: 'wordlistSpeed',
        label: 'Cracking Thread Velocity',
        type: 'text',
        placeholder: 'e.g. 8.5 Billion Hashes/Sec (RTX 4090)',
        defaultValue: '8.5 Billion Hashes/Sec (RTX 4090)',
      },
    ],
    run: (input, defenses) => simulatePasswordCracking(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'salted-slow-hashing',
      name: 'Memory-Hard Argon2id Hashing',
      description: 'Replaces fast MD5/SHA with Argon2id using 64MB memory cost and multiple time iterations.',
      effect: 'Throttles cracking speed from billions of hashes/sec to single-digit guesses/sec.',
    },
    {
      id: 'long-passphrase',
      name: 'Minimum 14-Character Passphrase Policy',
      description: 'Enforces multi-word passphrases (e.g. correct-horse-battery-staple).',
      effect: 'Expands the combinatorial search space beyond the reach of dictionary tools.',
    },
  ],
  codeCompare: {
    language: 'python',
    vulnerable: `# VULNERABLE: Using fast MD5 without salt for password storage
import hashlib

def hash_password(password: str) -> str:
    # DANGER: Computes in nanoseconds on consumer GPUs!
    return hashlib.md5(password.encode()).hexdigest()`,
    fixed: `# DEFENDED: Using memory-hard Argon2id key derivation
from argon2 import PasswordHasher

ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)

def hash_password(password: str) -> str:
    # SAFE: Requires 64MB RAM and ~100ms per attempt
    return ph.hash(password)`,
  },
  explainer: {
    whyItWorked:
      'Because the target password was hashed with un-salted MD5, a GPU dictionary attack tested thousands of candidates per millisecond and matched the precomputed digest for "secret" in 0.04 seconds.',
    howDefenseHelps:
      'Argon2id forces each hash attempt to allocate 64MB of system RAM and execute multiple compute passes. This memory requirement neutralizes massive GPU parallelization, making exhaustive dictionary attacks take decades.',
  },
  quiz: [
    {
      question: 'Why are general-purpose hash functions like MD5 and SHA-256 dangerous for storing passwords?',
      options: [
        'They produce hashes that are too short to fit in a database',
        'They are designed to be fast and compute-light, enabling GPUs to test billions of guesses per second',
        'They automatically delete passwords after 30 days',
        'They require an internet connection to compute',
      ],
      answer: 1,
      explanation: 'General-purpose hashes are optimized for file verification and network speed, making them exceptionally fast for attackers to brute-force.',
    },
  ],
};
