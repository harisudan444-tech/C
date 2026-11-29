import { Scenario } from '@/engine/types';
import { simulateHashCracking } from '@/simulators/cryptoSim';

export const hashCrackingScenario: Scenario = {
  id: 'hash-cracking',
  title: 'Hash Cracking & Rainbow Tables',
  category: 'crypto',
  difficulty: 'intermediate',
  mode: 'H',
  tags: {
    owasp: 'A02:2021-Cryptographic Failures',
    mitre: 'T1110.002',
    cwe: 'CWE-328',
  },
  summary:
    'Demonstrate how precomputed rainbow tables reverse unsalted cryptographic hash digests in constant time, and observe how per-user salting neutralizes lookup tables.',
  lesson: {
    concept: `
### What is a Rainbow Table?
A rainbow table is a precomputed lookup table used for reversing cryptographic hash functions (such as MD5 and SHA-1).

Instead of computing hashes during the attack, an attacker computes billions of hashes once and stores them in compressed chains on disk. When a database of stolen unsalted hashes is obtained, the attacker simply looks up the hash in the table, reversing it to plaintext almost instantaneously!

---

### The Power of Cryptographic Salting
A salt is a random string (e.g. 16 or 32 bytes) generated independently for every single user account and stored alongside the hash in the database:
\`\`\`
stored_hash = HASH(password + unique_salt)
\`\`\`

Because every user has a completely different salt, an attacker cannot use precomputed tables: they would have to generate a completely new rainbow table for every single user in the database, rendering rainbow tables mathematically and practically useless!
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Target Hash Digest',
        body: 'Examine the unsalted MD5 hash: 098f6bcd4621d373cade4e832627b4f6.',
      },
      {
        id: 's2',
        title: 'Query Precomputed Rainbow Table',
        body: 'Submit the hash lookup against the simulated 120GB rainbow table database.',
      },
      {
        id: 's3',
        title: 'Review Instant Plaintext Match',
        body: 'The rainbow table matches the hash chain in constant time and returns plaintext "test".',
      },
      {
        id: 's4',
        title: 'Enable Per-User Salt & Work Factor Defenses',
        body: 'Activate Per-User Cryptographic Salt or Argon2id Work Factor in Defense Controls to neutralize rainbow table lookups.',
      },
    ],
    hints: [
      'Rainbow tables only work against deterministic, unsalted hash algorithms.',
      'A unique per-user salt guarantees that two identical passwords produce completely different hash digests.',
      'Always use cryptographically secure random bytes (CSPRNG) when generating salts.',
    ],
    glossary: {
      'Rainbow Table': 'A precomputed table of hash chains used to reverse cryptographic hash functions in constant time.',
      'Cryptographic Salt': 'Random data used as an additional input to a one-way hashing function to safeguard passwords.',
      'Deterministic Hashing': 'A property where identical input always yields the exact same hash output (vulnerable to lookups).',
    },
    caseStudy: {
      title: 'Adobe Systems Password Dump (2013)',
      summary:
        'Attackers exfiltrated 153 million user records from Adobe. Because passwords were encrypted symmetrically with identical keys or hashed without unique per-user salts, researchers reversed tens of millions of passwords by matching identical repeated ciphertext blocks.',
    },
  },
  target: {
    type: 'memory',
    config: {
      hashAlgorithm: 'MD5 (Deterministic / Unsalted)',
      targetHash: '098f6bcd4621d373cade4e832627b4f6',
      tableSize: '120 GB (Precomputed Chains)',
    },
  },
  attack: {
    inputs: [
      {
        id: 'hashInput',
        label: 'Target Hash to Reverse',
        type: 'text',
        placeholder: 'e.g. 098f6bcd4621d373cade4e832627b4f6',
        defaultValue: '098f6bcd4621d373cade4e832627b4f6',
      },
    ],
    run: (input, defenses) => simulateHashCracking(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'per-user-salt',
      name: 'Unique Per-User Cryptographic Salt',
      description: 'Generates a 32-byte cryptographically random salt for each user before hashing.',
      effect: 'Renders precomputed rainbow tables completely useless across all accounts.',
    },
    {
      id: 'argon2id-work-factor',
      name: 'Memory-Hard Work Factor (Argon2id / bcrypt)',
      description: 'Applies tunable memory and computational cost factors.',
      effect: 'Eliminates fast precomputation and rainbow table viability.',
    },
  ],
  codeCompare: {
    language: 'javascript',
    vulnerable: `// VULNERABLE: Deterministic unsalted MD5 hashing (Vulnerable to rainbow tables)
const crypto = require('crypto');

function hashPassword(password) {
  // DANGER: Identical passwords produce identical hashes!
  return crypto.createHash('md5').update(password).digest('hex');
}`,
    fixed: `// DEFENDED: Random per-user salt with scrypt / Argon2
const crypto = require('crypto');

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex'); // Unique per user!
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return \`\${salt}:\${hash}\`;
}`,
  },
  explainer: {
    whyItWorked:
      'Because the target hash was computed deterministically without a unique salt, a precomputed rainbow table matched the hash chain in constant time and recovered the plaintext "test" with zero GPU computation.',
    howDefenseHelps:
      'Adding a unique, random 32-byte cryptographic salt to each user password invalidates all precomputed lookup tables. An attacker would have to build a multi-gigabyte table specifically for that single individual salt.',
  },
  quiz: [
    {
      question: 'Why do cryptographic per-user salts completely neutralize precomputed rainbow tables?',
      options: [
        'They compress the hash so it cannot be read',
        'They ensure that identical passwords yield different hashes, requiring a unique multi-terabyte table for every single user',
        'They erase the hash from disk after 24 hours',
        'They convert hashes into asymmetric public keys',
      ],
      answer: 1,
      explanation: 'Rainbow tables rely on precomputed static mappings; randomized per-user salts force attackers to regenerate entire tables for every user independently.',
    },
  ],
};
