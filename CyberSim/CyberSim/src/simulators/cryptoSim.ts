import { SimulationResult, VizEvent, DefenseState } from '@/engine/types';

export function simulatePasswordCracking(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const hasSlowHash = !!defenses['salted-slow-hashing'];
  const hasLongPass = !!defenses['long-passphrase'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[TARGET DIGEST] Stolen password hash from database: 5ebe2294ecd0e0f08eab7690d2a6ee69 (MD5)`);
  logs.push(`[CRACKER] Initializing multi-threaded GPU dictionary attack with rockyou.txt (14M entries)...`);

  if (hasSlowHash) {
    logs.push(`[DEFENSE] Target uses Argon2id (memory=64MB, iterations=3, parallelism=4).`);
    logs.push(`[THROTTLED] Hashing rate dropped from 8,500,000,000 hashes/sec to 12 hashes/sec.`);
    logs.push(`[ESTIMATED TIME] Cracking 8-character password at this velocity will take ~47 years.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Memory-hard Argon2id hash function defeated automated dictionary attack.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Salted slow hashing (Argon2id/bcrypt) made dictionary cracking computationally infeasible.',
    };
  }

  if (hasLongPass) {
    logs.push(`[DEFENSE] Target enforced 14+ character passphrase: "correct-horse-battery-staple".`);
    logs.push(`[KEYSPACE EXHAUSTION] Combinatorial search space: 95^14 (~4.8 x 10^27 possibilities).`);
    logs.push(`[FAILED] Dictionary wordlist exhausted with 0 matches found.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Long passphrase search space defeated brute-force dictionary attempt.',
    });
    return {
      success: false,
      events,
      logs,
      summary: '14+ character passphrase entropy defeated dictionary brute-forcing.',
    };
  }

  logs.push(`[MATCH FOUND] Hash cracked at entry #4,180 in 0.04 seconds!`);
  logs.push(`[PLAINTEXT] 5ebe2294ecd0e0f08eab7690d2a6ee69 -> "secret"`);
  events.push({
    t: 1,
    type: 'log',
    level: 'alert',
    message: 'Plaintext password cracked! MD5 hash reversed in 0.04s.',
  });
  return {
    success: true,
    events,
    logs,
    summary: 'Fast unsalted MD5 password was cracked in seconds using GPU dictionary attack.',
  };
}

export function simulateHashCracking(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const hasSalt = !!defenses['per-user-salt'];
  const hasWorkFactor = !!defenses['argon2id-work-factor'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[LEAK INSPECTION] Database contains unsalted MD5 password hashes.`);
  logs.push(`[RAINBOW TABLE] Querying precomputed 120GB rainbow table for hash 098f6bcd4621d373cade4e832627b4f6...`);

  if (hasSalt) {
    logs.push(`[DEFENSE] Cryptographic salt (32 random bytes) appended to password before hashing.`);
    logs.push(`[LOOKUP FAILED] Hash formula: MD5(salt || password).`);
    logs.push(`[RAINBOW TABLE USELESS] Precomputed tables cannot match unique randomized per-user salts!`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Per-user cryptographic salt neutralized precomputed rainbow tables.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Cryptographic per-user salting completely neutralized rainbow table attacks.',
    };
  }

  if (hasWorkFactor) {
    logs.push(`[DEFENSE] Stored with bcrypt (cost factor = 12).`);
    logs.push(`[INCOMPATIBLE] Rainbow tables can only target deterministic unsalted fast digests.`);
    return {
      success: false,
      events,
      logs,
      summary: 'Bcrypt work factor and dynamic salt neutralized precomputed lookups.',
    };
  }

  logs.push(`[RAINBOW HIT] Table chain reduction step 14 yielded plaintext match!`);
  logs.push(`[PLAINTEXT REVEALED] 098f6bcd4621d373cade4e832627b4f6 -> "test"`);
  return {
    success: true,
    events,
    logs,
    summary: 'Precomputed rainbow table reversed unsalted hash instantly with zero computation.',
  };
}

export function simulatePaddingOracle(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const hasAead = !!defenses['authenticated-encryption'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[TARGET CIPHER] Encrypted session cookie transmitted using AES-CBC with PKCS#7 padding.`);
  logs.push(`[ATTACK] Manipulating byte [15] of initialization vector (IV) and sending probe to server...`);

  if (hasAead) {
    logs.push(`[DEFENSE] AEAD Cipher Active (AES-256-GCM) with 128-bit authentication tag.`);
    logs.push(`[INTEGRITY CHECK] Poly1305 / GHASH tag verified before any decryption or unpadding occurs.`);
    logs.push(`[REJECTED] Tampered ciphertext dropped with generic HTTP 400 Bad Request. Zero side-channel leaks.`);
    events.push({
      t: 1,
      type: 'log',
      level: 'info',
      message: 'Authenticated encryption (AES-GCM) rejected tampered ciphertext before decryption.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Authenticated Encryption (AEAD) eliminated CBC padding oracle side-channel leakage.',
    };
  }

  logs.push(`[PROBE 0x01..0xFF] Testing byte values: Server returns HTTP 500 for invalid padding, HTTP 200 for valid.`);
  logs.push(`[BYTE RECOVERED] At guess 0x48, server returned valid PKCS#7 padding! Byte decrypted: 'a'`);
  logs.push(`[LOOP COMPLETE] Successively decrypted all 16 bytes of CBC block without possessing secret key.`);
  logs.push(`[DECRYPTED VALUE] "admin=true;uid=0"`);
  return {
    success: true,
    events,
    logs,
    summary: 'Padding oracle attack decrypted CBC ciphertext by exploiting server padding error responses.',
  };
}
