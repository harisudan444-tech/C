import { Scenario } from '@/engine/types';
import { simulatePaddingOracle } from '@/simulators/cryptoSim';

export const paddingOracleScenario: Scenario = {
  id: 'padding-oracle',
  title: 'Padding Oracle Cryptographic Attack',
  category: 'crypto',
  difficulty: 'advanced',
  mode: 'G',
  tags: {
    owasp: 'A02:2021-Cryptographic Failures',
    mitre: 'T1557',
    cwe: 'CWE-388',
  },
  summary:
    'Exploit side-channel PKCS#7 cryptographic padding error responses in CBC mode to decrypt ciphertext byte-by-byte without possessing the secret key.',
  lesson: {
    concept: `
### What is a Padding Oracle Attack?
A padding oracle attack is a side-channel cryptographic attack against Cipher Block Chaining (CBC) mode encryption.

Block ciphers require plaintext to be a multiple of the block size (e.g. 16 bytes for AES). When plaintext does not fit evenly, PKCS#7 padding appends bytes indicating the number of padding bytes added (e.g. \`0x01\` for 1 byte, or \`0x05 0x05 0x05 0x05 0x05\` for 5 bytes).

---

### How the Oracle Works
When an application decrypts a message, it verifies the PKCS#7 padding. If the padding is malformed, vulnerable servers return a distinct error response (e.g. \`HTTP 500 Padding Error\`) versus when padding is valid (e.g. \`HTTP 200 OK\` or \`HTTP 400 Invalid Message Format\`).

This distinction serves as an **Oracle**: by systematically modifying the last byte of a preceding ciphertext block and observing server responses, an attacker can mathematically deduce the underlying plaintext byte!

---

### The Cure: Authenticated Encryption (AEAD)
Never use unauthenticated CBC mode. Modern protocols mandate Authenticated Encryption with Associated Data (AEAD)—such as **AES-GCM** or **ChaCha20-Poly1305**—which verifies a cryptographic MAC tag before decryption or padding parsing ever occurs!
    `,
    steps: [
      {
        id: 's1',
        title: 'Inspect Intercepted CBC Ciphertext',
        body: 'Examine the encrypted session cookie: initialization vector (IV) followed by ciphertext blocks.',
      },
      {
        id: 's2',
        title: 'Send Modified Padding Probes',
        body: 'Systematically manipulate byte [15] of the IV and send probes from the Payload Console.',
      },
      {
        id: 's3',
        title: 'Observe Oracle Decrypting Bytes',
        body: 'Server error responses reveal valid PKCS#7 padding, exposing the plaintext byte "a" and revealing the secret session cookie.',
      },
      {
        id: 's4',
        title: 'Activate Authenticated Encryption (AES-GCM)',
        body: 'Enable Authenticated Encryption (AEAD) in Defense Controls to verify cryptographic message tags before decryption.',
      },
    ],
    hints: [
      'CBC mode requires padding verification during decryption.',
      'Different error codes (e.g. 500 vs 200) leak side-channel state about padding validity.',
      'AEAD ciphers (AES-256-GCM) verify an HMAC/GHASH tag before attempting to unpad or parse plaintext.',
    ],
    glossary: {
      'Padding Oracle': 'A system that leaks information about whether the padding of an encrypted message is valid.',
      'PKCS#7': 'A cryptographic standard specifying how to pad data to complete a cipher block.',
      'AEAD': 'Authenticated Encryption with Associated Data, ensuring both confidentiality and cryptographic integrity.',
    },
    caseStudy: {
      title: 'ASP.NET Padding Oracle Vulnerability (MS10-070)',
      summary:
        'In 2010, researchers Juliano Rizzo and Thai Duong demonstrated a padding oracle flaw in Microsoft ASP.NET viewstate encryption, allowing remote attackers to decrypt encrypted configuration files and achieve arbitrary code execution.',
    },
  },
  target: {
    type: 'web',
    config: {
      cipherMode: 'AES-128-CBC',
      paddingScheme: 'PKCS#7',
      endpoint: '/api/v1/auth/session-cookie',
    },
  },
  attack: {
    inputs: [
      {
        id: 'oracleProbe',
        label: 'Probe Byte Sequence (Hex)',
        type: 'text',
        placeholder: 'e.g. 0x01..0xFF',
        defaultValue: '0x01..0xFF',
      },
    ],
    run: (input, defenses) => simulatePaddingOracle(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'authenticated-encryption',
      name: 'Authenticated Encryption (AES-256-GCM / AEAD)',
      description: 'Enforces AEAD ciphers with cryptographic integrity tags verified prior to decryption.',
      effect: 'Rejects tampered ciphertexts during MAC verification, eliminating padding oracle leaks.',
    },
  ],
  codeCompare: {
    language: 'javascript',
    vulnerable: `// VULNERABLE: Unauthenticated AES-CBC mode with PKCS#7 padding leaks oracle errors
const crypto = require('crypto');

function decryptCookie(ciphertext, key, iv) {
  try {
    const decipher = crypto.createDecipheriv('aes-128-cbc', key, iv);
    return decipher.update(ciphertext) + decipher.final('utf8');
  } catch (err) {
    // DANGER: Leaks whether padding was invalid!
    throw new Error("Invalid PKCS#7 padding");
  }
}`,
    fixed: `// DEFENDED: Authenticated Encryption with AES-256-GCM (AEAD)
const crypto = require('crypto');

function decryptCookie(ciphertext, key, iv, authTag) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag); // Verifies cryptographic tag first!
  // Any tampering triggers immediate failure before padding parsing
  return decipher.update(ciphertext) + decipher.final('utf8');
}`,
  },
  explainer: {
    whyItWorked:
      'Because the server returned different error responses for invalid padding versus invalid data, the attacker sent crafted ciphertext blocks to test all 256 possible byte values, recovering the secret plaintext byte-by-byte without the AES key.',
    howDefenseHelps:
      'Authenticated Encryption with Associated Data (AES-GCM) includes a cryptographic MAC authentication tag. The server validates the tag before touching or unpadding the data, rejecting tampered ciphertext with a generic error.',
  },
  quiz: [
    {
      question: 'Which cryptographic cipher mode eliminates padding oracle attacks by validating message integrity before decryption?',
      options: ['AES-ECB', 'AES-CBC', 'AES-GCM (Authenticated Encryption)', 'DES'],
      answer: 2,
      explanation: 'AES-GCM is an AEAD mode that validates a cryptographic authentication tag before decryption, preventing padding oracle side channels.',
    },
  ],
};
