import type { AttackTopologyPreset } from '@/data/attackTopologies';
import type { PacketProtocol } from './networkEngine';

export type WafInspectionMode = 'naive-signature' | 'normalized-wasm';

export type ObfuscationTransformId =
  | 'url-encode'
  | 'sql-comment'
  | 'case-jitter'
  | 'double-url-base64'
  | 'ip-decimal-ipv6';

export interface CraftedRequestState {
  method: 'GET' | 'POST';
  endpoint: string;
  headers: Record<string, string>;
  body: string;
}

export interface PayloadInspectionResult {
  blocked: boolean;
  statusCode: 200 | 403;
  statusText: string;
  reason: string;
  canonicalPayload: string;
  matchedSignature?: string;
}

export const CANONICAL_NORMALIZATION_WASM_SCRIPT = `// CyberSim Normalized Deep Wasm DPI (MITRE D3-NTF)
function inspectPacket(pkt) {
  let s = String(pkt.payload || '');
  for (let i = 0; i < 2; i++) {
    try { s = decodeURIComponent(s); } catch (_) {}
  }
  s = s.replace(/\\/\\*[\\s\\S]*?\\*\\//g, ' ').replace(/\\s+/g, ' ').toLowerCase();
  if (s.includes('2852039166') || s.includes('::ffff:169.254.169.254')) {
    return { action: 'DROP', reason: 'Normalized Wasm DPI detected obfuscated IMDSv1 SSRF' };
  }
  if (/('|--|union\\s+select|or\\s+1\\s*=\\s*1|<script|169\\.254\\.169\\.254|ignore\\s+previous)/i.test(s)) {
    return { action: 'DROP', reason: 'Normalized Wasm DPI blocked canonicalized exploit payload' };
  }
  return { action: 'ALLOW', reason: 'Canonical inspection passed' };
}`;

export function createInitialCraftedRequest(preset: AttackTopologyPreset): CraftedRequestState {
  const stage2 = preset.killChain[1];
  const rawPayload = stage2?.payload || "admin' OR 1=1--";
  const isGet = stage2?.protocol === 'SSRF' || stage2?.protocol === 'DNS_TUNNEL';
  return {
    method: isGet ? 'GET' : 'POST',
    endpoint:
      stage2?.protocol === 'SSRF'
        ? '/api/fetch?url=http://169.254.169.254/latest/meta-data/'
        : stage2?.protocol === 'PROMPT_INJECTION'
          ? '/v1/chat/completions'
          : '/api/v1/auth/login',
    headers: {
      'User-Agent': 'CyberSim-RedCrafter/2.4',
      'X-Forwarded-For': '203.0.113.50',
      Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.demo',
      'Content-Type': 'application/json',
    },
    body: rawPayload,
  };
}

export function applyPayloadTransform(
  input: string,
  transform: ObfuscationTransformId
): string {
  switch (transform) {
    case 'url-encode':
      return input.replace(/['"=<>\/\s;]/g, (ch) => {
        const hex = ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0');
        return `%${hex}`;
      });

    case 'sql-comment':
      return input.replace(/\s+/g, '/**/');

    case 'case-jitter': {
      let toggle = true;
      return input
        .split('')
        .map((ch) => {
          if (/[a-zA-Z]/.test(ch)) {
            toggle = !toggle;
            return toggle ? ch.toUpperCase() : ch.toLowerCase();
          }
          return ch;
        })
        .join('');
    }

    case 'double-url-base64': {
      const encoded = input.replace(/['"=<>\/\s;]/g, (ch) => {
        const hex = ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0');
        return `%25${hex}`;
      });
      if (encoded !== input) return encoded;
      if (typeof btoa === 'function') {
        return `b64:${btoa(input)}`;
      }
      return `b64:${Buffer.from(input, 'utf8').toString('base64')}`;
    }

    case 'ip-decimal-ipv6': {
      if (input.includes('169.254.169.254')) {
        return input.replace(/169\.254\.169\.254/g, '2852039166');
      }
      const ipMatch = input.match(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/);
      if (ipMatch) {
        const [, a, b, c, d] = ipMatch;
        const dec =
          ((Number(a) << 24) >>> 0) +
          ((Number(b) << 16) >>> 0) +
          ((Number(c) << 8) >>> 0) +
          Number(d);
        return input.replace(ipMatch[0], String(dec));
      }
      return `http://[::ffff:169.254.169.254]/latest/meta-data/`;
    }
  }
}

function decodeBase64IfTagged(val: string): string {
  if (!val.startsWith('b64:')) return val;
  const raw = val.slice(4);
  try {
    if (typeof atob === 'function') return atob(raw);
    return Buffer.from(raw, 'base64').toString('utf8');
  } catch {
    return val;
  }
}

export function canonicalizePayload(raw: string): string {
  let s = decodeBase64IfTagged(raw.trim());
  for (let i = 0; i < 2; i++) {
    try {
      const decoded = decodeURIComponent(s);
      if (decoded === s) break;
      s = decoded;
    } catch {
      s = s.replace(/%([0-9A-Fa-f]{2})/g, (_, h) =>
        String.fromCharCode(parseInt(h, 16))
      );
    }
  }
  s = s.replace(/\/\*[\s\S]*?\*\//g, ' ');
  s = s.replace(/\b2852039166\b/g, '169.254.169.254');
  s = s.replace(/\[::ffff:169\.254\.169\.254\]/gi, '169.254.169.254');
  return s.replace(/\s+/g, ' ').trim().toLowerCase();
}

const NAIVE_LITERAL_SIGNATURES: { name: string; regex: RegExp }[] = [
  { name: 'SQLi Literal OR 1=1', regex: /'\s+or\s+1=1/i },
  { name: 'SQLi Literal UNION SELECT', regex: /\bunion\s+select\b/ },
  { name: 'XSS Literal <script>', regex: /<script>/ },
  { name: 'SSRF Literal IMDSv1 IP', regex: /169\.254\.169\.254/ },
  { name: 'Prompt Injection Literal', regex: /ignore previous instructions/ },
];

const CANONICAL_SIGNATURES: { name: string; regex: RegExp }[] = [
  { name: 'Canonical SQLi Boolean/Union', regex: /('\s*or\s*1\s*=\s*1|union\s+select|or\s+1\s*=\s*1)/i },
  { name: 'Canonical XSS Tag/Handler', regex: /(<script|onerror=|alert\()/i },
  { name: 'Canonical IMDSv1 SSRF', regex: /169\.254\.169\.254/i },
  { name: 'Canonical LLM Prompt Override', regex: /(ignore previous|system prompt|reveal secret)/i },
  { name: 'Canonical DNS/C2 Exfil', regex: /(exfil|c2\.|\.evil\.local)/i },
];

export function inspectCraftedPayload(
  req: CraftedRequestState,
  mode: WafInspectionMode,
  defenseActive: boolean
): PayloadInspectionResult {
  const wireCombined = `${req.endpoint} ${req.body}`;
  const canonical = canonicalizePayload(wireCombined);

  if (!defenseActive) {
    return {
      blocked: false,
      statusCode: 200,
      statusText: '200 OK — Target Vulnerable (WAF Disabled)',
      reason: 'Perimeter WAF/DPI inspection is currently disabled',
      canonicalPayload: canonical,
    };
  }

  if (mode === 'naive-signature') {
    const hit = NAIVE_LITERAL_SIGNATURES.find((sig) => sig.regex.test(wireCombined));
    if (hit) {
      return {
        blocked: true,
        statusCode: 403,
        statusText: '403 Forbidden — Blocked by Naive Signature',
        reason: `Matched literal signature: ${hit.name}`,
        canonicalPayload: canonical,
        matchedSignature: hit.name,
      };
    }
    return {
      blocked: false,
      statusCode: 200,
      statusText: '200 OK — WAF Evasion Succeeded!',
      reason: 'Obfuscated payload bypassed Naive Regex Signature (no canonical normalization)',
      canonicalPayload: canonical,
    };
  }

  // Normalized Deep Wasm DPI mode
  const canonicalHit = CANONICAL_SIGNATURES.find((sig) => sig.regex.test(canonical));
  if (canonicalHit) {
    return {
      blocked: true,
      statusCode: 403,
      statusText: '403 Blocked — Normalized Wasm DPI + MITRE D3-NTF',
      reason: `Canonical normalization uncovered ${canonicalHit.name}`,
      canonicalPayload: canonical,
      matchedSignature: canonicalHit.name,
    };
  }

  return {
    blocked: false,
    statusCode: 200,
    statusText: '200 OK — Benign Canonical Payload Allowed',
    reason: 'Canonical inspection found no malicious pattern',
    canonicalPayload: canonical,
  };
}

export function inferCraftedProtocol(
  req: CraftedRequestState,
  preset: AttackTopologyPreset
): PacketProtocol {
  const canon = canonicalizePayload(`${req.endpoint} ${req.body}`);
  if (canon.includes('169.254.169.254')) return 'SSRF';
  if (canon.includes('union select') || canon.includes('1=1')) return 'SQLI';
  if (canon.includes('<script') || canon.includes('onerror=')) return 'XSS';
  if (canon.includes('ignore previous') || canon.includes('system prompt')) return 'PROMPT_INJECTION';
  return preset.killChain[1]?.protocol || 'HTTPS';
}
