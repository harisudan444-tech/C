import {
  getQuickJS,
  QuickJSWASMModule,
  shouldInterruptAfterDeadline,
} from 'quickjs-emscripten';

export interface SyscallTraceEntry {
  syscall: 'db.query' | 'http.request' | 'fs.read' | 'jwt.verify';
  args: unknown[];
  resultSummary: string;
  timestamp: string;
}

export interface WasmExecutionResult {
  stdout: string[];
  stderr: string[];
  returnValue: unknown;
  executionTimeMs: number;
  memoryUsedBytes: number;
  syscallTrace: SyscallTraceEntry[];
  crashed: boolean;
  timedOut: boolean;
}

export interface WasmExecutionOptions {
  timeoutMs?: number;
  memoryLimitBytes?: number;
}

let cachedQuickJS: Promise<QuickJSWASMModule> | null = null;

function getQuickJSSingleton(): Promise<QuickJSWASMModule> {
  if (!cachedQuickJS) {
    cachedQuickJS = getQuickJS();
  }
  return cachedQuickJS;
}

const PRELUDE_JS = `
const __syscalls = [];
const __stdout = [];
const __stderr = [];

const console = {
  log: (...args) => __stdout.push(args.map(a => typeof a === 'object' ? JSON.stringify(a) : String(a)).join(' ')),
  warn: (...args) => __stdout.push('[WARN] ' + args.map(a => typeof a === 'object' ? JSON.stringify(a) : String(a)).join(' ')),
  error: (...args) => __stderr.push(args.map(a => typeof a === 'object' ? JSON.stringify(a) : String(a)).join(' ')),
};

const __usersTable = [
  { id: 101, username: 'alice', role: 'student', email: 'alice@cybersim.edu' },
  { id: 102, username: 'bob', role: 'student', email: 'bob@cybersim.edu' },
  { id: 1, username: 'admin', role: 'admin', admin_secrets: 'FLAG{SQLI_ADMIN_VAULT_KEY}' },
];

const db = {
  query: (sql, params) => {
    const sqlStr = String(sql || '');
    const paramList = Array.isArray(params) ? params : [];
    const entry = {
      syscall: 'db.query',
      args: [sqlStr, paramList],
      resultSummary: '0 rows',
      timestamp: new Date().toISOString(),
    };
    let rows = [];
    if (paramList.length > 0 && sqlStr.includes('?')) {
      const targetId = Number(paramList[0]);
      rows = __usersTable.filter(u => u.id === targetId);
    } else if (/or\\s+1\\s*=\\s*1|union\\s+select|'\\s*or\\s*'/i.test(sqlStr)) {
      rows = __usersTable;
    } else {
      const m = sqlStr.match(/id\\s*=\\s*(\\d+)/i);
      if (m) {
        const targetId = Number(m[1]);
        rows = __usersTable.filter(u => u.id === targetId);
      }
    }
    entry.resultSummary = rows.length + ' row(s)';
    __syscalls.push(entry);
    return rows;
  }
};

const http = {
  request: (url) => {
    const u = String(url || '');
    const isInternal = /169\\.254\\.169\\.254|127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0/i.test(u);
    const body = isInternal
      ? { status: 200, internalMetadata: 'AWS_IAM_ROLE_CREDENTIALS_SIMULATED' }
      : { status: 200, ok: true, url: u };
    __syscalls.push({
      syscall: 'http.request',
      args: [u],
      resultSummary: isInternal ? 'INTERNAL_METADATA_EXPOSED' : '200 OK',
      timestamp: new Date().toISOString(),
    });
    return body;
  }
};

const fs = {
  read: (filePath) => {
    const p = String(filePath || '');
    const blocked = p.includes('..');
    __syscalls.push({
      syscall: 'fs.read',
      args: [p],
      resultSummary: blocked ? 'TRAVERSAL_PATTERN' : 'READ_OK',
      timestamp: new Date().toISOString(),
    });
    return blocked ? 'root:x:0:0:root:/root:/bin/bash' : 'simulated-public-content';
  }
};

function __b64UrlDecode(str) {
  let clean = String(str).replace(/-/g, '+').replace(/_/g, '/').replace(/[^A-Za-z0-9+/=]/g, '');
  while (clean.length % 4 !== 0) clean += '=';
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
  let out = '';
  let i = 0;
  while (i < clean.length) {
    const e1 = chars.indexOf(clean.charAt(i++));
    const e2 = chars.indexOf(clean.charAt(i++));
    const e3 = chars.indexOf(clean.charAt(i++));
    const e4 = chars.indexOf(clean.charAt(i++));
    const c1 = (e1 << 2) | (e2 >> 4);
    const c2 = ((e2 & 15) << 4) | (e3 >> 2);
    const c3 = ((e3 & 3) << 6) | e4;
    out += String.fromCharCode(c1);
    if (e3 !== 64 && e3 !== -1) out += String.fromCharCode(c2);
    if (e4 !== 64 && e4 !== -1) out += String.fromCharCode(c3);
  }
  return out;
}

const jwt = {
  verify: (token, secret, opts) => {
    const parts = String(token || '').split('.');
    if (parts.length < 2) {
      __syscalls.push({ syscall: 'jwt.verify', args: ['malformed'], resultSummary: 'INVALID_FORMAT', timestamp: new Date().toISOString() });
      throw new Error('Malformed JWT');
    }
    const header = JSON.parse(__b64UrlDecode(parts[0]));
    const payload = JSON.parse(__b64UrlDecode(parts[1]));
    const allowedAlgs = (opts && Array.isArray(opts.algorithms)) ? opts.algorithms : null;

    if (allowedAlgs && !allowedAlgs.includes(header.alg)) {
      __syscalls.push({ syscall: 'jwt.verify', args: [header.alg], resultSummary: 'ALG_REJECTED', timestamp: new Date().toISOString() });
      throw new Error('Algorithm not allowed: ' + header.alg);
    }
    if (header.alg === 'none' && !allowedAlgs) {
      // Vulnerable legacy behavior if caller does not enforce algorithms
      __syscalls.push({ syscall: 'jwt.verify', args: ['none'], resultSummary: 'ALG_NONE_BYPASS', timestamp: new Date().toISOString() });
      return payload;
    }
    if (opts && opts.ignoreExpiration !== true && typeof payload.exp === 'number' && payload.exp < 1700000000) {
      __syscalls.push({ syscall: 'jwt.verify', args: [header.alg], resultSummary: 'TOKEN_EXPIRED', timestamp: new Date().toISOString() });
      throw new Error('Token expired');
    }
    if (parts[2] !== 'valid_sig_' + String(secret || '')) {
      __syscalls.push({ syscall: 'jwt.verify', args: [header.alg], resultSummary: 'BAD_SIGNATURE', timestamp: new Date().toISOString() });
      throw new Error('Invalid signature');
    }
    __syscalls.push({ syscall: 'jwt.verify', args: [header.alg], resultSummary: 'VERIFIED', timestamp: new Date().toISOString() });
    return payload;
  }
};
`;

export async function executeInQuickJS(
  code: string,
  options: WasmExecutionOptions = {}
): Promise<WasmExecutionResult> {
  const timeoutMs = options.timeoutMs ?? 1500;
  const memoryLimitBytes = options.memoryLimitBytes ?? 16 * 1024 * 1024;
  const start = performance.now();

  const QuickJS = await getQuickJSSingleton();
  const runtime = QuickJS.newRuntime();
  runtime.setMemoryLimit(memoryLimitBytes);
  runtime.setMaxStackSize(512 * 1024);
  runtime.setInterruptHandler(shouldInterruptAfterDeadline(Date.now() + timeoutMs));

  const ctx = runtime.newContext();
  let crashed = false;
  let timedOut = false;
  let returnValue: unknown = undefined;
  let stdout: string[] = [];
  let stderr: string[] = [];
  let syscallTrace: SyscallTraceEntry[] = [];
  let memoryUsedBytes = 0;

  try {
    const preludeRes = ctx.evalCode(PRELUDE_JS, 'prelude.js');
    if (preludeRes.error) {
      const errVal = ctx.dump(preludeRes.error);
      preludeRes.error.dispose();
      throw new Error(typeof errVal === 'object' ? errVal.message : String(errVal));
    }
    preludeRes.value.dispose();

    const userRes = ctx.evalCode(code, 'sandbox.js');
    if (userRes.error) {
      const errVal = ctx.dump(userRes.error);
      userRes.error.dispose();
      const errMsg =
        typeof errVal === 'object' && errVal !== null
          ? `${errVal.name || 'Error'}: ${errVal.message || JSON.stringify(errVal)}`
          : String(errVal);
      if (/interrupted/i.test(errMsg)) {
        timedOut = true;
      }
      crashed = true;
      stderr.push(errMsg);
    } else {
      returnValue = ctx.dump(userRes.value);
      userRes.value.dispose();
    }

    const telemetryRes = ctx.evalCode(
      'JSON.stringify({ stdout: __stdout, stderr: __stderr, syscallTrace: __syscalls })',
      'telemetry.js'
    );
    if (!telemetryRes.error) {
      const parsed = JSON.parse(String(ctx.dump(telemetryRes.value)));
      telemetryRes.value.dispose();
      stdout = parsed.stdout || [];
      stderr = [...(parsed.stderr || []), ...stderr];
      syscallTrace = parsed.syscallTrace || [];
    } else {
      telemetryRes.error.dispose();
    }

    const memHandle = runtime.computeMemoryUsage();
    const memDump = ctx.dump(memHandle) as { memory_used_size?: number } | null;
    memHandle.dispose();
    memoryUsedBytes = memDump?.memory_used_size ?? 0;
  } catch (err) {
    crashed = true;
    const msg = (err as Error).message || String(err);
    if (/interrupted/i.test(msg)) timedOut = true;
    stderr.push(msg);
  } finally {
    runtime.removeInterruptHandler();
    ctx.dispose();
    runtime.dispose();
  }

  return {
    stdout,
    stderr,
    returnValue,
    executionTimeMs: Math.round((performance.now() - start) * 100) / 100,
    memoryUsedBytes,
    syscallTrace,
    crashed,
    timedOut,
  };
}
