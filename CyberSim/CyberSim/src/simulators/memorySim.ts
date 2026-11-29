import { MemoryCell, SimulationResult, VizEvent, DefenseState } from '@/engine/types';

export interface MemorySimInput {
  inputLength?: number;
  payloadText?: string;
}

export function simulateBufferOverflow(
  input: unknown,
  defenses: DefenseState
): SimulationResult {
  const params = (input && typeof input === 'object' ? input : {}) as MemorySimInput;
  const inputLength = Number(params.inputLength ?? 56);
  const payloadStr = params.payloadText || 'A'.repeat(Math.max(0, inputLength));

  const hasCanary = !!defenses['stack-canary'];
  const hasBounds = !!defenses['bounds-checking'];
  const hasAslr = !!defenses['aslr'];

  const logs: string[] = [];
  const events: VizEvent[] = [];

  logs.push(`[ALLOC] char buffer[32] allocated on call stack at 0x7fffffffe400.`);
  logs.push(`[CALL] Calling vulnerable string copy function with ${payloadStr.length} bytes input.`);

  // If bounds checking is active, copy is clamped to buffer capacity
  const effectiveLength = hasBounds ? Math.min(payloadStr.length, 31) : payloadStr.length;

  if (hasBounds) {
    logs.push(`[DEFENSE] Bounds Checking: strncpy() truncated input to 31 bytes (sizeof(buffer) - 1).`);
  }

  // Base Memory Cells
  const bufferOverflown = effectiveLength > 32;
  const canaryOverflown = effectiveLength > 32;
  const ebpOverflown = effectiveLength > 40;
  const ripOverflown = effectiveLength >= 48;

  const canaryValue = canaryOverflown
    ? (hasCanary ? '0xdeadbeef1337cafe (TAMPERED)' : '0x4141414141414141')
    : '0xdeadbeef1337cafe';

  const ebpValue = ebpOverflown ? '0x4141414141414141' : '0x7fffffffe460';
  const ripValue = ripOverflown
    ? (hasAslr ? '0x4141414141414141 (SIGSEGV - ASLR Random Base)' : '0x00401210 <shellcode_entry>')
    : '0x004011d6 <vulnerable_fn+45>';

  const cells: MemoryCell[] = [
    {
      address: '0x7fffffffe400',
      label: 'buffer[0..31] (32B)',
      value: `${payloadStr.slice(0, Math.min(effectiveLength, 16))}... (${effectiveLength}B)`,
      compromised: bufferOverflown,
    },
    {
      address: '0x7fffffffe420',
      label: hasCanary ? 'stack_canary [GUARD]' : 'stack_guard',
      value: canaryValue,
      compromised: canaryOverflown && !hasBounds,
    },
    {
      address: '0x7fffffffe428',
      label: 'saved_ebp (Frame Pointer)',
      value: ebpValue,
      compromised: ebpOverflown && !hasBounds,
    },
    {
      address: '0x7fffffffe430',
      label: 'saved_rip (Return Address)',
      value: ripValue,
      compromised: ripOverflown && !hasBounds && !hasCanary && !hasAslr,
    },
  ];

  events.push({
    t: 0,
    type: 'memory',
    cells,
  });

  events.push({
    t: 1,
    type: 'log',
    level: 'info',
    message: `Stack frame populated: buffer=${effectiveLength}B, canary=${canaryOverflown ? 'CORRUPTED' : 'INTACT'}, rip=${ripOverflown ? 'OVERWRITTEN' : 'INTACT'}.`,
  });

  // Evaluate outcome
  if (hasBounds) {
    logs.push(`[RESULT] Input was safely bounded. Call stack remains intact. Function returns cleanly.`);
    return {
      success: false,
      events,
      logs,
      summary: 'Bounds checking prevented stack buffer overflow. Safe return executed.',
    };
  }

  if (hasCanary && canaryOverflown) {
    logs.push(`[ALERT] *** stack smashing detected ***: function call terminated before RET instruction.`);
    events.push({
      t: 2,
      type: 'log',
      level: 'alert',
      message: 'Stack Canary integrity check failed. Process aborted safely.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Stack Canary detected memory corruption before return address could be executed.',
    };
  }

  if (hasAslr && ripOverflown) {
    logs.push(`[ALERT] ASLR is active: Injected return address unmapped in memory space. Triggered SIGSEGV crash.`);
    events.push({
      t: 2,
      type: 'log',
      level: 'warn',
      message: 'ASLR randomized memory layout; hardcoded exploit target address invalid.',
    });
    return {
      success: false,
      events,
      logs,
      summary: 'Address Space Layout Randomization (ASLR) neutralized control flow hijack.',
    };
  }

  if (ripOverflown) {
    logs.push(`[EXPLOIT] Return instruction pointer (RIP) overwritten with 0x00401210.`);
    logs.push(`[HIJACK] Execution successfully redirected to attacker shellcode routine!`);
    events.push({
      t: 2,
      type: 'log',
      level: 'alert',
      message: 'Instruction pointer redirected! Control flow hijacked.',
    });
    return {
      success: true,
      events,
      logs,
      summary: 'Stack buffer overflow succeeded: Saved RIP overwritten and control flow redirected.',
    };
  }

  logs.push(`[NOTICE] Input length (${effectiveLength}B) was insufficient to reach the saved return address (48B required).`);
  return {
    success: false,
    events,
    logs,
    summary: 'Buffer filled but return address was not reached.',
  };
}
