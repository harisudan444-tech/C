import { describe, it, expect } from 'vitest';
import { wasmEngine } from '../wasmEngine';
import { runHarnessInWasm, wasmHarnessScenarios } from '../harnessScenarios';

describe('Sprint 5: QuickJS WebAssembly Sandbox & Exploit Verification Engine', () => {
  it('terminates infinite loops (while(true){}) cleanly within the timeout budget', async () => {
    const res = await wasmEngine.execute('while (true) {}', { timeoutMs: 250 });
    expect(res.crashed).toBe(true);
    expect(res.timedOut).toBe(true);
    expect(res.executionTimeMs).toBeLessThan(1200);
    expect(res.stderr.length).toBeGreaterThan(0);
  });

  it('captures stdout, stderr, returnValue, memoryUsedBytes, and syscallTrace', async () => {
    const res = await wasmEngine.execute(`
      console.log('hello-wasm');
      const rows = db.query('SELECT * FROM users WHERE id = ?', [101]);
      rows.length;
    `);
    expect(res.crashed).toBe(false);
    expect(res.stdout).toContain('hello-wasm');
    expect(res.returnValue).toBe(1);
    expect(res.memoryUsedBytes).toBeGreaterThan(0);
    expect(res.syscallTrace.some((s) => s.syscall === 'db.query')).toBe(true);
  });

  it.each(wasmHarnessScenarios)(
    'fails adversarial assertions on vulnerable code and passes all assertions on patched code for $id',
    async (scenario) => {
      const vulnResult = await runHarnessInWasm(scenario.id, scenario.vulnerableCode);
      expect(vulnResult.passed).toBe(false);
      expect(vulnResult.assertions.some((a) => a.kind === 'adversarial' && !a.passed)).toBe(true);

      const fixedResult = await runHarnessInWasm(scenario.id, scenario.referenceFixedCode);
      expect(fixedResult.passed).toBe(true);
      expect(fixedResult.assertions.every((a) => a.passed)).toBe(true);
    }
  );
});
