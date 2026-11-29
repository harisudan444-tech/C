import {
  executeInQuickJS,
  WasmExecutionOptions,
  WasmExecutionResult,
} from './wasmRunnerCore';

export type { SyscallTraceEntry, WasmExecutionOptions, WasmExecutionResult } from './wasmRunnerCore';

export class WasmEngine {
  private worker: Worker | null = null;
  private pending = new Map<
    string,
    { resolve: (res: WasmExecutionResult) => void; timer: ReturnType<typeof setTimeout> }
  >();

  private ensureWorker(): Worker | null {
    if (typeof Worker === 'undefined') return null;
    if (!this.worker) {
      this.worker = new Worker(new URL('./wasmWorker.ts', import.meta.url), {
        type: 'module',
      });
      this.worker.onmessage = (event: MessageEvent<{ id: string; result: WasmExecutionResult }>) => {
        const entry = this.pending.get(event.data.id);
        if (entry) {
          clearTimeout(entry.timer);
          this.pending.delete(event.data.id);
          entry.resolve(event.data.result);
        }
      };
      this.worker.onerror = (err) => {
        for (const [id, entry] of this.pending.entries()) {
          clearTimeout(entry.timer);
          this.pending.delete(id);
          entry.resolve({
            stdout: [],
            stderr: [err.message || 'Web Worker crashed'],
            returnValue: undefined,
            executionTimeMs: 0,
            memoryUsedBytes: 0,
            syscallTrace: [],
            crashed: true,
            timedOut: false,
          });
        }
        this.killAndReset();
      };
    }
    return this.worker;
  }

  async execute(code: string, options: WasmExecutionOptions = {}): Promise<WasmExecutionResult> {
    const timeoutMs = options.timeoutMs ?? 1500;
    const worker = this.ensureWorker();

    if (!worker) {
      return executeInQuickJS(code, options);
    }

    const id = `wasm-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    return new Promise<WasmExecutionResult>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        this.killAndReset();
        resolve({
          stdout: [],
          stderr: [`Execution timed out after ${timeoutMs}ms and VM was terminated.`],
          returnValue: undefined,
          executionTimeMs: timeoutMs,
          memoryUsedBytes: 0,
          syscallTrace: [],
          crashed: true,
          timedOut: true,
        });
      }, timeoutMs + 500);

      this.pending.set(id, { resolve, timer });
      worker.postMessage({ id, code, options });
    });
  }

  killAndReset(): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.resolve({
        stdout: [],
        stderr: ['VM terminated by operator'],
        returnValue: undefined,
        executionTimeMs: 0,
        memoryUsedBytes: 0,
        syscallTrace: [],
        crashed: true,
        timedOut: false,
      });
    }
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
  }
}

export const wasmEngine = new WasmEngine();
