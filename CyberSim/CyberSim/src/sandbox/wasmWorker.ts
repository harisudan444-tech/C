import { executeInQuickJS, WasmExecutionOptions } from './wasmRunnerCore';

interface WorkerRequest {
  id: string;
  code: string;
  options?: WasmExecutionOptions;
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const { id, code, options } = event.data;
  try {
    const result = await executeInQuickJS(code, options);
    self.postMessage({ id, result });
  } catch (err) {
    self.postMessage({
      id,
      result: {
        stdout: [],
        stderr: [(err as Error).message || 'Worker execution failed'],
        returnValue: undefined,
        executionTimeMs: 0,
        memoryUsedBytes: 0,
        syscallTrace: [],
        crashed: true,
        timedOut: false,
      },
    });
  }
};
