// Ensure localStorage is available in Vitest under Node.js 25+ where
// globalThis.localStorage is undefined without --localstorage-file.
if (typeof globalThis.localStorage === 'undefined') {
  const store = new Map<string, string>();
  const memoryStorage: Storage = {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };

  const fallback =
    typeof window !== 'undefined' && typeof window.localStorage !== 'undefined'
      ? window.localStorage
      : memoryStorage;

  Object.defineProperty(globalThis, 'localStorage', {
    value: fallback,
    writable: true,
    configurable: true,
  });
}
