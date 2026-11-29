import { DefenseState } from './types';

export type DefenseChangeListener = (state: DefenseState, changedDefenseId?: string) => void;

/**
 * Defense State Manager — Controls active defense toggles and emits change events
 * Conforms to PROJECT_SPEC.md Section 7
 */
export class DefenseStateManager {
  private state: DefenseState = {};
  private listeners: Set<DefenseChangeListener> = new Set();

  constructor(initialDefenses: { id: string; active?: boolean }[] = []) {
    initialDefenses.forEach((d) => {
      this.state[d.id] = !!d.active;
    });
  }

  getDefenses(): DefenseState {
    return { ...this.state };
  }

  isDefenseActive(id: string): boolean {
    return !!this.state[id];
  }

  setDefense(id: string, active: boolean): void {
    if (this.state[id] !== active) {
      this.state[id] = active;
      this.notifyListeners(id);
    }
  }

  toggleDefense(id: string): boolean {
    const newState = !this.state[id];
    this.state[id] = newState;
    this.notifyListeners(id);
    return newState;
  }

  setAll(newState: DefenseState): void {
    this.state = { ...newState };
    this.notifyListeners();
  }

  reset(availableDefenses: { id: string }[] = []): void {
    this.state = {};
    availableDefenses.forEach((d) => {
      this.state[d.id] = false;
    });
    this.notifyListeners();
  }

  subscribe(listener: DefenseChangeListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private notifyListeners(changedDefenseId?: string): void {
    const snapshot = this.getDefenses();
    this.listeners.forEach((listener) => {
      try {
        listener(snapshot, changedDefenseId);
      } catch (err) {
        console.error('[DefenseStateManager] Listener error:', err);
      }
    });
  }
}
