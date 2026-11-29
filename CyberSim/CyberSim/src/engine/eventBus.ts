import { VizEvent } from './types';

export type EventListener = (event: VizEvent) => void;
export type TypedEventListener<T extends VizEvent['type']> = (
  event: Extract<VizEvent, { type: T }>
) => void;

/**
 * Deterministic Pub/Sub Event Bus for CyberSim Visualizer Events
 */
export class EventBus {
  private listeners: Set<EventListener> = new Set();
  private typedListeners: Map<VizEvent['type'], Set<EventListener>> = new Map();
  private history: VizEvent[] = [];

  /**
   * Subscribe to all emitted visualization events.
   * Returns an unsubscribe function.
   */
  subscribe(listener: EventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /**
   * Subscribe to specific event types (e.g. 'packet', 'query', 'log').
   * Returns an unsubscribe function.
   */
  subscribeToType<T extends VizEvent['type']>(
    type: T,
    listener: TypedEventListener<T>
  ): () => void {
    if (!this.typedListeners.has(type)) {
      this.typedListeners.set(type, new Set());
    }
    const set = this.typedListeners.get(type)!;
    const genericListener = listener as EventListener;
    set.add(genericListener);

    return () => {
      set.delete(genericListener);
    };
  }

  /**
   * Emit a single visualization event to all active subscribers.
   */
  emit(event: VizEvent): void {
    this.history.push(event);

    // Notify global subscribers
    this.listeners.forEach((listener) => {
      try {
        listener(event);
      } catch (err) {
        console.error('[EventBus] Error in global event listener:', err);
      }
    });

    // Notify type-specific subscribers
    const typeSet = this.typedListeners.get(event.type);
    if (typeSet) {
      typeSet.forEach((listener) => {
        try {
          listener(event);
        } catch (err) {
          console.error(`[EventBus] Error in ${event.type} listener:`, err);
        }
      });
    }
  }

  /**
   * Emit a batch of visualization events in deterministic chronological sequence.
   */
  emitBatch(events: VizEvent[]): void {
    const sorted = [...events].sort((a, b) => a.t - b.t);
    sorted.forEach((e) => this.emit(e));
  }

  /**
   * Replay an existing event sequence deterministically.
   * Replaying the same event list is strictly reproducible.
   */
  replay(
    events: VizEvent[],
    onEvent?: (event: VizEvent, index: number) => void
  ): VizEvent[] {
    const deterministicSequence = [...events].sort((a, b) => a.t - b.t);
    this.clear();

    deterministicSequence.forEach((event, idx) => {
      this.emit(event);
      if (onEvent) {
        onEvent(event, idx);
      }
    });

    return deterministicSequence;
  }

  /**
   * Retrieve recorded event history.
   */
  getHistory(): VizEvent[] {
    return [...this.history];
  }

  /**
   * Clear active history buffer.
   */
  clear(): void {
    this.history = [];
  }
}

// Global default singleton instance
export const globalEventBus = new EventBus();
