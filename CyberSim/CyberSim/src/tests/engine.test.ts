import { describe, it, expect, vi } from 'vitest';
import {
  StepController,
  EventBus,
  DefenseStateManager,
  loadScenario,
  validateScenario,
  VizEvent,
} from '@/engine';
import { dummyDemoScenario } from '@/scenarios/dummy-demo';

describe('CyberSim Phase 2: Scenario Engine Unit Tests', () => {
  // --------------------------------------------------------------------------
  // 1. StepController Tests
  // --------------------------------------------------------------------------
  describe('StepController', () => {
    it('initializes with bounded default step and totalSteps', () => {
      const controller = new StepController({ totalSteps: 5, initialStep: 1 });
      expect(controller.getCurrentStep()).toBe(1);
      expect(controller.getTotalSteps()).toBe(5);
      expect(controller.getIsPlaying()).toBe(false);
    });

    it('steps forward and back without exceeding boundaries', () => {
      const onStepChange = vi.fn();
      const controller = new StepController({ totalSteps: 3, onStepChange });

      // Step forward
      expect(controller.stepForward()).toBe(2);
      expect(controller.stepForward()).toBe(3);
      expect(controller.stepForward()).toBe(3); // bounded at 3
      expect(onStepChange).toHaveBeenCalledTimes(2);

      // Step back
      expect(controller.stepBack()).toBe(2);
      expect(controller.stepBack()).toBe(1);
      expect(controller.stepBack()).toBe(1); // bounded at 1
    });

    it('restarts to step 1 cleanly and pauses playback', () => {
      const controller = new StepController({ totalSteps: 5, initialStep: 4 });
      controller.play();
      expect(controller.getIsPlaying()).toBe(true);

      const restarted = controller.restart();
      expect(restarted).toBe(1);
      expect(controller.getCurrentStep()).toBe(1);
      expect(controller.getIsPlaying()).toBe(false);
      controller.destroy();
    });

    it('adjusts playback speed cleanly', () => {
      const controller = new StepController({ totalSteps: 4, initialSpeed: 1 });
      expect(controller.getSpeed()).toBe(1);
      controller.setSpeed(2);
      expect(controller.getSpeed()).toBe(2);
      controller.destroy();
    });
  });

  // --------------------------------------------------------------------------
  // 2. EventBus & Replay Determinism Tests
  // --------------------------------------------------------------------------
  describe('EventBus & Deterministic Replay', () => {
    it('emits events to global subscribers', () => {
      const bus = new EventBus();
      const received: VizEvent[] = [];
      const unsubscribe = bus.subscribe((evt) => received.push(evt));

      const event1: VizEvent = { t: 0, type: 'packet', from: 'A', to: 'B', malicious: true };
      const event2: VizEvent = { t: 1, type: 'log', level: 'info', message: 'Hello Bus' };

      bus.emit(event1);
      bus.emit(event2);

      expect(received).toHaveLength(2);
      expect(received[0]).toEqual(event1);
      expect(received[1]).toEqual(event2);

      // Unsubscribe test
      unsubscribe();
      bus.emit({ t: 2, type: 'log', level: 'warn', message: 'Ignored' });
      expect(received).toHaveLength(2);
    });

    it('delivers events to type-specific subscribers only', () => {
      const bus = new EventBus();
      const packetReceived: VizEvent[] = [];
      const logReceived: VizEvent[] = [];

      bus.subscribeToType('packet', (e) => packetReceived.push(e));
      bus.subscribeToType('log', (e) => logReceived.push(e));

      bus.emit({ t: 0, type: 'packet', from: 'A', to: 'B' });
      bus.emit({ t: 1, type: 'node-state', node: 'gateway', state: 'normal' });
      bus.emit({ t: 2, type: 'log', level: 'alert', message: 'Alert log' });

      expect(packetReceived).toHaveLength(1);
      expect(packetReceived[0].type).toBe('packet');

      expect(logReceived).toHaveLength(1);
      expect(logReceived[0].type).toBe('log');
    });

    it('guarantees deterministic replay ordered by timestamp', () => {
      const bus = new EventBus();
      // Deliberately unsorted events
      const rawEvents: VizEvent[] = [
        { t: 30, type: 'log', level: 'info', message: 'Step 3' },
        { t: 10, type: 'packet', from: 'A', to: 'B' },
        { t: 20, type: 'node-state', node: 'srv', state: 'suspicious' },
      ];

      const replayLog: number[] = [];
      const replayed = bus.replay(rawEvents, (evt) => {
        replayLog.push(evt.t);
      });

      // Timestamps must be sorted in ascending order
      expect(replayLog).toEqual([10, 20, 30]);
      expect(replayed[0].t).toBe(10);
      expect(replayed[1].t).toBe(20);
      expect(replayed[2].t).toBe(30);

      // History buffer in eventBus must also match replayed order
      expect(bus.getHistory().map((e) => e.t)).toEqual([10, 20, 30]);
    });
  });

  // --------------------------------------------------------------------------
  // 3. DefenseStateManager Tests
  // --------------------------------------------------------------------------
  describe('DefenseStateManager', () => {
    it('manages defense toggles and notifies subscribers', () => {
      const manager = new DefenseStateManager([
        { id: 'firewall-acl', active: false },
        { id: 'rate-limit', active: false },
      ]);

      const listener = vi.fn();
      manager.subscribe(listener);

      expect(manager.isDefenseActive('firewall-acl')).toBe(false);

      // Toggle on
      const newState = manager.toggleDefense('firewall-acl');
      expect(newState).toBe(true);
      expect(manager.isDefenseActive('firewall-acl')).toBe(true);
      expect(listener).toHaveBeenCalledWith({ 'firewall-acl': true, 'rate-limit': false }, 'firewall-acl');

      // Toggle off
      manager.toggleDefense('firewall-acl');
      expect(manager.isDefenseActive('firewall-acl')).toBe(false);
    });

    it('resets all defenses cleanly', () => {
      const manager = new DefenseStateManager([{ id: 'd1', active: true }]);
      expect(manager.isDefenseActive('d1')).toBe(true);

      manager.reset([{ id: 'd1' }]);
      expect(manager.isDefenseActive('d1')).toBe(false);
    });
  });

  // --------------------------------------------------------------------------
  // 4. ScenarioLoader Schema Validation Tests
  // --------------------------------------------------------------------------
  describe('ScenarioLoader', () => {
    it('validates a schema-compliant scenario successfully', () => {
      const res = validateScenario(dummyDemoScenario);
      expect(res.valid).toBe(true);
      expect(res.errors).toHaveLength(0);

      const loaded = loadScenario(dummyDemoScenario);
      expect(loaded.id).toBe('dummy-demo');
    });

    it('detects missing required fields in invalid scenarios', () => {
      const invalid = {
        id: 'bad-scenario',
        // missing title, category, difficulty, etc.
      };
      const res = validateScenario(invalid);
      expect(res.valid).toBe(false);
      expect(res.errors.length).toBeGreaterThan(0);
      expect(() => loadScenario(invalid)).toThrowError(/Scenario Validation Error/);
    });
  });

  // --------------------------------------------------------------------------
  // 5. Dummy Scenario Attack/Defense Lifecycle Test
  // --------------------------------------------------------------------------
  describe('Dummy Scenario Attack & Remediation Lifecycle', () => {
    it('attack succeeds when all defenses are OFF', () => {
      const result = dummyDemoScenario.attack.run({}, {});
      expect(result.success).toBe(true);
      expect(dummyDemoScenario.attack.successCondition(result)).toBe(true);
      expect(result.events.some((e) => e.type === 'node-state' && e.state === 'compromised')).toBe(true);
    });

    it('attack fails safely when strict-acl defense is toggled ON', () => {
      const defenses = { 'strict-acl': true };
      const result = dummyDemoScenario.attack.run({}, defenses);
      expect(result.success).toBe(false);
      expect(dummyDemoScenario.attack.successCondition(result)).toBe(false);
      expect(result.summary).toContain('Strict Ingress ACL');
      expect(result.events.some((e) => e.type === 'node-state' && e.state === 'protected')).toBe(true);
    });

    it('attack fails safely when anomaly-ips defense is toggled ON', () => {
      const defenses = { 'anomaly-ips': true };
      const result = dummyDemoScenario.attack.run({}, defenses);
      expect(result.success).toBe(false);
      expect(result.summary).toContain('Behavioral Anomaly IPS');
    });
  });
});
