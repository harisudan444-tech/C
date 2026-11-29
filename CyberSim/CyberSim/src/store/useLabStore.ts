import { create } from 'zustand';
import {
  Scenario,
  DefenseState,
  VizEvent,
  SimulationResult,
  loadScenario,
  EventBus,
  StepController,
  DefenseStateManager,
  PlaybackSpeed,
  ReplayPackage,
} from '@/engine';
import { scenarioCatalog } from '@/scenarios/catalog';
import { useProgressStore } from '@/store/useProgressStore';

interface LabState {
  currentScenario: Scenario | null;
  setCurrentScenario: (scenario: unknown) => void;

  // Step controller state
  currentStep: number;
  totalSteps: number;
  isPlaying: boolean;
  playbackSpeed: PlaybackSpeed;

  // Defenses
  defenses: DefenseState;
  toggleDefense: (id: string) => void;
  setDefenses: (defenses: DefenseState) => void;

  // Simulation results & visualizer events
  simulationResult: SimulationResult | null;
  events: VizEvent[];
  currentEventIndex: number;

  // Core Engine Instances
  eventBus: EventBus;
  stepController: StepController | null;
  defenseManager: DefenseStateManager | null;

  // Actions
  setStep: (step: number) => void;
  stepForward: () => void;
  stepBack: () => void;
  togglePlay: () => void;
  setPlaybackSpeed: (speed: PlaybackSpeed) => void;
  restart: () => void;
  runAttack: (inputData?: unknown) => SimulationResult | null;
  replaySimulation: () => void;

  // Replay Export & Import (Phase 9)
  lastAttackInput: unknown | null;
  exportReplay: () => import('@/engine').ReplayPackage | null;
  importReplay: (pkg: import('@/engine').ReplayPackage) => boolean;
}

export const useLabStore = create<LabState>((set, get) => {
  const eventBus = new EventBus();

  return {
    currentScenario: null,
    currentStep: 1,
    totalSteps: 1,
    isPlaying: false,
    playbackSpeed: 1,
    defenses: {},
    simulationResult: null,
    events: [],
    currentEventIndex: 0,
    lastAttackInput: null,
    eventBus,
    stepController: null,
    defenseManager: null,

    setCurrentScenario: (rawScenario) => {
      // 1. Destroy previous controller if existing
      const previousController = get().stepController;
      if (previousController) {
        previousController.destroy();
      }

      if (!rawScenario) {
        set({
          currentScenario: null,
          stepController: null,
          defenseManager: null,
          defenses: {},
          events: [],
          simulationResult: null,
          currentStep: 1,
          totalSteps: 1,
          isPlaying: false,
        });
        return;
      }

      // 2. Validate scenario with engine loader
      const validated = loadScenario(rawScenario);
      const totalSteps = validated.lesson.steps.length || 1;

      // 3. Initialize StepController
      const stepController = new StepController({
        totalSteps,
        initialStep: 1,
        initialSpeed: get().playbackSpeed,
        onStepChange: (step) => {
          set({ currentStep: step });
          // If events exist, synchronize event timeline index proportionally
          const { events } = get();
          if (events.length > 0) {
            const ratio = (step - 1) / Math.max(1, totalSteps - 1);
            const eventIndex = Math.min(
              events.length - 1,
              Math.floor(ratio * (events.length - 1))
            );
            set({ currentEventIndex: eventIndex });
          }
        },
        onPlayStateChange: (isPlaying) => {
          set({ isPlaying });
        },
      });

      // 4. Initialize DefenseStateManager
      const defenseManager = new DefenseStateManager(validated.defenses);
      const initialDefenses = defenseManager.getDefenses();

      // Subscribe to defense changes -> auto re-evaluate simulation (Section 7)
      defenseManager.subscribe((newDefenses) => {
        set({ defenses: newDefenses });
        get().runAttack();
      });

      set({
        currentScenario: validated,
        currentStep: 1,
        totalSteps,
        isPlaying: false,
        stepController,
        defenseManager,
        defenses: initialDefenses,
        simulationResult: null,
        events: validated.attack.events || [],
        currentEventIndex: 0,
      });

      // Clear event bus history and pre-seed with initial baseline events
      eventBus.clear();
      if (validated.attack.events.length > 0) {
        eventBus.emitBatch(validated.attack.events);
      }
    },

    setStep: (step) => {
      const { stepController } = get();
      if (stepController) {
        const targetStep = stepController.goToStep(step);
        set({ currentStep: targetStep });
      } else {
        set({ currentStep: step });
      }
    },

    stepForward: () => {
      const { stepController } = get();
      if (stepController) {
        const nextStep = stepController.stepForward();
        set({ currentStep: nextStep });
      }
    },

    stepBack: () => {
      const { stepController } = get();
      if (stepController) {
        const prevStep = stepController.stepBack();
        set({ currentStep: prevStep });
      }
    },

    togglePlay: () => {
      const { stepController } = get();
      if (stepController) {
        const isPlaying = stepController.togglePlay();
        set({ isPlaying });
      }
    },

    setPlaybackSpeed: (speed) => {
      const { stepController } = get();
      if (stepController) {
        stepController.setSpeed(speed);
      }
      set({ playbackSpeed: speed });
    },

    restart: () => {
      const { stepController } = get();
      if (stepController) {
        stepController.restart();
      }
      set({ currentStep: 1, currentEventIndex: 0, isPlaying: false });
    },

    toggleDefense: (id) => {
      const { defenseManager } = get();
      if (defenseManager) {
        // Toggling defense notifies the subscriber, which triggers runAttack()
        defenseManager.toggleDefense(id);
      } else {
        const newDefenses = {
          ...get().defenses,
          [id]: !get().defenses[id],
        };
        set({ defenses: newDefenses });
        get().runAttack();
      }
    },

    setDefenses: (defenses) => {
      const { defenseManager } = get();
      if (defenseManager) {
        defenseManager.setAll(defenses);
      } else {
        set({ defenses });
        get().runAttack();
      }
    },

    runAttack: (inputData) => {
      const { currentScenario, defenses, eventBus } = get();
      if (!currentScenario) return null;

      const activeInput = inputData !== undefined ? inputData : get().lastAttackInput;

      // Deterministically execute the scenario's attack function
      const result = currentScenario.attack.run(activeInput, defenses);

      // Re-seed EventBus with new result events
      eventBus.clear();
      eventBus.emitBatch(result.events);

      set({
        simulationResult: result,
        events: result.events,
        currentEventIndex: 0,
        lastAttackInput: activeInput,
      });

      // Update educational progress in localStorage
      try {
        const anyDefenseActive = Object.values(defenses).some(Boolean);
        if (result.success) {
          useProgressStore.getState().markAttackCompleted(currentScenario.id);
        } else if (anyDefenseActive) {
          useProgressStore.getState().markDefenseCompleted(currentScenario.id);
        }
      } catch {
        // Safe fallback
      }

      return result;
    },

    replaySimulation: () => {
      const { events, eventBus, stepController } = get();
      if (events.length === 0) return;

      if (stepController) {
        stepController.restart();
      }

      // Replay deterministic event sequence
      eventBus.replay(events, (_, idx) => {
        set({ currentEventIndex: idx });
      });
    },

    exportReplay: () => {
      const { currentScenario, defenses, events, simulationResult, lastAttackInput } = get();
      if (!currentScenario) return null;
      const pkg: ReplayPackage = {
        version: '1.0',
        scenarioId: currentScenario.id,
        scenarioTitle: currentScenario.title,
        timestamp: new Date().toISOString(),
        inputs: lastAttackInput ?? null,
        defenses: { ...defenses },
        events: [...events],
        simulationResult: simulationResult ? { ...simulationResult } : null,
      };
      return pkg;
    },

    importReplay: (pkg: ReplayPackage) => {
      if (!pkg || pkg.version !== '1.0' || !pkg.scenarioId || !Array.isArray(pkg.events)) {
        return false;
      }

      const { currentScenario, setCurrentScenario, eventBus, stepController } = get();

      // If current scenario differs, switch scenario first
      if (!currentScenario || currentScenario.id !== pkg.scenarioId) {
        const found = scenarioCatalog.find((s) => s.id === pkg.scenarioId);
        if (found) {
          setCurrentScenario(found);
        }
      }

      // Restore states
      set({
        defenses: pkg.defenses || {},
        lastAttackInput: pkg.inputs,
        events: pkg.events,
        simulationResult: pkg.simulationResult,
        currentStep: 1,
        currentEventIndex: 0,
      });

      // Re-seed EventBus and restart step controller
      eventBus.clear();
      if (pkg.events.length > 0) {
        eventBus.emitBatch(pkg.events);
      }
      if (stepController) {
        stepController.restart();
      }

      return true;
    },
  };
});
