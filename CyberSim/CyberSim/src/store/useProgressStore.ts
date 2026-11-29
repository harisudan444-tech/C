import { create } from 'zustand';
import { apiClient } from '@/services/apiClient';

export interface ProgressState {
  completedAttacks: string[]; // scenario IDs where attack succeeded
  completedDefenses: string[]; // scenario IDs where defense blocked attack
  completedQuizzes: string[]; // scenario IDs where quiz was completed
  completedPatches: string[]; // challenge IDs where code patch was verified
  completedLogLabs: string[]; // lab IDs where SOC log triage was completed
  completedIRScenarios: string[]; // scenario IDs where IR containment completed
  labNotes: Record<string, string>; // scenarioId -> user notes
  syncStatus: 'idle' | 'syncing' | 'synced' | 'offline';
  markAttackCompleted: (id: string) => void;
  markDefenseCompleted: (id: string) => void;
  markQuizCompleted: (id: string) => void;
  markPatchCompleted: (id: string) => void;
  markLogLabCompleted: (id: string) => void;
  markIRScenarioCompleted: (id: string) => void;
  setLabNote: (scenarioId: string, note: string) => void;
  getLabNote: (scenarioId: string) => string;
  isCompleted: (id: string) => boolean;
  hydrateFromBackend: () => Promise<void>;
  resetProgress: () => void;
}

const safeGetStorage = (key: string): string[] => {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
};

const safeGetObjectStorage = (key: string): Record<string, string> => {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
};

const safeSetStorage = (key: string, data: unknown): void => {
  try {
    localStorage.setItem(key, JSON.stringify(data));
  } catch {
    // Ignore storage errors in restricted environments
  }
};

const syncToBackendIfAuthenticated = (
  get: () => ProgressState,
  set: (partial: Partial<ProgressState>) => void
): void => {
  if (!apiClient.getToken()) return;
  const state = get();
  const user = apiClient.getCurrentUser();
  set({ syncStatus: 'syncing' });
  void apiClient
    .syncProgress(user?.id || 'local', {
      completedAttacks: state.completedAttacks,
      completedDefenses: state.completedDefenses,
      completedQuizzes: state.completedQuizzes,
      completedPatches: state.completedPatches,
      completedLogLabs: state.completedLogLabs,
      completedIRScenarios: state.completedIRScenarios,
      labNotes: state.labNotes,
    })
    .then((res) => {
      set({ syncStatus: res.source === 'remote-api' ? 'synced' : 'offline' });
    })
    .catch(() => {
      set({ syncStatus: 'offline' });
    });
};

export const useProgressStore = create<ProgressState>((set, get) => ({
  completedAttacks: safeGetStorage('cybersim_completed_attacks'),
  completedDefenses: safeGetStorage('cybersim_completed_defenses'),
  completedQuizzes: safeGetStorage('cybersim_completed_quizzes'),
  completedPatches: safeGetStorage('cybersim_completed_patches'),
  completedLogLabs: safeGetStorage('cybersim_completed_log_labs'),
  completedIRScenarios: safeGetStorage('cybersim_completed_ir_scenarios'),
  labNotes: safeGetObjectStorage('cybersim_lab_notes'),
  syncStatus: 'idle',

  markAttackCompleted: (id: string) => {
    if (!id) return;
    const setList = new Set([...get().completedAttacks, id]);
    const updated = Array.from(setList);
    safeSetStorage('cybersim_completed_attacks', updated);
    set({ completedAttacks: updated });
    syncToBackendIfAuthenticated(get, set);
  },

  markDefenseCompleted: (id: string) => {
    if (!id) return;
    const setList = new Set([...get().completedDefenses, id]);
    const updated = Array.from(setList);
    safeSetStorage('cybersim_completed_defenses', updated);
    set({ completedDefenses: updated });
    syncToBackendIfAuthenticated(get, set);
  },

  markQuizCompleted: (id: string) => {
    if (!id) return;
    const setList = new Set([...get().completedQuizzes, id]);
    const updated = Array.from(setList);
    safeSetStorage('cybersim_completed_quizzes', updated);
    set({ completedQuizzes: updated });
    syncToBackendIfAuthenticated(get, set);
  },

  markPatchCompleted: (id: string) => {
    if (!id) return;
    const setList = new Set([...get().completedPatches, id]);
    const updated = Array.from(setList);
    safeSetStorage('cybersim_completed_patches', updated);
    set({ completedPatches: updated });
    syncToBackendIfAuthenticated(get, set);
  },

  markLogLabCompleted: (id: string) => {
    if (!id) return;
    const setList = new Set([...get().completedLogLabs, id]);
    const updated = Array.from(setList);
    safeSetStorage('cybersim_completed_log_labs', updated);
    set({ completedLogLabs: updated });
    syncToBackendIfAuthenticated(get, set);
  },

  markIRScenarioCompleted: (id: string) => {
    if (!id) return;
    const setList = new Set([...get().completedIRScenarios, id]);
    const updated = Array.from(setList);
    safeSetStorage('cybersim_completed_ir_scenarios', updated);
    set({ completedIRScenarios: updated });
    syncToBackendIfAuthenticated(get, set);
  },

  setLabNote: (scenarioId: string, note: string) => {
    if (!scenarioId) return;
    const updated = {
      ...get().labNotes,
      [scenarioId]: note,
    };
    safeSetStorage('cybersim_lab_notes', updated);
    set({ labNotes: updated });
    syncToBackendIfAuthenticated(get, set);
  },

  getLabNote: (scenarioId: string) => {
    return get().labNotes[scenarioId] || '';
  },

  isCompleted: (id: string) => {
    const state = get();
    return state.completedAttacks.includes(id) && state.completedDefenses.includes(id);
  },

  hydrateFromBackend: async () => {
    if (!apiClient.getToken()) return;
    set({ syncStatus: 'syncing' });
    const res = await apiClient.fetchProgress();
    if (res.source === 'remote-api' && res.data && typeof res.data === 'object') {
      const remote = res.data as Partial<ProgressState>;
      const merged = {
        completedAttacks: remote.completedAttacks || get().completedAttacks,
        completedDefenses: remote.completedDefenses || get().completedDefenses,
        completedQuizzes: remote.completedQuizzes || get().completedQuizzes,
        completedPatches: remote.completedPatches || get().completedPatches,
        completedLogLabs: remote.completedLogLabs || get().completedLogLabs,
        completedIRScenarios: remote.completedIRScenarios || get().completedIRScenarios,
        labNotes: { ...get().labNotes, ...(remote.labNotes || {}) },
      };
      safeSetStorage('cybersim_completed_attacks', merged.completedAttacks);
      safeSetStorage('cybersim_completed_defenses', merged.completedDefenses);
      safeSetStorage('cybersim_completed_quizzes', merged.completedQuizzes);
      safeSetStorage('cybersim_completed_patches', merged.completedPatches);
      safeSetStorage('cybersim_completed_log_labs', merged.completedLogLabs);
      safeSetStorage('cybersim_completed_ir_scenarios', merged.completedIRScenarios);
      safeSetStorage('cybersim_lab_notes', merged.labNotes);
      set({ ...merged, syncStatus: 'synced' });
    } else {
      set({ syncStatus: 'offline' });
    }
  },

  resetProgress: () => {
    safeSetStorage('cybersim_completed_attacks', []);
    safeSetStorage('cybersim_completed_defenses', []);
    safeSetStorage('cybersim_completed_quizzes', []);
    safeSetStorage('cybersim_completed_patches', []);
    safeSetStorage('cybersim_completed_log_labs', []);
    safeSetStorage('cybersim_completed_ir_scenarios', []);
    safeSetStorage('cybersim_lab_notes', {});
    set({
      completedAttacks: [],
      completedDefenses: [],
      completedQuizzes: [],
      completedPatches: [],
      completedLogLabs: [],
      completedIRScenarios: [],
      labNotes: {},
    });
    syncToBackendIfAuthenticated(get, set);
  },
}));

// Export alias for progressStore
export const progressStore = useProgressStore;
