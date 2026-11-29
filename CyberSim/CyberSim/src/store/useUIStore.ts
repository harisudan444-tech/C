import { create } from 'zustand';

export type LabMode = 'learn' | 'attack' | 'defend' | 'compare';
export type MobilePane = 'lesson' | 'stage' | 'visualizer';
export type CyberTheme = 'soc-obsidian' | 'red-team' | 'enterprise-light';

const VALID_THEMES: CyberTheme[] = ['soc-obsidian', 'red-team', 'enterprise-light'];

interface UIState {
  hasAcceptedEthicalNotice: boolean;
  acceptEthicalNotice: () => void;
  activeLabMode: LabMode;
  setActiveLabMode: (mode: LabMode) => void;
  mobileActivePane: MobilePane;
  setMobileActivePane: (pane: MobilePane) => void;
  isPacketInspectorOpen: boolean;
  setPacketInspectorOpen: (open: boolean) => void;
  selectedPacket: unknown | null;
  setSelectedPacket: (packet: unknown | null) => void;

  // Multi-Theme Engine (Sprint 1)
  theme: CyberTheme;
  setTheme: (theme: CyberTheme) => void;

  // Accessibility & Motion-Reduction (Phase 9)
  reducedMotion: boolean;
  setReducedMotion: (enabled: boolean) => void;
  toggleReducedMotion: () => void;
}

const getInitialReducedMotion = (): boolean => {
  if (typeof window === 'undefined') return false;
  try {
    const stored = localStorage.getItem('cybersim_reduced_motion');
    if (stored !== null) return stored === 'true';
    return (
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  } catch {
    return false;
  }
};

const getInitialTheme = (): CyberTheme => {
  if (typeof window === 'undefined') return 'soc-obsidian';
  try {
    const stored = localStorage.getItem('cybersim_theme') as CyberTheme | null;
    if (stored && VALID_THEMES.includes(stored)) return stored;
  } catch {
    // Ignore storage errors
  }
  return 'soc-obsidian';
};

const applyThemeToDom = (theme: CyberTheme): void => {
  if (typeof document === 'undefined') return;
  document.documentElement.setAttribute('data-theme', theme);
  document.documentElement.classList.toggle('dark', theme !== 'enterprise-light');
};

const initialReduced = getInitialReducedMotion();
const initialTheme = getInitialTheme();
if (typeof document !== 'undefined') {
  document.documentElement.classList.toggle('reduced-motion', initialReduced);
  applyThemeToDom(initialTheme);
}

export const useUIStore = create<UIState>((set, get) => ({
  hasAcceptedEthicalNotice:
    typeof localStorage !== 'undefined' &&
    localStorage.getItem('cybersim_ethical_notice') === 'true',
  acceptEthicalNotice: () => {
    try {
      localStorage.setItem('cybersim_ethical_notice', 'true');
    } catch {}
    set({ hasAcceptedEthicalNotice: true });
  },
  activeLabMode: 'attack',
  setActiveLabMode: (mode) => set({ activeLabMode: mode }),
  mobileActivePane: 'stage',
  setMobileActivePane: (pane) => set({ mobileActivePane: pane }),
  isPacketInspectorOpen: false,
  setPacketInspectorOpen: (open) => set({ isPacketInspectorOpen: open }),
  selectedPacket: null,
  setSelectedPacket: (packet) =>
    set({ selectedPacket: packet, isPacketInspectorOpen: !!packet }),

  theme: initialTheme,
  setTheme: (theme: CyberTheme) => {
    try {
      localStorage.setItem('cybersim_theme', theme);
    } catch {}
    applyThemeToDom(theme);
    set({ theme });
  },

  reducedMotion: initialReduced,
  setReducedMotion: (enabled: boolean) => {
    try {
      localStorage.setItem('cybersim_reduced_motion', String(enabled));
    } catch {}
    if (typeof document !== 'undefined') {
      document.documentElement.classList.toggle('reduced-motion', enabled);
    }
    set({ reducedMotion: enabled });
  },
  toggleReducedMotion: () => {
    const next = !get().reducedMotion;
    get().setReducedMotion(next);
  },
}));
