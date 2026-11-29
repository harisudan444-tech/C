import { create } from 'zustand';

export type LabMode = 'learn' | 'attack' | 'defend' | 'compare';
export type MobilePane = 'lesson' | 'stage' | 'visualizer';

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

const initialReduced = getInitialReducedMotion();
if (typeof document !== 'undefined') {
  document.documentElement.classList.toggle('reduced-motion', initialReduced);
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
