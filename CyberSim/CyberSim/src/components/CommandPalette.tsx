import React, { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Command } from 'cmdk';
import {
  Search,
  BookOpen,
  ShieldCheck,
  Sparkles,
  GraduationCap,
  Layers,
  BarChart2,
  Palette,
  Crosshair,
  X,
} from 'lucide-react';
import { scenarioCatalog, dummyDemoScenario } from '@/scenarios/catalog';
import { CyberTheme, useUIStore } from '@/store/useUIStore';

interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

const ALL_LABS = [...scenarioCatalog, dummyDemoScenario];

const NAV_PAGES = [
  { path: '/', label: 'Attack Library', icon: BookOpen, keywords: 'home labs catalog' },
  { path: '/defender', label: 'Defender Arena', icon: ShieldCheck, keywords: 'patch log ir' },
  { path: '/sandbox', label: 'Open Sandbox', icon: Sparkles, keywords: 'terminal corpportal range' },
  { path: '/instructor', label: 'Instructor Hub', icon: GraduationCap, keywords: 'assignments cohort' },
  { path: '/progress', label: 'Progress Checklist', icon: Layers, keywords: 'heatmap mitre owasp report' },
  { path: '/case-studies', label: 'Case Studies', icon: BarChart2, keywords: 'breaches history' },
];

const THEMES: { id: CyberTheme; label: string; hint: string }[] = [
  { id: 'soc-obsidian', label: 'SOC Obsidian', hint: 'Default dark cyber-HUD' },
  { id: 'red-team', label: 'Red Team Terminal', hint: 'Crimson adversary console' },
  { id: 'enterprise-light', label: 'Enterprise Light', hint: 'High-contrast daylight mode' },
];

export const CommandPalette: React.FC<CommandPaletteProps> = ({ open, onOpenChange }) => {
  const navigate = useNavigate();
  const { theme, setTheme } = useUIStore();

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onOpenChange]);

  const runAndClose = (fn: () => void) => {
    fn();
    onOpenChange(false);
  };

  return (
    <Command.Dialog
      open={open}
      onOpenChange={onOpenChange}
      label="CyberSim Command Palette"
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh] bg-black/70 backdrop-blur-sm p-4"
    >
      <div className="w-full max-w-2xl rounded-2xl bg-cyber-panel border border-cyber-border shadow-2xl overflow-hidden text-slate-100">
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-cyber-border">
          <Search className="w-4 h-4 text-info shrink-0" />
          <Command.Input
            placeholder="Search 25 labs (title, MITRE T-code, CWE, domain), pages, or themes..."
            className="w-full bg-transparent text-xs md:text-sm text-white placeholder-slate-400 outline-none font-sans"
          />
          <button
            type="button"
            onClick={() => onOpenChange(false)}
            aria-label="Close command palette"
            className="p-1 rounded hover:bg-cyber-card text-slate-400 hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <Command.List className="max-h-[60vh] overflow-y-auto p-2 space-y-2">
          <Command.Empty className="py-8 text-center text-xs text-slate-400 font-mono">
            No matching labs, pages, or themes found.
          </Command.Empty>

          <Command.Group
            heading="Navigation"
            className="text-[10px] font-mono uppercase tracking-wider text-slate-400 px-2 py-1"
          >
            {NAV_PAGES.map((page) => {
              const Icon = page.icon;
              return (
                <Command.Item
                  key={page.path}
                  value={`${page.label} ${page.keywords}`}
                  onSelect={() => runAndClose(() => navigate(page.path))}
                  className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs text-slate-200 cursor-pointer aria-selected:bg-info/20 aria-selected:text-white transition-colors"
                >
                  <div className="flex items-center gap-2.5">
                    <Icon className="w-3.5 h-3.5 text-info" />
                    <span className="font-medium">{page.label}</span>
                  </div>
                  <span className="text-[10px] font-mono text-slate-400">{page.path}</span>
                </Command.Item>
              );
            })}
          </Command.Group>

          <Command.Group
            heading={`Attack & Defense Labs (${ALL_LABS.length})`}
            className="text-[10px] font-mono uppercase tracking-wider text-slate-400 px-2 py-1"
          >
            {ALL_LABS.map((sc) => (
              <Command.Item
                key={sc.id}
                value={`${sc.title} ${sc.id} ${sc.category} ${sc.tags.mitre || ''} ${sc.tags.cwe || ''} ${sc.tags.owasp || ''}`}
                onSelect={() => runAndClose(() => navigate(`/lab/${sc.id}`))}
                className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs text-slate-200 cursor-pointer aria-selected:bg-info/20 aria-selected:text-white transition-colors"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <Crosshair className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                  <span className="font-medium truncate">{sc.title}</span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0 font-mono text-[10px]">
                  <span className="px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-info uppercase">
                    {sc.category}
                  </span>
                  {sc.tags.mitre && (
                    <span className="px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-slate-300">
                      {sc.tags.mitre}
                    </span>
                  )}
                  {sc.tags.cwe && (
                    <span className="hidden sm:inline px-1.5 py-0.5 rounded bg-cyber-card border border-cyber-border text-amber-300">
                      {sc.tags.cwe}
                    </span>
                  )}
                </div>
              </Command.Item>
            ))}
          </Command.Group>

          <Command.Group
            heading="Themes"
            className="text-[10px] font-mono uppercase tracking-wider text-slate-400 px-2 py-1"
          >
            {THEMES.map((t) => (
              <Command.Item
                key={t.id}
                value={`theme ${t.label} ${t.id} ${t.hint}`}
                onSelect={() => runAndClose(() => setTheme(t.id))}
                className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs text-slate-200 cursor-pointer aria-selected:bg-info/20 aria-selected:text-white transition-colors"
              >
                <div className="flex items-center gap-2.5">
                  <Palette className="w-3.5 h-3.5 text-defender" />
                  <span className="font-medium">{t.label}</span>
                  <span className="text-[10px] text-slate-400">— {t.hint}</span>
                </div>
                {theme === t.id && (
                  <span className="text-[10px] font-mono text-defender font-bold">ACTIVE</span>
                )}
              </Command.Item>
            ))}
          </Command.Group>
        </Command.List>
      </div>
    </Command.Dialog>
  );
};
