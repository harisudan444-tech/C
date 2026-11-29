import React, { useRef, useState } from 'react';
import {
  SkipBack,
  ChevronLeft,
  Play,
  Pause,
  ChevronRight,
  SkipForward,
  RotateCcw,
  Download,
  Upload,
  Share2,
  Check,
} from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';
import { PlaybackSpeed } from '@/engine';
import { apiClient } from '@/services/apiClient';

export const StepControls: React.FC = () => {
  const {
    currentScenario,
    currentStep,
    totalSteps,
    isPlaying,
    playbackSpeed,
    stepForward,
    stepBack,
    togglePlay,
    setPlaybackSpeed,
    restart,
    setStep,
    replaySimulation,
    exportReplay,
    importReplay,
  } = useLabStore();

  const fileInputRef = useRef<HTMLInputElement>(null);
  const [replayNotice, setReplayNotice] = useState<string | null>(null);

  const speeds: PlaybackSpeed[] = [0.5, 1, 1.5, 2];

  const handleExportReplay = () => {
    const pkg = exportReplay();
    if (!pkg) return;

    const json = JSON.stringify(pkg, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybersim-replay-${pkg.scenarioId}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);

    setReplayNotice('Exported!');
    setTimeout(() => setReplayNotice(null), 2500);
  };

  const handleShareReplay = async () => {
    const pkg = exportReplay();
    if (!pkg) return;

    const res = await apiClient.saveReplay(pkg);
    const saved = res.data as { id?: string } | undefined;
    const replayId = saved?.id;
    const shareUrl = replayId
      ? `${window.location.origin}/lab/${pkg.scenarioId}?replay=${encodeURIComponent(replayId)}`
      : `${window.location.origin}/lab/${pkg.scenarioId}`;

    try {
      await navigator.clipboard.writeText(shareUrl);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }

    setReplayNotice(res.source === 'remote-api' ? 'Share Link Copied!' : 'Saved Locally & Copied');
    setTimeout(() => setReplayNotice(null), 3000);
  };

  const handleLoadReplayClick = () => {
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
      fileInputRef.current.click();
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      try {
        const parsed = JSON.parse(event.target?.result as string);
        const success = importReplay(parsed);
        if (success) {
          setReplayNotice(`Loaded: ${parsed.scenarioTitle || parsed.scenarioId}`);
          setTimeout(() => setReplayNotice(null), 3000);
        } else {
          alert('Invalid Replay file format. Expected CyberSim v1.0 JSON replay package.');
        }
      } catch (err) {
        alert('Failed to parse Replay JSON file.');
      }
    };
    reader.readAsText(file);
  };

  return (
    <footer className="h-12 border-t border-cyber-border bg-cyber-panel/90 backdrop-blur-md px-4 flex items-center justify-between gap-4 text-xs select-none shrink-0" role="region" aria-label="Simulation Stepper and Playback Controls">
      {/* Hidden file input for loading replay */}
      <input
        type="file"
        ref={fileInputRef}
        onChange={handleFileChange}
        accept=".json,application/json"
        className="hidden"
        aria-hidden="true"
      />

      {/* Control Buttons */}
      <div className="flex items-center gap-1">
        <button
          onClick={restart}
          title="Restart (Step 1) [Home]"
          aria-label="Restart simulation to step 1"
          className="p-1.5 rounded hover:bg-cyber-card text-slate-400 hover:text-white transition-colors"
        >
          <SkipBack className="w-4 h-4" />
        </button>

        <button
          onClick={stepBack}
          disabled={currentStep <= 1}
          title="Step Back [Left Arrow]"
          aria-label="Step back in simulation"
          className="p-1.5 rounded hover:bg-cyber-card text-slate-400 hover:text-white disabled:opacity-30 disabled:pointer-events-none transition-colors"
        >
          <ChevronLeft className="w-4 h-4" />
        </button>

        <button
          onClick={togglePlay}
          title={isPlaying ? 'Pause [Space]' : 'Play [Space]'}
          aria-label={isPlaying ? 'Pause simulation' : 'Play simulation'}
          className={`p-1.5 rounded-lg border font-bold transition-all ${
            isPlaying
              ? 'bg-amber-500/20 border-amber-500/40 text-amber-400 shadow-sm'
              : 'bg-info/20 border-info/40 text-info hover:bg-info/30'
          }`}
        >
          {isPlaying ? <Pause className="w-4 h-4 fill-current" /> : <Play className="w-4 h-4 fill-current" />}
        </button>

        <button
          onClick={stepForward}
          disabled={currentStep >= totalSteps}
          title="Step Forward [Right Arrow]"
          aria-label="Step forward in simulation"
          className="p-1.5 rounded hover:bg-cyber-card text-slate-400 hover:text-white disabled:opacity-30 disabled:pointer-events-none transition-colors"
        >
          <ChevronRight className="w-4 h-4" />
        </button>

        <button
          onClick={() => setStep(totalSteps)}
          title="Fast-forward to End"
          aria-label="Fast forward to final step"
          className="p-1.5 rounded hover:bg-cyber-card text-slate-400 hover:text-white transition-colors"
        >
          <SkipForward className="w-4 h-4" />
        </button>
      </div>

      {/* Scrubber Progress Slider */}
      <div className="flex-1 max-w-xl flex items-center gap-3">
        <span className="font-mono text-[11px] text-slate-400 shrink-0">
          Step {currentStep}/{totalSteps}
        </span>

        <input
          type="range"
          min={1}
          max={Math.max(1, totalSteps)}
          value={currentStep}
          onChange={(e) => setStep(Number(e.target.value))}
          aria-label="Simulation step scrubber"
          aria-valuemin={1}
          aria-valuemax={Math.max(1, totalSteps)}
          aria-valuenow={currentStep}
          className="w-full h-1.5 bg-cyber-card rounded-lg appearance-none cursor-pointer accent-info"
        />

        {replayNotice && (
          <span className="hidden lg:flex items-center gap-1 text-[11px] font-mono text-defender bg-defender/10 px-2 py-0.5 rounded border border-defender/30 shrink-0 animate-fade-in">
            <Check className="w-3 h-3" />
            <span>{replayNotice}</span>
          </span>
        )}
      </div>

      {/* Speed, Replay & Export/Import Options */}
      <div className="flex items-center gap-2">
        {/* Playback Speed */}
        <div className="hidden sm:flex items-center gap-1 bg-cyber-card px-2 py-1 rounded-md border border-cyber-border">
          <span className="text-[10px] text-slate-400 font-mono">Speed:</span>
          {speeds.map((s) => (
            <button
              key={s}
              onClick={() => setPlaybackSpeed(s)}
              aria-label={`Set playback speed to ${s}x`}
              className={`px-1.5 py-0.5 rounded text-[10px] font-mono transition-colors ${
                playbackSpeed === s ? 'bg-info text-white font-bold' : 'text-slate-400 hover:text-white'
              }`}
            >
              {s}x
            </button>
          ))}
        </div>

        <button
          onClick={replaySimulation}
          title="Replay from Beginning"
          aria-label="Replay simulation events"
          className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-cyber-card border border-cyber-border hover:border-slate-500 text-slate-300 hover:text-white text-xs transition-colors"
        >
          <RotateCcw className="w-3.5 h-3.5 text-slate-400" />
          <span className="hidden md:inline">Replay</span>
        </button>

        <button
          onClick={handleExportReplay}
          title="Export Replay Timeline (.json)"
          aria-label="Export replay simulation timeline as JSON"
          className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border hover:border-info text-slate-300 hover:text-white text-xs transition-colors"
        >
          <Download className="w-3.5 h-3.5 text-info" />
          <span className="hidden xl:inline">Export Replay</span>
        </button>

        <button
          onClick={handleLoadReplayClick}
          title="Load Replay (.json)"
          aria-label="Load replay simulation file"
          className="flex items-center gap-1 px-2 py-1 rounded bg-cyber-card border border-cyber-border hover:border-defender text-slate-300 hover:text-white text-xs transition-colors"
        >
          <Upload className="w-3.5 h-3.5 text-defender" />
          <span className="hidden xl:inline">Load Replay</span>
        </button>

        <button
          onClick={handleShareReplay}
          title="Save & Copy Shareable Replay Link"
          aria-label="Save replay to backend and copy share link"
          className="flex items-center gap-1 px-2 py-1 rounded bg-info/15 border border-info/40 hover:bg-info/25 text-info text-xs font-medium transition-colors"
        >
          <Share2 className="w-3.5 h-3.5" />
          <span className="hidden xl:inline">Share Link</span>
        </button>
      </div>
    </footer>
  );
};
