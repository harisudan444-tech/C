export type PlaybackSpeed = 0.5 | 1 | 1.5 | 2;

export interface StepControllerOptions {
  totalSteps?: number;
  initialStep?: number;
  initialSpeed?: PlaybackSpeed;
  baseIntervalMs?: number;
  onStepChange?: (step: number) => void;
  onPlayStateChange?: (isPlaying: boolean) => void;
}

/**
 * Step Controller — Deterministic playback & step timeline manager
 * Conforms to PROJECT_SPEC.md Section 7
 */
export class StepController {
  private currentStep: number;
  private totalSteps: number;
  private isPlaying: boolean = false;
  private speed: PlaybackSpeed = 1;
  private baseIntervalMs: number = 1500;
  private timerId: ReturnType<typeof setInterval> | null = null;

  private onStepChange?: (step: number) => void;
  private onPlayStateChange?: (isPlaying: boolean) => void;

  constructor(options: StepControllerOptions = {}) {
    this.totalSteps = Math.max(1, options.totalSteps || 1);
    this.currentStep = Math.min(Math.max(1, options.initialStep || 1), this.totalSteps);
    this.speed = options.initialSpeed || 1;
    this.baseIntervalMs = options.baseIntervalMs || 1500;
    this.onStepChange = options.onStepChange;
    this.onPlayStateChange = options.onPlayStateChange;
  }

  getCurrentStep(): number {
    return this.currentStep;
  }

  getTotalSteps(): number {
    return this.totalSteps;
  }

  getIsPlaying(): boolean {
    return this.isPlaying;
  }

  getSpeed(): PlaybackSpeed {
    return this.speed;
  }

  setTotalSteps(total: number): void {
    this.totalSteps = Math.max(1, total);
    if (this.currentStep > this.totalSteps) {
      this.goToStep(this.totalSteps);
    }
  }

  goToStep(step: number): number {
    const bounded = Math.max(1, Math.min(step, this.totalSteps));
    if (bounded !== this.currentStep) {
      this.currentStep = bounded;
      if (this.onStepChange) this.onStepChange(this.currentStep);
    }
    return this.currentStep;
  }

  stepForward(): number {
    if (this.currentStep < this.totalSteps) {
      return this.goToStep(this.currentStep + 1);
    } else {
      // End of steps reached while playing
      if (this.isPlaying) {
        this.pause();
      }
      return this.currentStep;
    }
  }

  stepBack(): number {
    if (this.currentStep > 1) {
      return this.goToStep(this.currentStep - 1);
    }
    return this.currentStep;
  }

  restart(): number {
    this.pause();
    return this.goToStep(1);
  }

  setSpeed(speed: PlaybackSpeed): void {
    this.speed = speed;
    if (this.isPlaying) {
      // Reset timer with new speed interval
      this.stopTimer();
      this.startTimer();
    }
  }

  play(): void {
    if (this.isPlaying) return;

    // If at the end, restart to step 1
    if (this.currentStep >= this.totalSteps) {
      this.goToStep(1);
    }

    this.isPlaying = true;
    if (this.onPlayStateChange) this.onPlayStateChange(true);
    this.startTimer();
  }

  pause(): void {
    if (!this.isPlaying) return;
    this.isPlaying = false;
    this.stopTimer();
    if (this.onPlayStateChange) this.onPlayStateChange(false);
  }

  togglePlay(): boolean {
    if (this.isPlaying) {
      this.pause();
    } else {
      this.play();
    }
    return this.isPlaying;
  }

  private startTimer(): void {
    this.stopTimer();
    const interval = this.baseIntervalMs / this.speed;
    this.timerId = setInterval(() => {
      this.stepForward();
    }, interval);
  }

  private stopTimer(): void {
    if (this.timerId !== null) {
      clearInterval(this.timerId);
      this.timerId = null;
    }
  }

  destroy(): void {
    this.stopTimer();
    this.onStepChange = undefined;
    this.onPlayStateChange = undefined;
  }
}
