/**
 * Core Domain Types for CyberSim
 * Conforms strictly to PROJECT_SPEC.md Section 5
 */

export type CategoryType = "web" | "network" | "social" | "system" | "crypto";
export type DifficultyType = "beginner" | "intermediate" | "advanced";

export type InputField = {
  id: string;
  label: string;
  type: "text" | "password" | "number" | "select" | "checkbox";
  placeholder?: string;
  defaultValue?: unknown;
  options?: { label: string; value: string }[];
};

export type DefenseState = Record<string, boolean>;

export type SimulationResult = {
  success: boolean;
  events: VizEvent[];
  logs: string[];
  summary: string;
  details?: unknown;
};

export type MemoryCell = {
  address: string;
  label?: string;
  value: string;
  compromised?: boolean;
};

export type VizEvent =
  | { t: number; type: "packet"; from: string; to: string; label?: string; malicious?: boolean }
  | { t: number; type: "node-state"; node: string; state: "normal" | "suspicious" | "compromised" | "protected" }
  | { t: number; type: "query"; parts: { text: string; injected?: boolean }[] }
  | { t: number; type: "metric"; name: string; value: number }
  | { t: number; type: "memory"; cells: MemoryCell[] }
  | { t: number; type: "log"; level: "info" | "warn" | "alert"; message: string };

export interface ReplayPackage {
  version: "1.0";
  scenarioId: string;
  scenarioTitle: string;
  timestamp: string;
  inputs: unknown;
  defenses: DefenseState;
  events: VizEvent[];
  simulationResult: SimulationResult | null;
}

export type Scenario = {
  id: string;                    // e.g. "sqli-login-bypass"
  title: string;
  category: CategoryType;
  difficulty: DifficultyType;
  tags: { owasp?: string; mitre?: string; cwe?: string };
  summary: string;
  mode?: "H" | "G";              // H = fully hands-on, G = guided/interactive simulation

  lesson: {
    concept: string;             // markdown / explanation
    steps: { id: string; title: string; body: string }[];
    hints: string[];             // revealed progressively
    glossary?: Record<string, string>;
    caseStudy?: { title: string; summary: string };
  };

  target: {
    type: "web" | "network" | "memory" | "traffic";
    config: unknown;             // simulator-specific
  };

  attack: {
    inputs: InputField[];        // what the user can type/choose
    run: (input: unknown, defenses: DefenseState) => SimulationResult;
    successCondition: (result: SimulationResult) => boolean;
    events: VizEvent[];          // visualization events emitted per step
  };

  defenses: {
    id: string;
    name: string;
    description: string;
    effect: string;              // what changes in the simulator
  }[];

  codeCompare?: {
    language: string;
    vulnerable: string;
    fixed: string;
  };

  explainer: {
    whyItWorked: string;
    howDefenseHelps: string;
  };

  quiz: {
    question: string;
    options: string[];
    answer: number;
    explanation: string;
  }[];
};
