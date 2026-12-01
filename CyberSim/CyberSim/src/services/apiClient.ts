import { ProgressState } from '@/store/useProgressStore';
import { AssignmentBundle } from '@/utils/assignmentBundle';
import { ReplayPackage } from '@/engine/types';

/**
 * CyberSim Backend API Client Adapter
 * Conforms to PROJECT_SPEC.md Section 4:
 * "Backend (later, Phase 9) FastAPI or Node/Express for accounts and saved progress.
 * Progress is stored in localStorage until a backend exists."
 *
 * Connects to the Flask + SQLAlchemy + JWT backend when available and
 * automatically falls back to localStorage when offline or unauthenticated.
 */

export type UserRole = 'student' | 'instructor' | 'admin';

export interface AuthUser {
  id: string;
  email: string;
  username: string;
  role: UserRole;
  cohort?: string | null;
  createdAt?: string;
}

export interface ValidationIssue {
  location?: string;
  path: string;
  message: string;
}

export interface AuthResponse {
  success: boolean;
  token?: string;
  user?: AuthUser;
  message: string;
  traceId?: string | null;
  issues?: ValidationIssue[];
}

export interface SyncResponse {
  success: boolean;
  message: string;
  syncedAt?: string;
  source: 'remote-api' | 'offline-local';
  data?: unknown;
  traceId?: string | null;
  issues?: ValidationIssue[];
}

export interface TelemetryRouteMetric {
  route: string;
  count: number;
  errors: number;
  errorRate: number;
  avgLatencyMs: number;
}

export interface AuditLogEntry {
  id: string;
  traceId: string | null;
  userId: string | null;
  eventType: string;
  route: string;
  statusCode: number;
  ipAddress: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface AdminTelemetryResponse {
  success: boolean;
  message: string;
  traceId?: string | null;
  telemetry?: {
    service: string;
    totalRequests: number;
    errorCount: number;
    errorRate: number;
    avgLatencyMs: number;
    routes: TelemetryRouteMetric[];
  };
  auditLogs?: AuditLogEntry[];
}

export interface MentorRequest {
  mode: 'attack' | 'defend' | 'patch' | 'triage' | 'sandbox';
  scenarioId: string;
  scenarioTitle?: string;
  mitreId?: string | null;
  cweId?: string | null;
  hintLevel: 1 | 2 | 3;
  userInput?: unknown;
  userCode?: string | null;
  simulationResult?: unknown;
  conversationHistory?: Array<{ role: 'user' | 'assistant'; content: string }>;
}

export interface MentorResponse {
  reply: string;
  hintLevel: 1 | 2 | 3;
  rootCauseTag: string;
  mitreMapping: string;
  recommendedNextStep: string;
  engineMode: 'gemini-live' | 'heuristic-offline';
  traceId?: string | null;
}

export type CustomScenarioType = 'wasm-code' | 'attack-lab' | 'arena-battle' | 'network-range';
export type CustomScenarioCategory =
  | 'web'
  | 'network'
  | 'social'
  | 'system'
  | 'crypto'
  | 'cloud'
  | 'malware';

export interface CustomScenarioRecord {
  id: string;
  title: string;
  category: CustomScenarioCategory;
  difficulty: 'beginner' | 'intermediate' | 'advanced';
  mitreId: string;
  cweId: string;
  description: string;
  scenarioType: CustomScenarioType;
  configJson?: Record<string, any>;
  starterCode: string;
  solutionHint: string;
  benignTests: string[];
  adversarialTests: string[];
  createdBy?: string | null;
  creatorName?: string | null;
  createdAt: string;
}

export interface StudentGradebookRow {
  id: string;
  username: string;
  email: string;
  cohort: string;
  completionRate: number;
  completedCount: number;
  wasmScore: number;
  arenaWins: number;
  arenaLosses: number;
  weakestMitre: string;
}

export interface MitreHeatmapRow {
  mitre: string;
  category: string;
  failureCount: number;
  completionCount: number;
}

export interface InstructorAnalyticsResponse {
  success: boolean;
  message: string;
  traceId?: string | null;
  analytics?: {
    summary: {
      totalStudents: number;
      avgCompletionRate: number;
      avgWasmScore: number;
      totalArenaMatches: number;
    };
    mitreHeatmap: MitreHeatmapRow[];
    students: StudentGradebookRow[];
  };
}

const TOKEN_STORAGE_KEY = 'cybersim_auth_token';
const USER_STORAGE_KEY = 'cybersim_auth_user';
const ASSIGNMENTS_STORAGE_KEY = 'cybersim_local_assignments';
const REPLAY_STORAGE_PREFIX = 'cybersim_replay_';

const PROGRESS_STORAGE_KEYS = {
  completedAttacks: 'cybersim_completed_attacks',
  completedDefenses: 'cybersim_completed_defenses',
  completedQuizzes: 'cybersim_completed_quizzes',
  completedPatches: 'cybersim_completed_patches',
  completedLogLabs: 'cybersim_completed_log_labs',
  completedIRScenarios: 'cybersim_completed_ir_scenarios',
  labNotes: 'cybersim_lab_notes',
} as const;

function safeReadJson<T>(key: string, fallback: T): T {
  try {
    if (typeof localStorage === 'undefined') return fallback;
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function safeWriteJson(key: string, value: unknown): void {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Ignore storage quota or sandbox errors
  }
}

export class CyberSimApiClient {
  private baseUrl: string;

  constructor(baseUrl?: string) {
    const metaEnv =
      typeof import.meta !== 'undefined' ? (import.meta as Record<string, any>).env : undefined;
    this.baseUrl =
      baseUrl ||
      (metaEnv?.VITE_API_URL ? String(metaEnv.VITE_API_URL) : 'http://localhost:8000/api');
  }

  getToken(): string | null {
    try {
      if (typeof localStorage === 'undefined') return null;
      return localStorage.getItem(TOKEN_STORAGE_KEY);
    } catch {
      return null;
    }
  }

  setAuth(token: string, user: AuthUser): void {
    try {
      if (typeof localStorage === 'undefined') return;
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
      localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
    } catch {
      // Ignore storage errors
    }
  }

  clearAuth(): void {
    try {
      if (typeof localStorage === 'undefined') return;
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      localStorage.removeItem(USER_STORAGE_KEY);
    } catch {
      // Ignore storage errors
    }
  }

  getCurrentUser(): AuthUser | null {
    return safeReadJson<AuthUser | null>(USER_STORAGE_KEY, null);
  }

  private buildHeaders(includeAuth = true): Record<string, string> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (includeAuth) {
      const token = this.getToken();
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
    }
    return headers;
  }

  /**
   * Checks if the external backend API is live and reachable.
   */
  async isBackendAvailable(): Promise<boolean> {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 1500);
      const res = await fetch(`${this.baseUrl}/health`, {
        signal: controller.signal,
        method: 'GET',
      });
      clearTimeout(timeoutId);
      return res.ok;
    } catch {
      return false;
    }
  }

  private extractTraceId(res: Response, data?: Record<string, any>): string | null {
    return res.headers?.get?.('X-Trace-Id') || (data?.traceId ? String(data.traceId) : null);
  }

  private formatValidationMessage(data: Record<string, any>, fallback: string): string {
    if (Array.isArray(data?.issues) && data.issues.length > 0) {
      return data.issues
        .map((i: ValidationIssue) => (i.path ? `${i.path}: ${i.message}` : i.message))
        .join(' | ');
    }
    return data?.error || fallback;
  }

  async register(
    email: string,
    username: string,
    password: string,
    role: UserRole = 'student',
    cohort?: string
  ): Promise<AuthResponse> {
    try {
      const res = await fetch(`${this.baseUrl}/auth/register`, {
        method: 'POST',
        headers: this.buildHeaders(false),
        body: JSON.stringify({ email, username, password, role, cohort }),
      });
      const data = await res.json();
      const traceId = this.extractTraceId(res, data);
      if (!res.ok) {
        return {
          success: false,
          message: this.formatValidationMessage(data, `HTTP ${res.status}`),
          traceId,
          issues: Array.isArray(data?.issues) ? data.issues : undefined,
        };
      }
      this.setAuth(data.token, data.user);
      return {
        success: true,
        token: data.token,
        user: data.user,
        traceId,
        message: 'Account registered and authenticated.',
      };
    } catch (err) {
      return {
        success: false,
        message: `Backend unreachable (${(err as Error).message}).`,
      };
    }
  }

  async login(email: string, password: string): Promise<AuthResponse> {
    try {
      const res = await fetch(`${this.baseUrl}/auth/login`, {
        method: 'POST',
        headers: this.buildHeaders(false),
        body: JSON.stringify({ email, password }),
      });
      const data = await res.json();
      const traceId = this.extractTraceId(res, data);
      if (!res.ok) {
        return {
          success: false,
          message: this.formatValidationMessage(data, `HTTP ${res.status}`),
          traceId,
          issues: Array.isArray(data?.issues) ? data.issues : undefined,
        };
      }
      this.setAuth(data.token, data.user);
      return {
        success: true,
        token: data.token,
        user: data.user,
        traceId,
        message: 'Signed in successfully.',
      };
    } catch (err) {
      return {
        success: false,
        message: `Backend unreachable (${(err as Error).message}).`,
      };
    }
  }

  logout(): void {
    this.clearAuth();
  }

  private readLocalProgress(): Partial<ProgressState> {
    return {
      completedAttacks: safeReadJson<string[]>(PROGRESS_STORAGE_KEYS.completedAttacks, []),
      completedDefenses: safeReadJson<string[]>(PROGRESS_STORAGE_KEYS.completedDefenses, []),
      completedQuizzes: safeReadJson<string[]>(PROGRESS_STORAGE_KEYS.completedQuizzes, []),
      completedPatches: safeReadJson<string[]>(PROGRESS_STORAGE_KEYS.completedPatches, []),
      completedLogLabs: safeReadJson<string[]>(PROGRESS_STORAGE_KEYS.completedLogLabs, []),
      completedIRScenarios: safeReadJson<string[]>(PROGRESS_STORAGE_KEYS.completedIRScenarios, []),
      labNotes: safeReadJson<Record<string, string>>(PROGRESS_STORAGE_KEYS.labNotes, {}),
    };
  }

  private writeLocalProgress(progress: Partial<ProgressState>): void {
    if (progress.completedAttacks) {
      safeWriteJson(PROGRESS_STORAGE_KEYS.completedAttacks, progress.completedAttacks);
    }
    if (progress.completedDefenses) {
      safeWriteJson(PROGRESS_STORAGE_KEYS.completedDefenses, progress.completedDefenses);
    }
    if (progress.completedQuizzes) {
      safeWriteJson(PROGRESS_STORAGE_KEYS.completedQuizzes, progress.completedQuizzes);
    }
    if (progress.completedPatches) {
      safeWriteJson(PROGRESS_STORAGE_KEYS.completedPatches, progress.completedPatches);
    }
    if (progress.completedLogLabs) {
      safeWriteJson(PROGRESS_STORAGE_KEYS.completedLogLabs, progress.completedLogLabs);
    }
    if (progress.completedIRScenarios) {
      safeWriteJson(PROGRESS_STORAGE_KEYS.completedIRScenarios, progress.completedIRScenarios);
    }
    if (progress.labNotes) {
      safeWriteJson(PROGRESS_STORAGE_KEYS.labNotes, progress.labNotes);
    }
  }

  /**
   * Fetches progress from GET /api/progress, falling back to localStorage when offline.
   */
  async fetchProgress(): Promise<SyncResponse> {
    const token = this.getToken();
    const isOnline = token ? await this.isBackendAvailable() : false;

    if (!isOnline || !token) {
      return {
        success: true,
        message: 'Loaded progress from local browser storage.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: this.readLocalProgress(),
      };
    }

    try {
      const res = await fetch(`${this.baseUrl}/progress`, {
        method: 'GET',
        headers: this.buildHeaders(true),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${res.statusText}`);
      }
      const data = await res.json();
      if (data.progress) {
        this.writeLocalProgress(data.progress);
      }
      return {
        success: true,
        message: 'Fetched progress from CyberSim backend.',
        source: 'remote-api',
        syncedAt: new Date().toISOString(),
        data: data.progress,
      };
    } catch (err) {
      return {
        success: true,
        message: `Backend fetch failed (${(err as Error).message}); loaded local progress.`,
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: this.readLocalProgress(),
      };
    }
  }

  /**
   * Syncs student progress state via PUT /api/progress (with localStorage fallback).
   */
  async syncProgress(_userId: string, progress: Partial<ProgressState>): Promise<SyncResponse> {
    this.writeLocalProgress(progress);

    const token = this.getToken();
    const isOnline = token ? await this.isBackendAvailable() : false;
    if (!isOnline || !token) {
      return {
        success: true,
        message: 'Backend server not detected or unauthenticated; progress persisted in localStorage.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: progress,
      };
    }

    try {
      const res = await fetch(`${this.baseUrl}/progress`, {
        method: 'PUT',
        headers: this.buildHeaders(true),
        body: JSON.stringify(progress),
      });

      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${res.statusText}`);
      }

      const data = await res.json();
      return {
        success: true,
        message: 'Progress successfully synced to CyberSim central database.',
        source: 'remote-api',
        syncedAt: new Date().toISOString(),
        data: data.progress,
      };
    } catch (err) {
      return {
        success: true,
        message: `API sync warning (${(err as Error).message}); fell back to offline local storage.`,
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: progress,
      };
    }
  }

  /**
   * Publishes an AssignmentBundle via POST /api/assignments (with localStorage fallback).
   */
  async publishAssignment(bundle: AssignmentBundle, cohort?: string): Promise<SyncResponse> {
    const localList = safeReadJson<AssignmentBundle[]>(ASSIGNMENTS_STORAGE_KEY, []);
    const updatedLocal = [bundle, ...localList.filter((a) => a.id !== bundle.id)];
    safeWriteJson(ASSIGNMENTS_STORAGE_KEY, updatedLocal);

    const token = this.getToken();
    const isOnline = token ? await this.isBackendAvailable() : false;
    if (!isOnline || !token) {
      return {
        success: true,
        message: 'Assignment bundle packaged locally as shareable URL code & JSON.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: bundle,
      };
    }

    try {
      const res = await fetch(`${this.baseUrl}/assignments`, {
        method: 'POST',
        headers: this.buildHeaders(true),
        body: JSON.stringify({ ...bundle, cohort }),
      });

      const data = await res.json();
      const traceId = this.extractTraceId(res, data);
      if (!res.ok) {
        return {
          success: false,
          message: this.formatValidationMessage(data, `HTTP ${res.status}`),
          source: 'remote-api',
          syncedAt: new Date().toISOString(),
          traceId,
          issues: Array.isArray(data?.issues) ? data.issues : undefined,
        };
      }

      return {
        success: true,
        message: 'Assignment bundle published to classroom API.',
        source: 'remote-api',
        syncedAt: new Date().toISOString(),
        data: data.assignment,
        traceId,
      };
    } catch {
      return {
        success: true,
        message: 'Failed to reach classroom API; assignment packaged for client-side distribution.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: bundle,
      };
    }
  }

  /**
   * Fetches assignments via GET /api/assignments (with localStorage fallback).
   */
  async fetchAssignments(cohort?: string): Promise<SyncResponse> {
    const token = this.getToken();
    const isOnline = token ? await this.isBackendAvailable() : false;

    if (!isOnline || !token) {
      return {
        success: true,
        message: 'Loaded assignments from local browser storage.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: safeReadJson<AssignmentBundle[]>(ASSIGNMENTS_STORAGE_KEY, []),
      };
    }

    try {
      const query = cohort ? `?cohort=${encodeURIComponent(cohort)}` : '';
      const res = await fetch(`${this.baseUrl}/assignments${query}`, {
        method: 'GET',
        headers: this.buildHeaders(true),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      return {
        success: true,
        message: 'Fetched assignments from classroom API.',
        source: 'remote-api',
        syncedAt: new Date().toISOString(),
        data: data.assignments,
      };
    } catch {
      return {
        success: true,
        message: 'Failed to reach classroom API; loaded local assignments.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: safeReadJson<AssignmentBundle[]>(ASSIGNMENTS_STORAGE_KEY, []),
      };
    }
  }

  /**
   * Records student completion for an assignment in a cohort.
   */
  async recordAssignmentCompletion(
    assignmentId: string,
    completedLabs: string[],
    cohort?: string
  ): Promise<SyncResponse> {
    const token = this.getToken();
    const isOnline = token ? await this.isBackendAvailable() : false;

    if (!isOnline || !token) {
      return {
        success: true,
        message: 'Completion tracked in local browser storage.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
      };
    }

    try {
      const res = await fetch(
        `${this.baseUrl}/assignments/${encodeURIComponent(assignmentId)}/complete`,
        {
          method: 'POST',
          headers: this.buildHeaders(true),
          body: JSON.stringify({ completedLabs, cohort }),
        }
      );
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      return {
        success: true,
        message: 'Assignment completion synced to classroom API.',
        source: 'remote-api',
        syncedAt: new Date().toISOString(),
        data: data.completion,
      };
    } catch {
      return {
        success: true,
        message: 'Failed to reach classroom API; completion kept locally.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
      };
    }
  }

  /**
   * Stores a ReplayPackage JSON timeline via POST /api/replays (with localStorage fallback).
   */
  async saveReplay(replayPackage: ReplayPackage): Promise<SyncResponse> {
    const fallbackId = `local-${Date.now().toString(36)}`;
    const isOnline = await this.isBackendAvailable();

    if (!isOnline) {
      safeWriteJson(`${REPLAY_STORAGE_PREFIX}${fallbackId}`, replayPackage);
      return {
        success: true,
        message: 'Replay timeline saved to local browser storage.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: { id: fallbackId, package: replayPackage },
      };
    }

    try {
      const res = await fetch(`${this.baseUrl}/replays`, {
        method: 'POST',
        headers: this.buildHeaders(true),
        body: JSON.stringify(replayPackage),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      return {
        success: true,
        message: 'Replay timeline saved and ready to share.',
        source: 'remote-api',
        syncedAt: new Date().toISOString(),
        data: data.replay,
      };
    } catch {
      safeWriteJson(`${REPLAY_STORAGE_PREFIX}${fallbackId}`, replayPackage);
      return {
        success: true,
        message: 'Backend unavailable; replay timeline saved locally.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: { id: fallbackId, package: replayPackage },
      };
    }
  }

  /**
   * Retrieves a shared ReplayPackage timeline via GET /api/replays/:id (with localStorage fallback).
   */
  async fetchReplay(replayId: string): Promise<SyncResponse> {
    const localReplay = safeReadJson<ReplayPackage | null>(
      `${REPLAY_STORAGE_PREFIX}${replayId}`,
      null
    );
    const isOnline = await this.isBackendAvailable();

    if (!isOnline) {
      return {
        success: Boolean(localReplay),
        message: localReplay
          ? 'Loaded replay timeline from local browser storage.'
          : 'Replay not found in offline storage.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: localReplay,
      };
    }

    try {
      const res = await fetch(`${this.baseUrl}/replays/${encodeURIComponent(replayId)}`, {
        method: 'GET',
        headers: this.buildHeaders(false),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      return {
        success: true,
        message: 'Loaded shared replay timeline from backend.',
        source: 'remote-api',
        syncedAt: new Date().toISOString(),
        data: data.replay?.package ?? data.replay,
        traceId: this.extractTraceId(res, data),
      };
    } catch {
      return {
        success: Boolean(localReplay),
        message: localReplay
          ? 'Backend unreachable; loaded replay from local storage.'
          : 'Replay could not be retrieved.',
        source: 'offline-local',
        syncedAt: new Date().toISOString(),
        data: localReplay,
      };
    }
  }

  /**
   * Fetches OpenTelemetry latency/error metrics and recent security audit logs (instructor/admin only).
   */
  async fetchAdminTelemetry(limit = 25): Promise<AdminTelemetryResponse> {
    const token = this.getToken();
    if (!token) {
      return {
        success: false,
        message: 'Sign in as an instructor or admin to view live telemetry.',
      };
    }

    try {
      const res = await fetch(`${this.baseUrl}/admin/telemetry?limit=${limit}`, {
        method: 'GET',
        headers: this.buildHeaders(true),
      });
      const data = await res.json();
      const traceId = this.extractTraceId(res, data);
      if (!res.ok) {
        return {
          success: false,
          message: this.formatValidationMessage(data, `HTTP ${res.status}`),
          traceId,
        };
      }
      return {
        success: true,
        message: 'Telemetry loaded.',
        traceId,
        telemetry: data.telemetry,
        auditLogs: data.auditLogs,
      };
    } catch (err) {
      return {
        success: false,
        message: `Backend unreachable (${(err as Error).message}).`,
      };
    }
  }

  private buildLocalHeuristicMentor(req: MentorRequest): MentorResponse {
    const contextText = `${req.scenarioId} ${req.scenarioTitle || ''} ${JSON.stringify(req.userInput || '')} ${req.userCode || ''}`.toLowerCase();
    const tierName =
      req.hintLevel === 1
        ? 'Conceptual Nudge'
        : req.hintLevel === 2
        ? 'Technical Vector Clue'
        : 'Guided Remediation Blueprint';

    let rootCauseTag = req.cweId || 'SECOPS::GUIDED_ANALYSIS';
    let nextStep = 'Inspect the simulation events and compare behavior with defensive controls toggled.';
    if (contextText.includes('sqli') || contextText.includes('union') || contextText.includes('or 1=1')) {
      rootCauseTag = req.cweId || 'CWE-89::SQL_INJECTION';
      nextStep =
        req.hintLevel === 1
          ? 'Separate SQL query structure from untrusted string data.'
          : req.hintLevel === 2
          ? 'Check how single quotes, boolean operators (OR), and comments (--) alter the WHERE clause or use ? placeholders.'
          : '1. Replace string interpolation with prepared statements. 2. Re-run the payload to verify bypass fails.';
    } else if (contextText.includes('xss') || contextText.includes('<script') || contextText.includes('onerror=')) {
      rootCauseTag = req.cweId || 'CWE-79::CROSS_SITE_SCRIPTING';
      nextStep =
        req.hintLevel === 1
          ? 'Ensure untrusted strings are rendered as text, not executable HTML.'
          : req.hintLevel === 2
          ? 'Audit innerHTML / dangerouslySetInnerHTML sinks and HTML event attributes.'
          : '1. Use textContent or DOMPurify. 2. Enforce a strict CSP header.';
    }

    return {
      reply: `[${tierName}] Analyzing ${req.scenarioTitle || req.scenarioId} in ${req.mode.toUpperCase()} mode.\n\nNext Step: ${nextStep}`,
      hintLevel: req.hintLevel,
      rootCauseTag,
      mitreMapping: req.mitreId || 'T1190 (Exploit Public-Facing Application)',
      recommendedNextStep: nextStep,
      engineMode: 'heuristic-offline',
    };
  }

  /**
   * Queries POST /api/ai/mentor with automatic offline heuristic fallback.
   */
  async askMentor(payload: MentorRequest): Promise<MentorResponse> {
    const token = this.getToken();
    if (!token) {
      return this.buildLocalHeuristicMentor(payload);
    }

    try {
      const res = await fetch(`${this.baseUrl}/ai/mentor`, {
        method: 'POST',
        headers: this.buildHeaders(true),
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        return this.buildLocalHeuristicMentor(payload);
      }
      const data = await res.json();
      return {
        ...data,
        traceId: this.extractTraceId(res, data),
      } as MentorResponse;
    } catch {
      return this.buildLocalHeuristicMentor(payload);
    }
  }

  async fetchCustomScenarios(): Promise<CustomScenarioRecord[]> {
    const localKey = 'cybersim_custom_scenarios';
    const localList = safeReadJson<CustomScenarioRecord[]>(localKey, []);
    const token = this.getToken();
    if (!token) return localList;

    try {
      const res = await fetch(`${this.baseUrl}/scenarios/custom`, {
        method: 'GET',
        headers: this.buildHeaders(true),
      });
      if (!res.ok) return localList;
      const data = await res.json();
      if (Array.isArray(data.scenarios)) {
        safeWriteJson(localKey, data.scenarios);
        return data.scenarios as CustomScenarioRecord[];
      }
      return localList;
    } catch {
      return localList;
    }
  }

  async createCustomScenario(
    input: Partial<CustomScenarioRecord> & {
      title: string;
      category: CustomScenarioCategory;
      difficulty: 'beginner' | 'intermediate' | 'advanced';
      mitreId: string;
      cweId: string;
      description: string;
      scenarioType: CustomScenarioType;
    }
  ): Promise<SyncResponse> {
    const localKey = 'cybersim_custom_scenarios';
    const token = this.getToken();
    if (!token) {
      const localRecord: CustomScenarioRecord = {
        ...input,
        starterCode: input.starterCode ?? '',
        solutionHint: input.solutionHint ?? '',
        benignTests: input.benignTests ?? [],
        adversarialTests: input.adversarialTests ?? [],
        id: `custom-${Date.now().toString(36)}`,
        createdAt: new Date().toISOString(),
      };
      const existing = safeReadJson<CustomScenarioRecord[]>(localKey, []);
      safeWriteJson(localKey, [localRecord, ...existing]);
      return {
        success: true,
        source: 'offline-local',
        message: 'Saved custom scenario locally (offline).',
        data: localRecord,
      };
    }

    try {
      const res = await fetch(`${this.baseUrl}/scenarios/custom`, {
        method: 'POST',
        headers: this.buildHeaders(true),
        body: JSON.stringify(input),
      });
      const data = await res.json();
      const traceId = this.extractTraceId(res, data);
      if (!res.ok) {
        return {
          success: false,
          source: 'remote-api',
          message: this.formatValidationMessage(data, `HTTP ${res.status}`),
          traceId,
        };
      }
      return {
        success: true,
        source: 'remote-api',
        message: 'Custom scenario published to CyberSim backend.',
        data: data.scenario,
        traceId,
      };
    } catch (err) {
      return {
        success: false,
        source: 'offline-local',
        message: `Backend unreachable (${(err as Error).message}).`,
      };
    }
  }

  async deleteCustomScenario(id: string): Promise<SyncResponse> {
    const localKey = 'cybersim_custom_scenarios';
    const existing = safeReadJson<CustomScenarioRecord[]>(localKey, []);
    safeWriteJson(
      localKey,
      existing.filter((s) => s.id !== id)
    );

    const token = this.getToken();
    if (!token) {
      return { success: true, source: 'offline-local', message: 'Deleted locally.' };
    }

    try {
      const res = await fetch(`${this.baseUrl}/scenarios/custom/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: this.buildHeaders(true),
      });
      const data = await res.json();
      const traceId = this.extractTraceId(res, data);
      if (!res.ok) {
        return {
          success: false,
          source: 'remote-api',
          message: data.error || `HTTP ${res.status}`,
          traceId,
        };
      }
      return { success: true, source: 'remote-api', message: 'Scenario deleted.', traceId };
    } catch {
      return { success: true, source: 'offline-local', message: 'Deleted locally.' };
    }
  }

  async fetchInstructorAnalytics(): Promise<InstructorAnalyticsResponse> {
    const token = this.getToken();
    if (!token) {
      return {
        success: false,
        message: 'Sign in as an instructor to view Cohort Mastery Analytics.',
      };
    }
    try {
      const res = await fetch(`${this.baseUrl}/instructor/analytics`, {
        method: 'GET',
        headers: this.buildHeaders(true),
      });
      const data = await res.json();
      const traceId = this.extractTraceId(res, data);
      if (!res.ok) {
        return {
          success: false,
          message: data.error || `HTTP ${res.status}`,
          traceId,
        };
      }
      return {
        success: true,
        message: 'Analytics loaded.',
        analytics: data.analytics,
        traceId,
      };
    } catch (err) {
      return {
        success: false,
        message: `Backend unreachable (${(err as Error).message}).`,
      };
    }
  }

  async attestForensicEvidence(payload: {
    sha256: string;
    artifactType: 'pcap' | 'noc-report';
    filename: string;
    topologyHash?: string;
  }): Promise<{ success: boolean; attested?: boolean; traceId?: string | null }> {
    try {
      const res = await fetch(`${this.baseUrl}/forensics/attest`, {
        method: 'POST',
        headers: this.buildHeaders(true),
        body: JSON.stringify(payload),
      });
      if (!res.ok) return { success: false };
      const data = await res.json();
      return { success: true, attested: Boolean(data.attested), traceId: this.extractTraceId(res, data) };
    } catch {
      return { success: false };
    }
  }

  async verifyForensicEvidence(sha256: string): Promise<{ verified: boolean; record?: any }> {
    try {
      const res = await fetch(`${this.baseUrl}/forensics/verify/${encodeURIComponent(sha256)}`, {
        method: 'GET',
      });
      if (!res.ok) return { verified: false };
      const data = await res.json();
      return { verified: Boolean(data.verified), record: data.record };
    } catch {
      return { verified: false };
    }
  }
}

export const apiClient = new CyberSimApiClient();
