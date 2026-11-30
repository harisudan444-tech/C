export type ArenaScenarioId = string;

export type ArenaTeam = 'red' | 'blue';
export type ArenaViewerRole = ArenaTeam | 'spectator';
export type ArenaNodeId = 'edge-waf' | 'auth-gateway' | 'app-cluster' | 'core-vault';
export type BotDifficulty = 'trainee' | 'analyst' | 'apt';
export type BotStyle = 'stealth' | 'blitz' | 'fortress';

export interface ArenaNodeState {
  id: ArenaNodeId;
  label: string;
  health: number;
  status: 'secure' | 'degraded' | 'compromised';
  shields: string[];
}

export interface SiemAlertItem {
  id: string;
  cve: string;
  mitre: string;
  targetNode: ArenaNodeId;
  label: string;
  expiresAt: number;
}

export interface KillChainEntry {
  id: string;
  phase: string;
  mitre: string;
  action: string;
  targetNode: ArenaNodeId;
  outcome: 'hit' | 'blocked';
  timestamp: string;
}

export interface ArenaEventItem {
  id: string;
  timestamp: string;
  team: 'red' | 'blue' | 'system';
  action: string;
  label: string;
  blocked: boolean;
  mitre: string | null;
}

export interface ArenaState {
  roomId: string;
  scenarioId: ArenaScenarioId;
  scenarioTitle: string;
  status: 'lobby' | 'active' | 'finished';
  soloBot: boolean;
  botDifficulty: BotDifficulty;
  botStyle: BotStyle;
  telegraphedTarget: ArenaNodeId | null;
  yourTeam: ArenaViewerRole;
  timeRemainingSec: number;
  systemIntegrity: number;
  redScore: number;
  blueScore: number;
  redEnergy: number;
  blueEnergy: number;
  nodes: ArenaNodeState[];
  activeMitigations: string[];
  customRedDeck?: Array<{
    id: string;
    label: string;
    mitre: string;
    cost: number;
    damage: number;
    targetNode: string;
  }> | null;
  customBlueDeck?: Array<{
    id: string;
    label: string;
    cost: number;
    mitigation: string;
  }> | null;
  cvssScore?: number | null;
  cvssVector?: string | null;
  forensicArtifacts?: {
    siemLogs?: string[];
    packetHexOrSummary?: string;
    sourceCodeSnippet?: string;
  } | null;
  siemAlerts: SiemAlertItem[];
  killChain: KillChainEntry[];
  eventFeed: ArenaEventItem[];
  winner: ArenaTeam | null;
  replayId: string | null;
  players: {
    red: string | null;
    blue: string | null;
  };
}

export class ArenaSocketClient {
  private ws: WebSocket | null = null;
  private onState: ((state: ArenaState) => void) | null = null;
  private onError: ((msg: string) => void) | null = null;
  private onStatus: ((connected: boolean) => void) | null = null;

  connect(
    token: string,
    handlers: {
      onState: (state: ArenaState) => void;
      onError: (msg: string) => void;
      onStatus: (connected: boolean) => void;
    }
  ): void {
    this.disconnect();
    this.onState = handlers.onState;
    this.onError = handlers.onError;
    this.onStatus = handlers.onStatus;

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws/arena?token=${encodeURIComponent(token)}`;
    const socket = new WebSocket(wsUrl);
    this.ws = socket;

    socket.onopen = () => {
      this.onStatus?.(true);
    };

    socket.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'arena_state' && msg.state) {
          this.onState?.(msg.state as ArenaState);
        } else if (msg.type === 'error' && msg.message) {
          this.onError?.(String(msg.message));
        }
      } catch {
        this.onError?.('Received invalid WebSocket payload.');
      }
    };

    socket.onerror = () => {
      this.onError?.('WebSocket connection error. Ensure backend is running on port 8000.');
    };

    socket.onclose = () => {
      this.onStatus?.(false);
    };
  }

  private send(payload: unknown): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(payload));
    } else {
      this.onError?.('Not connected to Arena WebSocket server.');
    }
  }

  createRoom(scenarioId: ArenaScenarioId, team: ArenaTeam): void {
    this.send({ type: 'create_room', scenarioId, team });
  }

  joinRoom(roomId: string): void {
    this.send({ type: 'join_room', roomId });
  }

  joinSpectator(roomId: string): void {
    this.send({ type: 'join_spectator', roomId });
  }

  startSoloBot(
    scenarioId: ArenaScenarioId,
    team: ArenaTeam,
    botDifficulty: BotDifficulty = 'analyst',
    botStyle: BotStyle = 'blitz'
  ): void {
    this.send({ type: 'start_solo_bot', scenarioId, team, botDifficulty, botStyle });
  }

  sendAction(
    roomId: string,
    action: string,
    opts?: { targetNode?: ArenaNodeId; overchargePayload?: string }
  ): void {
    this.send({
      type: 'arena_action',
      roomId,
      action,
      ...(opts?.targetNode ? { targetNode: opts.targetNode } : {}),
      ...(opts?.overchargePayload ? { overchargePayload: opts.overchargePayload } : {}),
    });
  }

  triageAlert(roomId: string, alertId?: string, ruleCommand?: string): void {
    this.send({
      type: 'triage_alert',
      roomId,
      ...(alertId ? { alertId } : {}),
      ...(ruleCommand ? { ruleCommand } : {}),
    });
  }

  leaveRoom(roomId: string): void {
    this.send({ type: 'leave_room', roomId });
  }

  disconnect(): void {
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }
}
