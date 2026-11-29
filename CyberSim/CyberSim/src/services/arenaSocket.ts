export type ArenaScenarioId =
  | 'web-gateway-siege'
  | 'internal-network-breach'
  | 'crypto-api-assault';

export type ArenaTeam = 'red' | 'blue';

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
  yourTeam: ArenaTeam;
  timeRemainingSec: number;
  systemIntegrity: number;
  redScore: number;
  blueScore: number;
  redEnergy: number;
  blueEnergy: number;
  activeMitigations: string[];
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

  startSoloBot(scenarioId: ArenaScenarioId, team: ArenaTeam): void {
    this.send({ type: 'start_solo_bot', scenarioId, team });
  }

  sendAction(roomId: string, action: string): void {
    this.send({ type: 'arena_action', roomId, action });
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
