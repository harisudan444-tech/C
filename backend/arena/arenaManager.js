import crypto from 'node:crypto';
import { WebSocketServer } from 'ws';
import jwt from 'jsonwebtoken';
import { z } from 'zod';

export const ARENA_SCENARIOS = {
  'web-gateway-siege': {
    id: 'web-gateway-siege',
    title: 'Web Gateway Siege',
    summary: 'SQLi, XSS & Credential Stuffing vs. WAF Signatures, Parameterized Patch & Rate-Limit Shield',
  },
  'internal-network-breach': {
    id: 'internal-network-breach',
    title: 'Internal Network Breach',
    summary: 'ARP Spoofing, SYN Flood & Lateral Pivot vs. VLAN Segmentation, SYN Cookies & IP Blacklist',
  },
  'crypto-api-assault': {
    id: 'crypto-api-assault',
    title: 'Crypto API Assault',
    summary: 'JWT Alg-None Forgery & Replay Attack vs. Strict RS256 Enforcement, Nonce Cache & Token Revocation',
  },
};

const RED_ACTIONS = {
  recon_scan: { label: 'Recon Scan', cost: 15, damage: 6, points: 12, mitre: 'T1046', counteredBy: 'enable_rate_limit' },
  craft_exploit: { label: 'Craft Exploit Payload', cost: 30, damage: 18, points: 25, mitre: 'T1190', counteredBy: 'deploy_waf' },
  escalate_privileges: { label: 'Escalate Privileges', cost: 40, damage: 24, points: 35, mitre: 'T1068', counteredBy: 'patch_endpoint' },
  exfiltrate_data: { label: 'Exfiltrate Data', cost: 50, damage: 30, points: 50, mitre: 'T1041', counteredBy: 'block_ip' },
};

const BLUE_ACTIONS = {
  deploy_waf: { label: 'Deploy WAF Rule', cost: 25, points: 20, heal: 0, mitigation: 'deploy_waf' },
  enable_rate_limit: { label: 'Enable Rate-Limiter', cost: 20, points: 15, heal: 0, mitigation: 'enable_rate_limit' },
  block_ip: { label: 'Block Attacker IP', cost: 30, points: 25, heal: 0, mitigation: 'block_ip' },
  patch_endpoint: { label: 'Patch Vulnerable Endpoint', cost: 40, points: 35, heal: 10, mitigation: 'patch_endpoint' },
  rotate_secrets: { label: 'Rotate Secrets', cost: 30, points: 25, heal: 5, mitigation: 'deploy_waf' },
};

const wsMessageSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('create_room'),
    scenarioId: z.enum(['web-gateway-siege', 'internal-network-breach', 'crypto-api-assault']).default('web-gateway-siege'),
    team: z.enum(['red', 'blue']).default('red'),
  }),
  z.object({
    type: z.literal('join_room'),
    roomId: z.string().trim().min(4).max(12),
  }),
  z.object({
    type: z.literal('start_solo_bot'),
    scenarioId: z.enum(['web-gateway-siege', 'internal-network-breach', 'crypto-api-assault']).default('web-gateway-siege'),
    team: z.enum(['red', 'blue']).default('red'),
  }),
  z.object({
    type: z.literal('arena_action'),
    roomId: z.string().trim().min(4).max(12),
    action: z.string().trim().min(1).max(64),
  }),
  z.object({
    type: z.literal('leave_room'),
    roomId: z.string().trim().min(4).max(12),
  }),
]);

function generateRoomCode() {
  const num = Math.floor(100 + Math.random() * 900);
  return `CYB-${num}`;
}

export class ArenaManager {
  constructor({ db, logAuditEvent }) {
    this.db = db;
    this.logAuditEvent = logAuditEvent;
    this.rooms = new Map();
  }

  createRoom(ws, user, scenarioId, team) {
    let roomId = generateRoomCode();
    while (this.rooms.has(roomId)) {
      roomId = generateRoomCode();
    }

    const room = {
      roomId,
      scenarioId,
      scenarioTitle: ARENA_SCENARIOS[scenarioId]?.title || scenarioId,
      status: 'lobby',
      soloBot: false,
      botTeam: null,
      timeRemainingSec: 180,
      systemIntegrity: 100,
      redScore: 0,
      blueScore: 0,
      redEnergy: 100,
      blueEnergy: 100,
      activeMitigations: [],
      eventFeed: [],
      players: {
        red: team === 'red' ? { ws, user } : null,
        blue: team === 'blue' ? { ws, user } : null,
      },
      winner: null,
      replayId: null,
      tickTimer: null,
      botTimer: null,
    };

    this.rooms.set(roomId, room);
    ws.roomId = roomId;
    ws.team = team;

    this.pushEvent(room, {
      team,
      action: 'room_created',
      label: `${user.username} created room ${roomId} (${team.toUpperCase()})`,
      blocked: false,
      mitre: null,
    });
    this.broadcastState(room);
    return room;
  }

  joinRoom(ws, user, roomId) {
    const code = roomId.toUpperCase();
    const room = this.rooms.get(code);
    if (!room) {
      this.sendError(ws, `Room ${code} not found`);
      return null;
    }
    if (room.status !== 'lobby') {
      this.sendError(ws, `Room ${code} is already ${room.status}`);
      return null;
    }

    const openTeam = !room.players.red ? 'red' : !room.players.blue ? 'blue' : null;
    if (!openTeam) {
      this.sendError(ws, `Room ${code} is full`);
      return null;
    }

    room.players[openTeam] = { ws, user };
    ws.roomId = code;
    ws.team = openTeam;

    this.startMatch(room, `${user.username} joined as ${openTeam.toUpperCase()} Team`);
    return room;
  }

  startSoloBot(ws, user, scenarioId, team) {
    const room = this.createRoom(ws, user, scenarioId, team);
    const botTeam = team === 'red' ? 'blue' : 'red';
    room.soloBot = true;
    room.botTeam = botTeam;
    room.players[botTeam] = {
      ws: null,
      user: { id: 'ai-bot', username: `AI_${botTeam.toUpperCase()}_BOT`, role: 'bot' },
    };

    this.startMatch(room, `Solo match started vs. ${room.players[botTeam].user.username}`);

    room.botTimer = setInterval(() => {
      if (room.status !== 'active') return;
      if (botTeam === 'red') {
        const keys = Object.keys(RED_ACTIONS);
        const pick = keys[Math.floor(Math.random() * keys.length)];
        this.executeAction(room, 'red', pick, room.players.red.user.username);
      } else {
        const keys = Object.keys(BLUE_ACTIONS);
        const pick = keys[Math.floor(Math.random() * keys.length)];
        this.executeAction(room, 'blue', pick, room.players.blue.user.username);
      }
    }, 3500);

    return room;
  }

  startMatch(room, message) {
    room.status = 'active';
    this.pushEvent(room, {
      team: 'system',
      action: 'match_started',
      label: message,
      blocked: false,
      mitre: null,
    });

    if (this.logAuditEvent) {
      this.logAuditEvent({
        req: { method: 'WS', originalUrl: '/ws/arena' },
        userId: room.players.red?.user?.id || room.players.blue?.user?.id || null,
        eventType: 'ARENA_MATCH_START',
        statusCode: 200,
        metadata: { roomId: room.roomId, scenarioId: room.scenarioId, soloBot: room.soloBot },
      });
    }

    room.tickTimer = setInterval(() => {
      if (room.status !== 'active') return;
      room.timeRemainingSec = Math.max(0, room.timeRemainingSec - 1);
      room.redEnergy = Math.min(100, room.redEnergy + 10);
      room.blueEnergy = Math.min(100, room.blueEnergy + 10);

      if (room.timeRemainingSec <= 0) {
        this.finishMatch(room);
      } else {
        this.broadcastState(room);
      }
    }, 1000);

    this.broadcastState(room);
  }

  handleAction(ws, roomId, actionKey) {
    const code = roomId.toUpperCase();
    const room = this.rooms.get(code);
    if (!room || room.status !== 'active') {
      this.sendError(ws, 'Match is not active');
      return;
    }
    const team = ws.team;
    if (team !== 'red' && team !== 'blue') {
      this.sendError(ws, 'You are not assigned to a team in this room');
      return;
    }

    const res = this.executeAction(room, team, actionKey, ws.user.username);
    if (!res.ok) {
      this.sendError(ws, res.error);
    }
  }

  executeAction(room, team, actionKey, actorName) {
    if (team === 'red') {
      const def = RED_ACTIONS[actionKey];
      if (!def) return { ok: false, error: `Unknown Red action: ${actionKey}` };
      if (room.redEnergy < def.cost) {
        return { ok: false, error: `Insufficient energy (${room.redEnergy}/${def.cost})` };
      }
      room.redEnergy -= def.cost;

      const blocked = room.activeMitigations.includes(def.counteredBy);
      if (blocked) {
        room.blueScore += 15;
        this.pushEvent(room, {
          team: 'red',
          action: actionKey,
          label: `${actorName}: ${def.label} BLOCKED by ${def.counteredBy}`,
          blocked: true,
          mitre: def.mitre,
        });
      } else {
        room.redScore += def.points;
        room.systemIntegrity = Math.max(0, room.systemIntegrity - def.damage);
        this.pushEvent(room, {
          team: 'red',
          action: actionKey,
          label: `${actorName}: ${def.label} hit (-${def.damage}% integrity)`,
          blocked: false,
          mitre: def.mitre,
        });
      }

      if (room.systemIntegrity <= 0) {
        this.finishMatch(room);
        return { ok: true };
      }
      this.broadcastState(room);
      return { ok: true };
    }

    const def = BLUE_ACTIONS[actionKey];
    if (!def) return { ok: false, error: `Unknown Blue action: ${actionKey}` };
    if (room.blueEnergy < def.cost) {
      return { ok: false, error: `Insufficient energy (${room.blueEnergy}/${def.cost})` };
    }
    room.blueEnergy -= def.cost;
    room.blueScore += def.points;
    if (def.heal > 0) {
      room.systemIntegrity = Math.min(100, room.systemIntegrity + def.heal);
    }
    if (!room.activeMitigations.includes(def.mitigation)) {
      room.activeMitigations.push(def.mitigation);
    }

    this.pushEvent(room, {
      team: 'blue',
      action: actionKey,
      label: `${actorName}: ${def.label} deployed`,
      blocked: false,
      mitre: null,
    });
    this.broadcastState(room);
    return { ok: true };
  }

  finishMatch(room) {
    if (room.status === 'finished') return;
    room.status = 'finished';
    if (room.tickTimer) clearInterval(room.tickTimer);
    if (room.botTimer) clearInterval(room.botTimer);

    if (room.systemIntegrity <= 0) {
      room.winner = 'red';
    } else if (room.redScore > room.blueScore && room.systemIntegrity < 50) {
      room.winner = 'red';
    } else {
      room.winner = 'blue';
    }

    // Persist automated ReplayPackage on match end
    try {
      const replayId = crypto.randomUUID();
      const pkg = {
        version: '1.0',
        scenarioId: room.scenarioId,
        scenarioTitle: `Arena: ${room.scenarioTitle}`,
        scenarioType: 'defender',
        timestamp: new Date().toISOString(),
        inputs: { roomId: room.roomId, redScore: room.redScore, blueScore: room.blueScore },
        defenses: Object.fromEntries(room.activeMitigations.map((m) => [m, true])),
        events: room.eventFeed.map((e, idx) => ({
          t: idx * 1000,
          type: 'log',
          level: e.blocked ? 'info' : e.team === 'red' ? 'alert' : 'info',
          message: e.label,
        })),
        simulationResult: {
          success: room.winner === 'red',
          winner: room.winner,
          systemIntegrity: room.systemIntegrity,
        },
      };

      this.db
        .prepare(
          `INSERT INTO replays (id, user_id, scenario_id, scenario_title, package_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(
          replayId,
          room.players.red?.user?.id || room.players.blue?.user?.id || null,
          room.scenarioId,
          pkg.scenarioTitle,
          JSON.stringify(pkg),
          new Date().toISOString()
        );
      room.replayId = replayId;
    } catch {
      // Ignore replay save failure
    }

    if (this.logAuditEvent) {
      this.logAuditEvent({
        req: { method: 'WS', originalUrl: '/ws/arena' },
        userId: room.players.red?.user?.id || null,
        eventType: 'ARENA_MATCH_END',
        statusCode: 200,
        metadata: {
          roomId: room.roomId,
          winner: room.winner,
          systemIntegrity: room.systemIntegrity,
          replayId: room.replayId,
        },
      });
    }

    this.broadcastState(room);
  }

  leaveRoom(ws) {
    const roomId = ws.roomId;
    if (!roomId) return;
    const room = this.rooms.get(roomId);
    if (!room) return;

    if (ws.team && room.players[ws.team]?.ws === ws) {
      room.players[ws.team] = null;
    }
    ws.roomId = null;

    if (room.status === 'active') {
      this.finishMatch(room);
    } else if (!room.players.red?.ws && !room.players.blue?.ws) {
      if (room.tickTimer) clearInterval(room.tickTimer);
      if (room.botTimer) clearInterval(room.botTimer);
      this.rooms.delete(roomId);
    }
  }

  pushEvent(room, ev) {
    room.eventFeed.unshift({
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      ...ev,
    });
    if (room.eventFeed.length > 50) {
      room.eventFeed.length = 50;
    }
  }

  serializeRoom(room, viewerTeam) {
    return {
      roomId: room.roomId,
      scenarioId: room.scenarioId,
      scenarioTitle: room.scenarioTitle,
      status: room.status,
      soloBot: room.soloBot,
      yourTeam: viewerTeam,
      timeRemainingSec: room.timeRemainingSec,
      systemIntegrity: room.systemIntegrity,
      redScore: room.redScore,
      blueScore: room.blueScore,
      redEnergy: room.redEnergy,
      blueEnergy: room.blueEnergy,
      activeMitigations: room.activeMitigations,
      eventFeed: room.eventFeed,
      winner: room.winner,
      replayId: room.replayId,
      players: {
        red: room.players.red ? room.players.red.user.username : null,
        blue: room.players.blue ? room.players.blue.user.username : null,
      },
    };
  }

  broadcastState(room) {
    for (const team of ['red', 'blue']) {
      const sock = room.players[team]?.ws;
      if (sock && sock.readyState === 1) {
        sock.send(
          JSON.stringify({
            type: 'arena_state',
            state: this.serializeRoom(room, team),
          })
        );
      }
    }
  }

  sendError(ws, message) {
    if (ws.readyState === 1) {
      ws.send(JSON.stringify({ type: 'error', message }));
    }
  }

  shutdown() {
    for (const room of this.rooms.values()) {
      if (room.tickTimer) clearInterval(room.tickTimer);
      if (room.botTimer) clearInterval(room.botTimer);
    }
    this.rooms.clear();
  }
}

export function attachArenaWebSocket(httpServer, { db, jwtSecret, logAuditEvent }) {
  const manager = new ArenaManager({ db, logAuditEvent });

  const wss = new WebSocketServer({
    server: httpServer,
    path: '/ws/arena',
    maxPayload: 32768,
    verifyClient: (info, done) => {
      try {
        const reqUrl = new URL(info.req.url || '', 'http://localhost');
        const token = reqUrl.searchParams.get('token');
        if (!token) {
          return done(false, 401, 'Unauthorized: missing token');
        }
        const payload = jwt.verify(token, jwtSecret);
        const user = db.prepare('SELECT id, email, username, role FROM users WHERE id = ?').get(payload.sub);
        if (!user) {
          return done(false, 401, 'Unauthorized: invalid user');
        }
        info.req.arenaUser = user;
        return done(true);
      } catch {
        return done(false, 401, 'Unauthorized: invalid token');
      }
    },
  });

  wss.on('connection', (ws, req) => {
    ws.user = req.arenaUser;
    ws.isAlive = true;

    ws.on('pong', () => {
      ws.isAlive = true;
    });

    ws.on('message', (raw) => {
      let json;
      try {
        json = JSON.parse(raw.toString('utf8'));
      } catch {
        manager.sendError(ws, 'Malformed JSON frame');
        return;
      }

      const parsed = wsMessageSchema.safeParse(json);
      if (!parsed.success) {
        manager.sendError(ws, 'Invalid arena message schema');
        return;
      }

      const msg = parsed.data;
      if (msg.type === 'create_room') {
        manager.createRoom(ws, ws.user, msg.scenarioId, msg.team);
      } else if (msg.type === 'join_room') {
        manager.joinRoom(ws, ws.user, msg.roomId);
      } else if (msg.type === 'start_solo_bot') {
        manager.startSoloBot(ws, ws.user, msg.scenarioId, msg.team);
      } else if (msg.type === 'arena_action') {
        manager.handleAction(ws, msg.roomId, msg.action);
      } else if (msg.type === 'leave_room') {
        manager.leaveRoom(ws);
      }
    });

    ws.on('close', () => {
      manager.leaveRoom(ws);
    });
  });

  const heartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (ws.isAlive === false) {
        manager.leaveRoom(ws);
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
  }, 30000);

  wss.on('close', () => {
    clearInterval(heartbeat);
    manager.shutdown();
  });

  return { wss, manager };
}
