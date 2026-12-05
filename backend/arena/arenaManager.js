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

export const NODE_ORDER = ['edge-waf', 'auth-gateway', 'app-cluster', 'core-vault'];

const NODE_LABELS = {
  'edge-waf': 'Edge WAF',
  'auth-gateway': 'Auth Gateway',
  'app-cluster': 'App Cluster',
  'core-vault': 'Core Vault',
};

const RED_ACTIONS = {
  recon_scan: { label: 'Recon Scan', cost: 15, damage: 6, points: 12, mitre: 'T1046', phase: 'Discovery', cve: 'CVE-2024-1046', counteredBy: 'enable_rate_limit' },
  craft_exploit: { label: 'Craft Exploit Payload', cost: 30, damage: 18, points: 25, mitre: 'T1190', phase: 'Initial Access', cve: 'CVE-2024-8901', counteredBy: 'deploy_waf' },
  escalate_privileges: { label: 'Escalate Privileges', cost: 40, damage: 24, points: 35, mitre: 'T1068', phase: 'Privilege Escalation', cve: 'CVE-2024-3068', counteredBy: 'patch_endpoint' },
  exfiltrate_data: { label: 'Exfiltrate Data', cost: 50, damage: 30, points: 50, mitre: 'T1041', phase: 'Exfiltration', cve: 'CVE-2024-4041', counteredBy: 'block_ip' },
};

const BLUE_ACTIONS = {
  deploy_waf: { label: 'Deploy WAF Rule', cost: 25, points: 20, heal: 0, mitigation: 'deploy_waf', node: 'edge-waf', shield: 'WAF' },
  enable_rate_limit: { label: 'Enable Rate-Limiter', cost: 20, points: 15, heal: 0, mitigation: 'enable_rate_limit', node: 'auth-gateway', shield: 'Rate-Limit' },
  block_ip: { label: 'Block Attacker IP', cost: 30, points: 25, heal: 0, mitigation: 'block_ip', node: 'core-vault', shield: 'VLAN Lock' },
  patch_endpoint: { label: 'Patch Vulnerable Endpoint', cost: 40, points: 35, heal: 10, mitigation: 'patch_endpoint', node: 'app-cluster', shield: 'Patch' },
  rotate_secrets: { label: 'Rotate Secrets', cost: 30, points: 25, heal: 5, mitigation: 'deploy_waf', node: 'core-vault', shield: 'Secret Rotation' },
};

const VALID_OVERCHARGE_TOKENS = ["' union select", 'alg:none', 'syn --flood', '<script', 'or 1=1'];
const VALID_BLUE_RULES = ['drop ip', 'block /api/login', 'enforce rs256', 'waf block', 'isolate'];

const wsMessageSchema = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('create_room'),
    scenarioId: z.string().trim().min(1).max(100).default('web-gateway-siege'),
    team: z.enum(['red', 'blue']).default('red'),
  }),
  z.object({
    type: z.literal('join_room'),
    roomId: z.string().trim().min(4).max(12),
  }),
  z.object({
    type: z.literal('join_spectator'),
    roomId: z.string().trim().min(4).max(12),
  }),
  z.object({
    type: z.literal('start_solo_bot'),
    scenarioId: z.string().trim().min(1).max(100).default('web-gateway-siege'),
    team: z.enum(['red', 'blue']).default('red'),
    botDifficulty: z.enum(['trainee', 'analyst', 'apt']).default('analyst'),
    botStyle: z.enum(['stealth', 'blitz', 'fortress']).default('blitz'),
  }),
  z.object({
    type: z.literal('arena_action'),
    roomId: z.string().trim().min(4).max(12),
    action: z.string().trim().min(1).max(64),
    targetNode: z.enum(['edge-waf', 'auth-gateway', 'app-cluster', 'core-vault']).optional(),
    overchargePayload: z.string().max(200).optional(),
  }),
  z.object({
    type: z.literal('triage_alert'),
    roomId: z.string().trim().min(4).max(12),
    alertId: z.string().trim().min(1).max(64).optional(),
    ruleCommand: z.string().max(120).optional(),
  }),
  z.object({
    type: z.literal('leave_room'),
    roomId: z.string().trim().min(4).max(12),
  }),
  z.object({
    type: z.literal('RANGE_TELEMETRY_PING'),
    sessionId: z.string().trim().min(1).max(80),
    labTitle: z.string().trim().min(1).max(160),
    postureScore: z.number().min(0).max(100),
    compromisedCount: z.number().int().min(0),
    xdpDrops: z.number().int().min(0),
    wasmDrops: z.number().int().min(0),
    mttrMs: z.number().min(0),
  }),
  z.object({
    type: z.literal('subscribe_classroom_monitor'),
  }),
]);

function generateRoomCode() {
  const num = Math.floor(100 + Math.random() * 900);
  return `CYB-${num}`;
}

function createInitialNodes() {
  return NODE_ORDER.map((id) => ({
    id,
    label: NODE_LABELS[id],
    health: 100,
    status: 'secure',
    shields: [],
  }));
}

export class ArenaManager {
  constructor({ db, logAuditEvent }) {
    this.db = db;
    this.logAuditEvent = logAuditEvent;
    this.rooms = new Map();
    this.classroomTelemetry = new Map();
    this.classroomSubscribers = new Set();
  }

  handleRangeTelemetryPing(ws, user, payload) {
    const status =
      payload.compromisedCount > 0
        ? 'Compromised'
        : payload.postureScore >= 80
          ? 'Hardened'
          : 'Under Attack';
    const telemetry = {
      sessionId: payload.sessionId,
      username: user?.username || 'student',
      labTitle: payload.labTitle,
      postureScore: Math.round(payload.postureScore),
      compromisedCount: payload.compromisedCount,
      xdpDrops: payload.xdpDrops,
      wasmDrops: payload.wasmDrops,
      mttrMs: Number(payload.mttrMs.toFixed(1)),
      status,
      updatedAt: new Date().toISOString(),
    };
    this.classroomTelemetry.set(telemetry.sessionId, telemetry);
    for (const sub of this.classroomSubscribers) {
      this.sendJson(sub, { type: 'RANGE_TELEMETRY_PING', telemetry });
    }
  }

  subscribeClassroomMonitor(ws, user) {
    if (!user || (user.role !== 'instructor' && user.role !== 'admin')) {
      this.sendError(ws, 'Instructor or admin role required for Live Classroom Monitor');
      return;
    }
    this.classroomSubscribers.add(ws);
    this.sendJson(ws, {
      type: 'CLASSROOM_TELEMETRY_SNAPSHOT',
      sessions: Array.from(this.classroomTelemetry.values()),
    });
  }

  loadCustomScenario(scenarioId) {
    if (!scenarioId || !scenarioId.startsWith('custom-') || !this.db) return null;
    try {
      const row = this.db
        .prepare("SELECT * FROM custom_scenarios WHERE id = ? AND scenario_type = 'arena-battle'")
        .get(scenarioId);
      if (!row) return null;
      return {
        title: row.title,
        config: JSON.parse(row.config_json || '{}'),
      };
    } catch {
      return null;
    }
  }

  createRoom(ws, user, scenarioId, team) {
    let roomId = generateRoomCode();
    while (this.rooms.has(roomId)) {
      roomId = generateRoomCode();
    }

    const custom = this.loadCustomScenario(scenarioId);
    const customNodes = Array.isArray(custom?.config?.nodes) && custom.config.nodes.length === 4
      ? custom.config.nodes.map((n, i) => ({
          id: NODE_ORDER[i],
          label: String(n.label || NODE_LABELS[NODE_ORDER[i]]),
          health: 100,
          status: 'secure',
          shields: [],
        }))
      : createInitialNodes();

    const customRedDeck = Array.isArray(custom?.config?.redAttacks)
      ? custom.config.redAttacks
      : null;
    const customBlueDeck = Array.isArray(custom?.config?.blueDefenses)
      ? custom.config.blueDefenses
      : null;

    const room = {
      roomId,
      scenarioId,
      scenarioTitle: custom?.title || ARENA_SCENARIOS[scenarioId]?.title || scenarioId,
      status: 'lobby',
      soloBot: false,
      botTeam: null,
      botDifficulty: 'analyst',
      botStyle: 'blitz',
      telegraphedTarget: null,
      timeRemainingSec: 180,
      systemIntegrity: 100,
      redScore: 0,
      blueScore: 0,
      redEnergy: 100,
      blueEnergy: 100,
      nodes: customNodes,
      customRedDeck,
      customBlueDeck,
      cvssScore: typeof custom?.config?.cvssScore === 'number' ? custom.config.cvssScore : null,
      cvssVector: typeof custom?.config?.cvssVector === 'string' ? custom.config.cvssVector : null,
      forensicArtifacts: custom?.config?.forensicArtifacts || null,
      activeMitigations: [],
      siemAlerts: [],
      killChain: [],
      eventFeed: [],
      players: {
        red: team === 'red' ? { ws, user } : null,
        blue: team === 'blue' ? { ws, user } : null,
      },
      spectators: new Set(),
      winner: null,
      replayId: null,
      tickTimer: null,
      botTimer: null,
      aptComboIdx: 0,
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

  joinSpectator(ws, user, roomId) {
    const code = roomId.toUpperCase();
    const room = this.rooms.get(code);
    if (!room) {
      this.sendError(ws, `Room ${code} not found`);
      return null;
    }
    room.spectators.add(ws);
    ws.roomId = code;
    ws.team = 'spectator';

    this.pushEvent(room, {
      team: 'system',
      action: 'spectator_joined',
      label: `${user.username} joined as Spectator`,
      blocked: false,
      mitre: null,
    });
    this.broadcastState(room);
    return room;
  }

  startSoloBot(ws, user, scenarioId, team, botDifficulty = 'analyst', botStyle = 'blitz') {
    const room = this.createRoom(ws, user, scenarioId, team);
    const botTeam = team === 'red' ? 'blue' : 'red';
    room.soloBot = true;
    room.botTeam = botTeam;
    room.botDifficulty = botDifficulty;
    room.botStyle = botStyle;
    room.players[botTeam] = {
      ws: null,
      user: {
        id: 'ai-bot',
        username: `AI_${botDifficulty.toUpperCase()}_${botStyle.toUpperCase()}`,
        role: 'bot',
      },
    };

    this.startMatch(
      room,
      `Solo match started vs. ${room.players[botTeam].user.username}`
    );

    const cadenceMs =
      botDifficulty === 'trainee' ? 6000 : botDifficulty === 'apt' ? 2500 : 4000;

    const runBotTurn = () => {
      if (room.status !== 'active') return;
      if (botTeam === 'red') {
        const pick = this.pickBotRedAction(room);
        const targetNode = room.telegraphedTarget || this.pickDefaultTargetNode(room);
        room.telegraphedTarget = null;
        this.executeAction(room, 'red', pick, room.players[botTeam].user.username, { targetNode });

        if (botDifficulty === 'trainee' && room.status === 'active') {
          setTimeout(() => {
            if (room.status !== 'active') return;
            room.telegraphedTarget = this.pickDefaultTargetNode(room);
            this.broadcastState(room);
          }, Math.max(500, cadenceMs - 2000));
        }
      } else {
        const keys = Object.keys(BLUE_ACTIONS);
        const pick =
          botStyle === 'fortress'
            ? keys[Math.min(keys.length - 1, Math.floor(Math.random() * 3))]
            : keys[Math.floor(Math.random() * keys.length)];
        this.executeAction(room, 'blue', pick, room.players[botTeam].user.username);
      }
    };

    if (botDifficulty === 'trainee' && botTeam === 'red') {
      room.telegraphedTarget = this.pickDefaultTargetNode(room);
      this.broadcastState(room);
    }

    room.botTimer = setInterval(runBotTurn, cadenceMs);
    return room;
  }

  pickBotRedAction(room) {
    if (room.botDifficulty === 'apt') {
      const chain = ['recon_scan', 'craft_exploit', 'escalate_privileges', 'exfiltrate_data'];
      const pick = chain[room.aptComboIdx % chain.length];
      room.aptComboIdx += 1;
      return pick;
    }
    if (room.botDifficulty === 'analyst') {
      if (room.activeMitigations.includes('deploy_waf')) {
        return room.redEnergy >= 40 ? 'escalate_privileges' : 'recon_scan';
      }
      return room.redEnergy >= 30 ? 'craft_exploit' : 'recon_scan';
    }
    return 'recon_scan';
  }

  pickDefaultTargetNode(room) {
    const nextHealthy = room.nodes.find((n) => n.status !== 'compromised');
    return nextHealthy ? nextHealthy.id : 'core-vault';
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
        metadata: {
          roomId: room.roomId,
          scenarioId: room.scenarioId,
          soloBot: room.soloBot,
          botDifficulty: room.botDifficulty,
        },
      });
    }

    room.tickTimer = setInterval(() => {
      if (room.status !== 'active') return;
      room.timeRemainingSec = Math.max(0, room.timeRemainingSec - 1);
      room.redEnergy = Math.min(100, room.redEnergy + 10);
      room.blueEnergy = Math.min(100, room.blueEnergy + 10);
      const now = Date.now();
      room.siemAlerts = room.siemAlerts.filter((a) => a.expiresAt > now);

      if (room.timeRemainingSec <= 0) {
        this.finishMatch(room);
      } else {
        this.broadcastState(room);
      }
    }, 1000);

    this.broadcastState(room);
  }

  handleAction(ws, roomId, actionKey, opts = {}) {
    const code = roomId.toUpperCase();
    const room = this.rooms.get(code);
    if (!room || room.status !== 'active') {
      this.sendError(ws, 'Match is not active');
      return;
    }
    const team = ws.team;
    if (team !== 'red' && team !== 'blue') {
      this.sendError(ws, 'Spectators cannot perform match actions');
      return;
    }

    const res = this.executeAction(room, team, actionKey, ws.user.username, opts);
    if (!res.ok) {
      this.sendError(ws, res.error);
    }
  }

  handleTriageAlert(ws, roomId, alertId, ruleCommand) {
    const code = roomId.toUpperCase();
    const room = this.rooms.get(code);
    if (!room || room.status !== 'active') {
      this.sendError(ws, 'Match is not active');
      return;
    }
    if (ws.team !== 'blue') {
      this.sendError(ws, 'Only Blue Team can triage SIEM alerts');
      return;
    }

    const now = Date.now();
    const validRule =
      typeof ruleCommand === 'string' &&
      VALID_BLUE_RULES.some((r) => ruleCommand.toLowerCase().includes(r));

    const alertIdx = alertId
      ? room.siemAlerts.findIndex((a) => a.id === alertId && a.expiresAt >= now)
      : room.siemAlerts.findIndex((a) => a.expiresAt >= now);

    if (alertIdx === -1 && !validRule) {
      this.sendError(ws, 'No active SIEM alert or valid rule command to triage');
      return;
    }

    let targetNodeId = 'edge-waf';
    if (alertIdx !== -1) {
      const [triaged] = room.siemAlerts.splice(alertIdx, 1);
      targetNodeId = triaged.targetNode || 'edge-waf';
    }

    room.blueScore += 15;
    room.systemIntegrity = Math.min(100, room.systemIntegrity + 5);
    const node = room.nodes.find((n) => n.id === targetNodeId);
    if (node) {
      node.health = Math.min(100, node.health + 5);
      if (node.health >= 70) node.status = 'secure';
      else if (node.health > 0) node.status = 'degraded';
    }

    this.pushEvent(room, {
      team: 'blue',
      action: 'siem_triage',
      label: `${ws.user.username}: Triaged SIEM alert on ${targetNodeId} (+15 pts, +5% integrity)`,
      blocked: true,
      mitre: null,
    });
    this.broadcastState(room);
  }

  executeAction(room, team, actionKey, actorName, opts = {}) {
    if (team === 'red') {
      const def = RED_ACTIONS[actionKey];
      if (!def) return { ok: false, error: `Unknown Red action: ${actionKey}` };
      if (room.redEnergy < def.cost) {
        return { ok: false, error: `Insufficient energy (${room.redEnergy}/${def.cost})` };
      }
      room.redEnergy -= def.cost;

      const targetNodeId = opts.targetNode || this.pickDefaultTargetNode(room);
      const node = room.nodes.find((n) => n.id === targetNodeId) || room.nodes[0];
      const overchargeRaw = String(opts.overchargePayload || '').toLowerCase();
      const isOvercharged = VALID_OVERCHARGE_TOKENS.some((tok) => overchargeRaw.includes(tok));
      const multiplier = isOvercharged ? 1.5 : 1;

      const blocked = !isOvercharged && room.activeMitigations.includes(def.counteredBy);
      const effectiveBlocked =
        isOvercharged && room.activeMitigations.includes(def.counteredBy)
          ? false
          : blocked;

      if (effectiveBlocked) {
        room.blueScore += 15;
        room.killChain.push({
          id: crypto.randomUUID(),
          phase: def.phase,
          mitre: def.mitre,
          action: def.label,
          targetNode: node.id,
          outcome: 'blocked',
          timestamp: new Date().toISOString(),
        });
        this.pushEvent(room, {
          team: 'red',
          action: actionKey,
          label: `${actorName}: ${def.label} on ${node.label} BLOCKED by ${def.counteredBy}`,
          blocked: true,
          mitre: def.mitre,
        });
      } else {
        const damage = Math.round(def.damage * multiplier);
        const points = Math.round(def.points * multiplier);
        room.redScore += points;
        room.systemIntegrity = Math.max(0, room.systemIntegrity - damage);
        node.health = Math.max(0, node.health - damage * 2);
        node.status = node.health === 0 ? 'compromised' : 'degraded';

        room.siemAlerts.unshift({
          id: crypto.randomUUID(),
          cve: def.cve,
          mitre: def.mitre,
          targetNode: node.id,
          label: `${def.label} detected on ${node.label}`,
          expiresAt: Date.now() + 8000,
        });
        if (room.siemAlerts.length > 4) room.siemAlerts.length = 4;

        room.killChain.push({
          id: crypto.randomUUID(),
          phase: def.phase,
          mitre: def.mitre,
          action: isOvercharged ? `${def.label} (1.5x Overcharge)` : def.label,
          targetNode: node.id,
          outcome: 'hit',
          timestamp: new Date().toISOString(),
        });

        this.pushEvent(room, {
          team: 'red',
          action: actionKey,
          label: `${actorName}: ${def.label}${isOvercharged ? ' [1.5x OVERCHARGE]' : ''} hit ${node.label} (-${damage}% integrity)`,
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

    const targetNode = room.nodes.find((n) => n.id === def.node);
    if (targetNode) {
      if (!targetNode.shields.includes(def.shield)) {
        targetNode.shields.push(def.shield);
      }
      if (def.heal > 0) {
        targetNode.health = Math.min(100, targetNode.health + def.heal);
        if (targetNode.health >= 70) targetNode.status = 'secure';
      }
    }

    this.pushEvent(room, {
      team: 'blue',
      action: actionKey,
      label: `${actorName}: ${def.label} deployed on ${targetNode?.label || 'Infrastructure'}`,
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
          killChain: room.killChain,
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

    if (ws.team === 'spectator') {
      room.spectators.delete(ws);
      ws.roomId = null;
      return;
    }

    if (ws.team && room.players[ws.team]?.ws === ws) {
      room.players[ws.team] = null;
    }
    ws.roomId = null;

    if (room.status === 'active') {
      this.finishMatch(room);
    } else if (!room.players.red?.ws && !room.players.blue?.ws && room.spectators.size === 0) {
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
      botDifficulty: room.botDifficulty,
      botStyle: room.botStyle,
      telegraphedTarget: room.telegraphedTarget,
      yourTeam: viewerTeam,
      timeRemainingSec: room.timeRemainingSec,
      systemIntegrity: room.systemIntegrity,
      redScore: room.redScore,
      blueScore: room.blueScore,
      redEnergy: room.redEnergy,
      blueEnergy: room.blueEnergy,
      nodes: room.nodes,
      customRedDeck: room.customRedDeck || null,
      customBlueDeck: room.customBlueDeck || null,
      cvssScore: room.cvssScore ?? null,
      cvssVector: room.cvssVector ?? null,
      forensicArtifacts: room.forensicArtifacts ?? null,
      activeMitigations: room.activeMitigations,
      siemAlerts: room.siemAlerts,
      killChain: room.killChain,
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
    for (const specWs of room.spectators) {
      if (specWs.readyState === 1) {
        specWs.send(
          JSON.stringify({
            type: 'arena_state',
            state: this.serializeRoom(room, 'spectator'),
          })
        );
      }
    }
  }

  sendJson(ws, payload) {
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify(payload));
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
      } else if (msg.type === 'join_spectator') {
        manager.joinSpectator(ws, ws.user, msg.roomId);
      } else if (msg.type === 'start_solo_bot') {
        manager.startSoloBot(ws, ws.user, msg.scenarioId, msg.team, msg.botDifficulty, msg.botStyle);
      } else if (msg.type === 'arena_action') {
        manager.handleAction(ws, msg.roomId, msg.action, {
          targetNode: msg.targetNode,
          overchargePayload: msg.overchargePayload,
        });
      } else if (msg.type === 'triage_alert') {
        manager.handleTriageAlert(ws, msg.roomId, msg.alertId, msg.ruleCommand);
      } else if (msg.type === 'leave_room') {
        manager.leaveRoom(ws);
      } else if (msg.type === 'RANGE_TELEMETRY_PING') {
        manager.handleRangeTelemetryPing(ws, ws.user, msg);
      } else if (msg.type === 'subscribe_classroom_monitor') {
        manager.subscribeClassroomMonitor(ws, ws.user);
      }
    });

    ws.on('close', () => {
      manager.classroomSubscribers.delete(ws);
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
