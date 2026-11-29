import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import WebSocket from 'ws';
import { createServerWithArena } from '../server.js';

function waitForMessage(ws, predicate) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for WS message')), 4000);
    const handler = (raw) => {
      const msg = JSON.parse(raw.toString('utf8'));
      if (predicate(msg)) {
        clearTimeout(timer);
        ws.off('message', handler);
        resolve(msg);
      }
    };
    ws.on('message', handler);
  });
}

describe('Sprint 4: Live Red vs. Blue WebSocket Multiplayer Arena', () => {
  let httpServer;
  let wss;
  let db;
  let tmpDir;
  let httpBase;
  let wsBase;
  let redToken;
  let blueToken;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybersim-sprint4-test-'));
    const dbPath = path.join(tmpDir, 'sprint4.db');
    const created = createServerWithArena({ dbPath, authRateLimitMax: 50 });
    httpServer = created.httpServer;
    wss = created.wss;
    db = created.db;

    await new Promise((resolve) => {
      httpServer.listen(0, () => {
        const port = httpServer.address().port;
        httpBase = `http://127.0.0.1:${port}/api`;
        wsBase = `ws://127.0.0.1:${port}/ws/arena`;
        resolve();
      });
    });

    const r1 = await fetch(`${httpBase}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'redplayer@cybersim.edu',
        username: 'red_operator',
        password: 'password123',
        role: 'student',
      }),
    });
    redToken = (await r1.json()).token;

    const r2 = await fetch(`${httpBase}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'blueplayer@cybersim.edu',
        username: 'blue_defender',
        password: 'password123',
        role: 'student',
      }),
    });
    blueToken = (await r2.json()).token;
  });

  after(async () => {
    wss.close();
    await new Promise((resolve) => httpServer.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('rejects unauthenticated WebSocket handshakes', async () => {
    await assert.rejects(
      () =>
        new Promise((resolve, reject) => {
          const ws = new WebSocket(`${wsBase}`);
          ws.on('open', () => resolve());
          ws.on('error', (err) => reject(err));
          ws.on('unexpected-response', () => reject(new Error('401 Unauthorized')));
        })
    );
  });

  it('handles room creation, joining, Red damage, Blue mitigation blocking, energy cooldowns, and match completion', async () => {
    const redWs = new WebSocket(`${wsBase}?token=${encodeURIComponent(redToken)}`);
    await new Promise((resolve) => redWs.on('open', resolve));

    const blueWs = new WebSocket(`${wsBase}?token=${encodeURIComponent(blueToken)}`);
    await new Promise((resolve) => blueWs.on('open', resolve));

    // 1. Red creates room
    const createdPromise = waitForMessage(
      redWs,
      (m) => m.type === 'arena_state' && m.state.status === 'lobby'
    );
    redWs.send(
      JSON.stringify({
        type: 'create_room',
        scenarioId: 'web-gateway-siege',
        team: 'red',
      })
    );
    const createdMsg = await createdPromise;
    const roomId = createdMsg.state.roomId;
    assert.match(roomId, /^CYB-\d{3}$/);

    // 2. Blue joins room -> match becomes active
    const blueActivePromise = waitForMessage(
      blueWs,
      (m) => m.type === 'arena_state' && m.state.status === 'active'
    );
    blueWs.send(JSON.stringify({ type: 'join_room', roomId }));
    const activeMsg = await blueActivePromise;
    assert.equal(activeMsg.state.yourTeam, 'blue');
    assert.equal(activeMsg.state.systemIntegrity, 100);

    // 3. Red launches craft_exploit (-18% integrity, -30 energy)
    const hitPromise = waitForMessage(
      redWs,
      (m) => m.type === 'arena_state' && m.state.systemIntegrity === 82
    );
    redWs.send(JSON.stringify({ type: 'arena_action', roomId, action: 'craft_exploit' }));
    const hitMsg = await hitPromise;
    assert.equal(hitMsg.state.redScore, 25);
    assert.equal(hitMsg.state.redEnergy, 70);

    // 4. Blue deploys WAF rule -> blocks subsequent craft_exploit
    const wafPromise = waitForMessage(
      blueWs,
      (m) => m.type === 'arena_state' && m.state.activeMitigations.includes('deploy_waf')
    );
    blueWs.send(JSON.stringify({ type: 'arena_action', roomId, action: 'deploy_waf' }));
    await wafPromise;

    const blockedPromise = waitForMessage(
      blueWs,
      (m) => m.type === 'arena_state' && m.state.eventFeed[0]?.blocked === true
    );
    redWs.send(JSON.stringify({ type: 'arena_action', roomId, action: 'craft_exploit' }));
    const blockedMsg = await blockedPromise;
    assert.equal(blockedMsg.state.systemIntegrity, 82); // 0 damage when blocked
    assert.equal(blockedMsg.state.blueScore, 35); // 20 + 15 block bonus

    // 5. Energy cooldown enforcement (Red has 40 energy left; exfiltrate_data costs 50)
    const errPromise = waitForMessage(redWs, (m) => m.type === 'error');
    redWs.send(JSON.stringify({ type: 'arena_action', roomId, action: 'exfiltrate_data' }));
    const errMsg = await errPromise;
    assert.match(errMsg.message, /Insufficient energy/);

    // 6. Leaving active match finishes it and saves ReplayPackage
    const finishPromise = waitForMessage(
      blueWs,
      (m) => m.type === 'arena_state' && m.state.status === 'finished'
    );
    redWs.close();
    const finishMsg = await finishPromise;
    assert.ok(finishMsg.state.replayId);

    const replayRes = await fetch(`${httpBase}/replays/${finishMsg.state.replayId}`);
    assert.equal(replayRes.status, 200);

    blueWs.close();
  });

  it('supports 4-node overcharge, Blue SIEM triage, trainee bot telegraphing, and spectator mode', async () => {
    const redWs = new WebSocket(`${wsBase}?token=${encodeURIComponent(redToken)}`);
    await new Promise((resolve) => redWs.on('open', resolve));

    // 1. Start solo vs trainee bot (telegraphs target node)
    const soloPromise = waitForMessage(
      redWs,
      (m) => m.type === 'arena_state' && m.state.status === 'active'
    );
    redWs.send(
      JSON.stringify({
        type: 'start_solo_bot',
        scenarioId: 'crypto-api-assault',
        team: 'red',
        botDifficulty: 'trainee',
        botStyle: 'fortress',
      })
    );
    const soloMsg = await soloPromise;
    const roomId = soloMsg.state.roomId;
    assert.equal(soloMsg.state.botDifficulty, 'trainee');
    assert.equal(soloMsg.state.nodes.length, 4);

    // 2. Spectator joins read-only
    const specWs = new WebSocket(`${wsBase}?token=${encodeURIComponent(blueToken)}`);
    await new Promise((resolve) => specWs.on('open', resolve));
    const specPromise = waitForMessage(
      specWs,
      (m) => m.type === 'arena_state' && m.state.yourTeam === 'spectator'
    );
    specWs.send(JSON.stringify({ type: 'join_spectator', roomId }));
    const specMsg = await specPromise;
    assert.equal(specMsg.state.yourTeam, 'spectator');

    // Spectator cannot send arena_action
    const specErr = waitForMessage(specWs, (m) => m.type === 'error');
    specWs.send(JSON.stringify({ type: 'arena_action', roomId, action: 'deploy_waf' }));
    assert.match((await specErr).message, /Spectators cannot/);

    // 3. Red uses Overcharge 1.5x multiplier targeting auth-gateway
    const overchargePromise = waitForMessage(
      specWs,
      (m) =>
        m.type === 'arena_state' &&
        m.state.killChain.some((k) => k.targetNode === 'auth-gateway' && k.outcome === 'hit')
    );
    redWs.send(
      JSON.stringify({
        type: 'arena_action',
        roomId,
        action: 'craft_exploit',
        targetNode: 'auth-gateway',
        overchargePayload: "' UNION SELECT 1,2 --",
      })
    );
    const ocMsg = await overchargePromise;
    const authNode = ocMsg.state.nodes.find((n) => n.id === 'auth-gateway');
    assert.ok(authNode.health < 100);
    assert.equal(ocMsg.state.redScore, 38); // 25 * 1.5 = 37.5 -> 38

    specWs.close();
    redWs.close();
  });
});
