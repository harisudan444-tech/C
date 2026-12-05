import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import WebSocket from 'ws';
import { createServerWithArena } from '../server.js';

describe('Sprint 10: Chain-of-Custody Forensic Evidence Ledger & Live Classroom Telemetry', () => {
  let tmpDir;
  let db;
  let httpServer;
  let wss;
  let baseUrl;
  let wsBaseUrl;
  let token;
  let instructorToken;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybersim-s10-'));
    const dbPath = path.join(tmpDir, 'test.db');
    const created = createServerWithArena({ dbPath, jwtSecret: 'sprint10-forensic-secret-key-min-32-chars!' });
    db = created.db;
    httpServer = created.httpServer;
    wss = created.wss;

    await new Promise((resolve) => {
      httpServer.listen(0, '127.0.0.1', () => {
        const port = httpServer.address().port;
        baseUrl = `http://127.0.0.1:${port}/api`;
        wsBaseUrl = `ws://127.0.0.1:${port}/ws/arena`;
        resolve();
      });
    });

    const reg = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'forensic@cybersim.edu',
        username: 'forensic_op',
        password: 'Password123!',
        role: 'student',
      }),
    });
    const data = await reg.json();
    token = data.token;

    const regInst = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'inst_s10@cybersim.edu',
        username: 'inst_s10',
        password: 'Password123!',
        role: 'instructor',
      }),
    });
    const instData = await regInst.json();
    instructorToken = instData.token;
  });

  after(async () => {
    for (const client of wss.clients) client.terminate();
    wss.close();
    httpServer.closeAllConnections?.();
    await new Promise((resolve) => httpServer.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('attests SHA-256 evidence digest and verifies it via GET /api/forensics/verify/:sha256', async () => {
    const sampleHash = crypto.createHash('sha256').update('cybersim-pcap-sample').digest('hex');

    const unauth = await fetch(`${baseUrl}/forensics/attest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sha256: sampleHash,
        artifactType: 'pcap',
        filename: 'evidence.pcap',
      }),
    });
    assert.equal(unauth.status, 401);

    const res = await fetch(`${baseUrl}/forensics/attest`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        sha256: sampleHash,
        artifactType: 'pcap',
        filename: 'evidence.pcap',
        topologyHash: 'topo-hash-001',
      }),
    });
    assert.equal(res.status, 201);
    const body = await res.json();
    assert.equal(body.attested, true);
    assert.equal(body.record.sha256, sampleHash);
    assert.equal(body.record.operator_id, 'forensic_op');

    const verifyRes = await fetch(`${baseUrl}/forensics/verify/${sampleHash}`);
    assert.equal(verifyRes.status, 200);
    const verifyBody = await verifyRes.json();
    assert.equal(verifyBody.verified, true);
    assert.equal(verifyBody.record.filename, 'evidence.pcap');

    const missingHash = crypto.createHash('sha256').update('missing-file').digest('hex');
    const missingRes = await fetch(`${baseUrl}/forensics/verify/${missingHash}`);
    assert.equal(missingRes.status, 404);
    const missingBody = await missingRes.json();
    assert.equal(missingBody.verified, false);
  });

  it('streams student RANGE_TELEMETRY_PING updates to subscribed instructor monitor over WebSocket', async () => {
    const instWs = new WebSocket(`${wsBaseUrl}?token=${encodeURIComponent(instructorToken)}`);
    await new Promise((resolve) => instWs.on('open', resolve));

    const snapshotPromise = new Promise((resolve) => {
      instWs.on('message', (raw) => {
        const msg = JSON.parse(raw.toString('utf8'));
        if (msg.type === 'CLASSROOM_TELEMETRY_SNAPSHOT') resolve(msg);
      });
    });
    instWs.send(JSON.stringify({ type: 'subscribe_classroom_monitor' }));
    const snap = await snapshotPromise;
    assert.equal(Array.isArray(snap.sessions), true);

    const pingReceived = new Promise((resolve) => {
      instWs.on('message', (raw) => {
        const msg = JSON.parse(raw.toString('utf8'));
        if (msg.type === 'RANGE_TELEMETRY_PING') resolve(msg);
      });
    });

    const studWs = new WebSocket(`${wsBaseUrl}?token=${encodeURIComponent(token)}`);
    await new Promise((resolve) => studWs.on('open', resolve));
    studWs.send(
      JSON.stringify({
        type: 'RANGE_TELEMETRY_PING',
        sessionId: 'sess-demo-1',
        labTitle: 'Enterprise DMZ Hardening',
        postureScore: 90,
        compromisedCount: 0,
        xdpDrops: 3,
        wasmDrops: 2,
        mttrMs: 14.5,
      })
    );

    const broadcast = await pingReceived;
    assert.equal(broadcast.telemetry.username, 'forensic_op');
    assert.equal(broadcast.telemetry.status, 'Hardened');
    assert.equal(broadcast.telemetry.postureScore, 90);
    assert.equal(broadcast.telemetry.xdpDrops, 3);

    studWs.close();
    instWs.close();
  });
});
