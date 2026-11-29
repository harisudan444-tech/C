import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.js';

describe('Sprint 2: Zod Validation, OpenTelemetry & Security Audit Telemetry', () => {
  let server;
  let baseUrl;
  let tmpDir;
  let db;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybersim-sprint2-test-'));
    const dbPath = path.join(tmpDir, 'sprint2.db');
    const created = createApp({ dbPath, authRateLimitMax: 50 });
    db = created.db;
    await new Promise((resolve) => {
      server = created.app.listen(0, () => {
        baseUrl = `http://127.0.0.1:${server.address().port}/api`;
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('injects X-Trace-Id on all responses and rejects malformed payloads with 400 + issues', async () => {
    // 1. Auth register malformed username & email
    const badReg = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'not-an-email',
        username: 'bad user!@#',
        password: '123',
        role: 'admin',
      }),
    });
    assert.equal(badReg.status, 400);
    assert.ok(badReg.headers.get('x-trace-id'));
    const badRegBody = await badReg.json();
    assert.equal(badRegBody.error, 'Validation failed');
    assert.ok(badRegBody.traceId);
    assert.ok(Array.isArray(badRegBody.issues) && badRegBody.issues.length >= 3);

    // Register valid student & instructor
    const stuRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's2student@cybersim.edu',
        username: 's2_student',
        password: 'password123',
        role: 'student',
        cohort: 'SEC-500',
      }),
    });
    assert.equal(stuRes.status, 201);
    const stuToken = (await stuRes.json()).token;

    const instRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's2inst@cybersim.edu',
        username: 's2_instructor',
        password: 'password123',
        role: 'instructor',
        cohort: 'SEC-500',
      }),
    });
    assert.equal(instRes.status, 201);
    const instToken = (await instRes.json()).token;

    // 2. Progress malformed scenarioId
    const badProg = await fetch(`${baseUrl}/progress/sync`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${stuToken}`,
      },
      body: JSON.stringify({ scenarioId: 'nonexistent-lab', attackCompleted: true }),
    });
    assert.equal(badProg.status, 400);
    assert.ok(badProg.headers.get('x-trace-id'));

    // 3. Assignments empty labIds
    const badAssign = await fetch(`${baseUrl}/assignments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${instToken}`,
      },
      body: JSON.stringify({ title: 'Empty', labIds: [] }),
    });
    assert.equal(badAssign.status, 400);

    // 4. Replays >256 KB bloat rejection
    const hugeEvents = Array.from({ length: 1800 }, (_, i) => ({
      t: i,
      type: 'log',
      message: 'X'.repeat(200),
    }));
    const badReplay = await fetch(`${baseUrl}/replays`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        scenarioId: 'sqli',
        scenarioTitle: 'SQL Injection',
        scenarioType: 'lab',
        events: hugeEvents,
      }),
    });
    assert.equal(badReplay.status, 400);
    assert.ok(badReplay.headers.get('x-trace-id'));
  });

  it('accepts valid payloads across all scenario categories and Defender Arena metrics', async () => {
    const stuRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'allcats@cybersim.edu',
        username: 'all_cats_user',
        password: 'password123',
        role: 'student',
      }),
    });
    const { token } = await stuRes.json();

    const representativeScenarios = [
      'sqli', // web
      'arp-spoofing', // network
      'phishing', // social
      'buffer-overflow', // system
      'padding-oracle', // crypto
    ];

    for (const scenarioId of representativeScenarios) {
      const syncRes = await fetch(`${baseUrl}/progress/sync`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          scenarioId,
          attackCompleted: true,
          defenseVerified: true,
          quizPassed: true,
          timestamp: '2026-11-29T18:00:00Z',
          defenderMetrics: {
            completedPatches: ['patch-sqli'],
            completedLogLabs: ['log-1'],
            completedIRScenarios: ['ir-1'],
          },
        }),
      });
      assert.equal(syncRes.status, 200);
      const data = await syncRes.json();
      assert.ok(data.progress.completedAttacks.includes(scenarioId));
      assert.ok(data.progress.completedPatches.includes('patch-sqli'));
    }

    const sandboxReplay = await fetch(`${baseUrl}/replays`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        scenarioId: 'corpportal',
        scenarioTitle: 'CorpPortal Sandbox',
        scenarioType: 'sandbox',
        events: [{ t: 0, type: 'log', message: 'Sandbox snapshot' }],
      }),
    });
    assert.equal(sandboxReplay.status, 201);
  });

  it('records security audit_logs and enforces RBAC on GET /api/admin/telemetry', async () => {
    const stuRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'rbac_stu@cybersim.edu',
        username: 'rbac_stu',
        password: 'password123',
        role: 'student',
      }),
    });
    const stuToken = (await stuRes.json()).token;

    const instRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'rbac_inst@cybersim.edu',
        username: 'rbac_inst',
        password: 'password123',
        role: 'instructor',
      }),
    });
    const instToken = (await instRes.json()).token;

    // Trigger failed login
    await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'rbac_stu@cybersim.edu', password: 'wrong' }),
    });

    // Unauthenticated telemetry -> 401
    const unauthTel = await fetch(`${baseUrl}/admin/telemetry`);
    assert.equal(unauthTel.status, 401);

    // Student telemetry -> 403
    const stuTel = await fetch(`${baseUrl}/admin/telemetry`, {
      headers: { Authorization: `Bearer ${stuToken}` },
    });
    assert.equal(stuTel.status, 403);

    // Instructor telemetry -> 200 with OpenTelemetry metrics + auditLogs
    const instTel = await fetch(`${baseUrl}/admin/telemetry?limit=50`, {
      headers: { Authorization: `Bearer ${instToken}` },
    });
    assert.equal(instTel.status, 200);
    const body = await instTel.json();
    assert.equal(body.telemetry.service, 'cybersim-api');
    assert.ok(body.telemetry.totalRequests > 0);
    assert.ok(Array.isArray(body.auditLogs) && body.auditLogs.length > 0);

    const eventTypes = new Set(body.auditLogs.map((l) => l.eventType));
    assert.ok(eventTypes.has('AUTH_LOGIN_FAILED'));
    assert.ok(eventTypes.has('AUTH_UNAUTHORIZED'));
    assert.ok(eventTypes.has('RBAC_FORBIDDEN'));
    assert.ok(eventTypes.has('VALIDATION_REJECTED'));
  });
});
