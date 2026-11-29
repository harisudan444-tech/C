import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.js';

describe('CyberSim Node.js Backend API', () => {
  let server;
  let baseUrl;
  let tmpDir;
  let db;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybersim-backend-test-'));
    const dbPath = path.join(tmpDir, 'test.db');
    const created = createApp({ dbPath });
    db = created.db;
    await new Promise((resolve) => {
      server = created.app.listen(0, () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}/api`;
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('GET /api/health returns ok and Helmet security headers', async () => {
    const res = await fetch(`${baseUrl}/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(res.headers.get('x-frame-options'));
    const data = await res.json();
    assert.equal(data.status, 'ok');
  });

  it('rejects weak JWT_SECRET in production and enforces /api/auth rate limiting', async () => {
    assert.throws(
      () =>
        createApp({
          nodeEnv: 'production',
          dbPath: path.join(tmpDir, 'prod-fail.db'),
          jwtSecret: 'too-short',
        }),
      /FATAL: JWT_SECRET/
    );

    const limited = createApp({
      dbPath: path.join(tmpDir, 'ratelimit.db'),
      authRateLimitMax: 2,
    });
    let rlServer;
    let rlUrl;
    await new Promise((resolve) => {
      rlServer = limited.app.listen(0, () => {
        rlUrl = `http://127.0.0.1:${rlServer.address().port}/api`;
        resolve();
      });
    });

    try {
      await fetch(`${rlUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'a@b.com', password: 'x' }),
      });
      await fetch(`${rlUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'a@b.com', password: 'x' }),
      });
      const third = await fetch(`${rlUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'a@b.com', password: 'x' }),
      });
      assert.equal(third.status, 429);
    } finally {
      await new Promise((resolve) => rlServer.close(resolve));
      limited.db.close();
    }
  });

  it('validates /api/auth/register, /api/auth/login, and 401 on /api/auth/me', async () => {
    const badRole = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'bad@cybersim.edu',
        username: 'bad',
        password: 'password123',
        role: 'superuser',
      }),
    });
    assert.equal(badRole.status, 400);

    const regRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@cybersim.edu',
        username: 'alice',
        password: 'password123',
        role: 'student',
        cohort: 'SEC-401',
      }),
    });
    assert.equal(regRes.status, 201);
    const regData = await regRes.json();
    assert.equal(regData.user.role, 'student');
    assert.ok(regData.token);

    // Duplicate email returns 409
    const dupRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@cybersim.edu',
        username: 'alice2',
        password: 'password123',
      }),
    });
    assert.equal(dupRes.status, 409);

    // Wrong password returns 401
    const badLogin = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@cybersim.edu', password: 'wrongpassword' }),
    });
    assert.equal(badLogin.status, 401);

    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@cybersim.edu', password: 'password123' }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = await loginRes.json();

    // Missing/invalid token on /api/auth/me returns 401
    const unauthMe = await fetch(`${baseUrl}/auth/me`);
    assert.equal(unauthMe.status, 401);

    const invalidMe = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: 'Bearer not-a-valid-jwt' },
    });
    assert.equal(invalidMe.status, 401);

    const validMe = await fetch(`${baseUrl}/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(validMe.status, 200);
    assert.equal((await validMe.json()).user.email, 'alice@cybersim.edu');
  });

  it('requires auth for /api/progress and syncs all 7 progress fields', async () => {
    const unauthGet = await fetch(`${baseUrl}/progress`);
    assert.equal(unauthGet.status, 401);

    const unauthPut = await fetch(`${baseUrl}/progress`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ completedAttacks: ['sqli'] }),
    });
    assert.equal(unauthPut.status, 401);

    const regRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'bob@cybersim.edu',
        username: 'bob',
        password: 'password123',
      }),
    });
    const { token } = await regRes.json();

    const putRes = await fetch(`${baseUrl}/progress`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        completedAttacks: ['sqli', 'sqli', 'xss'],
        completedDefenses: ['sqli'],
        completedQuizzes: ['sqli'],
        completedPatches: ['patch-sqli'],
        completedLogLabs: ['log-1'],
        completedIRScenarios: ['ir-1'],
        labNotes: { sqli: 'Parameterized queries' },
      }),
    });
    assert.equal(putRes.status, 200);
    const putData = await putRes.json();
    assert.deepEqual(putData.progress.completedAttacks, ['sqli', 'xss']);
    assert.deepEqual(putData.progress.completedPatches, ['patch-sqli']);
    assert.deepEqual(putData.progress.completedLogLabs, ['log-1']);
    assert.deepEqual(putData.progress.completedIRScenarios, ['ir-1']);
    assert.equal(putData.progress.labNotes.sqli, 'Parameterized queries');

    const getRes = await fetch(`${baseUrl}/progress`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(getRes.status, 200);
    const getData = await getRes.json();
    assert.deepEqual(getData.progress.completedDefenses, ['sqli']);
  });

  it('enforces 401/403 RBAC on /api/assignments and tracks cohort completion', async () => {
    const unauthPost = await fetch(`${baseUrl}/assignments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'No Auth', labIds: ['sqli'] }),
    });
    assert.equal(unauthPost.status, 401);

    const unauthGet = await fetch(`${baseUrl}/assignments`);
    assert.equal(unauthGet.status, 401);

    const stuRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'stu@cybersim.edu',
        username: 'stu',
        password: 'password123',
        role: 'student',
        cohort: 'SEC-401',
      }),
    });
    const stuToken = (await stuRes.json()).token;

    const instRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'prof@cybersim.edu',
        username: 'prof',
        password: 'password123',
        role: 'instructor',
        cohort: 'SEC-401',
      }),
    });
    const instToken = (await instRes.json()).token;

    const adminRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'admin@cybersim.edu',
        username: 'admin',
        password: 'password123',
        role: 'admin',
      }),
    });
    const adminToken = (await adminRes.json()).token;

    // Student gets 403 Forbidden
    const forbidden = await fetch(`${baseUrl}/assignments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${stuToken}`,
      },
      body: JSON.stringify({ title: 'Blocked', labIds: ['sqli'] }),
    });
    assert.equal(forbidden.status, 403);

    // Instructor creates an assignment for cohort SEC-401
    const created = await fetch(`${baseUrl}/assignments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${instToken}`,
      },
      body: JSON.stringify({
        id: 'assign-1',
        title: 'Week 1 Labs',
        labIds: ['sqli', 'xss'],
        cohort: 'SEC-401',
      }),
    });
    assert.equal(created.status, 201);

    // Admin can also create assignments
    const adminCreated = await fetch(`${baseUrl}/assignments`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        id: 'assign-2',
        title: 'Week 2 Labs',
        labIds: ['csrf'],
        cohort: 'SEC-402',
      }),
    });
    assert.equal(adminCreated.status, 201);

    // Student records completion
    const complete = await fetch(`${baseUrl}/assignments/assign-1/complete`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${stuToken}`,
      },
      body: JSON.stringify({ completedLabs: ['sqli', 'xss'] }),
    });
    assert.equal(complete.status, 200);
    assert.equal((await complete.json()).completion.status, 'completed');

    // Cohort filter returns only SEC-401 with completion summary
    const listed = await fetch(`${baseUrl}/assignments?cohort=SEC-401`, {
      headers: { Authorization: `Bearer ${instToken}` },
    });
    assert.equal(listed.status, 200);
    const listData = await listed.json();
    assert.equal(listData.assignments.length, 1);
    assert.equal(listData.assignments[0].completionSummary.totalCompleted, 1);
  });

  it('validates, stores, and retrieves ReplayPackage JSON timelines', async () => {
    const badReplay = await fetch(`${baseUrl}/replays`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenarioId: 'sqli' }),
    });
    assert.equal(badReplay.status, 400);

    const replayPayload = {
      version: '1.0',
      scenarioId: 'sqli',
      scenarioTitle: 'SQL Injection',
      timestamp: '2026-11-29T12:00:00Z',
      inputs: { username: "' OR 1=1 --" },
      defenses: { parameterized: false },
      events: [{ t: 0, type: 'log', level: 'alert', message: 'Bypass' }],
      simulationResult: { success: true },
    };

    const createRes = await fetch(`${baseUrl}/replays`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(replayPayload),
    });
    assert.equal(createRes.status, 201);
    const { id } = await createRes.json();

    const getRes = await fetch(`${baseUrl}/replays/${id}`);
    assert.equal(getRes.status, 200);
    const getData = await getRes.json();
    assert.equal(getData.replay.package.scenarioId, 'sqli');

    const missingRes = await fetch(`${baseUrl}/replays/does-not-exist`);
    assert.equal(missingRes.status, 404);
  });
});
