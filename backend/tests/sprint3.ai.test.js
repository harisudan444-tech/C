import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.js';

describe('Sprint 3: AI SOC Co-Pilot (/api/ai/mentor)', () => {
  let server;
  let baseUrl;
  let tmpDir;
  let db;
  let studentToken;
  let instructorToken;

  before(async () => {
    delete process.env.GEMINI_API_KEY;
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybersim-sprint3-test-'));
    const dbPath = path.join(tmpDir, 'sprint3.db');
    const created = createApp({ dbPath, authRateLimitMax: 50 });
    db = created.db;
    await new Promise((resolve) => {
      server = created.app.listen(0, () => {
        baseUrl = `http://127.0.0.1:${server.address().port}/api`;
        resolve();
      });
    });

    const stuRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's3student@cybersim.edu',
        username: 's3_student',
        password: 'password123',
        role: 'student',
      }),
    });
    studentToken = (await stuRes.json()).token;

    const instRes = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's3inst@cybersim.edu',
        username: 's3_instructor',
        password: 'password123',
        role: 'instructor',
      }),
    });
    instructorToken = (await instRes.json()).token;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('requires JWT authentication and enforces Zod schema validation', async () => {
    const unauth = await fetch(`${baseUrl}/ai/mentor`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'attack', scenarioId: 'sqli', hintLevel: 1 }),
    });
    assert.equal(unauth.status, 401);

    const invalid = await fetch(`${baseUrl}/ai/mentor`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${studentToken}`,
      },
      body: JSON.stringify({ mode: 'invalid-mode', scenarioId: '', hintLevel: 99 }),
    });
    assert.equal(invalid.status, 400);
    assert.ok(invalid.headers.get('x-trace-id'));
    const errBody = await invalid.json();
    assert.equal(errBody.error, 'Validation failed');
  });

  it('returns progressive hints across all 3 hintLevel tiers using offline heuristic fallback', async () => {
    const replies = [];
    for (const hintLevel of [1, 2, 3]) {
      const res = await fetch(`${baseUrl}/ai/mentor`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${studentToken}`,
        },
        body: JSON.stringify({
          mode: 'attack',
          scenarioId: 'sqli',
          scenarioTitle: 'SQL Injection',
          mitreId: 'T1190',
          cweId: 'CWE-89',
          hintLevel,
          userInput: "' OR 1=1 --",
          simulationResult: { success: false },
        }),
      });
      assert.equal(res.status, 200);
      assert.ok(res.headers.get('x-trace-id'));
      const data = await res.json();
      assert.equal(data.hintLevel, hintLevel);
      assert.equal(data.engineMode, 'heuristic-offline');
      assert.equal(data.rootCauseTag, 'CWE-89');
      assert.equal(data.mitreMapping, 'T1190');
      assert.ok(data.recommendedNextStep.length > 10);
      replies.push(data.reply);
    }

    assert.ok(replies[0].includes('Conceptual Nudge'));
    assert.ok(replies[1].includes('Technical Vector Clue'));
    assert.ok(replies[2].includes('Guided Remediation Blueprint'));
  });

  it('diagnoses XSS, Monaco patch code, and firewall ACLs and logs AI_MENTOR_QUERY', async () => {
    const xssRes = await fetch(`${baseUrl}/ai/mentor`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${studentToken}`,
      },
      body: JSON.stringify({
        mode: 'patch',
        scenarioId: 'patch-xss',
        scenarioTitle: 'XSS Output Encoding Patch',
        hintLevel: 2,
        userInput: '<img src=x onerror=alert(1)>',
        userCode: 'el.innerHTML = userInput;',
      }),
    });
    assert.equal(xssRes.status, 200);
    const xssData = await xssRes.json();
    assert.ok(xssData.rootCauseTag.includes('CWE-79'));

    const fwRes = await fetch(`${baseUrl}/ai/mentor`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${studentToken}`,
      },
      body: JSON.stringify({
        mode: 'sandbox',
        scenarioId: 'sandbox-range',
        scenarioTitle: 'Free-Build Network Cyber Range',
        hintLevel: 3,
        userInput: 'ALLOW ANY ANY 22',
      }),
    });
    assert.equal(fwRes.status, 200);
    const fwData = await fwRes.json();
    assert.ok(fwData.rootCauseTag.includes('CWE-284'));

    const telRes = await fetch(`${baseUrl}/admin/telemetry?limit=25`, {
      headers: { Authorization: `Bearer ${instructorToken}` },
    });
    assert.equal(telRes.status, 200);
    const telData = await telRes.json();
    assert.ok(telData.auditLogs.some((l) => l.eventType === 'AI_MENTOR_QUERY'));
  });
});
