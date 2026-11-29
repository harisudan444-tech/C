import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.js';

describe('Sprint 6: Instructor Cyber Range Studio & Cohort Analytics', () => {
  let server;
  let baseUrl;
  let tmpDir;
  let db;
  let student1Token;
  let student2Token;
  let instructorToken;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybersim-sprint6-test-'));
    const dbPath = path.join(tmpDir, 'sprint6.db');
    const created = createApp({ dbPath, authRateLimitMax: 50 });
    db = created.db;
    await new Promise((resolve) => {
      server = created.app.listen(0, () => {
        baseUrl = `http://127.0.0.1:${server.address().port}/api`;
        resolve();
      });
    });

    const s1 = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's6stu1@cybersim.edu',
        username: 's6_student_1',
        password: 'password123',
        role: 'student',
        cohort: 'SEC-601',
      }),
    });
    student1Token = (await s1.json()).token;

    const s2 = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's6stu2@cybersim.edu',
        username: 's6_student_2',
        password: 'password123',
        role: 'student',
        cohort: 'SEC-601',
      }),
    });
    student2Token = (await s2.json()).token;

    const inst = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's6inst@cybersim.edu',
        username: 's6_instructor',
        password: 'password123',
        role: 'instructor',
        cohort: 'SEC-601',
      }),
    });
    instructorToken = (await inst.json()).token;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('validates, creates, lists, and enforces delete permissions on custom scenarios', async () => {
    const invalid = await fetch(`${baseUrl}/scenarios/custom`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${student1Token}`,
      },
      body: JSON.stringify({ title: 'ab', benignTests: [] }),
    });
    assert.equal(invalid.status, 400);
    assert.ok(invalid.headers.get('x-trace-id'));

    const created = await fetch(`${baseUrl}/scenarios/custom`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${student1Token}`,
      },
      body: JSON.stringify({
        title: 'Custom URL Validator Lab',
        category: 'web',
        difficulty: 'intermediate',
        mitreId: 'T1190',
        cweId: 'CWE-918',
        description: 'Validate outbound URLs to prevent SSRF attacks.',
        starterCode: 'function check(u) { return u.startsWith("https://"); }',
        solutionHint: 'Block 169.254.169.254 and 127.0.0.1.',
        benignTests: ['check("https://example.com") === true'],
        adversarialTests: ['check("http://169.254.169.254") === false'],
      }),
    });
    assert.equal(created.status, 201);
    const createdData = await created.json();
    const scenarioId = createdData.scenario.id;
    assert.ok(scenarioId.startsWith('custom-'));

    // Any authenticated user can list custom scenarios
    const listed = await fetch(`${baseUrl}/scenarios/custom`, {
      headers: { Authorization: `Bearer ${student2Token}` },
    });
    assert.equal(listed.status, 200);
    const listData = await listed.json();
    assert.ok(listData.scenarios.some((s) => s.id === scenarioId));

    // Another student cannot delete someone else's scenario
    const forbiddenDel = await fetch(`${baseUrl}/scenarios/custom/${scenarioId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${student2Token}` },
    });
    assert.equal(forbiddenDel.status, 403);

    // Instructor CAN delete the scenario
    const instDel = await fetch(`${baseUrl}/scenarios/custom/${scenarioId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${instructorToken}` },
    });
    assert.equal(instDel.status, 200);
    assert.equal((await instDel.json()).deleted, true);
  });

  it('aggregates cohort mastery analytics and enforces instructor RBAC on GET /api/instructor/analytics', async () => {
    // Student 1 completes sqli & patch
    await fetch(`${baseUrl}/progress`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${student1Token}`,
      },
      body: JSON.stringify({
        completedAttacks: ['sqli', 'xss'],
        completedDefenses: ['sqli', 'xss'],
        completedPatches: ['sqli-verifier', 'xss-sanitizer'],
      }),
    });

    // Student gets 403
    const stuForbidden = await fetch(`${baseUrl}/instructor/analytics`, {
      headers: { Authorization: `Bearer ${student1Token}` },
    });
    assert.equal(stuForbidden.status, 403);

    // Instructor gets 200 with summary, mitreHeatmap, and students roster
    const res = await fetch(`${baseUrl}/instructor/analytics`, {
      headers: { Authorization: `Bearer ${instructorToken}` },
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.analytics.summary.totalStudents, 2);
    assert.ok(body.analytics.summary.avgWasmScore >= 25);
    assert.ok(Array.isArray(body.analytics.mitreHeatmap));
    assert.equal(body.analytics.students.length, 2);

    const s1Row = body.analytics.students.find((s) => s.username === 's6_student_1');
    assert.equal(s1Row.wasmScore, 50);
    assert.equal(s1Row.completedCount, 2);
  });
});
