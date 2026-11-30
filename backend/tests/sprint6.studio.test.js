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

  it('creates and retrieves attack-lab and arena-battle custom scenarios across domains', async () => {
    const attackLabRes = await fetch(`${baseUrl}/scenarios/custom`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${instructorToken}`,
      },
      body: JSON.stringify({
        scenarioType: 'attack-lab',
        title: 'IAM Metadata SSRF Lab',
        category: 'cloud',
        difficulty: 'advanced',
        mitreId: 'T1552.005',
        cweId: 'CWE-918',
        description: 'Exploit an unvalidated proxy endpoint to query cloud instance metadata.',
        solutionHint: 'Target http://169.254.169.254/latest/meta-data/ in the url parameter.',
        configJson: {
          targetEndpoint: 'GET /api/proxy?url=...',
          vulnerableRequestSample: 'GET /api/proxy?url=https://status.example.com',
          expectedPayloadPattern: '169\\.254\\.169\\.254',
          simulatedTargetResponse: 'HTTP/1.1 200 OK\n{"role":"ec2-admin","flag":"CYBERSIM{IMDS_V1}"}',
          flag: 'CYBERSIM{IMDS_V1}',
          objectives: ['Probe proxy parameter', 'Retrieve temporary IAM credentials'],
        },
      }),
    });
    assert.equal(attackLabRes.status, 201);
    const attackLabBody = await attackLabRes.json();
    assert.equal(attackLabBody.scenario.scenarioType, 'attack-lab');
    assert.equal(attackLabBody.scenario.category, 'cloud');
    assert.equal(attackLabBody.scenario.configJson.flag, 'CYBERSIM{IMDS_V1}');

    const arenaRes = await fetch(`${baseUrl}/scenarios/custom`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${instructorToken}`,
      },
      body: JSON.stringify({
        scenarioType: 'arena-battle',
        title: 'Ransomware C2 Containment',
        category: 'malware',
        difficulty: 'advanced',
        mitreId: 'T1486',
        cweId: 'CWE-506',
        description: 'Red Team deploys lateral encryption while Blue Team isolates the core vault.',
        solutionHint: 'Deploy VLAN segmentation and isolate compromised hosts.',
        configJson: {
          nodes: [
            { id: 'edge-waf', label: 'Perimeter FW', integrity: 100 },
            { id: 'auth-gateway', label: 'AD Domain', integrity: 100 },
            { id: 'app-cluster', label: 'Workstations', integrity: 100 },
            { id: 'core-vault', label: 'Backup Vault', integrity: 100 },
          ],
          redAttacks: [
            { id: 'recon_scan', label: 'AD Enum', mitre: 'T1087', cost: 15, damage: 12, targetNode: 'auth-gateway' },
          ],
          blueDefenses: [
            { id: 'deploy_waf', label: 'Isolate VLAN', cost: 25, mitigation: 'vlan_lock' },
          ],
        },
      }),
    });
    assert.equal(arenaRes.status, 201);
    const arenaBody = await arenaRes.json();
    assert.equal(arenaBody.scenario.scenarioType, 'arena-battle');
    assert.equal(arenaBody.scenario.category, 'malware');
    assert.equal(arenaBody.scenario.configJson.nodes.length, 4);

    const listRes = await fetch(`${baseUrl}/scenarios/custom`, {
      headers: { Authorization: `Bearer ${student1Token}` },
    });
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    assert.ok(listBody.scenarios.some((s) => s.id === attackLabBody.scenario.id && s.scenarioType === 'attack-lab'));
    assert.ok(listBody.scenarios.some((s) => s.id === arenaBody.scenario.id && s.scenarioType === 'arena-battle'));
  });

  it('persists CVSS v3.1 metadata, forensicArtifacts, multi-stage checkpoints, and remediationCheck on attack-lab scenarios', async () => {
    const res = await fetch(`${baseUrl}/scenarios/custom`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${instructorToken}`,
      },
      body: JSON.stringify({
        scenarioType: 'attack-lab',
        title: 'Multi-Stage Stored XSS & Session Hijack',
        category: 'web',
        difficulty: 'intermediate',
        mitreId: 'T1059.007',
        cweId: 'CWE-79',
        description: 'Bypass naive <script> filter across 3 progressive kill-chain stages.',
        solutionHint: 'Use an <img onerror=...> payload referencing document.cookie.',
        configJson: {
          targetEndpoint: 'POST /api/v1/tickets/comment',
          cvssScore: 8.8,
          cvssVector: 'AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N',
          forensicArtifacts: {
            siemLogs: ['[WAF] Blocked literal <script> in /tickets/comment'],
            packetHexOrSummary: 'POST /api/v1/tickets/comment HTTP/1.1',
            sourceCodeSnippet: 'el.innerHTML = comment;',
          },
          stages: [
            {
              title: 'Stage 1: HTML Probe',
              objective: 'Confirm HTML tag rendering',
              expectedPattern: '<img|<b',
              simulatedResponse: 'HTTP/1.1 201 Created',
              hint: 'Try <b>test</b>',
              xp: 25,
            },
            {
              title: 'Stage 2: Event Handler',
              objective: 'Trigger onerror handler',
              expectedPattern: 'onerror\\s*=',
              simulatedResponse: 'Alert triggered',
              hint: 'Use <img src=x onerror=alert(1)>',
              xp: 50,
            },
            {
              title: 'Stage 3: Cookie Exfil',
              objective: 'Reference document.cookie',
              expectedPattern: 'document\\.cookie',
              simulatedResponse: 'CYBERSIM{STORED_XSS}',
              hint: 'Read document.cookie',
              xp: 75,
            },
          ],
          remediationCheck: {
            title: 'Blue Team Patch',
            prompt: 'Use textContent or DOMPurify.',
            expectedPattern: '(textContent|DOMPurify)',
            successMessage: 'Verified!',
          },
        },
      }),
    });
    assert.equal(res.status, 201);
    const body = await res.json();
    assert.equal(body.scenario.configJson.cvssScore, 8.8);
    assert.equal(body.scenario.configJson.cvssVector, 'AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N');
    assert.equal(body.scenario.configJson.forensicArtifacts.siemLogs.length, 1);
    assert.equal(body.scenario.configJson.stages.length, 3);
    assert.equal(body.scenario.configJson.remediationCheck.title, 'Blue Team Patch');
  });
});
