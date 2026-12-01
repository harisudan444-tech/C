import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../server.js';

describe('Sprint 8: Network Range Custom Scenario Publishing', () => {
  let tmpDir;
  let db;
  let server;
  let baseUrl;
  let instructorToken;
  let studentToken;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cybersim-s8-'));
    const dbPath = path.join(tmpDir, 'test.db');
    const created = createApp({ dbPath, jwtSecret: 'sprint8-test-secret-key-minimum-32-chars!!' });
    db = created.db;

    await new Promise((resolve) => {
      server = created.app.listen(0, '127.0.0.1', () => {
        baseUrl = `http://127.0.0.1:${server.address().port}/api`;
        resolve();
      });
    });

    const regInst = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's8_inst@cybersim.edu',
        username: 's8_instructor',
        password: 'Password123!',
        role: 'instructor',
      }),
    });
    instructorToken = (await regInst.json()).token;

    const regStu = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 's8_stu@cybersim.edu',
        username: 's8_student',
        password: 'Password123!',
        role: 'student',
      }),
    });
    studentToken = (await regStu.json()).token;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('validates, publishes, and retrieves network-range custom scenarios with Wasm scripts & winConditions', async () => {
    const invalid = await fetch(`${baseUrl}/scenarios/custom`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${instructorToken}`,
      },
      body: JSON.stringify({
        scenarioType: 'network-range',
        title: 'Invalid Empty Range',
        category: 'network',
        difficulty: 'intermediate',
        mitreId: 'T1190',
        cweId: 'CWE-89',
        description: 'Missing nodes and links arrays should fail validation.',
        configJson: { nodes: [] },
      }),
    });
    assert.equal(invalid.status, 400);

    const created = await fetch(`${baseUrl}/scenarios/custom`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${instructorToken}`,
      },
      body: JSON.stringify({
        scenarioType: 'network-range',
        title: 'DMZ Wasm DPI Defense Lab',
        category: 'network',
        difficulty: 'intermediate',
        mitreId: 'T1190',
        cweId: 'CWE-89',
        description: 'Defend the DMZ using Wasm DPI scripts and NGFW segmentation.',
        configJson: {
          cvssScore: 8.8,
          nodes: [
            { id: 'n-att', type: 'attacker', hostname: 'kali-01', ip: '203.0.113.50', x: 60, y: 120 },
            { id: 'n-waf', type: 'waf', hostname: 'waf-01', ip: '10.0.5.10', x: 260, y: 120 },
          ],
          links: [
            { id: 'l1', srcNodeId: 'n-att', srcPort: 'eth0', dstNodeId: 'n-waf', dstPort: 'in0', medium: 'fiber', bandwidth: '10Gbps', latencyMs: 2 },
          ],
          wasmScripts: {
            'n-waf': "function inspectPacket(p){ return p.protocol==='SQLI'?{action:'DROP',reason:'SQLi'}:{action:'ALLOW',reason:'ok'}; }",
          },
          winConditions: {
            minPostureScore: 75,
            maxCompromisedNodes: 0,
            requiredBlockedAttacks: 2,
          },
        },
      }),
    });
    assert.equal(created.status, 201);
    const createdBody = await created.json();
    assert.equal(createdBody.scenario.scenarioType, 'network-range');
    assert.equal(createdBody.scenario.configJson.nodes.length, 2);
    assert.equal(createdBody.scenario.configJson.winConditions.minPostureScore, 75);

    const listed = await fetch(`${baseUrl}/scenarios/custom`, {
      headers: { Authorization: `Bearer ${studentToken}` },
    });
    assert.equal(listed.status, 200);
    const listBody = await listed.json();
    assert.ok(
      listBody.scenarios.some(
        (s) => s.id === createdBody.scenario.id && s.scenarioType === 'network-range'
      )
    );
  });
});
