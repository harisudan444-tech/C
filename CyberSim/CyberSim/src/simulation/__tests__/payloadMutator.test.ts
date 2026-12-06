import { describe, expect, it } from 'vitest';
import { getAttackTopologyPreset } from '@/data/attackTopologies';
import {
  applyPayloadTransform,
  canonicalizePayload,
  createInitialCraftedRequest,
  inspectCraftedPayload,
} from '@/simulation/payloadMutator';

describe('payloadMutator (Live Payload Crafter & WAF Evasion)', () => {
  it('blocks raw SQLi in naive-signature mode, allows SQL /**/ bypass, and catches it in normalized-wasm mode', () => {
    const preset = getAttackTopologyPreset('sqli');
    const rawReq = createInitialCraftedRequest(preset);
    rawReq.body = "admin' OR 1=1--";

    const naiveRaw = inspectCraftedPayload(rawReq, 'naive-signature', true);
    expect(naiveRaw.blocked).toBe(true);
    expect(naiveRaw.statusCode).toBe(403);

    const obfuscatedReq = {
      ...rawReq,
      body: applyPayloadTransform(rawReq.body, 'sql-comment'),
    };
    expect(obfuscatedReq.body).toBe("admin'/**/OR/**/1=1--");

    const naiveEvaded = inspectCraftedPayload(obfuscatedReq, 'naive-signature', true);
    expect(naiveEvaded.blocked).toBe(false);
    expect(naiveEvaded.statusCode).toBe(200);
    expect(naiveEvaded.statusText).toContain('WAF Evasion Succeeded');

    const normalizedCaught = inspectCraftedPayload(obfuscatedReq, 'normalized-wasm', true);
    expect(normalizedCaught.blocked).toBe(true);
    expect(normalizedCaught.statusCode).toBe(403);
    expect(normalizedCaught.statusText).toContain('MITRE D3-NTF');
  });

  it('evades naive-signature with URL encoding and double-URL encoding, then blocks under canonical normalization', () => {
    const preset = getAttackTopologyPreset('sqli');
    const baseReq = createInitialCraftedRequest(preset);
    baseReq.body = "admin' OR 1=1--";

    const urlEncoded = {
      ...baseReq,
      body: applyPayloadTransform(baseReq.body, 'url-encode'),
    };
    expect(inspectCraftedPayload(urlEncoded, 'naive-signature', true).blocked).toBe(false);
    expect(inspectCraftedPayload(urlEncoded, 'normalized-wasm', true).blocked).toBe(true);

    const doubleUrl = {
      ...baseReq,
      body: applyPayloadTransform(baseReq.body, 'double-url-base64'),
    };
    expect(inspectCraftedPayload(doubleUrl, 'naive-signature', true).blocked).toBe(false);
    expect(inspectCraftedPayload(doubleUrl, 'normalized-wasm', true).blocked).toBe(true);
  });

  it('transforms 169.254.169.254 to decimal IP for SSRF evasion and catches it via canonicalizePayload', () => {
    const preset = getAttackTopologyPreset('ssrf');
    const req = createInitialCraftedRequest(preset);
    req.endpoint = '/api/fetch';
    req.body = 'http://169.254.169.254/latest/meta-data/';

    const decimalBody = applyPayloadTransform(req.body, 'ip-decimal-ipv6');
    expect(decimalBody).toContain('2852039166');
    expect(canonicalizePayload(decimalBody)).toContain('169.254.169.254');

    const evadedReq = { ...req, body: decimalBody };
    expect(inspectCraftedPayload(evadedReq, 'naive-signature', true).blocked).toBe(false);
    expect(inspectCraftedPayload(evadedReq, 'normalized-wasm', true).blocked).toBe(true);
  });
});
