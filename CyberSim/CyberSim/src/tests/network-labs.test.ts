import { describe, it, expect } from 'vitest';
import { loadScenario } from '@/engine/scenarioLoader';
import { scenarioCatalog } from '@/scenarios/catalog';
import { portScanScenario } from '@/scenarios/port-scan';
import { packetSniffingScenario } from '@/scenarios/packet-sniffing';
import { arpSpoofingScenario } from '@/scenarios/arp-spoofing';
import { dnsSpoofingScenario } from '@/scenarios/dns-spoofing';
import { synFloodScenario } from '@/scenarios/syn-flood';
import { sslStrippingScenario } from '@/scenarios/ssl-stripping';

describe('Phase 5: Network Simulator & Attack Scenarios', () => {
  const networkScenarios = [
    { name: 'Port Scanning & Recon', scenario: portScanScenario },
    { name: 'Packet Sniffing', scenario: packetSniffingScenario },
    { name: 'ARP Spoofing & MITM', scenario: arpSpoofingScenario },
    { name: 'DNS Spoofing', scenario: dnsSpoofingScenario },
    { name: 'SYN Flood DoS', scenario: synFloodScenario },
    { name: 'SSL Stripping', scenario: sslStrippingScenario },
  ];

  describe('Registry Cleanup & Uniqueness', () => {
    it('guarantees zero duplicate scenario IDs in scenarioCatalog', () => {
      const ids = scenarioCatalog.map((s) => s.id);
      const uniqueIds = new Set(ids);
      expect(uniqueIds.size).toBe(ids.length);
    });

    it('ensures each lab appears strictly once in the public catalog', () => {
      const occurrences: Record<string, number> = {};
      scenarioCatalog.forEach((s) => {
        occurrences[s.id] = (occurrences[s.id] || 0) + 1;
      });

      Object.entries(occurrences).forEach(([id, count]) => {
        expect(count).toBe(1);
      });
    });

    it('confirms dummy-demo test scenario is excluded from public catalog', () => {
      expect(scenarioCatalog.some((s) => s.id === 'dummy-demo')).toBe(false);
    });
  });

  describe('Network Scenarios Schema & Curriculum Validation', () => {
    networkScenarios.forEach(({ name, scenario }) => {
      it(`validates ${name} strictly against Section 5 Scenario schema`, () => {
        const validated = loadScenario(scenario);
        expect(validated.id).toBeDefined();
        expect(validated.category).toBe('network');
        expect(validated.target.type).toBe('network');
        expect(validated.lesson.concept.length).toBeGreaterThan(50);
        expect(validated.lesson.steps.length).toBeGreaterThanOrEqual(4);
        expect(validated.lesson.hints.length).toBeGreaterThanOrEqual(3);
        expect(validated.codeCompare?.vulnerable).toBeDefined();
        expect(validated.codeCompare?.fixed).toBeDefined();
        expect(validated.explainer.whyItWorked).toBeDefined();
        expect(validated.explainer.howDefenseHelps).toBeDefined();
        expect(validated.quiz.length).toBeGreaterThanOrEqual(1);
        expect(validated.defenses.length).toBeGreaterThanOrEqual(1);
      });
    });
  });

  // 1. Port Scanning & Recon
  describe('Lab 1: Port Scanning & Recon', () => {
    it('succeeds when defenses are OFF (revealing open MySQL, FTP, Web)', () => {
      const res = portScanScenario.attack.run({ ports: '21,22,80,443,3306,8080' }, {});
      expect(res.success).toBe(true);
      expect(portScanScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Port scan exposed 5 open services');
    });

    it('fails when "Firewall Port Filtering" defense is ON', () => {
      const res = portScanScenario.attack.run(
        { ports: '21,22,80,443,3306,8080' },
        { 'firewall-filtering': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('firewall silently dropped');
    });

    it('fails when "Close Unused Ports" defense is ON', () => {
      const res = portScanScenario.attack.run(
        { ports: '21,22,80,443,3306,8080' },
        { 'closed-ports': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Unused ports');
    });
  });

  // 2. Packet Sniffing
  describe('Lab 2: Packet Sniffing', () => {
    it('succeeds when defenses are OFF (sniffing cleartext credentials)', () => {
      const res = packetSniffingScenario.attack.run({ interfaceName: 'eth0' }, {});
      expect(res.success).toBe(true);
      expect(packetSniffingScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Sniffed plaintext HTTP credentials');
    });

    it('fails when "Enforce TLS / HTTPS Encryption" defense is ON', () => {
      const res = packetSniffingScenario.attack.run(
        { interfaceName: 'eth0' },
        { 'enforce-tls': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('TLS 1.3 encryption');
    });
  });

  // 3. ARP Spoofing & MITM
  describe('Lab 3: ARP Spoofing & MITM', () => {
    it('succeeds when defenses are OFF (poisoning client cache to establish MITM)', () => {
      const res = arpSpoofingScenario.attack.run({ targetIp: '192.168.1.1' }, {});
      expect(res.success).toBe(true);
      expect(arpSpoofingScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Man-In-The-Middle');
    });

    it('fails when "Dynamic ARP Inspection (DAI)" defense is ON', () => {
      const res = arpSpoofingScenario.attack.run(
        { targetIp: '192.168.1.1' },
        { dai: true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Dynamic ARP Inspection');
    });

    it('fails when "Static ARP Entries" defense is ON', () => {
      const res = arpSpoofingScenario.attack.run(
        { targetIp: '192.168.1.1' },
        { 'static-arp': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('Static ARP');
    });
  });

  // 4. DNS Spoofing / Cache Poisoning
  describe('Lab 4: DNS Spoofing & Cache Poisoning', () => {
    it('succeeds when defenses are OFF (poisoning client cache to redirect domain)', () => {
      const res = dnsSpoofingScenario.attack.run({ targetDomain: 'secure-bank.internal' }, {});
      expect(res.success).toBe(true);
      expect(dnsSpoofingScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('Client DNS cache poisoned');
    });

    it('fails when "DNSSEC Validation" defense is ON', () => {
      const res = dnsSpoofingScenario.attack.run(
        { targetDomain: 'secure-bank.internal' },
        { dnssec: true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('DNSSEC');
    });

    it('fails when "Trusted Resolver Pinning" defense is ON', () => {
      const res = dnsSpoofingScenario.attack.run(
        { targetDomain: 'secure-bank.internal' },
        { 'trusted-resolvers': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('DNS-over-HTTPS');
    });
  });

  // 5. TCP SYN Flood DoS
  describe('Lab 5: TCP SYN Flood DoS', () => {
    it('succeeds when defenses are OFF (exhausting kernel connection backlog table)', () => {
      const res = synFloodScenario.attack.run({ packetRate: 10000 }, {});
      expect(res.success).toBe(true);
      expect(synFloodScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('TCP backlog queue exhausted');
    });

    it('fails when "SYN Cookies" defense is ON', () => {
      const res = synFloodScenario.attack.run(
        { packetRate: 10000 },
        { 'syn-cookies': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('SYN Cookies');
    });

    it('fails when "Ingress Rate Limiting" defense is ON', () => {
      const res = synFloodScenario.attack.run(
        { packetRate: 10000 },
        { 'rate-limiting': true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('rate limiting');
    });
  });

  // 6. SSL Stripping
  describe('Lab 6: SSL Stripping & HTTPS Downgrade', () => {
    it('succeeds when defenses are OFF (downgrading HTTPS connection to cleartext HTTP)', () => {
      const res = sslStrippingScenario.attack.run(
        { targetSite: 'http://secure-portal.internal' },
        {}
      );
      expect(res.success).toBe(true);
      expect(sslStrippingScenario.attack.successCondition(res)).toBe(true);
      expect(res.summary).toContain('SSL Strip');
    });

    it('fails when "HTTP Strict Transport Security (HSTS)" defense is ON', () => {
      const res = sslStrippingScenario.attack.run(
        { targetSite: 'http://secure-portal.internal' },
        { hsts: true }
      );
      expect(res.success).toBe(false);
      expect(res.summary).toContain('HSTS');
    });
  });
});
