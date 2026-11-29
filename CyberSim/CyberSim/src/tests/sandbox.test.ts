import { describe, it, expect, beforeEach } from 'vitest';
import {
  initCorpPortalDb,
  resetCorpPortalDb,
  corpPortalLogin,
  corpPortalSearchEmployees,
  corpPortalGetInvoice,
  corpPortalSubmitTicket,
  defaultCorpPortalDefenses,
} from '@/simulators/corpPortalSim';
import {
  initialTerminalNetState,
  executeTerminalCommand,
} from '@/simulators/terminalSim';
import {
  runRangeSimulation,
  rangePresets,
  RangeAclRule,
} from '@/simulators/rangeSim';

describe('Open Practice Sandbox Test Suite', () => {
  beforeEach(async () => {
    await initCorpPortalDb();
    resetCorpPortalDb();
  });

  // -------------------------------------------------------------
  // 1. Web App Pentest Sandbox ("CorpPortal" + Live SQLite)
  // -------------------------------------------------------------
  describe('Environment 1: CorpPortal Web Pentest Engine', () => {
    it('SQLi Login: succeeds when defenses are OFF (bypasses admin authentication)', async () => {
      const res = await corpPortalLogin("admin' --", 'random_pass', defaultCorpPortalDefenses);
      expect(res.status).toBe(200);
      expect(res.data).not.toBeNull();
      expect((res.data?.user as any).username).toBe('admin');
      expect((res.data?.user as any).role).toBe('administrator');
    });

    it('SQLi Login: blocked when Parameterized Queries defense is ON', async () => {
      const res = await corpPortalLogin("admin' --", 'random_pass', {
        ...defaultCorpPortalDefenses,
        parameterizedQueries: true,
      });
      expect(res.status).toBe(401);
      expect(res.data).toBeNull();
      expect(res.error).toContain('Invalid credentials');
    });

    it('SQLi Login: blocked when WAF defense is ON', async () => {
      const res = await corpPortalLogin("' OR '1'='1' --", 'x', {
        ...defaultCorpPortalDefenses,
        wafRules: true,
      });
      expect(res.status).toBe(403);
      expect(res.wafBlocked).toBe(true);
      expect(res.error).toContain('WAF Signature Match');
    });

    it('Employee Search: vulnerable to UNION SELECT injection when defenses are OFF', async () => {
      const query = "Engineering' UNION SELECT id, username, role, password FROM portal_users --";
      const res = await corpPortalSearchEmployees(query, defaultCorpPortalDefenses);
      expect(res.status).toBe(200);
      expect(Array.isArray(res.data)).toBe(true);
      expect(res.data!.length).toBeGreaterThan(0);
      // Verify admin user extracted
      const hasAdmin = (res.data as any[]).some((r) => r.name === 'admin' || r.id === 1);
      expect(hasAdmin).toBe(true);
    });

    it('Employee Search: parameterized query neutralizes UNION injection', async () => {
      const query = "Engineering' UNION SELECT id, username, role, password FROM portal_users --";
      const res = await corpPortalSearchEmployees(query, {
        ...defaultCorpPortalDefenses,
        parameterizedQueries: true,
      });
      expect(res.status).toBe(200);
      expect(res.data).toEqual([]); // Safe literal parameter search finds nothing matching injection
    });

    it('Invoice Viewer (IDOR): unauthorized access succeeds when serverSideAuthZ is OFF', async () => {
      // Alice (User #2) requests Admin's restricted invoice #102
      const res = await corpPortalGetInvoice(102, 2, defaultCorpPortalDefenses);
      expect(res.status).toBe(200);
      expect(res.data).not.toBeNull();
      expect((res.data as any).id).toBe(102);
      expect((res.data as any).customer).toContain('Globex Defense');
    });

    it('Invoice Viewer (IDOR): unauthorized access blocked 403 when serverSideAuthZ is ON', async () => {
      const res = await corpPortalGetInvoice(102, 2, {
        ...defaultCorpPortalDefenses,
        serverSideAuthZ: true,
      });
      expect(res.status).toBe(403);
      expect(res.data).toBeNull();
      expect(res.error).toContain('403 Forbidden: Security Exception');
    });

    it('Invoice Viewer: authorized owner can still access their own invoice with serverSideAuthZ ON', async () => {
      // Alice (User #2) requests her own invoice #101
      const res = await corpPortalGetInvoice(101, 2, {
        ...defaultCorpPortalDefenses,
        serverSideAuthZ: true,
      });
      expect(res.status).toBe(200);
      expect((res.data as any).id).toBe(101);
      expect((res.data as any).owner_id).toBe(2);
    });

    it('Support Tickets (XSS): outputs raw script tags when Output Encoding is OFF', async () => {
      const res = await corpPortalSubmitTicket(
        { author: 'mallory', title: 'Issue', content: '<script>alert(1)</script>' },
        defaultCorpPortalDefenses
      );
      expect(res.status).toBe(201);
      expect(res.data?.safePreviewHtml).toContain('<script>alert(1)</script>');
    });

    it('Support Tickets (XSS): sanitizes HTML entities when Output Encoding is ON', async () => {
      const res = await corpPortalSubmitTicket(
        { author: 'mallory', title: 'Issue', content: '<script>alert(1)</script>' },
        { ...defaultCorpPortalDefenses, outputEncoding: true }
      );
      expect(res.status).toBe(201);
      expect(res.data?.safePreviewHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
      expect(res.data?.safePreviewHtml).not.toContain('<script>alert(1)</script>');
    });
  });

  // -------------------------------------------------------------
  // 2. Interactive Security CLI Terminal
  // -------------------------------------------------------------
  describe('Environment 2: Dual CLI Terminal Simulator', () => {
    it('initial nmap scan reports ports 80 and 22 open on target server', () => {
      const res = executeTerminalCommand('attacker', 'nmap -sV 192.168.1.50', initialTerminalNetState);
      expect(res.output).toContain('80/tcp    open');
      expect(res.output).toContain('22/tcp    open');
      expect(res.output).toContain('nginx');
      expect(res.output).toContain('OpenSSH');
    });

    it('initial curl request reaches target web server and returns HTTP 200', () => {
      const res = executeTerminalCommand('attacker', 'curl http://192.168.1.50/', initialTerminalNetState);
      expect(res.output).toContain('HTTP/1.1 200 OK');
      expect(res.output).toContain('Welcome to CorpPortal Production App');
    });

    it('defender running ufw deny 80 dynamically updates firewall state', () => {
      const step1 = executeTerminalCommand('defender', 'ufw deny 80', initialTerminalNetState);
      expect(step1.output).toContain('Port 80/tcp successfully DENIED');
      expect(step1.newState.blockedPorts).toContain(80);

      // Verify attacker nmap now sees port 80 as filtered
      const step2 = executeTerminalCommand('attacker', 'nmap -sV 192.168.1.50', step1.newState);
      expect(step2.output).toContain('80/tcp    filtered');

      // Verify attacker curl gets blocked
      const step3 = executeTerminalCommand('attacker', 'curl http://192.168.1.50/', step1.newState);
      expect(step3.output).toContain('Connection refused / Packet dropped');
    });

    it('defender banning adversary IP via fail2ban blocks all subsequent attacker commands', () => {
      const step1 = executeTerminalCommand(
        'defender',
        'fail2ban-client set sshd banip 192.168.1.100',
        initialTerminalNetState
      );
      expect(step1.output).toContain('Successfully banned 192.168.1.100');
      expect(step1.newState.bannedIps).toContain('192.168.1.100');

      // Attacker ping gets dropped with Destination Host Prohibited
      const step2 = executeTerminalCommand('attacker', 'ping 192.168.1.50', step1.newState);
      expect(step2.output).toContain('100% packet loss');

      // Attacker nmap reports host down
      const step3 = executeTerminalCommand('attacker', 'nmap -sV 192.168.1.50', step1.newState);
      expect(step3.output).toContain('Host seems down');
    });

    it('reset-net restores default open firewall state', () => {
      const blockedState = {
        ...initialTerminalNetState,
        blockedPorts: [80, 22],
        bannedIps: ['192.168.1.100'],
      };
      const res = executeTerminalCommand('defender', 'reset-net', blockedState);
      expect(res.output).toContain('[RESET] Restored default firewall rules');
      expect(res.newState.blockedPorts).toEqual([]);
      expect(res.newState.bannedIps).toEqual([]);
    });
  });

  // -------------------------------------------------------------
  // 3. Free-Build Network Cyber Range & ACL Rules
  // -------------------------------------------------------------
  describe('Environment 3: Free-Build Network Range & Firewall ACLs', () => {
    const nodes = rangePresets.enterprise.nodes;
    const attackerNode = nodes.find((n) => n.id === 'att-1')!;
    const webNode = nodes.find((n) => n.id === 'web-1')!;

    it('allows simulated attack traffic when no matching DENY ACL rules exist', () => {
      const emptyAcls: RangeAclRule[] = [];
      const res = runRangeSimulation(attackerNode, webNode, 'syn-flood', emptyAcls);
      expect(res.blocked).toBe(false);
      expect(res.packetsSent).toBeGreaterThan(0);
      expect(res.packetsDropped).toBe(0);
      expect(res.logs.some((l) => l.includes('COMPROMISE'))).toBe(true);
    });

    it('blocks simulated attack traffic when matching DENY ACL rule is active', () => {
      const denyRule: RangeAclRule = {
        id: 'rule-test-1',
        action: 'DENY',
        srcIp: attackerNode.ip,
        dstPort: '80',
        protocol: 'TCP',
        description: 'Drop external HTTP probes',
      };

      const res = runRangeSimulation(attackerNode, webNode, 'syn-flood', [denyRule]);
      expect(res.blocked).toBe(true);
      expect(res.packetsDropped).toBe(120);
      expect(res.blockReason).toContain('Matched ACL Deny Rule');
      expect(res.logs.some((l) => l.includes('Traffic DROPPED by ACL Rule'))).toBe(true);
    });
  });
});
