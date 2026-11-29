export interface LogEntry {
  timestamp: string;
  source: string;
  level: 'INFO' | 'WARN' | 'ALERT';
  ip: string;
  method?: string;
  endpoint?: string;
  status?: number;
  message: string;
}

export interface LogAnalysisLab {
  id: string;
  title: string;
  category: string;
  difficulty: 'beginner' | 'intermediate' | 'advanced';
  summary: string;
  scenarioContext: string;
  logs: LogEntry[];
  questions: {
    id: string;
    prompt: string;
    options: string[];
    correctAnswerIndex: number;
    explanation: string;
  }[];
}

export const logAnalysisLabs: LogAnalysisLab[] = [
  {
    id: 'soc-web-breach',
    title: 'Web Server & Authentication Breach Triage',
    category: 'Web Security / Incident Triage',
    difficulty: 'intermediate',
    summary:
      'Analyze raw NGINX access logs and auth.log entries to identify an active reconnaissance scan, determine the initial SQL injection compromise vector, and select perimeter containment rules.',
    scenarioContext:
      'At 14:22 UTC, the SOC SIEM alerted on a spike in HTTP 500 errors followed by anomalous administrator account activity from an external ASN. Investigate the web server access logs below to identify the adversary and determine containment.',
    logs: [
      { timestamp: '2026-11-24 14:15:02', source: 'nginx-access', level: 'INFO', ip: '10.0.0.15', method: 'GET', endpoint: '/index.html', status: 200, message: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
      { timestamp: '2026-11-24 14:15:45', source: 'nginx-access', level: 'WARN', ip: '198.51.100.44', method: 'GET', endpoint: '/robots.txt', status: 404, message: 'Nikto/2.1.6 Automated Vulnerability Scanner' },
      { timestamp: '2026-11-24 14:16:12', source: 'nginx-access', level: 'WARN', ip: '198.51.100.44', method: 'GET', endpoint: '/admin/', status: 401, message: 'Unauthorized directory access probe' },
      { timestamp: '2026-11-24 14:16:30', source: 'nginx-access', level: 'WARN', ip: '198.51.100.44', method: 'GET', endpoint: '/api/v1/auth/login', status: 200, message: 'Target login endpoint discovered' },
      { timestamp: '2026-11-24 14:17:05', source: 'nginx-access', level: 'ALERT', ip: '198.51.100.44', method: 'POST', endpoint: "/api/v1/auth/login?user=admin'--", status: 500, message: 'SQLite syntax error: unclosed quote' },
      { timestamp: '2026-11-24 14:17:42', source: 'nginx-access', level: 'ALERT', ip: '198.51.100.44', method: 'POST', endpoint: "/api/v1/auth/login?user=' OR '1'='1' --", status: 200, message: 'AUTHENTICATION BYPASS: Issued session token for user admin' },
      { timestamp: '2026-11-24 14:18:15', source: 'auth-log', level: 'ALERT', ip: '198.51.100.44', method: 'SESSION', endpoint: '/auth/session', status: 200, message: 'Privilege grant: user admin logged in from external IP 198.51.100.44' },
      { timestamp: '2026-11-24 14:18:50', source: 'nginx-access', level: 'ALERT', ip: '198.51.100.44', method: 'GET', endpoint: '/api/v1/admin/users/export', status: 200, message: 'Data Exfiltration: Exported 14,200 user records (4.2 MB)' },
      { timestamp: '2026-11-24 14:20:10', source: 'nginx-access', level: 'INFO', ip: '10.0.0.22', method: 'GET', endpoint: '/dashboard', status: 200, message: 'Internal employee browsing dashboard' },
    ],
    questions: [
      {
        id: 'q1',
        prompt: 'What is the external IP address of the threat actor responsible for the breach?',
        options: ['10.0.0.15', '198.51.100.44', '10.0.0.22', '127.0.0.1'],
        correctAnswerIndex: 1,
        explanation: '198.51.100.44 initiated vulnerability scanning (Nikto), executed SQL injection probes, and exfiltrated user records.',
      },
      {
        id: 'q2',
        prompt: 'Which specific vulnerability and exploit vector was leveraged to bypass authentication at 14:17:42?',
        options: [
          'Cross-Site Scripting (XSS) via User-Agent header',
          'SQL Injection Tautology Bypass (\' OR \'1\'=\'1\' --)',
          'Path Traversal reading /etc/shadow',
          'Brute force dictionary attack against SSH',
        ],
        correctAnswerIndex: 1,
        explanation: 'The request at 14:17:42 supplied "\' OR \'1\'=\'1\' --", which evaluated to TRUE and returned HTTP 200 with an admin session token.',
      },
      {
        id: 'q3',
        prompt: 'Which immediate containment action should the SOC analyst execute first?',
        options: [
          'Restart the web server without saving logs',
          'Block IP 198.51.100.44 at the perimeter firewall and invalidate all active administrator session tokens',
          'Send an email to the attacker asking them to stop',
          'Delete the users export endpoint permanently',
        ],
        correctAnswerIndex: 1,
        explanation: 'Immediately blocking the attacker IP stops active exfiltration, and revoking active admin tokens invalidates their stolen session.',
      },
    ],
  },
  {
    id: 'soc-c2-lateral',
    title: 'Suspicious C2 Beaconing & Lateral Movement Triage',
    category: 'Network & Endpoint Security / Threat Hunting',
    difficulty: 'advanced',
    summary:
      'Investigate DNS queries, Windows Sysmon process events, and firewall egress connections to identify a covert keylogger C2 beacon and lateral Pass-the-Hash movement.',
    scenarioContext:
      'The EDR console flagged an anomalous high-frequency outbound connection on port 8443 originating from an endpoint in the Finance subnet. Correlate endpoint telemetry with DNS logs to determine patient zero and the lateral pivot path.',
    logs: [
      { timestamp: '2026-11-24 09:00:15', source: 'sysmon-process', level: 'INFO', ip: '10.0.1.45', message: 'Process Create: explorer.exe spawned outlook.exe (PID 2104)' },
      { timestamp: '2026-11-24 09:02:40', source: 'sysmon-process', level: 'ALERT', ip: '10.0.1.45', message: 'Process Create: outlook.exe spawned update_helper.exe from %AppData%\\Roaming (PID 4820)' },
      { timestamp: '2026-11-24 09:02:45', source: 'sysmon-hook', level: 'ALERT', ip: '10.0.1.45', message: 'API Call: update_helper.exe installed global WH_KEYBOARD_LL hook procedure' },
      { timestamp: '2026-11-24 09:03:10', source: 'dns-resolver', level: 'WARN', ip: '10.0.1.45', message: 'DNS Query: c2-updater-sync.xyz resolved to 203.0.113.88 (TTL 60s)' },
      { timestamp: '2026-11-24 09:03:12', source: 'firewall-egress', level: 'ALERT', ip: '10.0.1.45', message: 'TCP Connection: 10.0.1.45:49182 -> 203.0.113.88:8443 (Periodic 30s C2 beacon)' },
      { timestamp: '2026-11-24 09:12:00', source: 'sysmon-lsass', level: 'ALERT', ip: '10.0.1.45', message: 'LSASS Memory Read: update_helper.exe dumped process memory of lsass.exe (PID 652)' },
      { timestamp: '2026-11-24 09:15:22', source: 'windows-security', level: 'ALERT', ip: '10.0.1.45', message: 'Lateral Auth: Outbound SMB (Port 445) to 10.0.1.50 using account SVC_BACKUP (NTLM PtH)' },
      { timestamp: '2026-11-24 09:16:01', source: 'windows-security', level: 'ALERT', ip: '10.0.1.50', message: 'Logon Event: Successful network logon for SVC_BACKUP on Domain Controller 10.0.1.50' },
    ],
    questions: [
      {
        id: 'q1',
        prompt: 'Which internal host was the patient zero for initial malware detonation?',
        options: ['10.0.1.50 (CORP-DC01)', '10.0.1.45 (WS-FIN-04)', '203.0.113.88', '10.0.0.1'],
        correctAnswerIndex: 1,
        explanation: '10.0.1.45 executed the malicious update_helper.exe payload from Outlook at 09:02:40.',
      },
      {
        id: 'q2',
        prompt: 'What is the destination domain and port used for Command & Control (C2) beaconing?',
        options: [
          'c2-updater-sync.xyz on port 8443',
          'outlook.office.com on port 443',
          '203.0.113.88 on port 53',
          'corp-dc.internal on port 445',
        ],
        correctAnswerIndex: 0,
        explanation: 'DNS resolved c2-updater-sync.xyz to 203.0.113.88, and firewall egress logged periodic 30-second beacons to port 8443.',
      },
      {
        id: 'q3',
        prompt: 'Which compromised service account and technique were used to move laterally to the Domain Controller?',
        options: [
          'Kerberos Golden Ticket with user krbtgt',
          'Pass-the-Hash over SMB (port 445) using account SVC_BACKUP',
          'Brute force dictionary attack against RDP',
          'DNS cache poisoning on port 53',
        ],
        correctAnswerIndex: 1,
        explanation: 'Sysmon logged LSASS dumping followed by NTLM Pass-the-Hash authentication to 10.0.1.50:445 using SVC_BACKUP.',
      },
    ],
  },
];
