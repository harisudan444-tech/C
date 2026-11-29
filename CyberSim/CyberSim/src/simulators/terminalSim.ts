export interface TerminalNetState {
  targetIp: string;
  attackerIp: string;
  gatewayIp: string;
  blockedPorts: number[];
  bannedIps: string[];
  ufwEnabled: boolean;
  services: { port: number; name: string; version: string; defaultOpen: boolean }[];
  authLogs: string[];
}

export const initialTerminalNetState: TerminalNetState = {
  targetIp: '192.168.1.50',
  attackerIp: '192.168.1.100',
  gatewayIp: '192.168.1.1',
  blockedPorts: [],
  bannedIps: [],
  ufwEnabled: true,
  services: [
    { port: 22, name: 'ssh', version: 'OpenSSH 8.9p1 Ubuntu', defaultOpen: true },
    { port: 80, name: 'http', version: 'nginx/1.22.0 (Ubuntu)', defaultOpen: true },
    { port: 443, name: 'https', version: 'nginx/1.22.0 (SSL)', defaultOpen: true },
    { port: 3306, name: 'mysql', version: 'MySQL 8.0.35', defaultOpen: false },
  ],
  authLogs: [
    'Nov 24 14:10:02 prod-srv sshd[1240]: Server listening on 0.0.0.0 port 22.',
    'Nov 24 14:12:15 prod-srv systemd[1]: Started The NGINX HTTP and reverse proxy server.',
  ],
};

export interface CommandExecutionResult {
  output: string;
  newState: TerminalNetState;
}

export function executeTerminalCommand(
  role: 'attacker' | 'defender',
  commandLine: string,
  state: TerminalNetState
): CommandExecutionResult {
  const trimmed = commandLine.trim();
  if (!trimmed) {
    return { output: '', newState: state };
  }

  const parts = trimmed.split(/\s+/);
  const cmd = parts[0].toLowerCase();
  const args = parts.slice(1);

  const updatedState: TerminalNetState = {
    ...state,
    blockedPorts: [...state.blockedPorts],
    bannedIps: [...state.bannedIps],
    authLogs: [...state.authLogs],
  };

  // -------------------------------------------------------------
  // Red Team (Attacker) Commands
  // -------------------------------------------------------------
  if (role === 'attacker') {
    const isAttackerBanned = updatedState.bannedIps.includes(updatedState.attackerIp);

    if (cmd === 'help') {
      return {
        output: `CYBERSIM RED TEAM OFFENSIVE TOOLKIT
Available commands:
  ifconfig                   - Display local network interface configuration
  ping <ip>                  - Send ICMP echo requests to target host
  nmap -sV <ip>              - Perform TCP SYN service and version scan
  curl <url>                 - Perform HTTP GET/POST request with payloads
  hydra -l <user> -P <w> <ip>- Launch dictionary brute-force attack against SSH
  arpspoof <ip>              - Poison gateway ARP cache for Man-in-the-Middle
  tcpdump -i eth0            - Monitor live virtual network frame traffic
  clear                      - Clear terminal output
  help                       - Show this reference menu`,
        newState: state,
      };
    }

    if (cmd === 'ifconfig') {
      return {
        output: `eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet ${state.attackerIp}  netmask 255.255.255.0  broadcast 192.168.1.255
        ether 00:0c:29:aa:bb:cc  txqueuelen 1000  (Ethernet)
        RX packets 2841  bytes 314052 (306.6 KB)
        TX packets 1920  bytes 184510 (180.1 KB)`,
        newState: state,
      };
    }

    if (cmd === 'ping') {
      const target = args[0] || state.targetIp;
      if (isAttackerBanned) {
        return {
          output: `PING ${target} (${target}) 56(84) bytes of data.
From ${state.gatewayIp} icmp_seq=1 Destination Host Prohibited (Firewall DROP)
From ${state.gatewayIp} icmp_seq=2 Destination Host Prohibited (Firewall DROP)
From ${state.gatewayIp} icmp_seq=3 Destination Host Prohibited (Firewall DROP)

--- ${target} ping statistics ---
3 packets transmitted, 0 received, +3 errors, 100% packet loss`,
          newState: state,
        };
      }
      return {
        output: `PING ${target} (${target}) 56(84) bytes of data.
64 bytes from ${target}: icmp_seq=1 ttl=64 time=0.482 ms
64 bytes from ${target}: icmp_seq=2 ttl=64 time=0.395 ms
64 bytes from ${target}: icmp_seq=3 ttl=64 time=0.412 ms

--- ${target} ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2004ms
rtt min/avg/max/mdev = 0.395/0.429/0.482/0.038 ms`,
        newState: state,
      };
    }

    if (cmd === 'nmap') {
      const target = args.find((a) => !a.startsWith('-')) || state.targetIp;

      if (isAttackerBanned) {
        return {
          output: `Starting Nmap 7.94 ( https://nmap.org )
Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn
Nmap done: 1 IP address (0 hosts up) scanned in 2.05 seconds`,
          newState: state,
        };
      }

      const rows: string[] = [];
      state.services.forEach((s) => {
        const isBlocked = updatedState.blockedPorts.includes(s.port);
        let portState = s.defaultOpen ? 'open' : 'closed';
        if (isBlocked) portState = 'filtered';

        rows.push(`${s.port}/tcp`.padEnd(10) + portState.padEnd(12) + s.name.padEnd(10) + s.version);
      });

      return {
        output: `Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-24 14:35 UTC
Nmap scan report for ${target}
Host is up (0.00045s latency).
Not shown: 996 closed tcp ports (reset)
PORT      STATE       SERVICE   VERSION
${rows.join('\n')}

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 1.42 seconds`,
        newState: state,
      };
    }

    if (cmd === 'curl') {
      const url = args.find((a) => !a.startsWith('-')) || `http://${state.targetIp}/`;
      const isPort80Blocked = updatedState.blockedPorts.includes(80);

      if (isAttackerBanned || isPort80Blocked) {
        return {
          output: `curl: (7) Failed to connect to ${state.targetIp} port 80 after 2041 ms: Connection refused / Packet dropped by firewall`,
          newState: state,
        };
      }

      if (url.includes("'") || url.includes("UNION") || url.includes("1=1")) {
        return {
          output: `HTTP/1.1 200 OK
Server: nginx/1.22.0
Content-Type: application/json; charset=utf-8
Set-Cookie: session_id=sess_admin_injected_root; Path=/

{"status":"authenticated","user":"admin","role":"administrator","message":"Welcome administrator! SQL injection bypass succeeded."}`,
          newState: state,
        };
      }

      return {
        output: `HTTP/1.1 200 OK
Server: nginx/1.22.0
Content-Type: text/html; charset=utf-8
Content-Length: 421

<!DOCTYPE html>
<html>
  <head><title>CorpPortal Internal Home</title></head>
  <body>
    <h1>Welcome to CorpPortal Production App</h1>
    <p>Authorized personnel only. All access is logged to /var/log/auth.log.</p>
  </body>
</html>`,
        newState: state,
      };
    }

    if (cmd === 'hydra') {
      const isPort22Blocked = updatedState.blockedPorts.includes(22);

      if (isAttackerBanned || isPort22Blocked) {
        return {
          output: `Hydra v9.5 (c) 2023 by van Hauser/THC - Please do not use in military or secret places.
[DATA] max 16 tasks per 1 target, overall 16 tasks, 5 login tries (l:1/p:5), ~1 tries per task
[ERROR] Child with pid 1409 terminating, could not connect to ssh://${state.targetIp}:22 - Connection refused or dropped by host firewall.
0 of 1 target completed, 0 valid password found`,
          newState: state,
        };
      }

      // Record brute-force attempts in auth.log
      const logTime = new Date().toISOString().slice(11, 19);
      updatedState.authLogs.push(
        `Nov 24 ${logTime} prod-srv sshd[${Math.floor(Math.random() * 8000 + 1000)}]: Failed password for admin from ${state.attackerIp} port 49120 ssh2`,
        `Nov 24 ${logTime} prod-srv sshd[${Math.floor(Math.random() * 8000 + 1000)}]: Failed password for admin from ${state.attackerIp} port 49122 ssh2`,
        `Nov 24 ${logTime} prod-srv sshd[${Math.floor(Math.random() * 8000 + 1000)}]: Failed password for admin from ${state.attackerIp} port 49124 ssh2`
      );

      return {
        output: `Hydra v9.5 (c) 2023 by van Hauser/THC - Please do not use in military or secret places.
[DATA] max 16 tasks per 1 target, overall 16 tasks, 5 login tries (l:1/p:5), ~1 tries per task
[ATTEMPT] target ${state.targetIp} - login "admin" - password "123456" - 1 of 5
[ATTEMPT] target ${state.targetIp} - login "admin" - password "password" - 2 of 5
[ATTEMPT] target ${state.targetIp} - login "admin" - password "admin123" - 3 of 5
[22][ssh] host: ${state.targetIp}   login: admin   password: sup3r_s3cr3t_p@ss
1 of 1 target successfully completed, 1 valid password found`,
        newState: updatedState,
      };
    }

    if (cmd === 'arpspoof') {
      return {
        output: `00:0c:29:aa:bb:cc (Attacker) -> Tell ${state.targetIp} that ${state.gatewayIp} is at 00:0c:29:aa:bb:cc
00:0c:29:aa:bb:cc (Attacker) -> Tell ${state.gatewayIp} that ${state.targetIp} is at 00:0c:29:aa:bb:cc
[*] Poisoning ARP caches on subnet 192.168.1.0/24... Press Ctrl+C to stop.`,
        newState: state,
      };
    }

    if (cmd === 'tcpdump') {
      return {
        output: `tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
14:35:10.102 IP ${state.attackerIp}.49120 > ${state.targetIp}.22: Flags [S], seq 3891024, win 64240
14:35:10.103 IP ${state.targetIp}.22 > ${state.attackerIp}.49120: Flags [S.], seq 8419201, ack 3891025
14:35:10.104 IP ${state.attackerIp}.49120 > ${state.targetIp}.22: Flags [.], ack 1
3 packets captured, 3 packets received by filter`,
        newState: state,
      };
    }

    return {
      output: `bash: ${cmd}: command not found. Type 'help' to view available offensive tools.`,
      newState: state,
    };
  }

  // -------------------------------------------------------------
  // Blue Team (Defender) Commands
  // -------------------------------------------------------------
  if (role === 'defender') {
    if (cmd === 'help') {
      return {
        output: `CYBERSIM BLUE TEAM DEFENDER TOOLKIT
Available commands:
  ufw status                 - Check stateful firewall status and rule list
  ufw deny <port>            - Block incoming traffic on specified port
  ufw allow <port>           - Re-allow incoming traffic on specified port
  iptables -A INPUT -p tcp --dport <port> -j DROP - Drop raw packets on port
  fail2ban-client status     - Display active jail status and banned IP addresses
  fail2ban-client set sshd banip <ip>   - Manually ban an adversary IP address
  fail2ban-client set sshd unbanip <ip> - Unban an adversary IP address
  netstat -tulnp             - Show all listening TCP/UDP sockets
  tail /var/log/auth.log     - View real-time authentication audit telemetry
  reset-net                  - Restore default baseline network configuration
  clear                      - Clear terminal output
  help                       - Show this reference menu`,
        newState: state,
      };
    }

    if (cmd === 'ufw') {
      const sub = args[0]?.toLowerCase();
      if (sub === 'status') {
        const rulesList = updatedState.blockedPorts
          .map((p) => `${p}/tcp`.padEnd(16) + 'DENY'.padEnd(12) + 'Anywhere')
          .join('\n');

        return {
          output: `Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
80/tcp                     ALLOW       Anywhere
443/tcp                    ALLOW       Anywhere
${rulesList || '(No custom deny rules currently loaded)'}`,
          newState: state,
        };
      }

      if (sub === 'deny') {
        const portNum = parseInt(args[1], 10);
        if (isNaN(portNum)) {
          return { output: 'ERROR: Specify a valid numerical port (e.g. ufw deny 80)', newState: state };
        }
        if (!updatedState.blockedPorts.includes(portNum)) {
          updatedState.blockedPorts.push(portNum);
        }
        return {
          output: `Rule added\nRule added (v6)\n[FIREWALL] Port ${portNum}/tcp successfully DENIED in iptables filter table.`,
          newState: updatedState,
        };
      }

      if (sub === 'allow') {
        const portNum = parseInt(args[1], 10);
        updatedState.blockedPorts = updatedState.blockedPorts.filter((p) => p !== portNum);
        return {
          output: `Rule updated\n[FIREWALL] Port ${portNum}/tcp set to ALLOW.`,
          newState: updatedState,
        };
      }

      return { output: 'Usage: ufw status | ufw deny <port> | ufw allow <port>', newState: state };
    }

    if (cmd === 'iptables') {
      const dportIdx = args.indexOf('--dport');
      if (dportIdx !== -1 && args[dportIdx + 1]) {
        const portNum = parseInt(args[dportIdx + 1], 10);
        if (!isNaN(portNum) && !updatedState.blockedPorts.includes(portNum)) {
          updatedState.blockedPorts.push(portNum);
          return {
            output: `[IPTABLES] Added rule to INPUT chain: -p tcp --dport ${portNum} -j DROP`,
            newState: updatedState,
          };
        }
      }
      return { output: '[IPTABLES] Rule applied to kernel Netfilter stack.', newState: state };
    }

    if (cmd === 'fail2ban-client') {
      const sub = args[0]?.toLowerCase();
      if (sub === 'status') {
        return {
          output: `Status
|- Number of jail:      1
\`- Jail list:          sshd

Status for the jail: sshd
|- Filter
|  |- Currently failed: 3
|  |- Total failed:     ${updatedState.authLogs.length}
\`- Actions
   |- Currently banned: ${updatedState.bannedIps.length}
   |- Total banned:     ${updatedState.bannedIps.length}
   \`- Banned IP list:  ${updatedState.bannedIps.join(' ') || '(none)'}`,
          newState: state,
        };
      }

      if (args[1] === 'sshd' && args[2] === 'banip') {
        const targetIp = args[3];
        if (targetIp && !updatedState.bannedIps.includes(targetIp)) {
          updatedState.bannedIps.push(targetIp);
          return {
            output: `[FAIL2BAN] Successfully banned ${targetIp} in jail sshd. Netfilter REJECT rule inserted.`,
            newState: updatedState,
          };
        }
      }

      if (args[1] === 'sshd' && args[2] === 'unbanip') {
        const targetIp = args[3];
        updatedState.bannedIps = updatedState.bannedIps.filter((ip) => ip !== targetIp);
        return {
          output: `[FAIL2BAN] Successfully unbanned ${targetIp}.`,
          newState: updatedState,
        };
      }

      return { output: 'Usage: fail2ban-client status | fail2ban-client set sshd banip <ip>', newState: state };
    }

    if (cmd === 'netstat') {
      return {
        output: `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name    
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1240/sshd: /usr/sbi 
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      892/nginx: master p 
tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      892/nginx: master p 
tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      1504/mysqld         `,
        newState: state,
      };
    }

    if (cmd === 'tail') {
      return {
        output: updatedState.authLogs.slice(-10).join('\n') || 'Log file is empty.',
        newState: state,
      };
    }

    if (cmd === 'reset-net') {
      return {
        output: '[RESET] Restored default firewall rules, unbanned all IPs, flushed iptables.',
        newState: initialTerminalNetState,
      };
    }

    return {
      output: `bash: ${cmd}: command not found. Type 'help' to view defender administration tools.`,
      newState: state,
    };
  }

  return { output: `Command not recognized.`, newState: state };
}
