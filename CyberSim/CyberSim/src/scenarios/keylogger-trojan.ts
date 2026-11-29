import { Scenario } from '@/engine/types';
import { simulateKeyloggerTrojan } from '@/simulators/systemSim';

export const keyloggerTrojanScenario: Scenario = {
  id: 'keylogger-trojan',
  title: 'Keylogger & Trojan Behavioral Detection',
  category: 'system',
  difficulty: 'intermediate',
  mode: 'G',
  tags: {
    owasp: 'A07:2021-Identification and Authentication Failures',
    mitre: 'T1056.001',
    cwe: 'CWE-506',
  },
  summary:
    'Detect a covert Trojan keylogger executing under a disguised process name by analyzing global Windows API keyboard hooks and outbound C2 telemetry beacons.',
  lesson: {
    concept: `
### What is a Trojan Keylogger?
A Trojan keylogger is covert malware designed to record every keystroke entered by a user—including passwords, credit card numbers, and private messages—and periodically exfiltrate this sensitive data to an attacker-controlled Command and Control (C2) server.

---

### Detection Vectors
1. **API Hooking**: On Windows, keyloggers typically call \`SetWindowsHookEx\` with the \`WH_KEYBOARD_LL\` parameter to intercept keystrokes before applications receive them.
2. **Process Masquerading**: Malware disguises its filename and process description, impersonating legitimate system components like \`svchost.exe\`, \`calc.exe\`, or \`update_helper.exe\`.
3. **C2 Beacon Telemetry**: Keyloggers generate periodic outbound network traffic (beacons) on non-standard ports to exfiltrate captured keystroke logs.
    `,
    steps: [
      {
        id: 's1',
        title: 'Launch Trojan Process',
        body: 'Execute the disguised `update_helper.exe` payload in the Process stage.',
      },
      {
        id: 's2',
        title: 'Inspect Low-Level Keyboard Hooks',
        body: 'Observe the process calling SetWindowsHookExW(WH_KEYBOARD_LL) to record keystrokes.',
      },
      {
        id: 's3',
        title: 'Analyze Outbound C2 Beacons',
        body: 'Check the Log Viewer: without egress firewalls, the malware transmits captured passwords to c2-bad.internal:8443.',
      },
      {
        id: 's4',
        title: 'Activate EDR Behavioral Monitoring & Egress Filtering',
        body: 'Toggle EDR Process Behavioral Monitoring or Egress C2 Filtering in Defense Controls to detect and quarantine the malware.',
      },
    ],
    hints: [
      'Look for unsigned binaries registering global system hooks.',
      'EDR agents monitor behavioral API call sequences rather than relying solely on static file hashes.',
      'Egress filtering prevents infected machines from communicating with unauthorized C2 servers.',
    ],
    glossary: {
      'Keylogger': 'Hardware or software that records all keystrokes typed by a computer user.',
      'Trojan': 'A type of malware that disguises itself as legitimate software to deceive users into installing it.',
      'Command and Control (C2)': 'The centralized server infrastructure threat actors use to control compromised devices.',
      'EDR': 'Endpoint Detection and Response, an integrated security tool monitoring endpoint events to detect threats.',
    },
    caseStudy: {
      title: 'Agent Tesla Infostealer Campaigns (2020)',
      summary:
        'Agent Tesla, an advanced .NET keylogger and remote access trojan (RAT), was delivered via COVID-19 phishing campaigns to steal credentials from web browsers, email clients, and VPN portals across thousands of enterprises worldwide.',
    },
  },
  target: {
    type: 'web',
    config: {
      processName: 'update_helper.exe (PID 4820)',
      path: '%AppData%\\Roaming\\update_helper.exe',
      hookType: 'WH_KEYBOARD_LL',
    },
  },
  attack: {
    inputs: [
      {
        id: 'c2Server',
        label: 'C2 Exfiltration Address',
        type: 'text',
        placeholder: 'e.g. c2-bad.internal:8443',
        defaultValue: 'c2-bad.internal:8443',
      },
    ],
    run: (input, defenses) => simulateKeyloggerTrojan(input, defenses),
    successCondition: (res) => res.success,
    events: [],
  },
  defenses: [
    {
      id: 'edr-monitoring',
      name: 'EDR Behavioral Process Monitoring',
      description: 'Monitors endpoint API calls in real time and terminates unsigned binaries attempting low-level hooks.',
      effect: 'Detects anomalous keyboard hook and kills the trojan process.',
    },
    {
      id: 'egress-filtering',
      name: 'Strict Firewall Egress C2 Filtering',
      description: 'Restricts outbound traffic to whitelisted business ports and blocks malicious C2 destinations.',
      effect: 'Drops exfiltration attempts, preventing credentials from leaving the network.',
    },
  ],
  codeCompare: {
    language: 'csharp',
    vulnerable: `// MALICIOUS TROJAN HOOK: Hooks all keyboard events system-wide
IntPtr hookId = SetWindowsHookEx(WH_KEYBOARD_LL, (code, wParam, lParam) => {
  if (code >= 0 && wParam == (IntPtr)WM_KEYDOWN) {
    int vkCode = Marshal.ReadInt32(lParam);
    LogKeystroke((Keys)vkCode); // Intercepts passwords!
  }
  return CallNextHookEx(hookId, code, wParam, lParam);
}, GetModuleHandle(Process.GetCurrentProcess().MainModule.ModuleName), 0);`,
    fixed: `// DEFENDED: Windows Application Control (WDAC) & EDR Behavioral Guard
// Enforces signed binary policy and prevents unapproved user-space hooking
[SecurityCritical]
public static void VerifyProcessIntegrity() {
  if (!IsCryptographicallySignedByTrustedVendor()) {
    throw new SecurityException("Untrusted binary blocked by Windows Defender Application Control.");
  }
}`,
  },
  explainer: {
    whyItWorked:
      'The trojan disguised itself as a legitimate updater and installed a low-level keyboard hook (WH_KEYBOARD_LL). Because no behavioral EDR was active and the network permitted outbound traffic on port 8443, the malware captured keystrokes and exfiltrated them.',
    howDefenseHelps:
      'EDR behavioral monitoring flags unsigned binaries attempting API hooks on the input stream and terminates the process immediately. Egress filtering blocks unauthorized outbound connections to unknown C2 IP addresses.',
  },
  quiz: [
    {
      question: 'Which Windows API function is commonly abused by software keyloggers to record keystrokes across all applications?',
      options: ['CreateWindowEx', 'SetWindowsHookEx', 'VirtualAlloc', 'RegOpenKeyEx'],
      answer: 1,
      explanation: 'SetWindowsHookEx with WH_KEYBOARD_LL installs an application-defined hook procedure that monitors low-level keyboard input events throughout the system.',
    },
  ],
};
