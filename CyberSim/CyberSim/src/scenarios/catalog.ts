import { Scenario } from '@/engine/types';
import { dummyDemoScenario } from './dummy-demo';
import { sqliScenario } from './sqli';
import { xssScenario } from './xss';
import { csrfScenario } from './csrf';
import { sessionHijackingScenario } from './session-hijacking';
import { idorScenario } from './idor';
import { commandInjectionScenario } from './command-injection';
import { pathTraversalScenario } from './path-traversal';
import { bruteForceScenario } from './brute-force';

// Network Labs (Phase 5)
import { portScanScenario } from './port-scan';
import { packetSniffingScenario } from './packet-sniffing';
import { arpSpoofingScenario } from './arp-spoofing';
import { dnsSpoofingScenario } from './dns-spoofing';
import { synFloodScenario } from './syn-flood';
import { sslStrippingScenario } from './ssl-stripping';

// Social, System & Crypto Labs (Phase 7)
import { phishingScenario } from './phishing';
import { fakeLoginScenario } from './fake-login';
import { bufferOverflowScenario } from './buffer-overflow';
import { ransomwareScenario } from './ransomware';
import { lateralMovementScenario } from './lateral-movement';
import { privilegeEscalationScenario } from './privilege-escalation';
import { keyloggerTrojanScenario } from './keylogger-trojan';
import { passwordCrackingScenario } from './password-cracking';
import { hashCrackingScenario } from './hash-cracking';
import { paddingOracleScenario } from './padding-oracle';

export {
  dummyDemoScenario,
  sqliScenario,
  xssScenario,
  csrfScenario,
  sessionHijackingScenario,
  idorScenario,
  commandInjectionScenario,
  pathTraversalScenario,
  bruteForceScenario,
  portScanScenario,
  packetSniffingScenario,
  arpSpoofingScenario,
  dnsSpoofingScenario,
  synFloodScenario,
  sslStrippingScenario,
  phishingScenario,
  fakeLoginScenario,
  bufferOverflowScenario,
  ransomwareScenario,
  lateralMovementScenario,
  privilegeEscalationScenario,
  keyloggerTrojanScenario,
  passwordCrackingScenario,
  hashCrackingScenario,
  paddingOracleScenario,
};

/**
 * Full Lab Catalog from Section 9
 */
export const scenarioCatalog: Scenario[] = [
  // Web Labs (Phases 3-4)
  sqliScenario,
  xssScenario,
  csrfScenario,
  sessionHijackingScenario,
  idorScenario,
  commandInjectionScenario,
  pathTraversalScenario,
  bruteForceScenario,

  // Network Labs (Phase 5)
  portScanScenario,
  packetSniffingScenario,
  arpSpoofingScenario,
  dnsSpoofingScenario,
  synFloodScenario,
  sslStrippingScenario,

  // Social Engineering Labs (Phase 7)
  phishingScenario,
  fakeLoginScenario,

  // System & Malware Concepts Labs (Phase 7)
  bufferOverflowScenario,
  ransomwareScenario,
  lateralMovementScenario,
  privilegeEscalationScenario,
  keyloggerTrojanScenario,

  // Cryptography Labs (Phase 7)
  passwordCrackingScenario,
  hashCrackingScenario,
  paddingOracleScenario,
];
