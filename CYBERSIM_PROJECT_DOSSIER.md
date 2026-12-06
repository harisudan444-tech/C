# CyberSim — Comprehensive Technical Dossier & Architectural Reference

> **Purpose of Document:** This technical dossier provides a complete, codebase-grounded reference for **CyberSim**, an interactive full-stack cybersecurity attack, defense, and live cyber-range training platform. Every file path, database column, REST endpoint, WebSocket frame, isolation boundary, scenario template, and test metric documented here is derived directly from the CyberSim repository (`c:\CyberSim`). It is structured so a research author or AI writing assistant can produce an IEEE/ACM-style conference paper, journal article, or capstone thesis from scratch without inventing unimplemented details.

---

## 1. Executive Summary & Problem Statement

### 1.1 Project Identification
- **Project Name:** CyberSim — Interactive Cybersecurity Attack & Defense Simulator
- **Repository Root:** `c:\CyberSim`
- **Core Objective:** Enable learners to execute offensive security techniques safely inside deterministic, client-isolated sandboxes, apply and verify defensive remediations, battle in real-time Red vs. Blue WebSocket cyber ranges, and author custom multi-domain scenarios—without generating live hostile network traffic or risking server-side Remote Code Execution (RCE).
- **Target Audience:**
  1. **Undergraduate & Graduate Cybersecurity Students:** Learning the causal mechanics of vulnerabilities through a deterministic 4-step **Learn → Attack → Defend → Compare** pedagogical loop.
  2. **SOC Analysts & Junior Incident Responders:** Practicing SIEM alert triage, log correlation, firewall/ACL rule authoring, and Incident Response (IR) containment.
  3. **Cybersecurity Instructors & Lab Authors:** Authoring custom Wasm code-patching labs, multi-stage attack labs, and Red vs. Blue arena scenarios, distributing cohort assignment bundles, and exporting mastery analytics.

### 1.2 Pedagogical Gap Addressed
Traditional cybersecurity education relies on two polar extremes, each with significant operational and pedagogical limitations:
1. **Static Capture-The-Flag (CTF) Platforms:** Present opaque vulnerable targets where learners submit flags without step-by-step causal visibility, architectural visualization, or defensive code remediation verification.
2. **Heavyweight Virtual Machine (VM) Cyber Ranges:** Require substantial host RAM/CPU, slow provisioning times, complex VPN/orchestration maintenance, and introduce lateral-movement or container-escape operational risks when executing untrusted student code on shared infrastructure.

**CyberSim** bridges this gap by combining:
- **Zero-Provisioning In-Browser Sandboxing:** `sql.js` (SQLite compiled to WebAssembly), `quickjs-emscripten` (QuickJS compiled to WebAssembly inside a dedicated Web Worker with `16 MB` heap and `1500 ms` execution caps), and `sandbox` + `srcdoc` `iframe` isolation.
- **Deterministic Step-Controllable Visualization:** Paired attack/defense timeline playback (`VizEvent` engine), React Flow topology graphs, stack memory layouts, and Monaco Editor vulnerable-vs-patched diffs.
- **Lightweight Real-Time Multiplayer & Telemetry:** A single Node.js 24 (`node:sqlite` + Express + `ws`) backend serving REST APIs, JWT/RBAC auth, OpenTelemetry tracing (`X-Trace-Id`), Socratic AI mentorship, and real-time 4-node Red vs. Blue WebSocket battles.

---

## 2. Chronological Evolution & Sprint-by-Sprint Engineering Milestones (Sprints 1–6)

### 2.1 Foundation & Core Pedagogical Platform (Phases 1–9 / Sprint 1)
- **4-Step Learning Loop (`src/pages/Lab.tsx`, `src/engine/stepController.ts`):** Every core lab implements `Learn` (conceptual breakdown, MITRE/CWE tags, glossary tooltips, real-world case studies), `Attack` (payload execution in isolated browser engines), `Defend` (interactive control toggles such as parameterized queries, CSP, CSRF tokens, HSTS, SYN cookies, stack canaries), and `Compare` (side-by-side timeline diff + Monaco code diff + knowledge quiz).
- **25 Built-In Scenario Modules (`src/scenarios/catalog.ts`):** Covers Web Security (8 labs: `sqli`, `xss`, `csrf`, `session-hijacking`, `idor`, `command-injection`, `path-traversal`, `brute-force`), Network Security (6 labs: `port-scan`, `packet-sniffing`, `arp-spoofing`, `dns-spoofing`, `syn-flood`, `ssl-stripping`), Social Engineering (2 labs: `phishing`, `fake-login`), System & Malware Concepts (5 labs: `buffer-overflow`, `ransomware`, `lateral-movement`, `privilege-escalation`, `keylogger-trojan`), Cryptography (3 labs: `password-cracking`, `hash-cracking`, `padding-oracle`), plus `dummy-demo`.
- **Multi-Module Training Surfaces:**
  - **Attack Library (`src/pages/Library.tsx`):** Searchable, domain-filtered catalog with difficulty tags and custom instructor lab integration.
  - **Defender Arena (`src/pages/Defender.tsx`):** Monaco code-patching challenges (`sql`, `xss`, `pathTraversal`), SOC log triage labs (`src/data/logAnalysisData.ts`), and IR containment scenarios (`src/data/irScenarioData.ts`).
  - **Open Sandbox (`src/pages/Sandbox.tsx`):** Free-form Corporate Portal, Network Range, and Security Terminal simulators (`src/simulators/`).
  - **Case Studies (`src/pages/CaseStudies.tsx`), Progress (`src/pages/Progress.tsx`), & Results (`src/pages/Results.tsx`):** Cheat-sheet and completion report generators (`src/utils/cheatSheetGenerator.ts`, `completionReportGenerator.ts`).
- **Multi-Theme Engine (`src/styles/theme.css`, `src/components/CyberBackground.tsx`):** Dynamic `data-theme` switching across `SOC Obsidian`, `Red Team Terminal`, and `Enterprise Light`, while keeping `.code-editor-surface`, `.code-surface`, and `.terminal-surface` dark (`#0a0f1c`) for syntax contrast.
- **Offline-First Persistence (`src/services/apiClient.ts`, `src/store/`):** Zustand stores (`useLabStore.ts`, `useProgressStore.ts`, `useUIStore.ts`) paired with `localStorage` fallback when unauthenticated or offline.

### 2.2 Sprint 2 — API Hardening, Zod Validation & OpenTelemetry Observability
- **Universal Zod Middleware (`backend/middleware/validate.js`):** Centralized `validate({ body, params, query })` wrapper returning structured `400` JSON errors with `issues[]` and `traceId`. Strict environment validation enforces a non-placeholder `JWT_SECRET` of at least 32 characters when `NODE_ENV=production`.
- **OpenTelemetry Tracing (`backend/telemetry/otel.js`):** Configures `BasicTracerProvider` (`service.name: 'cybersim-api'`) with an `InMemoryJsonSpanExporter` (retaining up to 100 recent spans without native binary dependencies). Every HTTP request receives an `X-Trace-Id` response header and per-route latency/error telemetry.
- **Security Controls (`backend/server.js`):** `helmet()` security headers, `express-rate-limit` on `/api/auth/*` (`429` throttling), `bcryptjs` password hashing, `HS256` JWT authentication, Role-Based Access Control (`student`, `instructor`, `admin`), and persistent `audit_logs` querying via `GET /api/admin/telemetry`.

### 2.3 Sprint 3 — AI SOC Co-Pilot (`backend/ai/mentorEngine.js`, `src/components/AICopilotDrawer.tsx`)
- **Dual-Engine Architecture (`POST /api/ai/mentor`):** Protected by JWT auth, Zod validation (`aiMentorSchema`), and a dedicated rate limiter (`20 requests/min`), logging `AI_MENTOR_QUERY` to `audit_logs`.
  - **Online LLM Mode:** Calls Gemini (`gemini-2.5-flash`) when `GEMINI_API_KEY` is present in `backend/.env`.
  - **Deterministic Offline Heuristic Fallback (`analyzeWithHeuristics`):** Guarantees full offline/air-gapped operation by diagnosing XSS, SQLi, Monaco patch code, and firewall ACL rules deterministically.
- **3-Tier Socratic Hint Progression:** `hintLevel: 1` (Conceptual Nudge), `hintLevel: 2` (Technical Vector / Syntax Clue), and `hintLevel: 3` (Guided Remediation Blueprint), preventing raw flag spoofing.

### 2.4 Sprint 4 — Live Red vs. Blue WebSocket Multiplayer Arena (`backend/arena/arenaManager.js`, `src/components/LiveArena.tsx`)
- **Hardened WebSocket Transport (`ws` v8.23.1 on `/ws/arena`):** Shares port `8000` with Express, enforces JWT handshake (`?token=<jwt>`), Zod `discriminatedUnion` message validation, `maxPayload: 32768`, and ping/pong heartbeat cleanup.
- **4-Node Interactive Infrastructure Topology:** Models `edge-waf` → `auth-gateway` → `app-cluster` → `core-vault` with per-node health, compromise status, active Blue shield mitigations, and animated SVG packet beams.
- **Tactical Mechanics:**
  - **Room Matchmaking & Roles:** 6-character room codes (`CYB-XXX`), Red vs. Blue PvP, **Solo vs. AI Bot** (`trainee`, `analyst`, `apt` difficulty; `blitz`, `stealth`, `fortress` personas; telegraphed target warnings on `trainee`), and **Read-Only Spectator Mode**.
  - **Energy Economy & Overcharge:** Red and Blue actions consume regenerating energy; Red supports **Tactical Overcharge** (1.5x damage/score multiplier with matching vector syntax); Blue supports **SIEM Alert Triage** (`triage_alert`) and **Quick-Rule** drops.
  - **After-Action Reports (AAR):** Automatic persistence of match kill-chain timelines as `ReplayPackage` entries in the `replays` SQLite table.

### 2.5 Sprint 5 — Real WebAssembly In-Browser Sandbox (`src/sandbox/`)
- **QuickJS WebAssembly Worker (`wasmWorker.ts`, `wasmRunnerCore.ts`, `wasmEngine.ts`):** Executes untrusted student JavaScript inside a QuickJS Wasm runtime hosted in an isolated Web Worker—completely detached from the browser DOM, `window`, and network.
- **Resource & Infinite-Loop Guardrails:** Enforces a `16 MB` memory limit (`setMemoryLimit(16 * 1024 * 1024)`), `512 KB` max stack size (`setMaxStackSize(512 * 1024)`), and `1500 ms` interrupt deadline (`shouldInterruptAfterDeadline`) with automatic worker termination (`killAndReset()`) on timeout.
- **Virtual Syscall Interception (`PRELUDE_JS`):** Intercepts and logs structured `syscallTrace` entries for `db.query`, `http.request`, `fs.read`, and `jwt.verify` against deterministic in-VM mock data.
- **Live Exploit & Patch Harnesses (`src/sandbox/harnessScenarios.ts`):** 4 pre-built verification harnesses (`sqli-verifier`, `xss-sanitizer`, `jwt-verifier`, `proto-ssrf-guard`) that run both benign functional assertions and adversarial exploit assertions against user-submitted code.

### 2.6 Sprint 6 & Multi-Mode Studio Expansion — Instructor Cyber Range Studio & Docker Deployment
- **Cohort Curriculum & Gradebook (`Instructor.tsx`, `CohortAnalyticsTab.tsx`):** Assignment builder generating shareable Base64 `AssignmentBundle` links (`src/utils/assignmentBundle.ts`), cohort completion tracking, MITRE heatmap aggregation, and CSV Gradebook export.
- **3-Mode Scenario Studio (`ScenarioStudioTab.tsx`, `src/data/scenarioTemplates.ts`):**
  - Supports authoring `wasm-code`, `attack-lab`, and `arena-battle` scenarios across `web`, `network`, `social`, `system`, `crypto`, `cloud`, and `malware`.
  - Ships with **14 one-click multi-domain templates**, domain/mode filter bar, search box, **CVSS v3.1 score & vector** badges, **Forensic Artifacts** (`siemLogs[]`, `packetHexOrSummary`, `sourceCodeSnippet`), **Progressive 3-Stage Kill-Chain Checkpoints (`stages[]`)**, and **Blue Team Remediation Verification (`remediationCheck`)**.
- **Production Containerization (`docker-compose.yml`, `backend/Dockerfile`, `CyberSim/CyberSim/Dockerfile`, `CyberSim/CyberSim/nginx.conf`):** Multi-container deployment with Nginx serving the built SPA on port `8080`, proxying `/api/` and `/ws/arena` to `cybersim-backend:8000`, and persisting SQLite data on the `cybersim_data` Docker volume.

### 2.7 Sprints 7, 7.5 & 7.6 — Visual Network Cyber Range Workbench & NOC Telemetry
- **Discrete-Event Network & Packet Engine (`src/simulation/networkEngine.ts`):** Models **12 hardware chassis types** (`attacker`, `router`, `firewall`, `waf`, `switch`, `web-server`, `database`, `siem`, `load-balancer`, `iam-idp`, `honeypot`, `vpn-gateway`), port-to-port physical/logical links (`fiber`, `ethernet`, `encrypted-vpn`), BFS shortest-path routing (`findShortestPath`), and L3–L7 PDUs (`HTTPS`, `SQLI`, `XSS`, `SSRF`, `C2_BEACON`, `SYN_FLOOD`, `DNS_TUNNEL`, `ARP_SPOOF`).
- **Canvas Ergonomics & Pointer DnD (`src/components/sandbox/NetworkSimulatorWorkbench.tsx`, `HardwareNodeSvg.tsx`):** Cursor-centered non-passive scroll-wheel zoom (`40%`–`200%`), `Space + Left-Drag` / middle-mouse panning, unified `setPointerCapture` + `requestAnimationFrame` palette-to-canvas and node dragging with `20px` snap-to-grid, `Delete`/`Backspace` cascade node/link removal, `Ctrl+Z` undo stack, right-click context menus, inline double-click renaming, and Export/Import Topology JSON.
- **Setup Guide, Overlays & NOC Telemetry (`src/components/sandbox/TopologyGuideDrawer.tsx`):** Interactive 5-step setup guide with UI highlight pulses, 12-device OSI/security encyclopedia, collapsible **NOC Live Telemetry Strip** (throughput `pkt/s`, clean vs. malicious SVG sparkline, and **Architecture Posture Score 0–100%**), translucent **Security Zone** frames (`External WAN`, `DMZ`, `Internal LAN`, `Restricted Vault`), **Link Load & Latency** and **Blast-Radius** overlays, clickable SIEM/Honeypot `DECEPTION_TRIGGERED` alert-to-node path highlighting, **Interface & Link Matrix**, and **Stateful Session & NAT Table**.

### 2.8 Sprint 8 & 8.5 — QuickJS Wasm Programmable Packet Filters, Appliance Integration & Topology Publishing
- **Programmable Wasm DPI Hooks (`src/simulation/wasmPacketHook.ts`):** Connects `networkEngine.ts` to `wasmEngine.ts` so learners can attach custom `inspectPacket(packet, node)` JavaScript filters (returning `ALLOW | DROP | ALERT`) to `waf`, `firewall`, `load-balancer`, `iam-idp`, `vpn-gateway`, `honeypot`, or any node via the **5th Bottom Drawer Tab (`Wasm Packet Script`)**, complete with **8 domain-specific DPI templates**, dry-run PDU testing, `WASM DPI ACTIVE` chassis badges, NOC `Wasm DPI Drops` / `Avg Wasm Eval (ms)` telemetry, `+10%` Posture Score bonus for perimeter + identity Wasm DPI, and graceful timeout/error fallback.
- **Unified Instructor Network Range Publishing (`backend/middleware/validate.js`, `ScenarioStudioTab.tsx`, `scenarioTemplates.ts`, `Library.tsx`, `Sandbox.tsx`):** Extends `custom_scenarios` with a 4th `scenarioType` (`'network-range'`) and **16 total Studio templates** (adding *Zero-Trust IAM & Honeypot Trap* and *Perimeter SSRF & SQLi Wasm Hardening*), enabling instructors to publish full topologies (`nodes[]`, `links[]`, `wasmScripts{}`, `winConditions`) and launch them in `Sandbox.tsx` with a live **Challenge Objective & Win-Condition Tracker HUD** (`evaluateNetworkWinConditions`).

### 2.9 Sprint 9 — Protocol-Level L2–L4 Realism, Autonomous APT Pivot & Wireshark `.pcap` Export
- **L2–L4 Protocol Mechanics (`src/simulation/networkEngine.ts`):** Enforces VLAN/subnet alignment (`ARP_TIMEOUT` on mismatched VLANs without an L3 gateway, `NO_ROUTE_TO_HOST` when links are down), decrements `ttl` (`64` default) at every L3 router/firewall/VPN hop (`TTL_EXCEEDED`), applies Source/Destination NAT translation (`natSrcIp`, `natDstIp`) across perimeter gateways, models TCP 3-way handshake progression (`SYN` → `SYN-ACK` → `ACK` → `ESTABLISHED`, or `SYN_RECV_FLOOD`), and supports interactive link fault injection (`Admin UP/DOWN`, `Packet Loss`, `High Latency`) with automatic redundant-path rerouting.
- **Multi-Stage Autonomous APT Lateral Pivot (`launchAptCampaign`, `triggerAptLateralPivot`):** Stage 1 launches external perimeter probes (`SYN_FLOOD`, `SQLI`, `SSRF`); Stage 2 detects compromised internal hosts and autonomously initiates east-west lateral movement toward `iam-idp`, `database`, or `honeypot` targets unless isolated or blocked.
- **Wireshark `.pcap` Binary Capture Exporter (`src/simulation/pcapExporter.ts`):** Serializes captured simulation frames into a standards-compliant little-endian libpcap binary (`0xa1b2c3d4` global header, `LINKTYPE_ETHERNET = 1`, Ethernet II + IPv4 with checksum + TCP/UDP headers + payload) downloadable directly from the Live PDU Sniffer tab.

### 2.10 Sprint 9.5 — Statistical NOC Analytics, Entropy/Jitter Detection & Incident Reporting
- **NOC Statistical Analysis Engine (`src/simulation/nocAnalytics.ts`):** Computes NetFlow Top-Talkers (`srcIp -> dstIp` byte/packet ranking) and protocol percentage breakdown, Shannon entropy (`0.0–8.0` bits/byte) to detect covert `DNS_TUNNEL` exfiltration, inter-packet jitter variance to flag periodic `C2_BEACON` callbacks, and hop-by-hop path/latency profiling (`profileHopLatency`) across interfaces, NAT rewrites, TTL, and Wasm DPI evaluation times.
- **6th Workbench Drawer Tab (`NOC Analytics & Path Trace`):** Displays the Protocol Distribution Bar, NetFlow Top-Talkers table with one-click **"Isolate Top Talker"** ACL/quarantine mitigation, Entropy & C2 Jitter Anomaly Meter, Interactive Hop-by-Hop Waterfall, and **"Export NOC Incident & Audit Report (.md)"** Markdown forensic exporter.

---

## 3. System Architecture & Technology Stack

### 3.1 Multi-Tier Architecture Diagram

```
+-----------------------------------------------------------------------------------+
|                            CLIENT-BROWSER TIER (Port 8080 / 5173)                 |
|  +-----------------------------------------------------------------------------+  |
|  | React 18 + TypeScript + Vite SPA (Tailwind CSS + 3-Theme CSS Variables)     |  |
|  |  - Pages: Library, Lab (3-pane + Custom Attack Lab), Defender, Sandbox,     |  |
|  |           Instructor Studio, CaseStudies, Progress, Results                 |  |
|  |  - State: Zustand (useLabStore, useProgressStore, useUIStore) + localStorage|  |
|  |  - Visualizers: React Flow, Recharts, Framer Motion, Monaco Editor          |  |
|  +----------------------+---------------------------------+--------------------+  |
|                         |                                 |                       |
|  +----------------------v--------------------+  +---------v--------------------+  |
|  | Isolated Client Sandboxes                 |  | Service & Socket Clients     |  |
|  |  - Web Worker: QuickJS Wasm (wasmWorker)  |  |  - apiClient.ts (REST +      |  |
|  |    16MB heap | 512KB stack | 1500ms cap   |  |    offline localStorage)     |  |
|  |  - sql.js WASM (in-browser SQLite)        |  |  - arenaSocket.ts (WS client)|  |
|  |  - Sandboxed iframe (srcdoc)              |  +---------+--------------------+  |
|  +-------------------------------------------+            |                       |
+-----------------------------------------------------------|-----------------------+
                                                            | HTTP /api/* & WS /ws/arena
+-----------------------------------------------------------v-----------------------+
|                      PRODUCTION PROXY TIER (cybersim-frontend)                    |
|  Nginx (:80 -> Host :8080)                                                        |
|   - Static SPA fallback: try_files $uri $uri/ /index.html                         |
|   - /api/      -> proxy_pass http://cybersim-backend:8000/api/                    |
|   - /ws/arena  -> proxy_pass http://cybersim-backend:8000/ws/arena (Upgrade WS)   |
+-----------------------------------------------------------|-----------------------+
                                                            |
+-----------------------------------------------------------v-----------------------+
|                     API & REAL-TIME TIER (cybersim-backend :8000)                 |
|  Node.js 24 + Express 4.21 + ws 8.23 + Helmet + CORS + Rate Limiter               |
|   - OpenTelemetry Tracer (backend/telemetry/otel.js -> X-Trace-Id header)         |
|   - Zod Request Validation Middleware (backend/middleware/validate.js)            |
|   - AI Socratic Mentor Engine (backend/ai/mentorEngine.js -> Gemini / Heuristics) |
|   - WebSocket Arena Manager (backend/arena/arenaManager.js -> 4-Node Range + Bots)|
|   - Persistence: Built-in node:sqlite (WAL mode, FK ON) -> /app/data/cybersim.db  |
|     [Docker Named Volume: cybersim_data]                                          |
+-----------------------------------------------------------------------------------+
```

### 3.2 Technology Stack Summary

| Layer | Technologies & Versions (from `package.json`) |
|---|---|
| **Frontend Core** | React `18.3.1`, TypeScript `~5.6.2`, Vite `^5.4.11`, React Router `^6.28.0`, Zustand `^5.0.1` |
| **UI & Visualizers** | Tailwind CSS `^3.4.15`, `@monaco-editor/react` `^4.6.0`, `reactflow` `^11.11.4`, `recharts` `^2.13.3`, `framer-motion` `^11.11.17`, `lucide-react` `^0.460.0`, `cmdk` `^1.1.1` |
| **In-Browser Sandboxes** | `quickjs-emscripten` `^0.32.0` (Web Worker Wasm VM), `sql.js` `^1.12.0` (SQLite Wasm), `iframe[sandbox]` |
| **Backend Runtime & API** | Node.js `24+` (`node:sqlite`), `express` `^4.21.2`, `ws` `^8.23.1`, `jsonwebtoken` `^9.0.2`, `bcryptjs` `^2.4.3` |
| **Security & Validation** | `zod` `^3.24.1`, `helmet` `^8.0.0`, `express-rate-limit` `^7.5.0`, `cors` `^2.8.5`, `dotenv` `^16.4.7` |
| **Observability** | `@opentelemetry/api` `^1.9.1`, `@opentelemetry/resources` `^1.30.1`, `@opentelemetry/sdk-trace-base` `^1.30.1` |
| **Testing** | Backend: `node --test` (`node:test` + `node:assert`); Frontend: `vitest` `^2.1.5`, `@testing-library/react` `^16.0.1`, `jsdom` `^25.0.1` |
| **Deployment** | Docker Compose (`docker-compose.yml`), Nginx (`nginx.conf`), GitHub Actions (`.github/workflows/ci.yml`) |

### 3.3 Directory Tree & Module Responsibility Table

```
c:\CyberSim\
├── .github/workflows/ci.yml
├── docker-compose.yml
├── Dockerfile
├── README.md
├── backend/
│   ├── Dockerfile
│   ├── package.json
│   ├── server.js
│   ├── validators.js
│   ├── ai/mentorEngine.js
│   ├── arena/arenaManager.js
│   ├── middleware/validate.js
│   ├── telemetry/otel.js
│   └── tests/
│       ├── api.test.js
│       ├── sprint2.security.test.js
│       ├── sprint3.ai.test.js
│       ├── sprint4.arena.test.js
│       └── sprint6.studio.test.js
└── CyberSim/CyberSim/
    ├── Dockerfile
    ├── nginx.conf
    ├── package.json
    ├── vite.config.ts
    └── src/
        ├── components/
        │   ├── AICopilotDrawer.tsx
        │   ├── CyberBackground.tsx
        │   ├── Layout.tsx
        │   ├── LiveArena.tsx
        │   └── instructor/
        │       ├── CohortAnalyticsTab.tsx
        │       └── ScenarioStudioTab.tsx
        ├── data/
        │   ├── irScenarioData.ts
        │   ├── logAnalysisData.ts
        │   └── scenarioTemplates.ts
        ├── engine/
        │   ├── patchValidator.ts
        │   ├── scenarioLoader.ts
        │   ├── stepController.ts
        │   └── types.ts
        ├── pages/
        │   ├── CaseStudies.tsx
        │   ├── Defender.tsx
        │   ├── Instructor.tsx
        │   ├── Lab.tsx
        │   ├── Library.tsx
        │   ├── Progress.tsx
        │   ├── Results.tsx
        │   └── Sandbox.tsx
        ├── sandbox/
        │   ├── __tests__/wasmEngine.test.ts
        │   ├── harnessScenarios.ts
        │   ├── wasmEngine.ts
        │   ├── wasmRunnerCore.ts
        │   └── wasmWorker.ts
        ├── scenarios/ (25 scenario modules + catalog.ts)
        ├── services/
        │   ├── apiClient.ts
        │   └── arenaSocket.ts
        ├── simulators/ (11 client-side domain simulators)
        ├── store/ (useLabStore.ts, useProgressStore.ts, useUIStore.ts)
        ├── styles/theme.css
        ├── tests/ (10 Vitest suites + setup.ts)
        ├── utils/ (assignmentBundle.ts, cheatSheetGenerator.ts, completionReportGenerator.ts)
        └── visualizers/ (VisualizerPanel.tsx, NetworkGraph.tsx, MemoryView.tsx, PacketInspector.tsx, etc.)
```

| Module / File Path | Technical Responsibility |
|---|---|
| `backend/server.js` | Express HTTP server, SQLite schema initialization (WAL mode), auth/progress/assignment/replay/AI/studio/analytics/telemetry REST routes, and HTTP+WS server bootstrap. |
| `backend/middleware/validate.js` | Reusable `validate({ body, params, query })` middleware and Zod schemas (`registerSchema`, `loginSchema`, `progressPutSchema`, `assignmentPostSchema`, `replayPostSchema`, `aiMentorSchema`, `customScenarioPostSchema`). |
| `backend/telemetry/otel.js` | OpenTelemetry `BasicTracerProvider` (`cybersim-api`), `InMemoryJsonSpanExporter`, `X-Trace-Id` injection, and route latency/status aggregation. |
| `backend/ai/mentorEngine.js` | Dual-engine Socratic AI mentor calling Gemini `gemini-2.5-flash` or deterministic `analyzeWithHeuristics()` across 3 hint tiers. |
| `backend/arena/arenaManager.js` | WebSocket server (`/ws/arena`), JWT handshake verification, 4-node arena state machine, AI bot scheduler, SIEM alert generator, and AAR replay persistence. |
| `CyberSim/CyberSim/src/sandbox/wasmRunnerCore.ts` | QuickJS Wasm runtime wrapper enforcing `16 MB` heap, `512 KB` stack, `1500 ms` deadline interrupt, and `PRELUDE_JS` virtual syscall interception. |
| `CyberSim/CyberSim/src/sandbox/wasmWorker.ts` | Dedicated Web Worker executing `executeInQuickJS` off the main UI thread. |
| `CyberSim/CyberSim/src/sandbox/wasmEngine.ts` | Typed client controller managing worker lifecycle, timeout watchdog (`timeoutMs + 500`), and `killAndReset()` termination. |
| `CyberSim/CyberSim/src/sandbox/harnessScenarios.ts` | 4 Wasm verification harnesses (`sqli-verifier`, `xss-sanitizer`, `jwt-verifier`, `proto-ssrf-guard`) with benign & adversarial assertions. |
| `CyberSim/CyberSim/src/data/scenarioTemplates.ts` | 14 multi-domain instructor scenario templates with CVSS v3.1 scores/vectors, forensic artifacts, 3-stage checkpoints, and remediation checks. |
| `CyberSim/CyberSim/src/components/instructor/ScenarioStudioTab.tsx` | 3-mode authoring UI (`wasm-code`, `attack-lab`, `arena-battle`) with domain/mode filters, template search, CVSS/forensics/stage editors, and Wasm live preview. |
| `CyberSim/CyberSim/src/pages/Lab.tsx` | 3-pane deterministic simulation workspace + `/lab/custom-*` multi-stage Attack Lab runner with Forensic Artifacts tabs and Blue Team Remediation toggle. |
| `CyberSim/CyberSim/src/components/LiveArena.tsx` | Real-time 4-node topology visualizer, Red/Blue action decks, Tactical Overcharge, SIEM alert triage, and spectator/solo-bot lobby. |

---

## 4. Security Engineering, Isolation Model & Pedagogical Design

### 4.1 Client-Side Untrusted Code Isolation (QuickJS Wasm)
Executing learner-authored exploit scripts or defensive patches on a shared backend introduces severe RCE, SSRF, and container-escape risks. CyberSim eliminates server-side code execution entirely by sandboxing untrusted JavaScript inside the learner's browser:
1. **Process/Thread Separation:** `WasmEngine` (`wasmEngine.ts`) spawns a dedicated module Web Worker (`wasmWorker.ts`), isolating execution from the React DOM, `document.cookie`, `localStorage`, and main-thread responsiveness.
2. **WebAssembly Memory & Stack Caps:** `executeInQuickJS()` (`wasmRunnerCore.ts`) instantiates a fresh `QuickJSRuntime` per run with:
   - `runtime.setMemoryLimit(16 * 1024 * 1024)` (`16 MB` heap ceiling).
   - `runtime.setMaxStackSize(512 * 1024)` (`512 KB` call-stack limit to prevent stack exhaustion).
3. **Deterministic Infinite-Loop Termination:** `runtime.setInterruptHandler(shouldInterruptAfterDeadline(Date.now() + timeoutMs))` (default `1500 ms`) halts CPU-bound loops (`while (true) {}`) inside QuickJS, backed by a host-side watchdog (`timeoutMs + 500 ms`) that invokes `worker.terminate()` via `killAndReset()`.
4. **Virtual Syscall Interception (`PRELUDE_JS`):** QuickJS has no ambient network, filesystem, or OS access. Instead, `PRELUDE_JS` injects deterministic virtual APIs that record structured `SyscallTraceEntry` telemetry:
   - `db.query(sql, params)`: Evaluates parameterized vs. unparameterized SQL against an in-memory `__usersTable` containing a simulated secret (`FLAG{SQLI_ADMIN_VAULT_KEY}`).
   - `http.request(url)`: Simulates SSRF targets (`169.254.169.254`, `127.0.0.1`, `localhost`) without making any real network request.
   - `fs.read(path)` & `jwt.verify(token, secret, opts)`: Simulates path-traversal and `alg:"none"` verification telemetry.

### 4.2 Industry Framework Alignment (MITRE ATT&CK, CWE, CVSS v3.1)
Every built-in lab and custom scenario maps explicitly to standardized security taxonomies:
- **MITRE ATT&CK:** Techniques such as `T1190` (Exploit Public-Facing Application), `T1059.007` / `T1059.004` (JavaScript / Unix Shell), `T1557.002` (ARP Cache Poisoning), `T1550.001` (Application Access Token), `T1486` (Data Encrypted for Impact), `T1552.005` (Cloud Instance Metadata API), `T1611` (Escape to Host), and `T1195.002` (Compromise Software Supply Chain).
- **CWE Identifiers:** `CWE-89`, `CWE-79`, `CWE-611`, `CWE-78`, `CWE-639`, `CWE-200`, `CWE-290`, `CWE-300`, `CWE-347`, `CWE-506`, `CWE-250`, `CWE-918`, `CWE-1321`, `CWE-494`.
- **CVSS v3.1 Severity & Vector Badges:** Color-coded badges (`CRITICAL >= 9.0`, `HIGH 7.0–8.9`, `MEDIUM 4.0–6.9`, `LOW < 4.0`) paired with vector strings (e.g., `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) rendered across the Scenario Builder, Attack Library, Lab header, and Live Arena.

### 4.3 The 14 Multi-Domain Scenario Templates (`src/data/scenarioTemplates.ts`)

| # | Template Label | Mode (`scenarioType`) | Domain / Category | MITRE | CWE | CVSS v3.1 |
|---|---|---|---|---|---|---|
| 1 | SQLi Login Bypass | `attack-lab` | Web (`web`) | `T1190` | `CWE-89` | `9.8` (`CRITICAL`) |
| 2 | ARP Pivot Arena | `arena-battle` | Network (`network`) | `T1557.002` | `CWE-290` | `8.1` (`HIGH`) |
| 3 | JWT Alg-None | `wasm-code` | Crypto (`crypto`) | `T1550.001` | `CWE-347` | `9.1` (`CRITICAL`) |
| 4 | Ransomware C2 | `arena-battle` | Malware (`malware`) | `T1486` | `CWE-506` | `9.6` (`CRITICAL`) |
| 5 | Stored XSS & Session Hijack | `attack-lab` | Web (`web`) | `T1059.007` | `CWE-79` | `8.8` (`HIGH`) |
| 6 | Blind XXE OOB Exfil | `attack-lab` | Web (`web`) | `T1005` | `CWE-611` | `8.6` (`HIGH`) |
| 7 | OS Command Injection | `attack-lab` | System (`system`) | `T1059.004` | `CWE-78` | `9.8` (`CRITICAL`) |
| 8 | IDOR / BOLA API | `attack-lab` | Web/API (`web`) | `T1078` | `CWE-639` | `7.5` (`HIGH`) |
| 9 | DNS Tunneling Exfil | `attack-lab` | Network (`network`) | `T1071.004` | `CWE-200` | `7.4` (`HIGH`) |
| 10 | Rogue DHCP & BGP Hijack | `arena-battle` | Network (`network`) | `T1557` | `CWE-300` | `8.3` (`HIGH`) |
| 11 | K8s Container Escape | `arena-battle` | Cloud (`cloud`) | `T1611` | `CWE-250` | `9.0` (`CRITICAL`) |
| 12 | Cloud Metadata SSRF | `attack-lab` | Cloud (`cloud`) | `T1552.005` | `CWE-918` | `9.3` (`CRITICAL`) |
| 13 | Prototype Pollution Guard | `wasm-code` | AppSec (`web`) | `T1055` | `CWE-1321` | `8.2` (`HIGH`) |
| 14 | Supply Chain Confusion | `arena-battle` | DevSecOps (`cloud`) | `T1195.002` | `CWE-494` | `9.4` (`CRITICAL`) |

Each `attack-lab` template additionally embeds inspectable `forensicArtifacts` (`siemLogs[]`, `packetHexOrSummary`, `sourceCodeSnippet`), 3 sequential `stages[]` checkpoints (`+25 XP`, `+50 XP`, `+75 XP`), and a `remediationCheck` allowing learners to switch from offensive exploitation to Blue Team patch verification.

---

## 5. Database Schema, REST API & WebSocket Protocol Specification

### 5.1 SQLite Schema (`backend/server.js`, `PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;`)

1. **`users`**: `id` (PK), `email` (UNIQUE), `username`, `password_hash`, `role` (`'student' | 'instructor' | 'admin'`, default `'student'`), `cohort`, `created_at`.
2. **`user_progress`**: `user_id` (PK, FK → `users.id` CASCADE), `completed_attacks` (JSON), `completed_defenses` (JSON), `completed_quizzes` (JSON), `completed_patches` (JSON), `completed_log_labs` (JSON), `completed_ir_scenarios` (JSON), `lab_notes` (JSON), `updated_at`.
3. **`assignments`**: `id` (PK), `title`, `instructor`, `instructions`, `due_date`, `lab_ids` (JSON), `cohort`, `created_by` (FK → `users.id` SET NULL), `created_at`.
4. **`assignment_completions`**: `id` (PK), `assignment_id` (FK → `assignments.id` CASCADE), `user_id` (FK → `users.id` CASCADE), `cohort`, `completed_labs` (JSON), `status` (`'in_progress' | 'completed'`), `updated_at`, `UNIQUE(assignment_id, user_id)`.
5. **`replays`**: `id` (PK), `user_id` (FK → `users.id` SET NULL), `scenario_id`, `scenario_title`, `package_json`, `created_at`.
6. **`audit_logs`**: `id` (PK), `trace_id`, `user_id`, `event_type`, `route`, `status_code`, `ip_address`, `metadata_json`, `created_at`.
7. **`custom_scenarios`**: `id` (PK), `title`, `category`, `difficulty`, `mitre_id`, `cwe_id`, `description`, `scenario_type` (`'wasm-code' | 'attack-lab' | 'arena-battle'`), `config_json` (stores CVSS, forensic artifacts, stages, remediationCheck, or arena topology/decks), `starter_code`, `solution_hint`, `benign_tests_json`, `adversarial_tests_json`, `created_by` (FK → `users.id` SET NULL), `creator_name`, `created_at`.

### 5.2 REST API Endpoints (`backend/server.js`)

| Method | Path | Auth / Role | Purpose |
|---|---|---|---|
| `GET` | `/api/health` | Public | Healthcheck returning `{ status: 'ok' }` and Helmet headers. |
| `POST` | `/api/auth/register` | Public (Rate-limited) | Register user (`student` or `instructor`), bcrypt hash, return JWT. |
| `POST` | `/api/auth/login` | Public (Rate-limited) | Authenticate credentials and issue `HS256` JWT. |
| `GET` | `/api/auth/me` | Authenticated (`requireAuth`) | Return current authenticated user profile. |
| `GET` | `/api/progress` | Authenticated | Fetch all 7 user progress fields. |
| `PUT` | `/api/progress` | Authenticated | Replace/update user progress fields (`progressPutSchema`). |
| `POST` | `/api/progress/sync` | Authenticated | Merge scenario completion and Defender Arena metrics. |
| `GET` | `/api/assignments` | Authenticated | List assignments and completion status. |
| `POST` | `/api/assignments` | `instructor` or `admin` | Create/persist a cohort `AssignmentBundle`. |
| `POST` | `/api/assignments/:id/complete` | Authenticated | Update student completion progress for an assignment. |
| `POST` | `/api/replays` | Public / Optional Auth | Validate (`replayPostSchema`, max 256 KB) and store a `ReplayPackage`. |
| `GET` | `/api/replays/:id` | Public | Retrieve a stored `ReplayPackage` by ID. |
| `POST` | `/api/ai/mentor` | Authenticated (20 req/min) | Run Socratic AI mentor (`aiMentorSchema`) & log `AI_MENTOR_QUERY`. |
| `GET` | `/api/scenarios/custom` | Authenticated | List all published custom scenarios (all 3 modes). |
| `POST` | `/api/scenarios/custom` | Authenticated | Validate (`customScenarioPostSchema`) and publish a custom scenario. |
| `DELETE` | `/api/scenarios/custom/:id` | Creator or `instructor`/`admin` | Delete a custom scenario with ownership/RBAC enforcement. |
| `GET` | `/api/instructor/analytics` | `instructor` or `admin` | Aggregate cohort mastery, Wasm scores, MITRE heatmap, & student roster. |
| `GET` | `/api/admin/telemetry` | `instructor` or `admin` | Return OpenTelemetry span/route metrics and recent `audit_logs`. |

### 5.3 WebSocket Arena Protocol (`ws://.../ws/arena?token=<jwt>`, `backend/arena/arenaManager.js`)
Incoming JSON frames (max payload `32768` bytes) are validated via `wsMessageSchema` (`z.discriminatedUnion('type', [...])`):
- **Client → Server Events:**
  - `create_room`: `{ type: 'create_room', scenarioId, team: 'red' | 'blue' }`
  - `join_room`: `{ type: 'join_room', roomId }`
  - `join_spectator`: `{ type: 'join_spectator', roomId }`
  - `start_solo_bot`: `{ type: 'start_solo_bot', scenarioId, team: 'red' | 'blue', botDifficulty: 'trainee' | 'analyst' | 'apt', botStyle: 'blitz' | 'stealth' | 'fortress' }`
  - `arena_action`: `{ type: 'arena_action', roomId, action, targetNode?, overchargePayload? }`
  - `triage_alert`: `{ type: 'triage_alert', roomId, alertId?, quickRule? }`
  - `leave_room`: `{ type: 'leave_room', roomId }`
- **Server → Client Events:**
  - `arena_state`: `{ type: 'arena_state', state }` (includes `roomId`, `status`, `nodes[]`, `customRedDeck`, `customBlueDeck`, `cvssScore`, `cvssVector`, `forensicArtifacts`, `siemAlerts[]`, `killChain[]`, `eventFeed[]`, `winner`, `replayId`).
  - `error`: `{ type: 'error', message }`.
  - *(Internal match-end lifecycle triggers `ARENA_MATCH_END` audit logging and persists the match kill-chain as a `ReplayPackage`.)*

---

## 6. Verification, Testing Methodology & Quantitative Metrics

### 6.1 Backend Automated Test Suites (`cd backend && npm test`)
Executed via Node.js native test runner (`node --test`): **19 tests across 5 suites — 19 passed, 0 failed** (last verified run: `~905 ms`):
- `backend/tests/api.test.js` (6 tests): Healthcheck & Helmet headers, production `JWT_SECRET` enforcement & `/api/auth` rate limiting, auth register/login/401, progress sync across 7 fields, assignment RBAC (401/403), and `ReplayPackage` persistence.
- `backend/tests/sprint2.security.test.js` (3 tests): `X-Trace-Id` injection & Zod `400` issue payloads, valid payloads across all categories/Defender metrics, and `audit_logs` + `/api/admin/telemetry` RBAC.
- `backend/tests/sprint3.ai.test.js` (3 tests): `/api/ai/mentor` JWT + Zod validation, 3-tier offline heuristic hint progression, and XSS/Monaco/ACL diagnosis + `AI_MENTOR_QUERY` audit logging.
- `backend/tests/sprint4.arena.test.js` (3 tests): Unauthenticated WS handshake rejection, room creation/join/damage/mitigation/cooldowns/completion, and 4-node overcharge, Blue SIEM triage, trainee bot telegraphing, and spectator mode.
- `backend/tests/sprint6.studio.test.js` (4 tests): Custom scenario validation/creation/listing/delete RBAC, `/api/instructor/analytics` cohort aggregation & RBAC, multi-mode `attack-lab` & `arena-battle` creation across domains, and CVSS v3.1 + `forensicArtifacts` + 3-stage `stages[]` + `remediationCheck` persistence.

### 6.2 Frontend Automated Test Suites & Build (`cd CyberSim/CyberSim && npm test -- --run && npm run build`)
Executed via Vitest (`v2.1.9` with `jsdom`): **11 test files, 326 tests — 326 passed, 0 failed**:
- `src/tests/engine.test.ts` (14 tests)
- `src/tests/sqli.test.ts` (13 tests)
- `src/tests/sandbox.test.ts` (17 tests)
- `src/tests/defender-modes.test.ts` (16 tests)
- `src/tests/web-labs.test.ts` (30 tests)
- `src/sandbox/__tests__/wasmEngine.test.ts` (6 tests — verifies `while (true) {}` timeout termination, `stdout`/`returnValue`/`memoryUsedBytes`/`db.query` syscall capture, and all 4 exploit/patch harnesses)
- `src/tests/schema.test.ts` (5 tests)
- `src/tests/phase7-labs.test.ts` (35 tests)
- `src/tests/network-labs.test.ts` (25 tests)
- `src/tests/learning-layer.test.ts` (152 tests)
- `src/tests/phase9-platform.test.ts` (13 tests)
- `src/simulation/__tests__/protocolRealism.test.ts` (8 tests — verifies L3 TTL decrement, perimeter NAT IP translation, `Admin DOWN` dynamic rerouting (`FAILOVER_REROUTED`) & 1-tick VRRP standby promotion + VIP takeover, VLAN mismatch `ARP_TIMEOUT`, SPIFFE/mTLS east-west enforcement (`MTLS_HANDSHAKE_FAILED`), autonomous Stage 2 APT lateral pivot, `.pcap` binary header serialization, and Web Crypto SHA-256 Chain-of-Custody digests)
- `src/simulation/__tests__/nocAnalytics.test.ts` (6 tests — verifies NetFlow top-talker ranking, Shannon entropy calculation, C2 beacon jitter detection, hop-by-hop latency profiling, MITRE D3FEND countermeasure ID resolution, CTEM crown-jewel choke-point identification + hardening score reduction, and Markdown incident report generation)
- `src/simulation/__tests__/soarEngine.test.ts` (4 tests — verifies Playbook 1 C2 host isolation + `.pcap` forensic snapshot + `MTTD`/`MTTR`, Playbook 2 honeypot tripwire dynamic `DENY` ACL injection + `CRITICAL` SIEM ticket, Playbook 3 `eBPF/XDP` auto-shield on `SYN_FLOOD`, and playbook toggles)
- `src/simulation/__tests__/wasmPacketHook.test.ts` (7 tests — verifies Stage 1 `eBPF/XDP` `<0.05ms` pre-handshake mitigation (`XDP_DROP` / `XDP_DROPPED`), Stage 2 QuickJS Wasm `DROP`/`ALERT`/`ALLOW` L7 DPI, YARA-to-Wasm & Sigma-to-SIEM rule compilation, timeout fallback, `iam-idp`/`honeypot` Wasm DPI, `+10%` Posture Score bonus, and `evaluateNetworkWinConditions` grading)
- `src/simulation/__tests__/networkEngine.test.ts` (10 tests — verifies BFS/Dijkstra routing, packet delivery, WAF SQLi blocking, `iptables` CLI rules, cascade node deletion, IPv4/CIDR validation, CIDR ACLs, 13 hardware types including `llm-gateway` AI/LLM Guardrail Gateway, Post-Quantum `X25519 + ML-KEM-768` vs Classical TLS downgrade detection, honeypot `DECEPTION_TRIGGERED` alerts, `computePostureScore`, and stateful `natSessions`)
- `src/simulation/__tests__/attackTopologies.test.ts` (2 tests — verifies 100% coverage of all `scenarioCatalog` attack IDs in `ATTACK_TOPOLOGY_PRESETS`, connected topology links, 3-stage kill-chain path reachability, MITRE D3FEND defense mappings, and live undefended-vs-defended Wasm DPI execution)
- **Total Frontend Suite:** **17 test files, 363 tests — 363 passed, 0 failed** (`vitest run --run`).
- **Backend Suite (`node --test`):** **7 suites, 22 tests — 22 passed, 0 failed** (including `tests/sprint8.networkRange.test.js` and `tests/sprint10.forensics.test.js` verifying `POST /api/forensics/attest`, `GET /api/forensics/verify/:sha256`, and `RANGE_TELEMETRY_PING` WebSocket classroom streaming).
- **Production TypeScript & Vite Build (`tsc -b && vite build`):** Exited with code `0`, bundling `2761` modules including QuickJS Wasm assets and `wasmWorker`.

### 6.4 Advanced Cyber Range & Research Extensions (Sprints 7–10+ Upgrades)
- **Two-Stage Programmable Packet Pipeline (`eBPF/XDP` + QuickJS Wasm DPI):** Perimeter appliances (`waf`, `firewall`, `load-balancer`) execute deterministic Stage 1 `xdpFilter(header)` L3/L4 metadata filtering in `<0.05 ms` prior to TCP 3-way handshake allocation (`XDP_DROPPED` on `SYN_FLOOD`, rate-limit breach, or blocked CIDRs), followed by Stage 2 user-space L7 QuickJS Wasm payload inspection (`inspectPacket(packet, node)`).
- **MITRE ATT&CK → MITRE D3FEND Countermeasure Mapping (`d3fendMapping.ts`):** Maps active ACLs, policy presets, Wasm templates, and blocked packets to official MITRE D3FEND IDs (`D3-NTF`, `D3-ITF`, `D3-DNSAL`, `D3-DNSDL`, `D3-ET`, `D3-BDI`) with interactive UI badges and automated attribution in exported `.md` NOC Audit Reports.
- **Autonomous SOAR Playbook Engine (`soarEngine.ts`):** Evaluates 3 toggleable real-time playbooks (`c2-containment`, `honeypot-tripwire`, `syn-auto-shield`) on every simulation tick—automatically isolating compromised hosts, triggering `.pcap` snapshots, injecting dynamic `DENY` ACLs onto perimeter gateways, enabling `eBPF/XDP`, and tracking live `MTTD` and `MTTR` metrics.
- **CTEM Crown-Jewel Exposure & Choke-Point Solver (`nocAnalytics.ts`):** Traverses active topology graphs from untrusted `External WAN` / `attacker` entry nodes to crown-jewel assets (`database`, `iam-idp`) across VLANs and open ports, computing a `0–100` CTEM Exposure Score and identifying the #1 Choke-Point node with one-click hardening remediation.
- **AI / LLM Guardrail Gateway & Post-Quantum Cryptography (PQC) Simulation:** Models `llm-gateway` (`api0`, `model0`) defending against `PROMPT_INJECTION` and `MODEL_EXFIL` (with a dedicated Wasm guardrail template), alongside toggleable `Classical TLS (RSA/ECDH)` vs `Hybrid Post-Quantum (X25519MLKEM768)` link encryption that surfaces `PQC_VULNERABLE` ("Harvest Now, Decrypt Later") warnings vs `QUANTUM-SAFE` badges.
- **SPIFFE / mTLS Zero-Trust Workload Identity (`networkEngine.ts`):** Assigns `spiffe://` workload SVIDs to internal compute/storage/AI services and enforces `mtlsEnabled` trust-domain verification on east-west traffic, rejecting compromised lateral pivots with `MTLS_HANDSHAKE_FAILED` and SIEM logging.
- **YARA & Sigma Rule Transpiler (`detectionRuleCompiler.ts`):** Compiles standard YARA signatures into QuickJS Wasm DPI filters and Sigma YAML blocks into live `SIGMA_RULE_MATCH` SIEM correlation rules.
- **SHA-256 Chain-of-Custody Forensic Ledger (`pcapExporter.ts`, `nocAnalytics.ts`, `backend/server.js`):** Computes Web Crypto `SHA-256` digests over exported `.pcap` binary captures and NOC Incident Markdown reports (with embedded Chain-of-Custody Verification Footers), attested and verifiable via `forensic_evidence_ledger` (`/api/forensics/attest` and `/api/forensics/verify/:sha256`).
- **Dynamic Multi-Path Failover, VRRP HA & Live Classroom Telemetry (`arenaManager.js`, `CohortAnalyticsTab.tsx`):** Recomputes lowest-cost Dijkstra `UP` paths on link faults (`FAILOVER_REROUTED`), promotes `STANDBY` VRRP peers (`HA-ACTIVE`/`HA-STANDBY`) within 1 tick, and streams sanitized student `RANGE_TELEMETRY_PING` metrics over WebSocket to the Instructor Studio's **Live Classroom Monitor**.
- **Library-Wide Attack-Path Digital Twin Integration (`attackTopologies.ts`, `AttackTopologyTheater.tsx`, `Library.tsx`, `Sandbox.tsx`):** Maps every attack module in `scenarioCatalog` to its own pre-wired multi-zone enterprise topology (`WAN`, `DMZ`, `Internal LAN`, `Restricted Vault`), 3-stage interactive kill-chain stepper (`1. Recon → 2. Exploit → 3. Lateral Pivot`), and 1-click D3FEND/Wasm/XDP/mTLS mitigation toggle. A persisted `Simulation Launch Preference` (`Inline Topology Preview` vs. `Direct Full-Range Launch`) connects every Library card both to an embedded interactive theater and via `?attackId=<id>` deep-linking directly into the full 3-pane `NetworkSimulatorWorkbench`.

### 6.3 Containerized Deployment Architecture (`docker-compose.yml`)
- **`cybersim-backend`:** Built from `./backend/Dockerfile`, exposes `8000:8000`, mounts persistent volume `cybersim_data:/app/data` (`DB_PATH=/app/data/cybersim.db`), runs in `NODE_ENV=production` with configurable `JWT_SECRET`, `CORS_ORIGINS`, rate-limit, and `GEMINI_API_KEY`.
- **`cybersim-frontend`:** Built from `./CyberSim/CyberSim/Dockerfile` (`VITE_API_URL=/api`), exposes `8080:80` via Nginx (`nginx.conf`) proxying `/api/` and WebSocket upgrades on `/ws/arena` to `cybersim-backend:8000`, with `depends_on: [cybersim-backend]`.

---

## 7. Suggested Research Paper Outline & Abstract Draft (IEEE/ACM Format)

### 7.1 Draft Abstract
> Hands-on cybersecurity education frequently suffers from a structural trade-off between static Capture-The-Flag (CTF) platforms—which obscure vulnerability root causes and omit defensive remediation—and heavyweight virtual-machine cyber ranges that impose high infrastructure overhead and server-side execution risks. We present **CyberSim**, a full-stack interactive cybersecurity training platform that unifies deterministic client-side simulation, isolated WebAssembly (Wasm) code verification, real-time multiplayer Red vs. Blue cyber-range battles, and instructor-authored multi-domain labs within a lightweight containerized architecture. Every core lab follows a four-stage *Learn–Attack–Defend–Compare* pedagogical loop backed by browser-local sandboxes (`sql.js`, `iframe[srcdoc]`, and a QuickJS Wasm Web Worker enforcing a 16 MB heap limit, 1500 ms interrupt deadline, and virtual syscall tracing). A hardened Node.js 24 backend (`node:sqlite`, Express, `ws`) provides Zod-validated REST APIs, OpenTelemetry request tracing, a dual-engine Socratic AI mentor, and a WebSocket-driven four-node attack/defense arena with adaptive AI sparring bots and MITRE ATT&CK After-Action Reports. Furthermore, an integrated Scenario Studio empowers instructors to author 14+ multi-domain scenarios enriched with CVSS v3.1 vectors, simulated SIEM/PCAP forensic artifacts, progressive three-stage checkpoints, and Blue Team remediation checks. Automated verification across 20 backend integration tests and 348 frontend unit/Wasm/network-range tests demonstrates deterministic exploit/patch discrimination, strict resource containment, and zero-error production bundling.

### 7.2 Recommended IEEE/ACM Paper Structure
1. **I. Introduction:** Motivation, limitations of static CTFs vs. VM cyber ranges, and key contributions of CyberSim (client-side Wasm isolation, 4-step pedagogical loop, real-time WS arena, 3-mode Instructor Studio).
2. **II. Related Work:** Comparison against OverTheWire/HackTheBox-style CTFs, container/VM ranges (CYROID, KYPO), and browser-based coding sandboxes.
3. **III. System Architecture & Technology Stack:** Client-browser tier (React, Zustand, QuickJS Wasm Worker), Nginx reverse proxy, and Node.js 24 + `node:sqlite` WAL + `ws` backend.
4. **IV. Threat Model & Browser Sandboxing:** Server-side RCE elimination via QuickJS Wasm (`16 MB` heap, `512 KB` stack, `1500 ms` interrupt, `PRELUDE_JS` syscall interception) and API hardening (JWT/RBAC, Zod validation, Helmet, rate limiting, OpenTelemetry `X-Trace-Id`).
5. **V. Pedagogical Design & Multi-Mode Cyber Range:**
   - *A. Four-Step Deterministic Loop & 25 Core Scenarios*
   - *B. Real-Time 4-Node Red vs. Blue WebSocket Arena & AI Sparring Bots*
   - *C. Dual-Engine Socratic AI Co-Pilot (Online Gemini + Offline Heuristic Fallback)*
   - *D. 14-Template Instructor Studio (CVSS v3.1, Forensics, Multi-Stage Checkpoints, Remediation Checks)*
6. **VI. Implementation & Empirical Verification:** Summary of the 20 backend tests (`node:test`), 348 frontend/Wasm/network-range tests (`vitest`), `tsc -b && vite build` bundle metrics (`2,758` modules), and Docker Compose deployment.
7. **VII. Conclusion & Future Work:** Summary of pedagogical impact and future directions (e.g., classroom user studies, LTI LMS integration, expanded WebAssembly binary analysis labs).

---

## 8. Attack-Path Digital Twin, Port-Anchored Topology & Enterprise BAS Workflow

### 8.1 Attack-Path Digital Twin Library (`attackTopologies.ts` & `hardwareCatalog.ts`)
- Every attack module in `src/data/attacks.ts` maps deterministically to a multi-zone enterprise topology preset (`ATTACK_TOPOLOGY_PRESETS` in `src/data/attackTopologies.ts`) spanning **External WAN**, **DMZ Perimeter**, **Internal LAN & Telemetry**, and **Restricted Crown-Jewel Vault**.
- Each blueprint defines a 3-stage interactive kill-chain walkthrough (`Stage 1: Recon`, `Stage 2: Initial Exploit`, `Stage 3: Impact / Exfiltration`), a MITRE D3FEND countermeasure (`wasm` DPI, `xdp` eBPF fast-path, or `mtls` SPIFFE identity), and a structured `learningGuide` (`objective`, `howToRunSteps`, `whatToObserve`, `remediationTakeaway`).
- A centralized equipment knowledge base (`src/data/hardwareCatalog.ts`) provides plain-English OSI layer, packet-processing behavior, security zone purpose, and key port/protocol metadata for every appliance node.

### 8.2 Clean Architectural Port-Anchored Topology Engine (`topologyGeometry.ts`)
- **Two-Tier Enterprise Backbone Grid:** Sequential primary kill-chain nodes align horizontally on Row 1 (`y = 120`, `240px` uniform spacing), while auxiliary telemetry, deception, and lateral targets (`siem-soc-01`, `iam-idp-01`, `canary-trap-01`) sit on Row 2 (`y = 280`) directly beneath their parent appliance.
- **Card-Edge Port Anchoring & Orthogonal Routing:** `computePortLinkGeometry` anchors horizontal links from right-edge port to left-edge port (`176×84` cards) and routes downward side-branches from bottom-edge ports using rounded-corner orthogonal elbow paths (`Q` corner radius `12px`) with port connector dots and gap-centered interface pills (`srcPort↔dstPort`).
- **Opaque Node Cards:** `.topology-node-card` (`#0b1120` in dark themes, `#ffffff` in `enterprise-light`) guarantees zero line-to-text bleed behind hostnames and IPv4 addresses.

### 8.3 Dedicated Attack Range Theater (`AttackRangePanel.tsx`)
- Launching any attack in Full Range mode opens `AttackRangePanel.tsx`, featuring a zoomable/pannable topology canvas, resizable collapsible **Mission & Telemetry Inspector**, **Right-Click Context Menu** + **Quick Node Property Modal** (live IP/CIDR, VLAN, ports, Wasm/XDP/mTLS toggles), and **Golden Image Snapshot & Instant Revert** (`Save Lab Snapshot` / `Revert to Golden Baseline`).

### 8.4 Enterprise BAS Control Validation & Remediation Workflow (`basValidation.ts`)
- **Stateful Dual-Mode Handoff:** Clicking **Open in Full Cyber Range ->** in `AttackTopologyTheater.tsx` serializes modified node topologies, defense toggles, and progress into `sessionStorage` (`cybersim.handoff.<attackId>`) and hydrates `AttackRangePanel.tsx` with a `"Loaded with your inline theater changes"` badge and `"Reset to Clean Baseline"` action.
- **BAS Control Validation Matrix (`BasScoreboardStrip.tsx`):** Tracks **Prevention** (`BLOCKED` / `BYPASSED` / `PENDING`), **Detection** (`ALERTED` / `SILENT`), and **Validation Lifecycle** (`Baseline Run (Vulnerable)` → `Mitigation Applied` → `Re-Test Verified (Gap Closed)`), persisting mastered attacks in `localStorage` (`cybersim.validatedAttacks`) to render **`Gap Closed`** badges on `Library.tsx` cards.
- **1-Click Export Gap-to-Ticket:** **Export Remediation Ticket** generates and downloads a structured Markdown ticket (`remediation-<attackId>.md`) containing the scenario summary, traversed hops, MITRE ATT&CK + D3FEND IDs, before/after BAS validation status, and exact Wasm DPI / eBPF XDP / SPIFFE mTLS configuration snippet.

---

## 9. Interactive Offensive/Defensive Labs & SOC Operations (Phase A & Phase B)

### 9.1 Phase A: Live Node CLI Shell & Payload Crafter (`nodeCliEngine.ts` & `payloadMutator.ts`)
- **Topology-Aware Node CLI Shell (`NodeTerminalDrawer.tsx`):** Provides per-node interactive terminals across attacker (`nmap -sV`, `curl -X POST`, `dig`, `ping -c 3`) and defender (`iptables -A INPUT -s <ip> -j DROP`, `xdp-loader attach --mode fastpath`, `spiffe-ctl enforce`, `tcpdump -n -c 5`) appliances with role-tailored command chips, `Up/Down` history, `Tab` IP auto-completion, and live canvas packet animation.
- **Live Payload Crafter & WAF Evasion Lab (`PayloadCrafterDrawer.tsx`):** Exposes structured HTTP request editing (`Method`, `Endpoint`, `Headers`, `Body`), 1-click obfuscation transforms (`URL Encode %XX`, `SQL /**/ Bypass`, `Case Jitter`, `Double-URL / Base64`, `Decimal IP SSRF`), and two-tier inspection (`Naive Signature` vs. `Normalized Deep Wasm DPI`).

### 9.2 Phase B: Live Telemetry, SOC Triage Hunt, Adaptive Adversary & Break-Fix Labs
- **Live Infrastructure Telemetry & Blast-Radius Metrics (`telemetryMetrics.ts` & `NodeTelemetryBars.tsx`):** Tracks real-time `cpuPercent`, `connPoolPercent`, `latencyMs`, and Crown-Jewel `exfiltratedMb` (`0.0–500.0 MB`), rendering color-coded micro-telemetry bars on every node card and halting exfiltration immediately upon containment.
- **Background Enterprise Traffic & SOC Incident Response (`socTriageEngine.ts` & `SocIncidentDrawer.tsx`):** Streams benign enterprise noise alongside high-entropy C2/SQLi/SSRF indicators with a `02:00` Containment SLA countdown, MTTC tracking, false-positive penalty scoring, SOAR IP quarantine, and `S`/`A`/`B`/`C` grading.
- **Adaptive Adversary AI & Break-Fix Production Outage Labs (`adaptiveAdversary.ts` & `breakFixScenarios.ts`):** When **Adaptive Adversary AI** is active, shallow IP-only ACL blocks trigger a 2-second adversary IP rotation and URL-encoded evasion pivot until defense-in-depth (canonical Wasm DPI / SPIFFE mTLS / eBPF XDP) is enforced. Additionally, 4 **Break-Fix Troubleshooting** outage labs in `Library.tsx` challenge learners to restore `100%` service health without opening security gaps.


