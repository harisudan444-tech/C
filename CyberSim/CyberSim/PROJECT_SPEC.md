# PROJECT_SPEC.md — Cybersecurity Attack & Defense Simulator

> **Instructions for the coding agent (read first)**
> 1. Read this entire file before writing any code.
> 2. Work on **one phase at a time** (see Section 10). Before each phase, post a short plan and wait for approval.
> 3. After each phase: run the app, run tests, and summarize what works and what doesn't.
> 4. Follow the scenario schema (Section 5) exactly. Never hard-code a lab outside the `/scenarios` folder.
> 5. Everything is **simulated and sandboxed**. Never write real malware, working exploit code against real systems, or code that makes real network attacks. See Section 3.
> 6. Treat the SQL Injection lab (Phase 3) as the **reference implementation** for all later labs.

---

## 1. Vision

A web platform where users **learn cybersecurity attacks and practice them safely** through interactive **visualization** and **simulation**. For every attack, users also learn and apply the **defense**.

Core learning loop per attack:
1. **Learn**: concept + animated walkthrough
2. **Attack**: user performs the attack in a simulated target
3. **Defend**: user enables or applies the fix and re-runs the attack
4. **Compare**: side-by-side (attack vs. defended) + vulnerable vs. fixed code

## 2. Goals and non-goals

**Goals**
- Hands-on practice for as many attacks as possible via simulation.
- Strong visualizations (network graphs, packet flow, query building, memory layout, timelines).
- Every attack paired with at least one defense toggle and a code comparison.
- Easy to add new labs by writing a scenario file only.

**Non-goals**
- No gamification (no points, badges, streaks, leaderboards).
- No fixed "learning paths" (users browse the attack library freely).
- No real attacks against real systems, ever.
- No real malware samples or weaponized exploit code.

## 3. Safety rules (hard constraints)

- All targets are fake: in-browser simulated apps, fake databases, fake networks.
- No outbound network requests from simulations. Labs must work offline.
- XSS and similar labs run inside a sandboxed iframe (`sandbox` attribute, `srcdoc`), isolated from the main app.
- Malware-related labs (ransomware, keylogger, trojan, lateral movement) are **behavioral simulations only**: state machines, animations, and detection exercises. No real payloads.
- Buffer overflow lab is a **memory visualizer** (stack diagram), not real exploit development.
- Include a short ethical-use notice on first load and in the footer.

## 4. Tech stack

| Layer | Choice |
|---|---|
| Framework | React + Vite + TypeScript |
| Styling | Tailwind CSS |
| State | Zustand |
| Network graph | React Flow |
| Animation | Framer Motion |
| Charts | Recharts |
| Code diff/view | Monaco Editor (diff mode) |
| In-browser SQL | sql.js (SQLite WASM) |
| Routing | React Router |
| Testing | Vitest + React Testing Library |
| Backend (later, Phase 9) | FastAPI or Node/Express for accounts and saved progress |

Progress is stored in `localStorage` until a backend exists.

## 5. Scenario schema

Every lab is one file in `/src/scenarios`, exporting an object that matches this type:

```ts
type Scenario = {
  id: string;                    // "sqli-login-bypass"
  title: string;
  category: "web" | "network" | "social" | "system" | "crypto";
  difficulty: "beginner" | "intermediate" | "advanced";
  tags: { owasp?: string; mitre?: string; cwe?: string };
  summary: string;

  lesson: {
    concept: string;             // markdown
    steps: { id: string; title: string; body: string }[];
    hints: string[];             // revealed progressively
    glossary?: Record<string, string>;
    caseStudy?: { title: string; summary: string };
  };

  target: {
    type: "web" | "network" | "memory" | "traffic";
    config: unknown;             // simulator-specific
  };

  attack: {
    inputs: InputField[];        // what the user can type/choose
    run: (input: unknown, defenses: DefenseState) => SimulationResult;
    successCondition: (result: SimulationResult) => boolean;
    events: VizEvent[];          // visualization events emitted per step
  };

  defenses: {
    id: string;
    name: string;
    description: string;
    effect: string;              // what changes in the simulator
  }[];

  codeCompare?: { language: string; vulnerable: string; fixed: string };

  explainer: { whyItWorked: string; howDefenseHelps: string };
  quiz: { question: string; options: string[]; answer: number; explanation: string }[];
};
```

Visualization events are the contract between simulators and visualizers:

```ts
type VizEvent =
  | { t: number; type: "packet"; from: string; to: string; label?: string; malicious?: boolean }
  | { t: number; type: "node-state"; node: string; state: "normal" | "suspicious" | "compromised" | "protected" }
  | { t: number; type: "query"; parts: { text: string; injected?: boolean }[] }
  | { t: number; type: "metric"; name: string; value: number }
  | { t: number; type: "memory"; cells: MemoryCell[] }
  | { t: number; type: "log"; level: "info" | "warn" | "alert"; message: string };
```

## 6. Folder structure

```
/src
  /engine          scenarioLoader, stepController, eventBus, defenseState
  /scenarios       one file per lab (sqli.ts, xss.ts, arp-spoof.ts ...)
  /simulators      sqlSim, webSim, networkSim, memorySim, trafficSim, authSim
  /visualizers     NetworkGraph, PacketInspector, QueryBuilderView,
                   MemoryView, AttackTimeline, MetricsChart, LogViewer
  /components      Layout, LessonPanel, PayloadConsole, DefensePanel,
                   StepControls, CodeCompare, HintButton, QuizCard
  /pages           Library, Lab, Results, Progress, CaseStudies
  /store           zustand stores (lab, progress, ui)
  /styles          theme tokens
  /tests
```

## 7. Engine requirements

- **Step controller**: play, pause, step forward, step back, speed (0.5x–2x), restart.
- **Event bus**: simulators emit `VizEvent`s with timestamps; visualizers subscribe. Replaying the same event list must be deterministic.
- **Defense state**: toggling a defense re-runs the attack so the user sees the changed outcome immediately.
- **Result object**: `{ success, events, logs, summary }` used by the Results screen.
- **Replay**: any attempt can be replayed from its recorded events.

## 8. Interface design

### 8.1 Pages
- **Library (home)**: card grid, search, filters (category, difficulty, OWASP). Cards show a small animated preview, title, tags.
- **Lab**: the main experience (below).
- **Results**: what happened, why it worked, how the defense stopped it, quiz.
- **Progress**: simple checklist of attacks/defenses completed. No points.
- **Case Studies**: story-style real-world breach summaries linked to labs.

### 8.2 Lab screen layout

```
┌──────────────────────────────────────────────────────────────┐
│ Logo | Lab: SQL Injection | [Learn][Attack][Defend][Compare] │
├───────────────┬──────────────────────────┬───────────────────┤
│ LESSON PANEL  │   SIMULATION STAGE       │ VISUALIZER        │
│ - Concept     │   (vulnerable page or    │ - Query/packet/   │
│ - Steps ✓ ✓ ○ │    network graph)        │   memory view     │
│ - Hints       │                          │ - Attack timeline │
│               │                          │ - Live metrics    │
├───────────────┴──────────────────────────┴───────────────────┤
│ PAYLOAD / ACTION CONSOLE        │ DEFENSE PANEL (toggles)    │
├──────────────────────────────────────────────────────────────┤
│ ⏮ ◀ ▶ ⏭  Step 4/9 ━━━━━●━━━━  speed 1x | Replay             │
└──────────────────────────────────────────────────────────────┘
```

### 8.3 Modes (top tabs)
- **Learn**: animated, narrated walkthrough; no input needed.
- **Attack**: user performs the attack in the stage.
- **Defend**: user enables or applies the fix, then re-runs the attack.
- **Compare**: split view, attack without defense vs. with defense, plus vulnerable-vs-fixed code diff.

### 8.4 Visual design
- Dark, terminal-inspired theme.
- Color meaning: **red** = attacker/malicious, **green** = defender/safe, **amber** = suspicious, **blue** = neutral/info.
- Compromised nodes pulse red; blocked packets bounce off a shield icon.
- Packet inspector opens as a right-side drawer when a packet is clicked.
- Monospace font for payloads, queries, logs.
- Responsive: on mobile, collapse the three panes into tabs (Lesson / Stage / Visualizer).
- Accessibility: keyboard-operable controls, sufficient contrast, motion-reduction setting that replaces animation with step-by-step static views.

## 9. Lab catalog

Status key: **H** = fully hands-on, **G** = guided/interactive simulation.

### Web
| Lab | Mode | Defenses to include |
|---|---|---|
| SQL injection | H | parameterized queries, input validation, least-privilege DB user |
| XSS (reflected, stored) | H | output encoding, CSP, input sanitization |
| CSRF | H | CSRF tokens, SameSite cookies |
| Session hijacking / cookie theft | H | HttpOnly, Secure, session rotation |
| IDOR | H | server-side authorization checks |
| Command injection | H | input allowlisting, avoiding shell calls |
| Path traversal | H | path normalization, allowlists |
| File upload vulnerabilities | H | type/content checks, storage isolation |
| XXE | H | disable external entities |
| Clickjacking | H | X-Frame-Options / frame-ancestors |
| Broken auth / weak JWT | H | strong secrets, algorithm pinning, expiry |
| SSRF | H | URL allowlists, network egress rules |
| Brute force / credential stuffing | H | rate limiting, lockout, MFA |

### Network (all on a simulated network)
| Lab | Mode | Defenses |
|---|---|---|
| Port scanning / recon | H | firewall rules, closing ports |
| Packet sniffing | H | TLS/encryption |
| ARP spoofing / MITM | H | static ARP, dynamic ARP inspection |
| DNS spoofing / cache poisoning | H | DNSSEC, validated resolvers |
| SYN flood / DoS | H | SYN cookies, rate limiting |
| SSL stripping | H | HSTS |
| Evil twin Wi-Fi | G | VPN, certificate checks, WPA3 |
| Replay attack | H | nonces, timestamps |

### Social engineering
| Lab | Mode | Defenses |
|---|---|---|
| Phishing / spear phishing | H (spot the fake) | SPF/DKIM/DMARC, link inspection, training |
| Fake login page | H | URL verification, password managers |
| Pretexting | G | verification procedures |

### System / malware concepts (simulation only)
| Lab | Mode | Defenses |
|---|---|---|
| Buffer overflow (memory visualizer) | G | stack canaries, bounds checking, ASLR |
| Ransomware spread | G | segmentation, backups, patching |
| Lateral movement | G | network segmentation, least privilege |
| Privilege escalation | G | least privilege, patching |
| Keylogger / trojan behavior | G | detection via logs and process view |

### Crypto
| Lab | Mode | Defenses |
|---|---|---|
| Password cracking (dictionary/brute force) | H | strong hashing, salting, long passwords |
| Hash cracking / rainbow tables | H | salting, bcrypt/argon2 |
| Padding oracle | G | authenticated encryption |

## 10. Build phases

### Phase 1: Skeleton and design system
- Set up Vite + React + TS + Tailwind, folder structure, routing, dark theme tokens.
- Build the empty Lab layout (top bar, three panes, bottom console, step controls) and the Library page with placeholder cards.
- **Done when:** layout renders and is responsive.

### Phase 2: Scenario engine
- Implement scenario loader, step controller, event bus, defense state, replay.
- Create a dummy scenario to prove stepping, speed, and rewind work.
- **Done when:** dummy scenario steps forward/back with a visible timeline; unit tests pass.

### Phase 3: SQL injection lab (reference implementation)
- sql.js fake database with a users table; vulnerable login form.
- `QueryBuilderView` shows the final SQL being assembled with injected parts highlighted.
- Defense toggles: parameterized queries, input validation.
- `CodeCompare` with vulnerable vs. fixed code. Lesson, hints, explainer, quiz.
- **Done when:** user bypasses login, enables defense, retries, and sees it fail. Tests confirm attack succeeds without defense and fails with it.

### Phase 4: Web labs batch
- XSS (sandboxed iframe), CSRF, session hijacking, IDOR, command injection, path traversal, brute force with rate limiting.
- Each lab = scenario file + small simulator reuse. No engine changes unless unavoidable.
- **Done when:** every lab has attack, defense toggles, code compare, and a passing test.

### Phase 5: Network simulator
- React Flow network model, animated packets, packet inspector drawer, metrics charts.
- Labs: port scanning, sniffing, ARP spoofing/MITM, DNS spoofing, SYN flood/DoS, SSL stripping.
- **Done when:** all six labs run with attack/defense comparison and the timeline.

### Phase 6: Learning layer
- Progressive hints, quizzes, "why did it work?" explainers, glossary tooltips, OWASP/MITRE/CWE tags, case studies.
- Library search and filters; local progress checklist.
- **Done when:** every existing lab has hints, explainer, quiz, and tags.

### Phase 7: Social engineering and system concepts
- Phishing spotting lab, fake login page lab, buffer overflow memory visualizer, ransomware, lateral movement, privilege escalation, keylogger detection.
- **Done when:** each is playable with defenses and passes tests. All remain simulation-only (Section 3).

### Phase 8: Defender modes
- Patch-the-code challenges (user edits code in Monaco, simulator re-runs the attack).
- Log analysis labs and incident response scenarios.
- **Done when:** at least 3 defender challenges and 2 log analysis labs work.

### Phase 9: Polish and platform
- Replay export, notes/cheat sheets per attack, downloadable completion report.
- Instructor dashboard, accounts and backend, deployment, accessibility audit.

## 11. Testing requirements

- Engine: unit tests for stepping, replay determinism, defense toggling.
- Every lab: one test that the attack **succeeds with defenses off** and **fails with defenses on**.
- Smoke test that every scenario file validates against the schema.
- Manual check list per phase: no console errors, works offline, works on mobile width.

## 12. Definition of done (per lab)

- [ ] Scenario file matches the schema
- [ ] Learn, Attack, Defend, and Compare modes all work
- [ ] At least one defense toggle changes the outcome
- [ ] Vulnerable vs. fixed code view
- [ ] Hints, explainer, and quiz present
- [ ] OWASP/MITRE/CWE tags where applicable
- [ ] Tests pass
- [ ] No real network calls or real malicious code

## 13. Prompts to give the agent (copy per phase)

**Phase 1:** "Read PROJECT_SPEC.md fully. Execute Phase 1 only. Post a plan first, then build the skeleton, theme, routing, Library page, and empty Lab layout. Stop after Phase 1 and summarize."

**Phase 2:** "Execute Phase 2 per PROJECT_SPEC.md: scenario engine with step controller, event bus, defense state, and replay. Add a dummy scenario and unit tests. Plan first."

**Phase 3:** "Execute Phase 3: the SQL injection lab as the reference implementation, using sql.js. Follow the scenario schema exactly. Include QueryBuilderView, defense toggles, CodeCompare, lesson, hints, explainer, quiz, and tests."

**Phase 4+:** "Using the SQL injection lab as the reference implementation, add the labs listed for Phase N in PROJECT_SPEC.md as scenario files. Reuse existing simulators and components. Add the attack-succeeds/attack-fails tests for each."
