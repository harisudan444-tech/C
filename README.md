# CyberSim — Interactive Cybersecurity Attack & Defense Simulator

[![CyberSim CI](https://github.com/harisudan444-tech/C/actions/workflows/ci.yml/badge.svg)](https://github.com/harisudan444-tech/C/actions/workflows/ci.yml)

CyberSim is a full-stack cybersecurity training platform where learners **practice offensive attacks safely in sandboxed browser simulations, apply defensive remediations, and compare vulnerable vs. fixed code side-by-side**—without generating real network traffic or weaponized payloads.

---

## Core 4-Step Learning Loop

Every simulation lab follows a deterministic, step-controllable learning loop:

1. **Learn** — Interactive concept breakdown, progressive hints, glossary tooltips, and real-world breach case studies.
2. **Attack** — Execute the exploit inside an isolated target (in-browser SQLite WASM, sandboxed `iframe`, React Flow network topology, or stack memory visualizer).
3. **Defend** — Toggle defensive controls (e.g., parameterized queries, CSP, CSRF tokens, HSTS, SYN cookies, stack canaries) and re-run the attack to verify remediation.
4. **Compare** — Side-by-side timeline comparison (attack vs. defended) paired with a Monaco Editor diff of vulnerable vs. fixed source code and a knowledge-check quiz.

---

## Full-Stack Architecture

```mermaid
flowchart LR
    Browser["Browser (React 18 + TypeScript + Vite)"]
    Sim["Client-Side Sandboxes (sql.js WASM, sandboxed iframe, React Flow)"]
    Fallback["Offline Fallback (localStorage + Zustand)"]
    Nginx["Nginx Reverse Proxy (:5173 -> :80)"]
    API["Node.js + Express API (:8000)"]
    DB["SQLite (node:sqlite WAL)"]

    Browser --> Sim
    Browser --> Fallback
    Browser -->|"HTTP /api/*"| Nginx
    Nginx -->|"/api/*"| API
    API --> DB
```

### Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, Zustand, React Router |
| **Visualizers & Editors** | React Flow (network graphs), Recharts (metrics), Framer Motion, Monaco Editor (code diff & patching) |
| **In-Browser Sandboxes** | `sql.js` (SQLite compiled to WebAssembly), sandboxed `iframe` (`srcdoc`), deterministic `VizEvent` engine |
| **Backend API** | Node.js 24, Express, `node:sqlite` (WAL mode), `jsonwebtoken` (JWT), `bcryptjs` |
| **Validation & Security** | `zod` (request & env schemas), `helmet`, `express-rate-limit`, `cors` |
| **Production Serving** | Multi-stage Docker builds, Nginx reverse proxy, Docker Compose, GitHub Actions CI |

When the backend is offline or a user is unauthenticated, [apiClient.ts](CyberSim/CyberSim/src/services/apiClient.ts) automatically falls back to `localStorage` so every lab, note, replay, and assignment bundle works offline.

---

## Simulation Catalog (25 Scenarios + Arenas)

### 1. Web Security (8 Labs)
- **SQL Injection** (`sqli`) — `sql.js` WASM login bypass, query builder visualizer, parameterized queries
- **Cross-Site Scripting** (`xss`) — Reflected/stored payloads in a sandboxed `iframe`, output encoding & CSP
- **Cross-Site Request Forgery** (`csrf`) — Forged state-changing requests, CSRF tokens & `SameSite` cookies
- **Session Hijacking** (`session-hijacking`) — Cookie theft simulation, `HttpOnly`, `Secure`, session rotation
- **Insecure Direct Object Reference** (`idor`) — Object ID enumeration, server-side authorization checks
- **Command Injection** (`command-injection`) — Shell metacharacter injection, input allowlisting
- **Path Traversal** (`path-traversal`) — Directory escape (`../`), path normalization & allowlists
- **Brute Force / Credential Stuffing** (`brute-force`) — Automated login attempts, rate limiting & lockout

### 2. Network Security (6 Labs)
- **Port Scanning & Recon** (`port-scan`) — Service discovery, firewall rules & port hardening
- **Packet Sniffing** (`packet-sniffing`) — Cleartext credential capture, TLS encryption
- **ARP Spoofing / MITM** (`arp-spoofing`) — Cache poisoning on simulated LAN, static ARP & DAI
- **DNS Spoofing / Cache Poisoning** (`dns-spoofing`) — Redirecting name resolution, DNSSEC
- **SYN Flood / DoS** (`syn-flood`) — Half-open connection exhaustion, SYN cookies & rate limiting
- **SSL Stripping** (`ssl-stripping`) — HTTPS-to-HTTP downgrade, HSTS enforcement

### 3. Social Engineering (2 Labs)
- **Phishing / Spear Phishing** (`phishing`) — Header & link inspection, SPF/DKIM/DMARC
- **Fake Login Page** (`fake-login`) — Credential harvesting detection, URL verification

### 4. System & Malware Concepts (5 Behavioral Labs)
- **Buffer Overflow** (`buffer-overflow`) — Stack frame & return-address memory visualizer, stack canaries & ASLR
- **Ransomware Spread** (`ransomware`) — Behavioral state-machine simulation, segmentation & backups
- **Lateral Movement** (`lateral-movement`) — Pivot path visualization, network segmentation & least privilege
- **Privilege Escalation** (`privilege-escalation`) — Misconfiguration exploitation, least privilege & patching
- **Keylogger / Trojan Behavior** (`keylogger-trojan`) — Process & log telemetry detection

### 5. Cryptography (3 Labs)
- **Password Cracking** (`password-cracking`) — Dictionary/brute-force simulation, salting & strong policies
- **Hash Cracking / Rainbow Tables** (`hash-cracking`) — Precomputed lookup vs. salted `bcrypt`/`argon2`
- **Padding Oracle** (`padding-oracle`) — Block cipher padding side-channel, authenticated encryption

*(Plus `dummy-demo` as the Phase 2 deterministic engine reference scenario, bringing the total to 25 scenario modules in `src/scenarios/`.)*

### Additional Interactive Modes
- **Defender Arena (`/defender`):** Hands-on Monaco code-patching challenges, SOC log triage labs, and Incident Response containment scenarios.
- **Open Sandbox (`/sandbox`):** Free-form Corporate Portal, Network Range, and Security Terminal environments.
- **Instructor Hub (`/instructor`):** Curriculum Assignment Builder generating shareable Base64 links and persisting `AssignmentBundle`s per cohort via `/api/assignments`.

---

## Security Hardening Controls

- **HTTP Security Headers:** `helmet()` enabled across all Express routes (`X-Content-Type-Options: nosniff`, `X-Frame-Options`, etc.).
- **Rate Limiting:** `express-rate-limit` on `/api/auth/*` (`AUTH_RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_WINDOW_MS`) returning `429` on excessive attempts.
- **Strict Input & Env Validation:** `zod` schemas validate all `POST`/`PUT` payloads (`400` on invalid input) and enforce a non-placeholder `JWT_SECRET` of at least 32 characters when `NODE_ENV=production`.
- **JWT & Role-Based Access Control (RBAC):** `HS256` tokens with `student`, `instructor`, and `admin` roles; assignment creation is restricted to `instructor` and `admin`.
- **Browser Isolation:** XSS and web targets render inside sandboxed `iframe`s (`sandbox` + `srcdoc`) with zero outbound network calls from simulations.

---

## Local Development Setup

### Prerequisites
- **Node.js 24+** (includes built-in `node:sqlite` for the backend)

### 1. Start the Backend (`http://localhost:8000`)

```powershell
cd backend
npm install
copy .env.example .env
npm start
```

### 2. Start the Frontend (`http://localhost:5173`)

```powershell
cd CyberSim/CyberSim
npm install
npm run dev
```

### 3. Run Tests & Typechecks

```powershell
# Backend API & security tests (node:test)
cd backend
npm test

# Frontend typecheck, build & Vitest suite
cd CyberSim/CyberSim
npx tsc --noEmit
npm run build
npm test
```

---

## Docker Compose Deployment

Deploy the full stack (hardened Node.js REST + WebSocket backend and Nginx-served React/Wasm frontend with persistent SQLite volume `cybersim_data`) in one command:

```powershell
# Set a strong JWT secret (>= 32 chars)
$env:JWT_SECRET = "replace-with-a-long-random-32-plus-char-secret"
docker compose up --build
```

- **Frontend (Nginx + Wasm + API/WS Proxy):** `http://localhost:8080`
- **Backend API & WebSocket Arena:** `http://localhost:8000/api/health`

Continuous integration runs automatically on `push` and `pull_request` via [.github/workflows/ci.yml](.github/workflows/ci.yml).
