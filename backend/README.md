# CyberSim Backend (Node.js + Express + node:sqlite)

Zero-native-addon REST API for CyberSim using Express, Node's built-in `node:sqlite`, `jsonwebtoken`, `bcryptjs`, and `cors` (configured for `http://localhost:5173`).

## Setup & Run

```powershell
cd c:\CyberSim\backend
npm install
npm start
```

The server listens on `http://localhost:8000`.

## Run Tests

```powershell
npm test
```

## Endpoints

| Method | Path | Auth / Role | Description |
|---|---|---|---|
| `GET` | `/api/health` | Public | Health check |
| `POST` | `/api/auth/register` | Public | Register user (`student`, `instructor`, `admin`), returns JWT + user |
| `POST` | `/api/auth/login` | Public | Login with email/password, returns JWT + user |
| `GET` | `/api/auth/me` | Bearer JWT | Get current authenticated user |
| `GET` | `/api/progress` | Bearer JWT | Fetch synced progress & lab notes |
| `PUT` | `/api/progress` | Bearer JWT | Sync progress & lab notes |
| `POST` | `/api/assignments` | `instructor`, `admin` | Create/update an `AssignmentBundle` |
| `GET` | `/api/assignments` | Bearer JWT | List assignments (optional `?cohort=...`) with cohort completion tracking |
| `POST` | `/api/assignments/<id>/complete` | Bearer JWT | Record student lab completion for an assignment |
| `POST` | `/api/replays` | Public / Optional JWT | Store a `ReplayPackage` JSON timeline |
| `GET` | `/api/replays/<id>` | Public | Retrieve a shared `ReplayPackage` |
