# BakarCipher MemoryScope

BakarCipher MemoryScope is a web application for authorized memory forensics and static artifact investigation. It organizes cases, memory images, forensic results, evidence records, and reports in one workspace.

## 🖥️ Application Preview

<p align="center">
  <img src="docs/screenshots/application-preview.png" alt="BakarCipher MemoryScope Application Preview" width="100%">
</p>

<p align="center">
  <strong>Every byte tells a story.</strong>
  <br>
  <em>Digital Evidence. Clearer Answers.</em>
</p>

---

## Features

- Create and archive cases, assign investigators, and control access by role.
- Upload memory images, record SHA-256 and MD5 at collection, and verify evidence integrity with SHA-256.
- Run allowlisted Volatility 3 Windows plugins for processes, network artifacts, modules, registry data, and suspicious regions.
- Review process graphs, inspect hex and PE headers, extract byte ranges, and collect strings and indicators of compromise.
- Manage YARA rules and scan original images or extracted artifacts.
- Track evidence transfers and audit events, and export reports as PDF, CSV, or JSON.

## Technology and structure

| Path | Components |
| --- | --- |
| `frontend/` | React, TypeScript, Vite, Tailwind CSS, TanStack Query, React Router, React Flow, and Recharts |
| `backend/app/` | FastAPI, Uvicorn, SQLAlchemy, Argon2, Volatility 3, yara-python, pefile, and ReportLab |
| `backend/migrations/` | Alembic migrations for SQLite or PostgreSQL |
| `backend/tests/` | pytest workflow tests using synthetic evidence |
| `compose.yaml` | Optional local deployment with PostgreSQL and Redis/RQ workers |

Default local jobs run in background threads. The database stores case metadata, hashes, and job results. Original evidence and extracted artifacts live under the configured storage directory.

## Local installation

Use Python 3.12 or later and Node.js 22. Run these commands from the project root. On Linux, building yara-python from source may require a compiler and YARA development headers.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt -c backend/requirements-lock.txt
Push-Location frontend
npm ci
npm run build
Pop-Location
$env:PUBLIC_URL = 'http://127.0.0.1:8765'
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8765
```

### Linux and WSL

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt -c backend/requirements-lock.txt
(cd frontend && npm ci && npm run build)
export PUBLIC_URL=http://127.0.0.1:8765
.venv/bin/python -m alembic upgrade head
.venv/bin/python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8765
```

Register an investigator in the application. To provision an administrator, run `python -m backend.app.create_admin` with the virtual environment's Python and the same database configuration. The command prompts for a new email and password. For an existing private development database, rotate any legacy seeded administrator password before exposing the application or reusing that credential elsewhere.

[Open the local application](http://127.0.0.1:8765) · [API documentation](http://127.0.0.1:8765/docs)

## Configuration

See [the environment example](.env.example). The application and Alembic read process environment variables. Uvicorn can also load a private file with `--env-file .env`. Export `DATABASE_URL` separately when running Alembic or creating an administrator.

| Setting | Purpose |
| --- | --- |
| `APP_ENV` | Development mode creates missing tables at startup and writes recovery messages to a local outbox when SMTP is absent. Use Alembic to manage schema changes. |
| `DATABASE_URL`, `STORAGE_DIR` | Default to `data/memoryscope.db` and `data/evidence`. |
| `MAX_UPLOAD_MB`, `STORAGE_QUOTA_MB`, `ANALYSIS_TIMEOUT` | Configure upload size, evidence storage limits, and analysis timeout. |
| `JOB_BACKEND`, `REDIS_URL` | Configure local threads or a private Redis instance with an RQ worker. |
| `PUBLIC_URL`, `COOKIE_SECURE` | Set the browser origin for recovery links and enable secure cookies when serving over HTTPS. |
| `VOLATILITY_OFFLINE`, `VOLATILITY_CACHE_ROOT` | Control symbol retrieval and the local Volatility cache. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`, `SMTP_USER`, `SMTP_PASSWORD` | Configure recovery delivery over STARTTLS. Keep SMTP credentials and local outbox messages private. |

For a local Compose deployment, set a private, URL-safe `POSTGRES_PASSWORD` in the shell or ignored root `.env`, then run `docker compose up --build`. Compose binds to localhost port 8000, keeps PostgreSQL and Redis on its private network, and persists evidence in a local volume. For this setup, provision an administrator with `docker compose exec app python -m backend.app.create_admin`.

For frontend development, start Uvicorn on port 8000 and run `npm run dev` in `frontend/`. Vite proxies `/api` to the backend. Set `PUBLIC_URL` to the browser origin when testing account recovery.

## Usage

1. Create a case and upload an authorized `.raw`, `.mem`, `.dmp`, `.vmem`, or `.bin` image.
2. Verify its collection hash in **Memory Images**.
3. Select compatible Windows plugins and inspect results and diagnostics. Place matching symbols in Volatility's symbol directory or `data/cache/volatility3/symbols` under the default cache location.
4. Inspect strings, byte ranges, and extracted artifacts. A synthetic file containing `MEMORYSCOPE_BENIGN_TEST` can exercise the starter YARA rule.
5. Record custody and export findings. Treat indicators as leads that require analyst review.

The synthetic tests cover API access, evidence handling, YARA, reporting, and Volatility's handling of incompatible input. Genuine Windows memory extraction and the full PostgreSQL/Redis/SMTP deployment remain unverified. Run `python -m pytest backend/tests -q` with the virtual environment's Python and `npm run build` inside `frontend/`.

---

## Developer

**Created by [BakarCipher](https://www.linkedin.com/in/bakarcipher/)**

