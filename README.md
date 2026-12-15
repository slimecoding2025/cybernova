<div align="center">

# CYBERNOVA

**Multi-agent cloud-security analysis platform**

</div>

> **Status: v0.1.0, early release.** Everything described here exists in this repository. Items that need external credentials or are not implemented are listed under [Limitations](#21-limitations). No screenshots are included because none were captured from a running deployment.

## 1. What it is

CYBERNOVA ingests inventories, scanner reports and log events that an operator uploads for **registered, authorised environments**, and runs eight specialised agents over them. Each agent combines a deterministic analysis core (scoring, rules, correlation) with an optional LLM stage served through **OpenRouter**. A single orchestrator (COMMANDER) plans and runs multi-agent workflows. Defensive actions are only ever *proposed*; a human approves them.

## 2. Capabilities

- Eight agents with distinct roles, prompts, permissions, tool allowlists and per-agent model config
- Parallel/sequential workflow engine with budgets, retries, cancellation and traceable history
- Vulnerability prioritisation (CVSS, known exploitation, exposure, asset criticality)
- Compliance evaluation against 21 CIS-inspired rules (unknown configuration is "unknown", never "pass")
- Log detections: brute force, password spray, success-after-failures, off-hours privileged login, privilege escalation, port scan, data-exfiltration volume
- Incident timelines and evidence-backed hypotheses
- Human-in-the-loop response: dry-run → approve → execute / manual-apply → rollback
- Auth, RBAC, server-side sessions, CSRF, rate limiting, audit log
- Ten-page React console with a lazy-loaded WebGL core (2D fallback, reduced-motion aware)

## 3. The eight agents

| # | Agent | Role | Notes |
|---|---|---|---|
| 01 | ORACLE | Security intelligence, executive synthesis | Summarises other agents' output |
| 02 | SCOUT | Asset discovery & exposure | Works on uploaded inventory |
| 03 | VULNERA | Vulnerability intelligence | Scanner reports; optional OSV lookups |
| 04 | SHERLOCK | Investigation | Timelines, hypotheses |
| 05 | PHANTOM | Threat detection | Rule-based detections over events |
| 06 | SENTINEL | Compliance | 21 rules |
| 07 | GUARDIAN | Defensive response | Proposes; never executes unapproved |
| 08 | COMMANDER | Orchestrator | Only agent that plans/dispatches |

LLM output is treated as untrusted: it is schema-validated (Pydantic), filtered against known assets/CVEs/evidence IDs, and confidence-capped. If the model is unavailable, agents return deterministic results with status `degraded`.

## 4. Architecture

```mermaid
flowchart LR
  UI[React console] -->|cookie + CSRF| API[FastAPI]
  API --> AUTH[Auth / RBAC / Audit]
  API --> ENG[Workflow engine]
  ENG --> CMD[COMMANDER]
  CMD --> AG[7 agents]
  AG --> TOOLS[Allowlisted tools]
  AG --> GW[LLM gateway]
  GW -->|server-side key| OR[OpenRouter]
  TOOLS --> DB[(PostgreSQL)]
  API --> DB
  API -.optional.-> RD[(Redis rate limiter)]
```

## 5. Tech stack

React 18, TypeScript, Vite, Tailwind, Framer Motion, three.js / react-three-fiber, TanStack Query · Python 3.13, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, argon2 · PostgreSQL 16, Redis (optional) · Docker / Compose.

## 6. Screenshots

None included (see status note). Run the app to see the console.

## 7. Quick start (local)

```bash
git clone https://github.com/slimecoding2025/cybernova.git && cd cybernova
cp .env.example .env        # set SECRET_KEY, BOOTSTRAP_ADMIN_PASSWORD (and OPENROUTER_API_KEY)
cd backend && python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
DATABASE_URL=sqlite:///./cybernova.db uvicorn app.main:app_factory --factory --reload   # dev only
cd ../frontend && npm ci && npm run dev         # http://localhost:5173 (proxies /api to :8000)
```
SQLite is for development/tests only; production configuration requires PostgreSQL.

## 8. Docker

```bash
cp .env.example .env   # edit secrets
docker compose up --build
```
Serves API and built UI on `http://localhost:8000`. Migrations run on start. **The Compose file has not been executed in the environment where this repository was authored (no Docker daemon was available); the backend was verified against a real PostgreSQL 16 server instead.**

## 9. OpenRouter

Deployment (Render + Supabase) and model setup are covered step by step in [docs/DEPLOY.md](docs/DEPLOY.md). Logo and brand assets are in `docs/brand/`.

Set `OPENROUTER_API_KEY` on the server. The key is never sent to the browser. Without it, agents run deterministically and the UI says so. Per-agent models are editable in *Agent Intelligence* or via `MODEL_<AGENT>` env vars.

## 10. Environment variables

See [`.env.example`](.env.example) — every variable is documented there (core, OpenRouter, budgets, security limits, bootstrap admin, demo seed, OSV).

## 11. Agent configuration

```bash
# per-agent model override at first start
MODEL_VULNERA=anthropic/claude-3.5-haiku
MODEL_COMMANDER=meta-llama/llama-3.3-70b-instruct:free
```
Or `PATCH /api/agents/{key}/config` with `{model, temperature, max_tokens, timeout_s, enabled, system_prompt_override}` (requires `manage_agents`).

## 12. API

All routes under `/api`; interactive docs at `/docs` in development. Main groups: `/auth`, `/environments`, `/assets`, `/alerts`, `/vulnerabilities`, `/findings`, `/compliance/summary`, `/incidents`, `/workflows`, `/agents`, `/response/proposals`, `/usage`, `/audit`, `/system`. Non-GET requests require the `X-CSRF-Token` header. See [docs/API.md](docs/API.md).

## 13. Database

20 tables (users/roles/sessions, agents/configs/executions/workflows/steps/model usage, environments/assets/findings/vulnerabilities/alerts/incidents/evidence/proposals/approvals, audit, system config). Alembic migration `0001_initial_schema`.

## 14. Security model

Argon2 password hashing; server-side sessions (token hash stored); HttpOnly SameSite cookie; CSRF header; lockout after repeated failures; RBAC (`admin`, `analyst`, `approver`, `viewer`); security headers incl. CSP; rate limiting; request-size limit; CORS allowlist; scrubbed audit log; generic 500 responses. Agents have **no shell or arbitrary-network tool**; tools are a closed allowlist with strict argument schemas and server-side environment scoping. Details: [docs/SECURITY.md](docs/SECURITY.md).

## 15. Threat model

Summarised in [docs/SECURITY.md](docs/SECURITY.md): prompt injection via uploaded data, malicious uploads, privilege escalation, session theft, runaway LLM spend, unsafe remediation.

## 16. Testing

```bash
make test      # backend pytest + frontend vitest
make lint      # ruff, eslint, tsc
make audit     # pip-audit, npm audit --omit=dev
```
Results recorded at authoring time: backend 60 tests passed; frontend 20 tests passed; ruff/eslint/tsc clean; prod dependency audits clean. CI is defined in `.github/workflows/ci.yml` (not yet observed running).

## 17. Development workflow

Branch → `make lint test` → PR. Add agents in `backend/app/agents/definitions.py` (and `tools.py` allowlist).

## 18. Roadmap

Real cloud-provider read-only adapters (AWS/Azure/GCP), scanner execution in isolated workers, SSO/OIDC, background job queue, Playwright end-to-end tests, notification integrations.

## 19. Contributing

Issues and PRs welcome. Keep secrets out of commits; include tests.

## 20. License

MIT — see [LICENSE](LICENSE).

## 21. Limitations

- **Cloud adapters (AWS/Azure/GCP/Docker/K8s/Linux) are not implemented**; only uploaded inventory/scan/log files are analysed. The Providers tab reports this honestly.
- LLM features need an OpenRouter key; none was available during development, so model-backed paths were tested only with a mock provider.
- Only internal state changes (quarantine flag, finding/alert status) can be executed by the platform. Config/IAM/network/dependency changes are manual-apply.
- The 3D scene and UI were typechecked, built and unit-tested, but not visually verified in a browser or with Playwright.
- Docker Compose and CI workflows are untested here (see §8). Dev-only npm audit advisories (vitest toolchain) remain.
- Detections are rule-based heuristics, not a substitute for a SIEM/EDR.

## 22. Demo data

`SEED_DEMO_DATA=true` (or Settings → Demonstration data) loads a synthetic environment using RFC 5737 documentation IPs. All demo records are tagged `demo` and shown with a DEMO marker; reports state when they include demo data.

## 23. Authorised use

Use CYBERNOVA only on systems you own or are explicitly authorised to assess. Registering an environment is your attestation of authorisation.

## 24. Disclaimer

Provided "as is" without warranty. Outputs (including AI-generated analysis) can be incomplete or wrong; verify before acting.
