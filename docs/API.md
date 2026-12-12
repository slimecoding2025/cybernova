# API overview
Base path `/api`. Authenticate with `POST /auth/login` (sets cookie, returns `csrf_token`); send it as `X-CSRF-Token` on non-GET requests.

| Area | Endpoints |
|---|---|
| Auth | `POST /auth/login`, `/auth/logout`, `GET /auth/me`, `POST /auth/password`, `GET/POST /auth/users`, `PATCH /auth/users/{id}`, `PATCH /auth/preferences` |
| Environments | `GET/POST /environments`, `GET/DELETE /environments/{id}`, `POST /environments/{id}/inventory|scans?scanner=|events`, `GET /assets`, `/assets/{id}`, `/providers` |
| Security data | `GET /alerts`, `/alerts/{id}`, `PATCH /alerts/{id}`; `/vulnerabilities`; `/findings`; `/compliance/summary`; `/incidents` |
| Agents/workflows | `GET /agents`, `/agents/{key}`, `PATCH /agents/{key}/config`, `POST /agents/{key}/run`, `GET /agents/{key}/executions`, `/executions/{id}`; `POST/GET /workflows`, `GET /workflows/{id}`, `POST /workflows/{id}/cancel` |
| Response | `GET /response/proposals`, `/{id}`; `POST /{id}/dry-run|approve|reject|execute|manual-applied|rollback` |
| System | `GET /health`, `/overview`, `/usage`, `/audit`, `/system/status`; `POST/DELETE /system/demo-data` |
