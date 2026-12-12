# Security model & threat model

## Controls
- Auth: argon2id hashes, constant-time unknown-user path, lockout (5 failures / 15 min by default), 12+ char password policy.
- Sessions: random token; only its SHA-256 is stored; HttpOnly + SameSite=Lax cookie (`Secure` enforced in production); CSRF token required for non-GET.
- RBAC permissions: read, run_workflows, manage_assets, approve_response, manage_agents, manage_users, view_audit.
- Middleware: CSP + security headers, request IDs, rate limiting (Redis or in-memory), body-size limit, CORS allowlist, generic 500s.
- Production start-up validation: SECRET_KEY ≥ 32 chars, secure cookies, non-SQLite database.
- Audit log of auth, config, upload, status and response events with sensitive keys scrubbed.

## Agent safety
- Closed per-agent tool allowlist; Pydantic `extra=forbid` arguments; environment scope enforced server-side.
- No shell, filesystem or arbitrary HTTP tool exists.
- Untrusted data (uploads, logs, scanner output) is sanitised and wrapped in `<untrusted_data>` blocks; model output is schema-validated and cross-checked against known assets/CVEs/evidence.
- GUARDIAN actions come from a closed list. Consequential actions need a dry-run and a human approval. External infrastructure is never modified.
- Workflow budgets: steps, wall-clock, tokens; per-step timeout; cancellation.

## Threats considered
| Threat | Mitigation |
|---|---|
| Prompt injection in uploaded data | Wrapping, sanitising, no dangerous tools, output validation |
| Malicious/oversized uploads | Size limit, parser validation, JSON only |
| Credential stuffing | Lockout, login rate limit, argon2 |
| CSRF / XSS | CSRF header, SameSite, CSP, React escaping |
| Unauthorised scanning | Only operator-registered, authorised environments |
| LLM cost runaway | Token budgets, per-agent max_tokens, timeouts |
| Secret leakage | Env-only secrets, never returned by API, audit scrubbing |

## Known gaps
No SSO/MFA yet; in-memory rate limiter is per-process without Redis; no external penetration test has been performed.
