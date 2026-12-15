from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select, text
from sqlalchemy.orm import Session

from app import __version__
from app.api.deps import current_user, require
from app.api.security_data import alert_out, incident_out, vuln_out
from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.middleware import client_ip
from app.models import (
    Agent,
    AgentConfig,
    AgentExecution,
    AuditEvent,
    CloudEnvironment,
    Incident,
    InfrastructureAsset,
    ModelUsage,
    RemediationProposal,
    SecurityFinding,
    ThreatAlert,
    User,
    Vulnerability,
    Workflow,
)
from app.seed.demo import remove_demo, seed_demo

router = APIRouter(tags=["system"])
_START = time.time()


@router.get("/api/health")
def health(request: Request, db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:  # noqa: BLE001
        db_ok = False
    body = {"status": "ok" if db_ok else "degraded", "version": __version__, "database": db_ok,
            "uptime_s": int(time.time() - _START)}
    if not db_ok:
        from fastapi.responses import JSONResponse
        return JSONResponse(body, status_code=503)
    return body


def _count(db, model, *where):
    return db.scalar(select(func.count()).select_from(model).where(*where)) or 0


@router.get("/api/overview")
def overview(user: User = Depends(require("read")), db: Session = Depends(get_db)):
    authorized = select(CloudEnvironment.id).where(CloudEnvironment.authorized.is_(True))
    sev = lambda m: {s: _count(db, m, m.severity == s, m.environment_id.in_(authorized)) for s in ("critical", "high", "medium", "low")}  # noqa: E731
    open_v = Vulnerability.status == "open"
    vulns = {s: _count(db, Vulnerability, Vulnerability.severity == s, open_v, Vulnerability.environment_id.in_(authorized)) for s in ("critical", "high", "medium", "low")}
    comp_p = _count(db, SecurityFinding, SecurityFinding.category == "compliance", SecurityFinding.status == "passed")
    comp_f = _count(db, SecurityFinding, SecurityFinding.category == "compliance", SecurityFinding.status == "failed")
    top_vulns = db.scalars(select(Vulnerability).where(open_v, Vulnerability.environment_id.in_(authorized)).order_by(Vulnerability.priority_score.desc()).limit(5))
    alerts = db.scalars(select(ThreatAlert).where(ThreatAlert.status.in_(("new", "investigating")), ThreatAlert.environment_id.in_(authorized)).order_by(ThreatAlert.created_at.desc()).limit(6))
    incs = db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(5))
    wfs = db.scalars(select(Workflow).order_by(Workflow.created_at.desc()).limit(6))
    day = datetime.now(UTC) - timedelta(hours=24)
    usage = db.execute(select(func.count(), func.coalesce(func.sum(ModelUsage.prompt_tokens + ModelUsage.completion_tokens), 0),
                              func.sum(ModelUsage.cost_usd), func.coalesce(func.sum(case((ModelUsage.success.is_(True), 1), else_=0)), 0))
                       .where(ModelUsage.created_at >= day)).one()
    names = {a.id: a.name for a in db.scalars(select(InfrastructureAsset))}
    exposed = _count(db, InfrastructureAsset, InfrastructureAsset.exposure == "public", InfrastructureAsset.environment_id.in_(authorized))
    sources = {r[0] for r in db.execute(select(Vulnerability.source).distinct())} | {r[0] for r in db.execute(select(ThreatAlert.source).distinct())} | \
              {r[0] for r in db.execute(select(InfrastructureAsset.source).distinct())}
    return {
        "provenance": {"has_demo": "demo" in sources, "has_verified": "scan" in sources},
        "environments": _count(db, CloudEnvironment, CloudEnvironment.authorized.is_(True)),
        "assets": {"total": _count(db, InfrastructureAsset, InfrastructureAsset.environment_id.in_(authorized)), "exposed": exposed,
                   "quarantined": _count(db, InfrastructureAsset, InfrastructureAsset.quarantined.is_(True))},
        "vulnerabilities": vulns, "alerts": {"open": _count(db, ThreatAlert, ThreatAlert.status.in_(("new", "investigating"))),
                                             "by_severity": sev(ThreatAlert)},
        "compliance": {"passed": comp_p, "failed": comp_f, "score": round(100 * comp_p / (comp_p + comp_f), 1) if comp_p + comp_f else None},
        "pending_approvals": _count(db, RemediationProposal, RemediationProposal.status.in_(("proposed", "dry_run_done"))),
        "top_vulnerabilities": [vuln_out(v, names.get(v.asset_id or "")) for v in top_vulns],
        "recent_alerts": [alert_out(a) for a in alerts],
        "recent_incidents": [incident_out(i) for i in incs],
        "recent_workflows": [{"id": w.id, "task": w.task[:140], "task_type": w.task_type, "status": w.status, "created_at": w.created_at.isoformat()} for w in wfs],
        "model_usage_24h": {"requests": usage[0], "tokens": int(usage[1] or 0), "cost_usd": float(usage[2]) if usage[2] is not None else None, "successes": int(usage[3] or 0)},
        "running_workflows": _count(db, Workflow, Workflow.status == "running"),
    }


@router.get("/api/usage")
def usage(hours: int = Query(168, ge=1, le=2160), user: User = Depends(require("read")), db: Session = Depends(get_db)):
    s = get_settings()
    since = datetime.now(UTC) - timedelta(hours=hours)
    rows = list(db.scalars(select(ModelUsage).where(ModelUsage.created_at >= since).order_by(ModelUsage.created_at.desc())))
    by_agent: dict[str, dict] = {}
    by_model: dict[str, dict] = {}
    for r in rows:
        for bucket, k in ((by_agent, r.agent_key), (by_model, r.model)):
            d = bucket.setdefault(k, {"requests": 0, "failures": 0, "tokens": 0, "cost_usd": None, "latency_ms_total": 0})
            d["requests"] += 1
            d["failures"] += 0 if r.success else 1
            d["tokens"] += r.prompt_tokens + r.completion_tokens
            d["latency_ms_total"] += r.latency_ms
            if r.cost_usd is not None:
                d["cost_usd"] = (d["cost_usd"] or 0) + r.cost_usd
    for b in (by_agent, by_model):
        for d in b.values():
            d["avg_latency_ms"] = int(d.pop("latency_ms_total") / d["requests"]) if d["requests"] else 0
    errors: dict[str, int] = {}
    for r in rows:
        if r.error_kind:
            errors[r.error_kind] = errors.get(r.error_kind, 0) + 1
    buckets: dict[str, dict] = {}
    for r in rows:
        k = r.created_at.strftime("%Y-%m-%d %H:00")
        b = buckets.setdefault(k, {"hour": k, "requests": 0, "tokens": 0})
        b["requests"] += 1
        b["tokens"] += r.prompt_tokens + r.completion_tokens
    costs = [r.cost_usd for r in rows if r.cost_usd is not None]
    return {
        "provider": {"name": "openrouter", "configured": s.openrouter_configured, "base_url": s.openrouter_base_url, "default_model": s.default_model,
                     "key_present": s.openrouter_configured, "max_retries": s.llm_max_retries, "timeout_s": s.llm_timeout_s},
        "totals": {"requests": len(rows), "failures": sum(not r.success for r in rows), "tokens": sum(r.prompt_tokens + r.completion_tokens for r in rows),
                   "cost_usd": round(sum(costs), 6) if costs else None, "cost_note": "Cost is reported only when the provider returns it or per-agent pricing is configured"},
        "by_agent": by_agent, "by_model": by_model, "errors": errors, "timeseries": sorted(buckets.values(), key=lambda b: b["hour"]),
        "recent": [{"id": r.id, "time": r.created_at.isoformat(), "agent": r.agent_key, "model": r.model, "success": r.success,
                    "prompt_tokens": r.prompt_tokens, "completion_tokens": r.completion_tokens, "cost_usd": r.cost_usd,
                    "latency_ms": r.latency_ms, "attempts": r.attempts, "error_kind": r.error_kind, "error_message": r.error_message}
                   for r in rows[:100]],
    }


@router.get("/api/audit")
def audit_log(action: str | None = None, limit: int = Query(100, le=500), offset: int = 0, user: User = Depends(require("view_audit")),
              db: Session = Depends(get_db)):
    q = select(AuditEvent)
    if action:
        q = q.where(AuditEvent.action.like(f"{action[:40]}%"))
    return [{"id": e.id, "time": e.created_at.isoformat(), "actor": e.actor, "action": e.action, "resource_type": e.resource_type,
             "resource_id": e.resource_id, "outcome": e.outcome, "ip": e.ip, "detail": e.detail}
            for e in db.scalars(q.order_by(AuditEvent.created_at.desc()).limit(limit).offset(offset))]


@router.get("/api/system/status")
def system_status(request: Request, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    s = get_settings()
    return {"version": __version__, "environment": s.env, "database": s.database_url.split(":")[0].split("+")[0],
            "rate_limiter": request.app.state.limiter.backend, "openrouter_configured": s.openrouter_configured,
            "cookie_secure": s.cookie_secure, "cors_origins": s.cors_origin_list, "session_ttl_minutes": s.session_ttl_minutes,
            "budgets": {"max_steps": s.workflow_max_steps, "time_budget_s": s.workflow_time_budget_s, "token_budget": s.workflow_token_budget},
            "limits": {"rate_limit_per_minute": s.rate_limit_per_minute, "login_rate_limit_per_minute": s.login_rate_limit_per_minute,
                       "max_failed_logins": s.max_failed_logins, "lockout_minutes": s.lockout_minutes, "max_upload_bytes": s.max_upload_bytes},
            "counts": {"agents": _count(db, Agent), "executions": _count(db, AgentExecution), "workflows": _count(db, Workflow),
                       "audit_events": _count(db, AuditEvent), "users": _count(db, User)},
            "uptime_s": int(time.time() - _START)}


@router.post("/api/system/demo-data")
def add_demo(request: Request, user: User = Depends(require("manage_users")), db: Session = Depends(get_db)):
    res = seed_demo(db)
    audit(db, "system.demo_seed", user=user, ip=client_ip(request), detail=res)
    return res


@router.delete("/api/system/demo-data")
def delete_demo(request: Request, user: User = Depends(require("manage_users")), db: Session = Depends(get_db)):
    res = remove_demo(db)
    audit(db, "system.demo_remove", user=user, ip=client_ip(request), detail=res)
    return res


@router.patch("/api/auth/preferences")
def prefs(body: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    allowed = {"reduced_motion", "density", "default_environment_id"}
    clean = {k: v for k, v in body.items() if k in allowed and isinstance(v, (str, bool, int, type(None)))}
    user.preferences = {**(user.preferences or {}), **clean}
    db.commit()
    return user.preferences


class ModelTestIn(BaseModel):
    model: str | None = Field(None, max_length=120, pattern=r"^[A-Za-z0-9_.:/\-]+$")


@router.post("/api/system/test-model")
async def test_model(body: ModelTestIn, request: Request, user: User = Depends(require("manage_agents")), db: Session = Depends(get_db)):
    """Send one tiny JSON request to the configured provider so operators can verify the key and model."""
    from app.providers.base import LLMRequest, ProviderError
    provider = request.app.state.gateway.provider
    model = body.model or get_settings().default_model
    if not provider.configured:
        return {"ok": False, "model": model, "error_kind": "not_configured",
                "error_message": "OPENROUTER_API_KEY is not set on the server. Set it and restart."}
    req = LLMRequest(system="You reply with JSON only.", user='Reply with exactly this JSON: {"status":"ok","word":"nova"}',
                     model=model, temperature=0, max_tokens=60, timeout_s=45, json_mode=True)
    try:
        r = await provider.complete(req)
    except ProviderError as e:
        audit(db, "system.test_model", user=user, outcome="failure", ip=client_ip(request), detail={"model": model, "kind": e.kind})
        return {"ok": False, "model": model, "error_kind": e.kind, "error_message": str(e)[:300], "attempts": e.attempts}
    try:
        valid = json.loads(r.content.strip().strip("`").removeprefix("json").strip()).get("status") == "ok"
    except (ValueError, AttributeError):
        valid = False
    audit(db, "system.test_model", user=user, ip=client_ip(request), detail={"model": model, "json_valid": valid})
    return {"ok": True, "model": r.model, "latency_ms": r.latency_ms, "tokens": r.total_tokens, "cost_usd": r.cost_usd,
            "json_valid": valid, "sample": r.content[:200]}


class ApplyModelIn(BaseModel):
    model: str = Field(min_length=3, max_length=120, pattern=r"^[A-Za-z0-9_.:/\-]+$")


@router.post("/api/system/apply-model")
def apply_model(body: ApplyModelIn, request: Request, user: User = Depends(require("manage_agents")), db: Session = Depends(get_db)):
    """Set the same model on every agent (existing agent configs otherwise keep the model they were created with)."""
    rows = list(db.scalars(select(AgentConfig)))
    if not rows:
        raise HTTPException(404, "No agent configuration found")
    for c in rows:
        c.model = body.model
    db.commit()
    audit(db, "system.apply_model", user=user, ip=client_ip(request), detail={"model": body.model, "agents": len(rows)})
    return {"updated": len(rows), "model": body.model}
