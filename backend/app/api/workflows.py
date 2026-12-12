from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.registry import ORDERED, REGISTRY
from app.api.deps import require
from app.core.audit import audit
from app.core.db import get_db
from app.core.middleware import client_ip
from app.models import Agent, AgentExecution, ModelUsage, User, Workflow

router = APIRouter(prefix="/api", tags=["workflows", "agents"])
TASK_TYPES = "^(full_assessment|vulnerability_triage|incident_investigation|threat_hunt|compliance_review|remediation_planning|discovery|question)$"


def _iso(d):
    return d.isoformat() if d else None


def wf_out(w: Workflow, full: bool = False) -> dict:
    out = {"id": w.id, "task": w.task, "task_type": w.task_type, "status": w.status, "dry_run": w.dry_run, "provenance": w.provenance,
           "tokens_used": w.tokens_used, "cost_usd": w.cost_usd, "created_at": _iso(w.created_at), "started_at": _iso(w.started_at),
           "finished_at": _iso(w.finished_at), "error": w.error, "plan": w.plan,
           "steps": [{"key": s.agent_key, "depends_on": s.depends_on, "status": s.status, "purpose": s.purpose,
                      "execution_id": s.execution_id, "started_at": _iso(s.started_at), "finished_at": _iso(s.finished_at)} for s in w.steps],
           "budgets": {"max_steps": w.max_steps, "time_budget_s": w.time_budget_s, "token_budget": w.token_budget}}
    if full:
        out["report"] = w.report
        out["scope"] = w.scope
    return out


class WorkflowIn(BaseModel):
    task: str = Field(min_length=3, max_length=4000)
    environment_ids: list[str] = Field(default_factory=list, max_length=50)
    task_type: str | None = Field(None, pattern=TASK_TYPES)
    dry_run: bool = True
    window_hours: int = Field(168, ge=1, le=2160)
    wait: bool = False
    max_steps: int | None = Field(None, ge=1, le=30)
    time_budget_s: int | None = Field(None, ge=10, le=900)
    token_budget: int | None = Field(None, ge=1000, le=1_000_000)


def exec_out(e: AgentExecution, full: bool = False) -> dict:
    out = {"id": e.id, "agent": e.agent_key, "workflow_id": e.workflow_id, "status": e.status, "model": e.model, "error": e.error,
           "prompt_tokens": e.prompt_tokens, "completion_tokens": e.completion_tokens, "cost_usd": e.cost_usd,
           "latency_ms": e.latency_ms, "started_at": _iso(e.started_at), "finished_at": _iso(e.finished_at),
           "summary": (e.output or {}).get("summary", "") if e.output else "", "input_summary": e.input_summary}
    if full:
        out.update(output=e.output, logs=e.logs, tool_calls=e.tool_calls)
    return out


@router.post("/workflows", status_code=202)
async def create_workflow(body: WorkflowIn, request: Request, user: User = Depends(require("run_workflows")), db: Session = Depends(get_db)):
    engine = request.app.state.engine
    wf = await engine.create(task=body.task, user_id=user.id, environment_ids=body.environment_ids, dry_run=body.dry_run,
                             task_type=body.task_type, window_hours=body.window_hours, max_steps=body.max_steps,
                             time_budget_s=body.time_budget_s, token_budget=body.token_budget)
    audit(db, "workflow.create", user=user, resource_type="workflow", resource_id=wf.id, ip=client_ip(request),
          detail={"task_type": wf.task_type, "dry_run": body.dry_run, "environments": wf.scope["environment_ids"]})
    if wf.status == "pending":
        t = engine.start(wf.id)
        if body.wait:
            try:
                await asyncio.wait_for(asyncio.shield(t), timeout=wf.time_budget_s + 15)
            except (TimeoutError, asyncio.CancelledError):
                pass
    db.expire_all()
    return wf_out(db.get(Workflow, wf.id), full=True)


@router.get("/workflows")
def list_workflows(status: str | None = None, limit: int = Query(50, le=200), offset: int = 0,
                   user: User = Depends(require("read")), db: Session = Depends(get_db)):
    q = select(Workflow)
    if status:
        q = q.where(Workflow.status == status)
    return [wf_out(w) for w in db.scalars(q.order_by(Workflow.created_at.desc()).limit(limit).offset(offset))]


@router.get("/workflows/{wid}")
def get_workflow(wid: str, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    w = db.get(Workflow, wid)
    if not w:
        raise HTTPException(404, "Workflow not found")
    return wf_out(w, full=True)


@router.post("/workflows/{wid}/cancel")
def cancel_workflow(wid: str, request: Request, user: User = Depends(require("run_workflows")), db: Session = Depends(get_db)):
    w = db.get(Workflow, wid)
    if not w:
        raise HTTPException(404, "Workflow not found")
    if w.status not in ("pending", "running"):
        raise HTTPException(409, f"Workflow is already {w.status}")
    ok = request.app.state.engine.cancel(wid)
    audit(db, "workflow.cancel", user=user, resource_type="workflow", resource_id=wid, ip=client_ip(request), detail={"signalled": ok})
    return {"cancelling": ok}


# ---------------- agents ----------------
def agent_state(db: Session, key: str) -> dict:
    last = db.scalar(select(AgentExecution).where(AgentExecution.agent_key == key).order_by(AgentExecution.started_at.desc()).limit(1))
    if last is None:
        return {"state": "idle", "last_execution_at": None}
    state = {"running": "processing", "succeeded": "completed", "degraded": "warning", "failed": "error", "cancelled": "idle"}.get(last.status, "idle")
    return {"state": state, "last_execution_at": _iso(last.started_at), "last_status": last.status, "last_error": last.error}


def agent_stats(db: Session, key: str) -> dict:
    rows = list(db.scalars(select(AgentExecution).where(AgentExecution.agent_key == key)))
    done = [r for r in rows if r.status != "running"]
    cost = [r.cost_usd for r in rows if r.cost_usd is not None]
    return {"executions": len(rows), "succeeded": sum(r.status == "succeeded" for r in rows), "degraded": sum(r.status == "degraded" for r in rows),
            "failed": sum(r.status == "failed" for r in rows),
            "avg_latency_ms": int(sum(r.latency_ms for r in done) / len(done)) if done else 0,
            "tokens": sum(r.prompt_tokens + r.completion_tokens for r in rows), "cost_usd": round(sum(cost), 6) if cost else None}


def agent_out(db: Session, a: Agent) -> dict:
    cls = REGISTRY[a.key]
    c = a.config
    return {**cls.describe(), "id": a.id, **agent_state(db, a.key), "stats": agent_stats(db, a.key),
            "config": {"enabled": c.enabled, "model": c.model, "temperature": c.temperature, "max_tokens": c.max_tokens, "timeout_s": c.timeout_s,
                       "system_prompt_override": c.system_prompt_override, "default_system_prompt": cls.system_prompt,
                       "prompt_price_per_mtok": c.prompt_price_per_mtok, "completion_price_per_mtok": c.completion_price_per_mtok}}


class ConfigIn(BaseModel):
    enabled: bool | None = None
    model: str | None = Field(None, min_length=3, max_length=160, pattern=r"^[A-Za-z0-9._:/@+-]+$")
    temperature: float | None = Field(None, ge=0, le=1.5)
    max_tokens: int | None = Field(None, ge=128, le=16000)
    timeout_s: float | None = Field(None, ge=5, le=300)
    system_prompt_override: str | None = Field(None, max_length=8000)
    prompt_price_per_mtok: float | None = Field(None, ge=0)
    completion_price_per_mtok: float | None = Field(None, ge=0)


@router.get("/agents")
def list_agents(user: User = Depends(require("read")), db: Session = Depends(get_db)):
    order = {c.key: c.number for c in ORDERED}
    return [agent_out(db, a) for a in sorted(db.scalars(select(Agent)), key=lambda a: order[a.key])]


@router.get("/agents/{key}")
def get_agent(key: str, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    a = db.scalar(select(Agent).where(Agent.key == key))
    if not a:
        raise HTTPException(404, "Agent not found")
    return agent_out(db, a)


@router.patch("/agents/{key}/config")
def patch_config(key: str, body: ConfigIn, request: Request, user: User = Depends(require("manage_agents")), db: Session = Depends(get_db)):
    a = db.scalar(select(Agent).where(Agent.key == key))
    if not a:
        raise HTTPException(404, "Agent not found")
    changes = body.model_dump(exclude_unset=True)
    for k, v in changes.items():
        if k == "system_prompt_override" and v == "":
            v = None
        setattr(a.config, k, v)
    db.commit()
    audit(db, "agent.config", user=user, resource_type="agent", resource_id=key, ip=client_ip(request),
          detail={k: ("[prompt changed]" if k == "system_prompt_override" else v) for k, v in changes.items()})
    return agent_out(db, a)


class RunIn(BaseModel):
    task: str = Field(default="Direct agent run", min_length=3, max_length=4000)
    environment_ids: list[str] = Field(default_factory=list, max_length=50)
    dry_run: bool = True
    window_hours: int = Field(168, ge=1, le=2160)
    wait: bool = False


@router.post("/agents/{key}/run", status_code=202)
async def run_agent(key: str, body: RunIn, request: Request, user: User = Depends(require("run_workflows")), db: Session = Depends(get_db)):
    if key not in REGISTRY or key == "commander":
        raise HTTPException(404, "Agent cannot be run directly (COMMANDER runs via workflows)")
    engine = request.app.state.engine
    wf = await engine.create(task=body.task, user_id=user.id, environment_ids=body.environment_ids, dry_run=body.dry_run,
                             single_agent=key, window_hours=body.window_hours)
    audit(db, "agent.run", user=user, resource_type="agent", resource_id=key, ip=client_ip(request), detail={"workflow_id": wf.id})
    if wf.status == "pending":
        t = engine.start(wf.id)
        if body.wait:
            try:
                await asyncio.wait_for(asyncio.shield(t), timeout=wf.time_budget_s + 15)
            except (TimeoutError, asyncio.CancelledError):
                pass
    db.expire_all()
    return wf_out(db.get(Workflow, wf.id), full=True)


@router.get("/agents/{key}/executions")
def executions(key: str, limit: int = Query(50, le=200), offset: int = 0, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    q = select(AgentExecution).where(AgentExecution.agent_key == key).order_by(AgentExecution.started_at.desc()).limit(limit).offset(offset)
    return [exec_out(e) for e in db.scalars(q)]


@router.get("/executions/{eid}")
def execution(eid: str, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    e = db.get(AgentExecution, eid)
    if not e:
        raise HTTPException(404, "Execution not found")
    usage = [{"model": u.model, "success": u.success, "prompt_tokens": u.prompt_tokens, "completion_tokens": u.completion_tokens,
              "latency_ms": u.latency_ms, "error_kind": u.error_kind, "attempts": u.attempts}
             for u in db.scalars(select(ModelUsage).where(ModelUsage.execution_id == eid))]
    return {**exec_out(e, full=True), "model_requests": usage}
