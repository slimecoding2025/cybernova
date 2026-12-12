from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analysis import remediation
from app.api.deps import require
from app.core.audit import audit
from app.core.db import get_db
from app.core.middleware import client_ip
from app.models import ApprovalRecord, RemediationProposal, User
from app.services import response as svc

router = APIRouter(prefix="/api/response", tags=["response"])


def _iso(d):
    return d.isoformat() if d else None


def prop_out(p: RemediationProposal, db: Session, full: bool = False) -> dict:
    out = {"id": p.id, "title": p.title, "rationale": p.rationale, "action_type": p.action_type, "target_ref": p.target_ref,
           "risk_level": p.risk_level, "risk_notes": p.risk_notes, "consequential": p.consequential, "status": p.status,
           "created_by": p.created_by, "source": p.source, "workflow_id": p.workflow_id, "created_at": _iso(p.created_at),
           "execution_mode": "automatic" if remediation.ACTION_SPECS[p.action_type]["executor"] else "manual",
           "reversible": p.action_type.startswith("internal."), "has_dry_run": p.dry_run_result is not None}
    if full:
        users = {a.user_id: db.get(User, a.user_id) for a in p.approvals}
        out.update(action_args=p.action_args, generated_patch=p.generated_patch, dry_run_result=p.dry_run_result,
                   execution_result=p.execution_result, rollback_info=p.rollback_info,
                   approvals=[{"id": a.id, "decision": a.decision, "comment": a.comment, "created_at": _iso(a.created_at),
                               "user": users[a.user_id].email if users.get(a.user_id) else "unknown"} for a in p.approvals])
    return out


class DecisionIn(BaseModel):
    comment: str = Field(default="", max_length=1000)


def _get(db: Session, pid: str) -> RemediationProposal:
    p = db.get(RemediationProposal, pid)
    if not p:
        raise HTTPException(404, "Proposal not found")
    return p


def _record(db: Session, p: RemediationProposal, user: User, decision: str, comment: str, request: Request, **detail) -> None:
    db.add(ApprovalRecord(proposal_id=p.id, user_id=user.id, decision=decision, comment=comment))
    db.commit()
    audit(db, f"response.{decision}", user=user, resource_type="proposal", resource_id=p.id, ip=client_ip(request),
          detail={"action_type": p.action_type, "target": p.target_ref, **detail})


@router.get("/proposals")
def list_proposals(status: str | None = None, limit: int = Query(100, le=300), user: User = Depends(require("read")), db: Session = Depends(get_db)):
    q = select(RemediationProposal)
    if status:
        q = q.where(RemediationProposal.status == status)
    return [prop_out(p, db) for p in db.scalars(q.order_by(RemediationProposal.created_at.desc()).limit(limit))]


@router.get("/proposals/{pid}")
def get_proposal(pid: str, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    return prop_out(_get(db, pid), db, full=True)


@router.post("/proposals/{pid}/dry-run")
def dry_run(pid: str, request: Request, user: User = Depends(require("run_workflows")), db: Session = Depends(get_db)):
    p = _get(db, pid)
    if p.status not in ("proposed", "dry_run_done", "approved"):
        raise HTTPException(409, f"Cannot dry-run a proposal that is {p.status}")
    res = svc.run_dry(db, p)
    audit(db, "response.dry_run", user=user, resource_type="proposal", resource_id=p.id, ip=client_ip(request))
    return res


@router.post("/proposals/{pid}/approve")
def approve(pid: str, body: DecisionIn, request: Request, user: User = Depends(require("approve_response")), db: Session = Depends(get_db)):
    p = _get(db, pid)
    if p.status not in ("proposed", "dry_run_done"):
        raise HTTPException(409, f"Cannot approve a proposal that is {p.status}")
    if p.consequential and not p.dry_run_result:
        raise HTTPException(409, "A dry-run is required before approving a consequential action")
    p.status = "approved"
    _record(db, p, user, "approve", body.comment, request)
    return prop_out(p, db, full=True)


@router.post("/proposals/{pid}/reject")
def reject(pid: str, body: DecisionIn, request: Request, user: User = Depends(require("approve_response")), db: Session = Depends(get_db)):
    p = _get(db, pid)
    if p.status not in ("proposed", "dry_run_done", "approved"):
        raise HTTPException(409, f"Cannot reject a proposal that is {p.status}")
    p.status = "rejected"
    _record(db, p, user, "reject", body.comment, request)
    return prop_out(p, db, full=True)


@router.post("/proposals/{pid}/execute")
def execute(pid: str, body: DecisionIn, request: Request, user: User = Depends(require("approve_response")), db: Session = Depends(get_db)):
    p = _get(db, pid)
    if p.status != "approved":
        raise HTTPException(409, "Only approved proposals can be executed")
    try:
        res = svc.execute(db, p)
    except svc.ResponseError as exc:
        p.status = "failed"
        _record(db, p, user, "execute", body.comment, request, outcome="failed", error=str(exc))
        raise HTTPException(409, str(exc)) from exc
    _record(db, p, user, "execute", body.comment, request, mode=res.get("mode"))
    return prop_out(p, db, full=True)


@router.post("/proposals/{pid}/manual-applied")
def manual_applied(pid: str, body: DecisionIn, request: Request, user: User = Depends(require("approve_response")), db: Session = Depends(get_db)):
    p = _get(db, pid)
    if p.status != "awaiting_manual":
        raise HTTPException(409, "Proposal is not awaiting manual application")
    p.status = "executed"
    p.execution_result = {**(p.execution_result or {}), "confirmed_by": user.email, "mode": "manual-confirmed"}
    _record(db, p, user, "manual_applied", body.comment, request)
    return prop_out(p, db, full=True)


@router.post("/proposals/{pid}/rollback")
def rollback(pid: str, body: DecisionIn, request: Request, user: User = Depends(require("approve_response")), db: Session = Depends(get_db)):
    p = _get(db, pid)
    try:
        svc.rollback(db, p)
    except svc.ResponseError as exc:
        raise HTTPException(409, str(exc)) from exc
    _record(db, p, user, "rollback", body.comment, request)
    return prop_out(p, db, full=True)
