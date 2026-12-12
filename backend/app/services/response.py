"""Remediation execution. Only internal.* actions have executors; everything else is applied manually by an operator."""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.analysis import remediation
from app.models import InfrastructureAsset, RemediationProposal, SecurityFinding, ThreatAlert


class ResponseError(Exception):
    pass


def current_state(db: Session, p: RemediationProposal) -> dict | None:
    a = p.action_args
    if p.action_type == "internal.set_asset_quarantine":
        r = db.get(InfrastructureAsset, a["asset_id"])
        return {"quarantined": r.quarantined} if r else None
    if p.action_type == "internal.set_finding_status":
        r = db.get(SecurityFinding, a["finding_id"])
        return {"status": r.status} if r else None
    if p.action_type == "internal.set_alert_status":
        r = db.get(ThreatAlert, a["alert_id"])
        return {"status": r.status} if r else None
    return None


def run_dry(db: Session, p: RemediationProposal) -> dict:
    remediation.validate_action(p.action_type, p.action_args)
    p.dry_run_result = remediation.dry_run(p.action_type, p.action_args, current_state=current_state(db, p))
    if p.status == "proposed":
        p.status = "dry_run_done"
    db.commit()
    return p.dry_run_result


def execute(db: Session, p: RemediationProposal) -> dict:
    remediation.validate_action(p.action_type, p.action_args)  # re-validate at execution time
    a = p.action_args
    if not remediation.ACTION_SPECS[p.action_type]["executor"]:
        p.status = "awaiting_manual"
        p.execution_result = {"mode": "manual", "note": "No automated executor exists for this action. Apply the generated patch, then confirm.",
                              "patch": p.generated_patch}
        db.commit()
        return p.execution_result
    if p.action_type == "internal.set_asset_quarantine":
        r = db.get(InfrastructureAsset, a["asset_id"])
        if not r:
            raise ResponseError("Target asset no longer exists")
        p.rollback_info = {"asset_id": r.id, "quarantined": r.quarantined}
        r.quarantined = a["quarantined"]
    elif p.action_type == "internal.set_finding_status":
        r = db.get(SecurityFinding, a["finding_id"])
        if not r:
            raise ResponseError("Target finding no longer exists")
        p.rollback_info = {"finding_id": r.id, "status": r.status}
        r.status = a["status"]
    elif p.action_type == "internal.set_alert_status":
        r = db.get(ThreatAlert, a["alert_id"])
        if not r:
            raise ResponseError("Target alert no longer exists")
        p.rollback_info = {"alert_id": r.id, "status": r.status}
        r.status = a["status"]
    p.status = "executed"
    p.execution_result = {"mode": "automatic", "applied": a, "scope": "CYBERNOVA internal state only (no external infrastructure was changed)"}
    db.commit()
    return p.execution_result


def rollback(db: Session, p: RemediationProposal) -> dict:
    if not p.rollback_info or p.status != "executed":
        raise ResponseError("Nothing to roll back")
    ri = p.rollback_info
    if p.action_type == "internal.set_asset_quarantine":
        db.get(InfrastructureAsset, ri["asset_id"]).quarantined = ri["quarantined"]
    elif p.action_type == "internal.set_finding_status":
        db.get(SecurityFinding, ri["finding_id"]).status = ri["status"]
    elif p.action_type == "internal.set_alert_status":
        db.get(ThreatAlert, ri["alert_id"]).status = ri["status"]
    p.status = "rolled_back"
    db.commit()
    return {"restored": ri}
