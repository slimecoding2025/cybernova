from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require
from app.core.audit import audit
from app.core.db import get_db
from app.core.middleware import client_ip
from app.models import (
    CloudEnvironment,
    EvidenceRecord,
    Incident,
    InfrastructureAsset,
    SecurityFinding,
    ThreatAlert,
    User,
    Vulnerability,
)

router = APIRouter(prefix="/api", tags=["security-data"])


def _iso(d):
    return d.isoformat() if d else None


def _authorized(db: Session):
    return select(CloudEnvironment.id).where(CloudEnvironment.authorized.is_(True))


def alert_out(a: ThreatAlert) -> dict:
    return {"id": a.id, "environment_id": a.environment_id, "incident_id": a.incident_id, "rule": a.rule, "title": a.title,
            "description": a.description, "severity": a.severity, "status": a.status, "confidence": a.confidence,
            "related_assets": a.related_assets, "indicators": a.indicators, "first_seen": _iso(a.first_seen),
            "last_seen": _iso(a.last_seen), "detected_by": a.detected_by, "source": a.source, "created_at": _iso(a.created_at)}


def vuln_out(v: Vulnerability, asset_name: str | None = None) -> dict:
    return {"id": v.id, "environment_id": v.environment_id, "asset_id": v.asset_id, "asset": asset_name, "cve_id": v.cve_id,
            "package": v.package, "installed_version": v.installed_version, "fixed_version": v.fixed_version, "title": v.title,
            "description": v.description, "severity": v.severity, "cvss_score": v.cvss_score, "cvss_vector": v.cvss_vector,
            "exploit_known": v.exploit_known, "priority_score": v.priority_score, "status": v.status, "scanner": v.scanner,
            "target": v.target, "references": v.references, "source": v.source}


def finding_out(f: SecurityFinding, asset_name: str | None = None) -> dict:
    return {"id": f.id, "environment_id": f.environment_id, "asset_id": f.asset_id, "asset": asset_name, "category": f.category,
            "rule_id": f.rule_id, "title": f.title, "description": f.description, "severity": f.severity, "status": f.status,
            "target": f.target, "scanner": f.scanner, "framework": f.framework, "remediation": f.remediation, "source": f.source}


def incident_out(i: Incident, full: bool = False) -> dict:
    out = {"id": i.id, "environment_id": i.environment_id, "title": i.title, "summary": i.summary, "severity": i.severity,
           "status": i.status, "source": i.source, "created_at": _iso(i.created_at), "workflow_id": i.workflow_id,
           "alert_count": len(i.alerts)}
    if full:
        out.update(timeline=i.timeline, hypotheses=i.hypotheses, report=i.report, alerts=[alert_out(a) for a in i.alerts])
    return out


class StatusIn(BaseModel):
    status: str = Field(max_length=16)


def _asset_names(db: Session) -> dict[str, str]:
    return {a.id: a.name for a in db.scalars(select(InfrastructureAsset))}


@router.get("/alerts")
def alerts(severity: str | None = None, status: str | None = None, environment_id: str | None = None, limit: int = Query(100, le=500),
           offset: int = 0, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    q = select(ThreatAlert).where(ThreatAlert.environment_id.in_(_authorized(db)))
    for col, v in ((ThreatAlert.severity, severity), (ThreatAlert.status, status), (ThreatAlert.environment_id, environment_id)):
        if v:
            q = q.where(col == v)
    return [alert_out(a) for a in db.scalars(q.order_by(ThreatAlert.created_at.desc()).limit(limit).offset(offset))]


@router.get("/alerts/{alert_id}")
def alert_detail(alert_id: str, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    a = db.get(ThreatAlert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    ids = (a.indicators or {}).get("evidence_ids", [])[:100]
    ev = db.scalars(select(EvidenceRecord).where(EvidenceRecord.id.in_(ids)).order_by(EvidenceRecord.event_time)) if ids else []
    return {**alert_out(a), "evidence": [{"id": e.id, "time": _iso(e.event_time), "type": e.event_type, "actor": e.actor, "src_ip": e.src_ip,
                                         "outcome": e.outcome, "target": e.target, "payload": e.payload, "provenance": e.provenance} for e in ev]}


@router.patch("/alerts/{alert_id}")
def alert_status(alert_id: str, body: StatusIn, request: Request, user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    if body.status not in ("new", "investigating", "resolved", "false_positive"):
        raise HTTPException(422, "Invalid status")
    a = db.get(ThreatAlert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    old, a.status = a.status, body.status
    db.commit()
    audit(db, "alert.status", user=user, resource_type="alert", resource_id=a.id, ip=client_ip(request), detail={"from": old, "to": body.status})
    return alert_out(a)


@router.get("/vulnerabilities")
def vulns(severity: str | None = None, status: str | None = None, environment_id: str | None = None, q: str | None = None,
          limit: int = Query(200, le=500), offset: int = 0, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    stmt = select(Vulnerability).where(Vulnerability.environment_id.in_(_authorized(db)))
    for col, v in ((Vulnerability.severity, severity), (Vulnerability.status, status), (Vulnerability.environment_id, environment_id)):
        if v:
            stmt = stmt.where(col == v)
    if q:
        stmt = stmt.where(Vulnerability.cve_id.ilike(f"%{q[:60]}%") | Vulnerability.package.ilike(f"%{q[:60]}%"))
    names = _asset_names(db)
    return [vuln_out(v, names.get(v.asset_id or "")) for v in db.scalars(stmt.order_by(Vulnerability.priority_score.desc()).limit(limit).offset(offset))]


@router.patch("/vulnerabilities/{vid}")
def vuln_status(vid: str, body: StatusIn, request: Request, user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    if body.status not in ("open", "resolved", "accepted"):
        raise HTTPException(422, "Invalid status")
    v = db.get(Vulnerability, vid)
    if not v:
        raise HTTPException(404, "Vulnerability not found")
    old, v.status = v.status, body.status
    db.commit()
    audit(db, "vulnerability.status", user=user, resource_type="vulnerability", resource_id=v.id, ip=client_ip(request), detail={"from": old, "to": body.status})
    return vuln_out(v)


@router.get("/findings")
def findings(category: str | None = None, status: str | None = None, severity: str | None = None, environment_id: str | None = None,
             limit: int = Query(300, le=1000), offset: int = 0, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    stmt = select(SecurityFinding).where(SecurityFinding.environment_id.in_(_authorized(db)))
    for col, v in ((SecurityFinding.category, category), (SecurityFinding.status, status), (SecurityFinding.severity, severity),
                   (SecurityFinding.environment_id, environment_id)):
        if v:
            stmt = stmt.where(col == v)
    names = _asset_names(db)
    return [finding_out(f, names.get(f.asset_id or "")) for f in db.scalars(stmt.order_by(SecurityFinding.created_at.desc()).limit(limit).offset(offset))]


@router.patch("/findings/{fid}")
def finding_status(fid: str, body: StatusIn, request: Request, user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    if body.status not in ("open", "resolved", "accepted", "failed", "passed"):
        raise HTTPException(422, "Invalid status")
    f = db.get(SecurityFinding, fid)
    if not f:
        raise HTTPException(404, "Finding not found")
    old, f.status = f.status, body.status
    db.commit()
    audit(db, "finding.status", user=user, resource_type="finding", resource_id=f.id, ip=client_ip(request), detail={"from": old, "to": body.status})
    return finding_out(f)


@router.get("/compliance/summary")
def compliance_summary(environment_id: str | None = None, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    stmt = select(SecurityFinding).where(SecurityFinding.category == "compliance", SecurityFinding.environment_id.in_(_authorized(db)))
    if environment_id:
        stmt = stmt.where(SecurityFinding.environment_id == environment_id)
    rows = list(db.scalars(stmt))
    p, f = sum(r.status == "passed" for r in rows), sum(r.status == "failed" for r in rows)
    by_fw: dict[str, dict[str, int]] = {}
    by_sev: dict[str, int] = {}
    for r in rows:
        d = by_fw.setdefault(r.framework or "other", {"passed": 0, "failed": 0})
        if r.status in d:
            d[r.status] += 1
        if r.status == "failed":
            by_sev[r.severity] = by_sev.get(r.severity, 0) + 1
    return {"passed": p, "failed": f, "score": round(100 * p / (p + f), 1) if p + f else None, "by_framework": by_fw,
            "failed_by_severity": by_sev, "provenance": sorted({r.source for r in rows})}


@router.get("/incidents")
def incidents(status: str | None = None, limit: int = Query(100, le=300), user: User = Depends(require("read")), db: Session = Depends(get_db)):
    q = select(Incident)
    if status:
        q = q.where(Incident.status == status)
    return [incident_out(i) for i in db.scalars(q.order_by(Incident.created_at.desc()).limit(limit))]


@router.get("/incidents/{iid}")
def incident_detail(iid: str, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    i = db.get(Incident, iid)
    if not i:
        raise HTTPException(404, "Incident not found")
    return incident_out(i, full=True)


@router.patch("/incidents/{iid}")
def incident_status(iid: str, body: StatusIn, request: Request, user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    if body.status not in ("open", "investigating", "contained", "closed"):
        raise HTTPException(422, "Invalid status")
    i = db.get(Incident, iid)
    if not i:
        raise HTTPException(404, "Incident not found")
    old, i.status = i.status, body.status
    db.commit()
    audit(db, "incident.status", user=user, resource_type="incident", resource_id=i.id, ip=client_ip(request), detail={"from": old, "to": body.status})
    return incident_out(i)
