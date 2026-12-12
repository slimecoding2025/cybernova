from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.adapters import parsers
from app.adapters.cloud import adapter_statuses
from app.api.deps import require
from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.middleware import client_ip
from app.models import CloudEnvironment, EvidenceRecord, InfrastructureAsset, SecurityFinding, ThreatAlert, User, Vulnerability
from app.services import ingest

router = APIRouter(prefix="/api", tags=["environments"])
PROVIDERS = "^(aws|azure|gcp|docker|kubernetes|linux|other)$"


class EnvIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    provider: str = Field(pattern=PROVIDERS)
    account_ref: str = Field(default="", max_length=160)
    description: str = Field(default="", max_length=2000)


def env_out(e: CloudEnvironment, db: Session) -> dict:
    cnt = lambda m: db.scalar(select(func.count()).select_from(m).where(m.environment_id == e.id))  # noqa: E731
    return {"id": e.id, "name": e.name, "provider": e.provider, "account_ref": e.account_ref, "description": e.description,
            "authorized": e.authorized, "source": e.source, "created_at": e.created_at,
            "counts": {"assets": cnt(InfrastructureAsset), "vulnerabilities": cnt(Vulnerability), "findings": cnt(SecurityFinding),
                       "alerts": cnt(ThreatAlert), "events": cnt(EvidenceRecord)}}


def asset_out(a: InfrastructureAsset) -> dict:
    return {"id": a.id, "environment_id": a.environment_id, "name": a.name, "asset_type": a.asset_type, "exposure": a.exposure,
            "criticality": a.criticality, "region": a.region, "configuration": a.configuration, "tags": a.tags,
            "relationships": a.relationships, "source": a.source, "quarantined": a.quarantined, "external_id": a.external_id}


def _env(db: Session, env_id: str) -> CloudEnvironment:
    e = db.get(CloudEnvironment, env_id)
    if not e:
        raise HTTPException(404, "Environment not found")
    if not e.authorized:
        raise HTTPException(403, "Environment is not authorised for analysis")
    return e


async def _read(file: UploadFile) -> bytes:
    data = await file.read(get_settings().max_upload_bytes + 1)
    if len(data) > get_settings().max_upload_bytes:
        raise HTTPException(413, "File too large")
    return data


@router.get("/environments")
def list_envs(user: User = Depends(require("read")), db: Session = Depends(get_db)):
    return [env_out(e, db) for e in db.scalars(select(CloudEnvironment).order_by(CloudEnvironment.created_at))]


@router.post("/environments", status_code=201)
def create_env(body: EnvIn, request: Request, user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    if db.scalar(select(CloudEnvironment).where(CloudEnvironment.name == body.name)):
        raise HTTPException(409, "Environment name already registered")
    e = CloudEnvironment(**body.model_dump(), authorized=True, source="scan", created_by=user.id)
    db.add(e)
    db.commit()
    audit(db, "environment.register", user=user, resource_type="environment", resource_id=e.id, ip=client_ip(request), detail=body.model_dump())
    return env_out(e, db)


@router.get("/environments/{env_id}")
def get_env(env_id: str, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    e = db.get(CloudEnvironment, env_id)
    if not e:
        raise HTTPException(404, "Environment not found")
    return env_out(e, db)


@router.delete("/environments/{env_id}")
def deauthorize_env(env_id: str, request: Request, user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    e = db.get(CloudEnvironment, env_id)
    if not e:
        raise HTTPException(404, "Environment not found")
    e.authorized = False
    db.commit()
    audit(db, "environment.deauthorize", user=user, resource_type="environment", resource_id=e.id, ip=client_ip(request))
    return {"ok": True}


@router.get("/assets")
def list_assets(environment_id: str | None = None, asset_type: str | None = None, exposure: str | None = None,
                limit: int = Query(200, le=500), offset: int = 0, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    q = select(InfrastructureAsset).join(CloudEnvironment).where(CloudEnvironment.authorized.is_(True))
    if environment_id:
        q = q.where(InfrastructureAsset.environment_id == environment_id)
    if asset_type:
        q = q.where(InfrastructureAsset.asset_type == asset_type)
    if exposure:
        q = q.where(InfrastructureAsset.exposure == exposure)
    return [asset_out(a) for a in db.scalars(q.order_by(InfrastructureAsset.name).limit(limit).offset(offset))]


@router.get("/assets/{asset_id}")
def get_asset(asset_id: str, user: User = Depends(require("read")), db: Session = Depends(get_db)):
    a = db.get(InfrastructureAsset, asset_id)
    if not a:
        raise HTTPException(404, "Asset not found")
    out = asset_out(a)
    out["vulnerabilities"] = [{"id": v.id, "cve_id": v.cve_id, "severity": v.severity, "package": v.package, "priority_score": v.priority_score, "status": v.status}
                              for v in db.scalars(select(Vulnerability).where(Vulnerability.asset_id == a.id).order_by(Vulnerability.priority_score.desc()))]
    out["findings"] = [{"id": f.id, "rule_id": f.rule_id, "title": f.title, "severity": f.severity, "status": f.status}
                       for f in db.scalars(select(SecurityFinding).where(SecurityFinding.asset_id == a.id))]
    return out


@router.get("/providers")
def providers(user: User = Depends(require("read"))):
    return [s.__dict__ for s in adapter_statuses()]


@router.post("/environments/{env_id}/inventory")
async def upload_inventory(env_id: str, request: Request, file: UploadFile = File(...),
                           user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    env = _env(db, env_id)
    try:
        assets = parsers.parse_inventory(parsers.load_json(await _read(file)))
    except parsers.ParseError as exc:
        raise HTTPException(422, str(exc)) from exc
    res = ingest.upsert_assets(db, env, assets, source="scan")
    audit(db, "inventory.upload", user=user, resource_type="environment", resource_id=env.id, ip=client_ip(request), detail={**res, "file": file.filename})
    return res


@router.post("/environments/{env_id}/scans")
async def upload_scan(env_id: str, request: Request, scanner: str = Query(..., pattern="^(trivy|checkov|semgrep|osv)$"),
                      file: UploadFile = File(...), user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    env = _env(db, env_id)
    try:
        parsed = parsers.parse_scanner(scanner, await _read(file))
    except parsers.ParseError as exc:
        raise HTTPException(422, str(exc)) from exc
    res = ingest.ingest_scan(db, env, parsed, source="scan")
    audit(db, "scan.upload", user=user, resource_type="environment", resource_id=env.id, ip=client_ip(request),
          detail={**res, "scanner": scanner, "file": file.filename})
    return {**res, "parsed": {k: len(v) for k, v in parsed.items()}}


@router.post("/environments/{env_id}/events")
async def upload_events(env_id: str, request: Request, file: UploadFile = File(...),
                        user: User = Depends(require("manage_assets")), db: Session = Depends(get_db)):
    env = _env(db, env_id)
    try:
        events = parsers.parse_events(await _read(file))
    except parsers.ParseError as exc:
        raise HTTPException(422, str(exc)) from exc
    n = ingest.ingest_events(db, env, events, provenance="scan")
    audit(db, "events.upload", user=user, resource_type="environment", resource_id=env.id, ip=client_ip(request), detail={"events": n, "file": file.filename})
    return {"events_ingested": n}
