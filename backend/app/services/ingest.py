from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analysis import vuln_scoring
from app.models import (
    CloudEnvironment,
    EvidenceRecord,
    InfrastructureAsset,
    SecurityFinding,
    Vulnerability,
)


def upsert_assets(db: Session, env: CloudEnvironment, assets: list[dict], source: str = "scan") -> dict[str, int]:
    existing = {a.name: a for a in db.scalars(select(InfrastructureAsset).where(InfrastructureAsset.environment_id == env.id))}
    created = updated = 0
    for a in assets:
        row = existing.get(a["name"])
        if row:
            for k, v in a.items():
                setattr(row, k, v)
            updated += 1
        else:
            db.add(InfrastructureAsset(environment_id=env.id, source=source, **a))
            created += 1
    db.commit()
    return {"created": created, "updated": updated}


def _match_asset(assets: dict[str, InfrastructureAsset], target: str) -> InfrastructureAsset | None:
    if target in assets:
        return assets[target]
    # longest asset name contained in the target string (e.g. image ref or file path)
    hits = [a for n, a in assets.items() if n and n in target]
    return max(hits, key=lambda a: len(a.name)) if hits else None


def ingest_scan(db: Session, env: CloudEnvironment, parsed: dict[str, list[dict]], source: str = "scan") -> dict[str, int]:
    assets = {a.name: a for a in db.scalars(select(InfrastructureAsset).where(InfrastructureAsset.environment_id == env.id))}
    nv = nf = 0
    for v in parsed.get("vulnerabilities", []):
        asset = _match_asset(assets, v.get("target", ""))
        sc = vuln_scoring.priority(
            severity=v["severity"], cvss=v.get("cvss_score"), exploit_known=v.get("exploit_known", False),
            exposure=asset.exposure if asset else "unknown", criticality=asset.criticality if asset else "medium",
            fix_available=bool(v.get("fixed_version")))
        row = db.scalar(select(Vulnerability).where(
            Vulnerability.environment_id == env.id, Vulnerability.cve_id == v["cve_id"],
            Vulnerability.package == v["package"], Vulnerability.target == v["target"]))
        data = {**v, "priority_score": sc.value, "asset_id": asset.id if asset else None}
        if row:
            for k, val in data.items():
                setattr(row, k, val)
        else:
            db.add(Vulnerability(environment_id=env.id, source=source, **data))
            nv += 1
    for f in parsed.get("findings", []):
        asset = _match_asset(assets, f.get("target", ""))
        row = db.scalar(select(SecurityFinding).where(
            SecurityFinding.environment_id == env.id, SecurityFinding.rule_id == f["rule_id"],
            SecurityFinding.target == f["target"], SecurityFinding.scanner == f["scanner"]))
        data = {**f, "asset_id": asset.id if asset else None}
        if row:
            for k, val in data.items():
                setattr(row, k, val)
        else:
            db.add(SecurityFinding(environment_id=env.id, source=source, **data))
            nf += 1
    db.commit()
    return {"vulnerabilities_created": nv, "findings_created": nf}


def ingest_events(db: Session, env: CloudEnvironment, events: list[dict], provenance: str = "scan") -> int:
    for e in events:
        db.add(EvidenceRecord(environment_id=env.id, kind="log_event", event_time=e["time"], source=e["source"],
                              event_type=e["type"], actor=e["actor"], src_ip=e["src_ip"], outcome=e["outcome"],
                              target=e["target"], payload=e["payload"], provenance=provenance))
    db.commit()
    return len(events)
