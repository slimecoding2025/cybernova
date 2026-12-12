"""Explicit tool allowlists with strict argument validation.

There is no shell tool, no generic HTTP tool and no execute-remediation tool. An agent can only call
a tool named in its allowlist; arguments are validated by Pydantic (extra fields forbidden) and the
environment scope is enforced server-side regardless of what the model asks for.
"""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analysis import compliance, detection, exposure, remediation, timeline, vuln_scoring
from app.analysis.common import SEV_RANK, aware, iso
from app.models import (
    CloudEnvironment,
    EvidenceRecord,
    Incident,
    InfrastructureAsset,
    RemediationProposal,
    SecurityFinding,
    ThreatAlert,
    Vulnerability,
)
from app.models.base import utcnow


class ToolError(Exception):
    pass


class _A(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NoArgs(_A):
    pass


class ListAssetsArgs(_A):
    asset_type: str | None = Field(None, max_length=40)
    exposure: str | None = Field(None, pattern="^(public|internal|unknown)$")
    limit: int = Field(200, ge=1, le=500)


class ListVulnsArgs(_A):
    min_severity: str = Field("low", pattern="^(info|low|medium|high|critical)$")
    status: str = Field("open", pattern="^(open|resolved|accepted)$")
    limit: int = Field(50, ge=1, le=200)


class ListFindingsArgs(_A):
    category: str | None = Field(None, max_length=24)
    status: str | None = Field(None, pattern="^(open|resolved|accepted|failed|passed)$")
    limit: int = Field(100, ge=1, le=300)


class ListAlertsArgs(_A):
    status: str | None = Field(None, pattern="^(new|investigating|resolved|false_positive)$")
    limit: int = Field(50, ge=1, le=200)


class QueryEventsArgs(_A):
    window_hours: int = Field(168, ge=1, le=24 * 90)
    event_type: str | None = Field(None, max_length=60)
    actor: str | None = Field(None, max_length=120)
    src_ip: str | None = Field(None, max_length=64)
    limit: int = Field(2000, ge=1, le=5000)


class DetectArgs(_A):
    window_hours: int = Field(168, ge=1, le=24 * 90)
    persist: bool = True


class OsvArgs(_A):
    package: str = Field(max_length=200)
    version: str = Field(max_length=80)
    ecosystem: str = Field("PyPI", max_length=30)


class TimelineArgs(_A):
    window_hours: int = Field(168, ge=1, le=24 * 90)
    persist_incident: bool = True


class ProposeArgs(_A):
    title: str = Field(max_length=300)
    rationale: str = Field(default="", max_length=1500)
    action_type: str = Field(max_length=48)
    args: dict[str, Any] = Field(default_factory=dict)
    target_ref: str = Field(default="", max_length=300)
    environment_id: str | None = Field(None, max_length=36)
    workflow_id: str | None = Field(None, max_length=36)
    dry_run: bool = True


@dataclass
class ToolCtx:
    db: Session
    env_ids: list[str]
    workflow_id: str | None = None
    agent_key: str = ""


def scoped_env_ids(db: Session, requested: list[str]) -> list[str]:
    """Authorised environments only; intersect with the request when one is given."""
    q = select(CloudEnvironment.id).where(CloudEnvironment.authorized.is_(True))
    if requested:
        q = q.where(CloudEnvironment.id.in_(requested))
    return list(db.scalars(q))


def _asset_dict(a: InfrastructureAsset) -> dict:
    return {"id": a.id, "name": a.name, "asset_type": a.asset_type, "exposure": a.exposure, "criticality": a.criticality,
            "region": a.region, "configuration": a.configuration, "relationships": a.relationships,
            "environment_id": a.environment_id, "source": a.source, "quarantined": a.quarantined}


def _prov(rows) -> str:
    s = {getattr(r, "provenance", None) or getattr(r, "source", "scan") for r in rows}
    return "none" if not s else ("mixed" if len(s) > 1 else next(iter(s)))


def t_list_assets(c: ToolCtx, a: ListAssetsArgs) -> dict:
    q = select(InfrastructureAsset).where(InfrastructureAsset.environment_id.in_(c.env_ids))
    if a.asset_type:
        q = q.where(InfrastructureAsset.asset_type == a.asset_type)
    if a.exposure:
        q = q.where(InfrastructureAsset.exposure == a.exposure)
    rows = list(c.db.scalars(q.limit(a.limit)))
    return {"assets": [_asset_dict(r) for r in rows], "provenance": _prov(rows)}


def t_list_vulns(c: ToolCtx, a: ListVulnsArgs) -> dict:
    floor = SEV_RANK[a.min_severity]
    q = select(Vulnerability).where(Vulnerability.environment_id.in_(c.env_ids), Vulnerability.status == a.status)
    rows = [v for v in c.db.scalars(q) if SEV_RANK.get(v.severity, 0) >= floor]
    rows.sort(key=lambda v: -v.priority_score)
    assets = {x.id: x.name for x in c.db.scalars(select(InfrastructureAsset).where(InfrastructureAsset.environment_id.in_(c.env_ids)))}
    return {"total": len(rows), "provenance": _prov(rows), "vulnerabilities": [
        {"id": v.id, "cve_id": v.cve_id, "package": v.package, "installed_version": v.installed_version,
         "fixed_version": v.fixed_version, "severity": v.severity, "cvss_score": v.cvss_score,
         "exploit_known": v.exploit_known, "priority_score": v.priority_score, "target": v.target,
         "asset": assets.get(v.asset_id or ""), "title": v.title} for v in rows[:a.limit]]}


def t_list_findings(c: ToolCtx, a: ListFindingsArgs) -> dict:
    q = select(SecurityFinding).where(SecurityFinding.environment_id.in_(c.env_ids))
    if a.category:
        q = q.where(SecurityFinding.category == a.category)
    if a.status:
        q = q.where(SecurityFinding.status == a.status)
    rows = list(c.db.scalars(q.limit(a.limit)))
    assets = {x.id: x.name for x in c.db.scalars(select(InfrastructureAsset).where(InfrastructureAsset.environment_id.in_(c.env_ids)))}
    return {"findings": [{"id": f.id, "rule_id": f.rule_id, "title": f.title, "severity": f.severity, "status": f.status,
                          "category": f.category, "target": f.target, "asset": assets.get(f.asset_id or ""),
                          "remediation": f.remediation, "scanner": f.scanner} for f in rows], "provenance": _prov(rows)}


def t_list_alerts(c: ToolCtx, a: ListAlertsArgs) -> dict:
    q = select(ThreatAlert).where(ThreatAlert.environment_id.in_(c.env_ids))
    if a.status:
        q = q.where(ThreatAlert.status == a.status)
    rows = list(c.db.scalars(q.order_by(ThreatAlert.created_at.desc()).limit(a.limit)))
    return {"alerts": [{"id": r.id, "rule": r.rule, "title": r.title, "severity": r.severity, "status": r.status,
                        "confidence": r.confidence, "related_assets": r.related_assets, "indicators": r.indicators,
                        "first_seen": iso(r.first_seen), "last_seen": iso(r.last_seen)} for r in rows], "provenance": _prov(rows)}


def _events(c: ToolCtx, window_hours: int, event_type=None, actor=None, src_ip=None, limit=2000) -> list[EvidenceRecord]:
    q = select(EvidenceRecord).where(EvidenceRecord.environment_id.in_(c.env_ids), EvidenceRecord.kind == "log_event")
    if event_type:
        q = q.where(EvidenceRecord.event_type == event_type)
    if actor:
        q = q.where(EvidenceRecord.actor == actor)
    if src_ip:
        q = q.where(EvidenceRecord.src_ip == src_ip)
    rows = list(c.db.scalars(q.order_by(EvidenceRecord.event_time.desc()).limit(limit)))
    if rows and window_hours:
        newest = max(aware(r.event_time) for r in rows if r.event_time)
        from datetime import timedelta
        cutoff = newest - timedelta(hours=window_hours)  # window is relative to the data, so uploaded history is analysable
        rows = [r for r in rows if r.event_time and aware(r.event_time) >= cutoff]
    return rows


def _ev_dict(r: EvidenceRecord) -> dict:
    return {"id": r.id, "time": aware(r.event_time), "type": r.event_type, "actor": r.actor, "src_ip": r.src_ip,
            "outcome": r.outcome, "target": r.target, "payload": r.payload or {}, "provenance": r.provenance}


def t_query_events(c: ToolCtx, a: QueryEventsArgs) -> dict:
    rows = _events(c, a.window_hours, a.event_type, a.actor, a.src_ip, a.limit)
    return {"count": len(rows), "events": [_ev_dict(r) for r in rows], "provenance": _prov(rows)}


def t_run_detection(c: ToolCtx, a: DetectArgs) -> dict:
    rows = _events(c, a.window_hours)
    alerts = detection.detect([_ev_dict(r) for r in rows])
    persisted = []
    prov = _prov(rows)
    for al in alerts:
        env_id = next(iter(c.env_ids), None)
        existing = c.db.scalar(select(ThreatAlert).where(
            ThreatAlert.environment_id == env_id, ThreatAlert.rule == al["rule"], ThreatAlert.title == al["title"]))
        if a.persist and not existing:
            row = ThreatAlert(environment_id=env_id, rule=al["rule"], title=al["title"], description=al["description"],
                              severity=al["severity"], confidence=al["confidence"], related_assets=al["targets"],
                              indicators={**al["indicators"], "actors": al["actors"], "src_ips": al["src_ips"],
                                          "evidence_ids": al["evidence_ids"]},
                              first_seen=al["first_seen"], last_seen=al["last_seen"], detected_by="phantom",
                              source="demo" if prov == "demo" else "scan")
            c.db.add(row)
            c.db.commit()
            al["alert_id"] = row.id
        elif existing:
            al["alert_id"] = existing.id
        persisted.append({**al, "first_seen": iso(al["first_seen"]), "last_seen": iso(al["last_seen"])})
    return {"events_analysed": len(rows), "alerts": persisted, "provenance": prov}


def t_analyse_exposure(c: ToolCtx, a: NoArgs) -> dict:
    assets = [_asset_dict(r) for r in c.db.scalars(select(InfrastructureAsset).where(InfrastructureAsset.environment_id.in_(c.env_ids)))]
    res = exposure.analyse(assets)
    res["provenance"] = "none" if not assets else _prov(c.db.scalars(select(InfrastructureAsset).where(InfrastructureAsset.environment_id.in_(c.env_ids))))
    return res


def t_evaluate_compliance(c: ToolCtx, a: NoArgs) -> dict:
    assets = list(c.db.scalars(select(InfrastructureAsset).where(InfrastructureAsset.environment_id.in_(c.env_ids))))
    per_asset, all_results, persisted = {}, [], 0
    for asset in assets:
        res = compliance.evaluate_asset(asset.asset_type, asset.configuration or {})
        if not res:
            continue
        per_asset[asset.name] = compliance.score(res) | {"results": res}
        for r in res:
            all_results.append({**r, "asset": asset.name, "asset_id": asset.id})
            if r["result"] == compliance.UNKNOWN:
                continue
            existing = c.db.scalar(select(SecurityFinding).where(
                SecurityFinding.asset_id == asset.id, SecurityFinding.rule_id == r["rule_id"], SecurityFinding.scanner == "sentinel"))
            status = "failed" if r["result"] == compliance.FAIL else "passed"
            if existing:
                if existing.status != "resolved" or status == "failed":
                    existing.status = status
            else:
                c.db.add(SecurityFinding(
                    environment_id=asset.environment_id, asset_id=asset.id, category="compliance", rule_id=r["rule_id"],
                    title=f"{r['title']} — {asset.name}", severity=r["severity"], status=status, target=asset.name,
                    scanner="sentinel", framework=r["reference"], remediation=r["remediation"],
                    evidence={"asset_type": asset.asset_type}, source=asset.source))
                persisted += 1
    c.db.commit()
    return {"overall": compliance.score(all_results), "per_asset": {k: {kk: vv for kk, vv in v.items() if kk != "results"} for k, v in per_asset.items()},
            "failed": [r for r in all_results if r["result"] == compliance.FAIL], "findings_created": persisted,
            "provenance": _prov(assets)}


def t_score_vulns(c: ToolCtx, a: NoArgs) -> dict:
    assets = {x.id: x for x in c.db.scalars(select(InfrastructureAsset).where(InfrastructureAsset.environment_id.in_(c.env_ids)))}
    vulns = list(c.db.scalars(select(Vulnerability).where(Vulnerability.environment_id.in_(c.env_ids), Vulnerability.status == "open")))
    tiers = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    top = []
    for v in vulns:
        asset = assets.get(v.asset_id or "")
        s = vuln_scoring.priority(severity=v.severity, cvss=v.cvss_score, exploit_known=v.exploit_known,
                                  exposure=asset.exposure if asset else "unknown",
                                  criticality=asset.criticality if asset else "medium", fix_available=bool(v.fixed_version))
        v.priority_score = s.value
        tiers[s.tier] += 1
        top.append({"id": v.id, "cve_id": v.cve_id, "package": v.package, "installed_version": v.installed_version,
                    "fixed_version": v.fixed_version, "severity": v.severity, "cvss_score": v.cvss_score,
                    "priority_score": s.value, "tier": s.tier, "factors": s.factors, "asset": asset.name if asset else None,
                    "target": v.target, "exploit_known": v.exploit_known})
    c.db.commit()
    top.sort(key=lambda x: -x["priority_score"])
    return {"total_open": len(vulns), "tiers": tiers, "top": top[:25], "provenance": _prov(vulns)}


def t_osv_lookup(c: ToolCtx, a: OsvArgs) -> dict:
    # Sync wrapper deliberately returns a status only; live lookups run through adapters.osv_client in async contexts.
    from app.adapters.osv_client import osv_enabled
    return {"enabled": osv_enabled(), "note": "OSV enrichment is opt-in (OSV_ENABLED=true); not performed in this call"}


def t_build_timeline(c: ToolCtx, a: TimelineArgs) -> dict:
    rows = _events(c, a.window_hours)
    evs = [_ev_dict(r) for r in rows]
    alerts_rows = list(c.db.scalars(select(ThreatAlert).where(ThreatAlert.environment_id.in_(c.env_ids),
                                                              ThreatAlert.status.in_(("new", "investigating")))))
    alerts = []
    for r in alerts_rows:
        ind = r.indicators or {}
        alerts.append({"id": r.id, "rule": r.rule, "title": r.title, "severity": r.severity,
                       "first_seen": r.first_seen, "last_seen": r.last_seen, "actors": ind.get("actors", []),
                       "src_ips": ind.get("src_ips", []), "evidence_ids": ind.get("evidence_ids", [])})
    tl = timeline.build_timeline(evs, alerts)
    hyps = timeline.hypotheses(alerts, tl)
    incident_id = None
    if a.persist_incident and alerts_rows:
        sev = max((r.severity for r in alerts_rows), key=lambda s: SEV_RANK.get(s, 0))
        env_id = next(iter(c.env_ids), None)
        title = f"Correlated activity: {alerts_rows[0].title}" if len(alerts_rows) == 1 else f"Correlated activity ({len(alerts_rows)} alerts)"
        inc = c.db.scalar(select(Incident).where(Incident.environment_id == env_id, Incident.title == title, Incident.status != "closed"))
        if not inc:
            inc = Incident(environment_id=env_id, title=title, severity=sev, status="investigating",
                           source=_prov(alerts_rows) if _prov(alerts_rows) in ("demo", "scan") else "scan")
            c.db.add(inc)
            c.db.flush()
        inc.timeline, inc.hypotheses, inc.severity = tl, hyps, sev
        inc.summary = f"{len(alerts_rows)} alert(s) correlated over {len(tl)} events."
        for r in alerts_rows:
            r.incident_id = inc.id
            if r.status == "new":
                r.status = "investigating"
        c.db.commit()
        incident_id = inc.id
    known = {e["id"] for e in evs}
    return {"timeline": tl, "hypotheses": hyps, "alerts": [{k: (iso(v) if k in ("first_seen", "last_seen") else v) for k, v in al.items()} for al in alerts],
            "incident_id": incident_id, "known_evidence_ids": sorted(known)[:2000], "events_considered": len(evs),
            "provenance": _prov(rows)}


def t_list_incidents(c: ToolCtx, a: ListAlertsArgs) -> dict:
    rows = list(c.db.scalars(select(Incident).where(Incident.environment_id.in_(c.env_ids)).order_by(Incident.created_at.desc()).limit(a.limit)))
    return {"incidents": [{"id": r.id, "title": r.title, "severity": r.severity, "status": r.status} for r in rows]}


def t_propose_remediation(c: ToolCtx, a: ProposeArgs) -> dict:
    try:
        validated = remediation.validate_action(a.action_type, a.args)
    except (ValueError, ValidationError) as exc:
        raise ToolError(f"Rejected proposal: {str(exc)[:200]}") from exc
    spec = remediation.ACTION_SPECS[a.action_type]
    crit, expo, state = "medium", "unknown", None
    args = validated.model_dump()
    if a.action_type == "internal.set_asset_quarantine":
        asset = c.db.get(InfrastructureAsset, args["asset_id"])
        if not asset or asset.environment_id not in c.env_ids:
            raise ToolError("Asset not found in authorised scope")
        crit, expo, state = asset.criticality, asset.exposure, {"quarantined": asset.quarantined}
    elif a.action_type == "internal.set_finding_status":
        f = c.db.get(SecurityFinding, args["finding_id"])
        if not f or f.environment_id not in c.env_ids:
            raise ToolError("Finding not found in authorised scope")
        state = {"status": f.status}
    elif a.action_type == "internal.set_alert_status":
        al = c.db.get(ThreatAlert, args["alert_id"])
        if not al or al.environment_id not in c.env_ids:
            raise ToolError("Alert not found in authorised scope")
        state = {"status": al.status}
    dup = c.db.scalar(select(RemediationProposal).where(
        RemediationProposal.action_type == a.action_type, RemediationProposal.target_ref == a.target_ref,
        RemediationProposal.status.in_(("proposed", "dry_run_done", "approved"))))
    if dup:
        return {"proposal_id": dup.id, "created": False, "reason": "equivalent open proposal exists"}
    risk, notes = remediation.assess_risk(a.action_type, criticality=crit, exposure=expo)
    patch = ""
    if a.action_type == "config.patch":
        patch = remediation.render_patch(args["rule_id"], args["asset_name"], args["format"])
    elif a.action_type == "dependency.upgrade":
        patch = f"# upgrade {args['package']} {args['from_version']} -> {args['to_version']} ({args['target']})"
    elif a.action_type == "network.restrict_ingress":
        patch = f"# restrict {args['asset_name']} port {args['port']} ingress to {args['allowed_cidr']}"
    p = RemediationProposal(
        environment_id=a.environment_id or next(iter(c.env_ids), None), workflow_id=a.workflow_id or c.workflow_id,
        title=a.title[:300], rationale=a.rationale, action_type=a.action_type, action_args=args, target_ref=a.target_ref,
        risk_level=risk, risk_notes=notes, consequential=spec["consequential"], generated_patch=patch, status="proposed",
        created_by=c.agent_key or "guardian")
    if a.dry_run:
        p.dry_run_result = remediation.dry_run(a.action_type, args, current_state=state)
        p.status = "dry_run_done"
    c.db.add(p)
    c.db.commit()
    return {"proposal_id": p.id, "created": True, "risk_level": risk, "status": p.status}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    args: type[BaseModel]
    fn: Callable[[ToolCtx, Any], dict]
    writes_internal: bool = False


TOOLS: dict[str, ToolSpec] = {t.name: t for t in [
    ToolSpec("list_assets", ListAssetsArgs, t_list_assets),
    ToolSpec("list_vulnerabilities", ListVulnsArgs, t_list_vulns),
    ToolSpec("list_findings", ListFindingsArgs, t_list_findings),
    ToolSpec("list_alerts", ListAlertsArgs, t_list_alerts),
    ToolSpec("list_incidents", ListAlertsArgs, t_list_incidents),
    ToolSpec("query_events", QueryEventsArgs, t_query_events),
    ToolSpec("analyse_exposure", NoArgs, t_analyse_exposure),
    ToolSpec("evaluate_compliance", NoArgs, t_evaluate_compliance, True),
    ToolSpec("score_vulnerabilities", NoArgs, t_score_vulns, True),
    ToolSpec("osv_lookup", OsvArgs, t_osv_lookup),
    ToolSpec("run_detection", DetectArgs, t_run_detection, True),
    ToolSpec("build_timeline", TimelineArgs, t_build_timeline, True),
    ToolSpec("propose_remediation", ProposeArgs, t_propose_remediation, True),
]}

ALLOWLIST: dict[str, frozenset[str]] = {
    "oracle": frozenset({"list_assets", "list_vulnerabilities", "list_findings", "list_alerts", "list_incidents"}),
    "scout": frozenset({"list_assets", "analyse_exposure"}),
    "vulnera": frozenset({"list_vulnerabilities", "score_vulnerabilities", "osv_lookup"}),
    "sherlock": frozenset({"query_events", "list_alerts", "build_timeline"}),
    "phantom": frozenset({"query_events", "run_detection", "list_alerts"}),
    "sentinel": frozenset({"list_assets", "list_findings", "evaluate_compliance"}),
    "guardian": frozenset({"list_assets", "list_vulnerabilities", "list_findings", "list_alerts", "propose_remediation"}),
    "commander": frozenset(),
}


class ToolRunner:
    """Bound to one agent execution. Records every call (name, validated args, outcome, duration)."""

    def __init__(self, agent_key: str, db_factory, env_ids: list[str], workflow_id: str | None) -> None:
        self.agent_key, self._db_factory, self.env_ids, self.workflow_id = agent_key, db_factory, env_ids, workflow_id
        self.calls: list[dict] = []

    def call(self, name: str, raw_args: dict | None = None) -> dict:
        t0 = time.perf_counter()
        entry: dict[str, Any] = {"tool": name, "args": raw_args or {}, "ts": utcnow().isoformat()}
        try:
            if name not in ALLOWLIST.get(self.agent_key, frozenset()):
                raise ToolError(f"Tool '{name}' is not permitted for agent '{self.agent_key}'")
            spec = TOOLS[name]
            try:
                args = spec.args.model_validate(raw_args or {})
            except ValidationError as exc:
                raise ToolError(f"Invalid arguments: {exc.errors()[0]['msg']}") from exc
            db = self._db_factory()
            try:
                out = spec.fn(ToolCtx(db, self.env_ids, self.workflow_id, self.agent_key), args)
            finally:
                db.close()
            entry["ok"] = True
            entry["result_bytes"] = len(json.dumps(out, default=str))
            return out
        except ToolError as exc:
            entry.update(ok=False, error=str(exc))
            raise
        finally:
            entry["ms"] = int((time.perf_counter() - t0) * 1000)
            self.calls.append(entry)
