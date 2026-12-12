"""SCOUT: exposure analysis and asset relationship graph over registered inventory."""
from __future__ import annotations

from typing import Any

from app.analysis.common import SEV_RANK


def exposure_reasons(asset_type: str, cfg: dict[str, Any], declared: str) -> list[dict[str, str]]:
    r: list[dict[str, str]] = []
    if declared == "public":
        r.append({"reason": "Asset is declared publicly exposed", "severity": "medium"})
    if asset_type in ("security_group", "firewall_rule") and isinstance(cfg.get("ingress"), list):
        for rule in cfg["ingress"]:
            if isinstance(rule, dict) and rule.get("cidr") in ("0.0.0.0/0", "::/0"):
                sev = "critical" if str(rule.get("port")) in ("22", "3389", "*", "all", "-1") else "high"
                r.append({"reason": f"Ingress from the internet on port {rule.get('port')}", "severity": sev})
    if asset_type == "storage_bucket" and cfg.get("public_access_blocked") is False:
        r.append({"reason": "Bucket public access block is disabled", "severity": "high"})
    if asset_type == "database" and cfg.get("publicly_accessible") is True:
        r.append({"reason": "Database is publicly accessible", "severity": "critical"})
    if asset_type in ("compute_instance", "linux_host") and cfg.get("public_ip"):
        r.append({"reason": "Instance has a public IP address", "severity": "medium"})
    if asset_type == "kubernetes_workload" and cfg.get("service_type") in ("LoadBalancer", "NodePort"):
        r.append({"reason": f"Service type {cfg['service_type']} exposes the workload", "severity": "medium"})
    if asset_type == "container" and cfg.get("published_ports"):
        r.append({"reason": f"Container publishes ports {cfg['published_ports']}", "severity": "medium"})
    return r


def analyse(assets: list[dict[str, Any]]) -> dict[str, Any]:
    names = {a["name"] for a in assets}
    nodes = [{"id": a["name"], "type": a["asset_type"], "exposure": a["exposure"], "criticality": a["criticality"]} for a in assets]
    edges, dangling = [], []
    for a in assets:
        for rel in a.get("relationships") or []:
            tgt = rel.get("target") if isinstance(rel, dict) else None
            if not tgt:
                continue
            (edges if tgt in names else dangling).append({"from": a["name"], "to": tgt, "type": rel.get("type", "related")})
    exposed = []
    for a in assets:
        rs = exposure_reasons(a["asset_type"], a.get("configuration") or {}, a["exposure"])
        if rs:
            exposed.append({"asset": a["name"], "asset_type": a["asset_type"], "reasons": rs,
                            "severity": max((x["severity"] for x in rs), key=lambda s: SEV_RANK[s])})
    # transitive exposure: assets that attach to an exposed security group etc.
    exposed_names = {e["asset"] for e in exposed}
    reachable = sorted({e["from"] for e in edges if e["to"] in exposed_names and e["from"] not in exposed_names})
    exposed.sort(key=lambda e: -SEV_RANK[e["severity"]])
    return {"nodes": nodes, "edges": edges, "unresolved_relationships": dangling, "exposed": exposed,
            "indirectly_exposed": reachable,
            "summary": {"assets": len(assets), "exposed": len(exposed), "indirect": len(reachable),
                        "by_type": _count(a["asset_type"] for a in assets)}}


def _count(it) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in it:
        out[x] = out.get(x, 0) + 1
    return out
