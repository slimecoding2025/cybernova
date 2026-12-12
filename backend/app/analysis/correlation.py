"""ORACLE correlation + COMMANDER contradiction detection. Pure functions over agent data."""
from __future__ import annotations

from typing import Any

from app.analysis.common import SEV_RANK


def correlate(
    *, assets: list[dict], vulns: list[dict], findings: list[dict], alerts: list[dict],
) -> list[dict[str, Any]]:
    """Find relationships between findings that share assets or indicators."""
    rels: list[dict[str, Any]] = []
    by_asset: dict[str, dict[str, list]] = {}
    for kind, items in (("vulnerability", vulns), ("finding", findings)):
        for it in items:
            key = it.get("asset") or it.get("target") or ""
            if key:
                by_asset.setdefault(key, {}).setdefault(kind, []).append(it)
    for key, groups in by_asset.items():
        if groups.get("vulnerability") and groups.get("finding"):
            v = max(groups["vulnerability"], key=lambda x: SEV_RANK.get(x["severity"], 0))
            f = max(groups["finding"], key=lambda x: SEV_RANK.get(x["severity"], 0))
            rels.append({"from_ref": f"vuln:{v.get('cve_id', '?')}", "to_ref": f"finding:{f.get('rule_id', '?')}",
                         "relation": "co-located on asset", "asset": key,
                         "reason": f"{key} has both a {v['severity']} vulnerability and a {f['severity']} configuration finding"})
    asset_exposure = {a["name"]: a for a in assets}
    for v in vulns:
        a = asset_exposure.get(v.get("asset") or "")
        if a and a.get("exposure") == "public" and SEV_RANK.get(v["severity"], 0) >= SEV_RANK["high"]:
            rels.append({"from_ref": f"vuln:{v.get('cve_id', '?')}", "to_ref": f"asset:{a['name']}",
                         "relation": "reachable from internet", "asset": a["name"],
                         "reason": f"{v['severity']} vulnerability on publicly exposed asset"})
    for al in alerts:
        for ref in al.get("related_assets", []):
            if ref in by_asset:
                rels.append({"from_ref": f"alert:{al.get('rule', '?')}", "to_ref": f"asset:{ref}", "relation": "alert touches asset with open findings",
                             "asset": ref, "reason": "Threat activity involves an asset that also has open weaknesses"})
    return rels[:100]


def find_contradictions(results: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Cross-check agent outputs. Each result is the `data` dict of an agent."""
    out: list[dict[str, Any]] = []
    scout = results.get("scout", {})
    sentinel = results.get("sentinel", {})
    vulnera = results.get("vulnera", {})
    phantom = results.get("phantom", {})
    sherlock = results.get("sherlock", {})

    exposed = {e["asset"] for e in scout.get("exposed", [])}
    failing = {a for a, r in (sentinel.get("per_asset") or {}).items() if r.get("failed", 0) > 0}
    for a, r in (sentinel.get("per_asset") or {}).items():
        if r.get("failed", 0) == 0 and r.get("passed", 0) > 0 and a in exposed:
            out.append({"agents": ["scout", "sentinel"], "subject": a, "kind": "exposure_vs_compliance",
                        "detail": f"SCOUT reports {a} as exposed but SENTINEL found no failed controls (rules may not cover this exposure path)."})
    crit_assets = {v.get("asset") for v in vulnera.get("top", []) if v.get("severity") == "critical" and v.get("asset")}
    for a in crit_assets:
        if a and a not in exposed and a not in failing and scout.get("summary", {}).get("assets"):
            out.append({"agents": ["vulnera", "scout"], "subject": a, "kind": "severity_vs_exposure",
                        "detail": f"VULNERA ranks critical vulnerabilities on {a}, but it is not exposed and has no configuration failures; verify reachability."})
    if sherlock.get("hypotheses") and not phantom.get("alerts"):
        out.append({"agents": ["sherlock", "phantom"], "subject": "incident", "kind": "investigation_without_detection",
                    "detail": "SHERLOCK built hypotheses but PHANTOM produced no alerts for the same window."})
    if phantom.get("alerts") and sherlock and not sherlock.get("timeline"):
        out.append({"agents": ["phantom", "sherlock"], "subject": "incident", "kind": "detection_without_timeline",
                    "detail": "PHANTOM raised alerts but SHERLOCK could not reconstruct a timeline from the evidence."})
    return out
