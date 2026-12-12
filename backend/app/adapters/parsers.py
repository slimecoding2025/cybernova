"""Safe parsers for scanner output and uploads. Parse only — nothing is executed."""
from __future__ import annotations

import json
from typing import Any

from app.analysis.common import norm_sev, parse_time


class ParseError(ValueError):
    pass


def load_json(raw: bytes | str) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise ParseError("Input is not valid JSON") from exc


def _cvss(v: dict) -> tuple[float | None, str]:
    best, vec = None, ""
    for src in (v.get("CVSS") or {}).values():
        if isinstance(src, dict):
            for key in ("V3Score", "V2Score"):
                if isinstance(src.get(key), (int, float)) and (best is None or src[key] > best):
                    best, vec = float(src[key]), str(src.get("V3Vector") or src.get("V2Vector") or "")
    return best, vec


def parse_trivy(data: Any) -> dict[str, list[dict]]:
    """Trivy JSON (image/fs/config): Results[].Vulnerabilities[] and Results[].Misconfigurations[]."""
    if not isinstance(data, dict) or "Results" not in data and "ArtifactName" not in data:
        raise ParseError("Not a Trivy JSON report (missing Results/ArtifactName)")
    artifact = str(data.get("ArtifactName", ""))
    vulns, findings = [], []
    for res in data.get("Results") or []:
        target = str(res.get("Target") or artifact)
        for v in res.get("Vulnerabilities") or []:
            score, vec = _cvss(v)
            vulns.append({
                "cve_id": str(v.get("VulnerabilityID", ""))[:40], "package": str(v.get("PkgName", "")),
                "installed_version": str(v.get("InstalledVersion", "")), "fixed_version": str(v.get("FixedVersion", "")),
                "title": str(v.get("Title", ""))[:300], "description": str(v.get("Description", ""))[:2000],
                "severity": norm_sev(v.get("Severity")), "cvss_score": score, "cvss_vector": vec,
                "exploit_known": False, "target": target, "scanner": "trivy",
                "references": [str(r) for r in (v.get("References") or [])[:10]],
            })
        for m in res.get("Misconfigurations") or []:
            findings.append({
                "category": "misconfiguration", "rule_id": str(m.get("ID", m.get("AVDID", "")))[:80],
                "title": str(m.get("Title", ""))[:300], "description": str(m.get("Description", ""))[:2000],
                "severity": norm_sev(m.get("Severity")), "target": target, "scanner": "trivy",
                "remediation": str(m.get("Resolution", ""))[:1000], "status": "failed" if m.get("Status", "FAIL") == "FAIL" else "passed",
            })
    return {"vulnerabilities": vulns, "findings": findings}


def parse_checkov(data: Any) -> dict[str, list[dict]]:
    items = data if isinstance(data, list) else [data]
    findings = []
    seen = False
    for block in items:
        if not isinstance(block, dict):
            continue
        results = block.get("results")
        if not isinstance(results, dict):
            continue
        seen = True
        for status_key, status in (("failed_checks", "failed"), ("passed_checks", "passed")):
            for c in results.get(status_key) or []:
                findings.append({
                    "category": "misconfiguration", "rule_id": str(c.get("check_id", ""))[:80],
                    "title": str(c.get("check_name") or c.get("check_id", ""))[:300], "description": "",
                    "severity": norm_sev(c.get("severity"), "medium") if c.get("severity") else "medium",
                    "target": f"{c.get('file_path', '')}::{c.get('resource', '')}"[:300], "scanner": "checkov",
                    "remediation": str(c.get("guideline") or "")[:500], "status": status,
                    "framework": str(block.get("check_type", ""))})
    if not seen:
        raise ParseError("Not a Checkov JSON report (missing results)")
    return {"vulnerabilities": [], "findings": findings}


def parse_semgrep(data: Any) -> dict[str, list[dict]]:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ParseError("Not a Semgrep JSON report (missing results)")
    findings = []
    for r in data["results"]:
        extra = r.get("extra") or {}
        sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(str(extra.get("severity", "")).upper(), "medium")
        findings.append({
            "category": "code", "rule_id": str(r.get("check_id", ""))[:80],
            "title": str(extra.get("message", r.get("check_id", "")))[:300], "description": "",
            "severity": sev, "target": f"{r.get('path', '')}:{(r.get('start') or {}).get('line', '')}"[:300],
            "scanner": "semgrep", "remediation": str(extra.get("fix", ""))[:500], "status": "failed"})
    return {"vulnerabilities": [], "findings": findings}


def parse_osv(data: Any) -> dict[str, list[dict]]:
    """osv-scanner JSON: results[].packages[].vulnerabilities[]."""
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ParseError("Not an OSV-Scanner JSON report (missing results)")
    vulns = []
    for res in data["results"]:
        src = str((res.get("source") or {}).get("path", ""))
        for p in res.get("packages") or []:
            pkg = p.get("package") or {}
            for v in p.get("vulnerabilities") or []:
                ids = [v.get("id", "")] + list(v.get("aliases") or [])
                cve = next((i for i in ids if str(i).startswith("CVE-")), ids[0] if ids else "")
                sev = "medium"
                ds = v.get("database_specific") or {}
                if ds.get("severity"):
                    sev = norm_sev(ds["severity"])
                vulns.append({
                    "cve_id": str(cve)[:40], "package": str(pkg.get("name", "")), "installed_version": str(pkg.get("version", "")),
                    "fixed_version": "", "title": str(v.get("summary", ""))[:300], "description": str(v.get("details", ""))[:2000],
                    "severity": sev, "cvss_score": None, "cvss_vector": "", "exploit_known": False,
                    "target": src, "scanner": "osv-scanner", "references": []})
    return {"vulnerabilities": vulns, "findings": []}


PARSERS = {"trivy": parse_trivy, "checkov": parse_checkov, "semgrep": parse_semgrep, "osv": parse_osv}


def parse_scanner(kind: str, raw: bytes | str) -> dict[str, list[dict]]:
    if kind not in PARSERS:
        raise ParseError(f"Unsupported scanner '{kind}'. Supported: {', '.join(PARSERS)}")
    return PARSERS[kind](load_json(raw))


ASSET_TYPES = {
    "storage_bucket", "security_group", "firewall_rule", "iam_policy", "iam_user", "iam_account", "database",
    "compute_instance", "container", "kubernetes_workload", "linux_host", "load_balancer", "network", "other",
}


def parse_inventory(data: Any) -> list[dict]:
    items = data.get("assets") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ParseError("Inventory must be a list or an object with an 'assets' list")
    out, names = [], set()
    for i, a in enumerate(items):
        if not isinstance(a, dict) or not a.get("name"):
            raise ParseError(f"Asset #{i} is missing 'name'")
        name = str(a["name"])[:200]
        if name in names:
            raise ParseError(f"Duplicate asset name '{name}'")
        names.add(name)
        atype = str(a.get("type", a.get("asset_type", "other")))
        out.append({
            "name": name, "asset_type": atype if atype in ASSET_TYPES else "other", "external_id": str(a.get("id", ""))[:200],
            "region": str(a.get("region", ""))[:40],
            "exposure": a.get("exposure") if a.get("exposure") in ("public", "internal") else "unknown",
            "criticality": a.get("criticality") if a.get("criticality") in ("low", "medium", "high", "critical") else "medium",
            "configuration": a.get("configuration") if isinstance(a.get("configuration"), dict) else {},
            "tags": a.get("tags") if isinstance(a.get("tags"), dict) else {},
            "relationships": [r for r in (a.get("relationships") or []) if isinstance(r, dict)][:50],
        })
    return out


def parse_events(raw: bytes | str) -> list[dict]:
    """JSON array or JSON-lines of events: {time,type,actor,src_ip,outcome,target,...}."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    text = text.strip()
    rows: list[Any]
    if text.startswith("["):
        rows = load_json(text)
    else:
        rows = []
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except ValueError as exc:
                    raise ParseError(f"Line {n} is not valid JSON") from exc
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        t = parse_time(r.get("time") or r.get("timestamp"))
        if t is None:
            continue
        known = {"time", "timestamp", "type", "actor", "src_ip", "outcome", "target", "source"}
        out.append({
            "time": t, "type": str(r.get("type", "unknown"))[:60], "actor": str(r.get("actor", ""))[:120],
            "src_ip": str(r.get("src_ip", ""))[:64], "outcome": str(r.get("outcome", ""))[:16].lower(),
            "target": str(r.get("target", ""))[:200], "source": str(r.get("source", "upload"))[:60],
            "payload": {k: v for k, v in r.items() if k not in known},
        })
    if not out:
        raise ParseError("No valid events found (each needs a parseable 'time')")
    return out
