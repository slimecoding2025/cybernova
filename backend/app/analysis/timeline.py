"""SHERLOCK: evidence-backed timeline reconstruction and root-cause hypotheses."""
from __future__ import annotations

from datetime import timedelta
from typing import Any

from app.analysis.common import aware, iso

PHASE = {
    "net.connection": "reconnaissance",
    "auth.login": "credential_access",
    "auth.mfa": "credential_access",
    "iam.role_assign": "privilege_escalation",
    "iam.policy_change": "privilege_escalation",
    "api.call": "execution",
    "data.access": "collection_exfiltration",
}
# Phase names are descriptive hints loosely aligned with common tactic categories, not asserted ATT&CK mappings.


def _summary(e: dict[str, Any]) -> str:
    t = e["type"]
    if t == "auth.login":
        return f"{'Successful' if e['outcome'] == 'success' else 'Failed'} login for {e['actor'] or '?'} from {e['src_ip'] or '?'}"
    if t == "net.connection":
        return f"Connection {e['src_ip']} -> {e['target'] or '?'}:{e['payload'].get('dst_port', '?')}"
    if t.startswith("iam."):
        return f"{t} by {e['actor']} on {e['target'] or '?'}" + (" (grants admin)" if e["payload"].get("grants_admin") else "")
    if t == "data.access":
        return f"Data access by {e['actor']} on {e['target']} ({e['payload'].get('bytes_out', 0)} bytes out)"
    return f"{t} by {e['actor'] or '?'}"


def build_timeline(events: list[dict[str, Any]], alerts: list[dict[str, Any]], pad_minutes: int = 60) -> list[dict[str, Any]]:
    actors = {a for al in alerts for a in al.get("actors", [])}
    ips = {i for al in alerts for i in al.get("src_ips", [])}
    ev_ids = {i for al in alerts for i in al.get("evidence_ids", [])}
    times = [aware(al["first_seen"]) for al in alerts if al.get("first_seen")] + \
            [aware(al["last_seen"]) for al in alerts if al.get("last_seen")]
    if not times:
        return []
    lo, hi = min(times) - timedelta(minutes=pad_minutes), max(times) + timedelta(minutes=pad_minutes)
    out = []
    for e in sorted(events, key=lambda x: aware(x["time"]) if x.get("time") else aware(lo)):
        if not e.get("time"):
            continue
        t = aware(e["time"])
        if not (lo <= t <= hi):
            continue
        related = e.get("id") in ev_ids or e.get("actor") in actors or e.get("src_ip") in ips
        if not related:
            continue
        out.append({
            "time": iso(t), "event_type": e["type"], "actor": e["actor"], "src_ip": e["src_ip"],
            "outcome": e["outcome"], "phase": PHASE.get(e["type"], "other"),
            "summary": _summary(e), "evidence_id": e.get("id"),
            "in_alert": e.get("id") in ev_ids,
        })
    return out[:500]


def hypotheses(alerts: list[dict[str, Any]], timeline: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rules = {a["rule"] for a in alerts}
    ev = lambda *rs: sorted({i for a in alerts if a["rule"] in rs for i in a.get("evidence_ids", [])})[:50]  # noqa: E731
    hyps: list[dict[str, Any]] = []
    if "success_after_failures" in rules:
        conf = 0.8 if "privilege_escalation" in rules else 0.7
        hyps.append({"hypothesis": "Account compromise through online password guessing, followed by use of the account.",
                     "confidence": conf, "supporting_evidence": ev("brute_force", "success_after_failures", "privilege_escalation"),
                     "against": ["No MFA challenge outcome observed in the data" if not any(t["event_type"] == "auth.mfa" for t in timeline) else
                                 "MFA events present; verify whether MFA was satisfied"],
                     "verify_next": ["Check the account's credential history and MFA enrolment",
                                     "Review actions performed by the account after the successful login"]})
    elif "brute_force" in rules:
        hyps.append({"hypothesis": "Credential-guessing attempt without confirmed success in the available logs.",
                     "confidence": 0.6, "supporting_evidence": ev("brute_force"), "against": ["No successful login observed after failures"],
                     "verify_next": ["Confirm account lockout fired", "Check whether logs cover the full period"]})
    if "password_spray" in rules:
        hyps.append({"hypothesis": "Low-and-slow credential spraying against many accounts from one source.",
                     "confidence": 0.65, "supporting_evidence": ev("password_spray"), "against": [],
                     "verify_next": ["Check whether any sprayed account later authenticated successfully"]})
    if "port_scan" in rules:
        hyps.append({"hypothesis": "Network reconnaissance preceding or accompanying other activity.",
                     "confidence": 0.55, "supporting_evidence": ev("port_scan"), "against": ["Could be an authorised internal scanner"],
                     "verify_next": ["Compare source IP against registered scanners"]})
    if "privilege_escalation" in rules and "success_after_failures" not in rules:
        hyps.append({"hypothesis": "Legitimate administrative change or insider privilege escalation; intent undetermined.",
                     "confidence": 0.35, "supporting_evidence": ev("privilege_escalation"),
                     "against": ["No associated credential attack observed"],
                     "verify_next": ["Match against change-management records"]})
    if "data_exfiltration_volume" in rules:
        hyps.append({"hypothesis": "Bulk data retrieval; may be legitimate batch activity or exfiltration.",
                     "confidence": 0.4, "supporting_evidence": ev("data_exfiltration_volume"),
                     "against": ["Volume alone does not establish malicious intent"],
                     "verify_next": ["Compare with the actor's historical transfer baseline"]})
    return hyps
