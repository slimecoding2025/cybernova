"""PHANTOM's detection rules over normalised log events (dicts)."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

from app.analysis.common import aware

Event = dict[str, Any]  # keys: id, time(datetime), type, actor, src_ip, outcome, target, payload


def _failed_logins(events: list[Event]) -> list[Event]:
    return [e for e in events if e["type"] == "auth.login" and e["outcome"] == "failure" and e.get("time")]


def _alert(rule, title, severity, confidence, evs: list[Event], description, indicators=None):
    times = sorted(aware(e["time"]) for e in evs if e.get("time"))
    return {
        "rule": rule, "title": title, "severity": severity, "confidence": confidence,
        "description": description,
        "first_seen": times[0] if times else None, "last_seen": times[-1] if times else None,
        "evidence_ids": [e["id"] for e in evs if e.get("id")][:200],
        "actors": sorted({e["actor"] for e in evs if e.get("actor")}),
        "src_ips": sorted({e["src_ip"] for e in evs if e.get("src_ip")}),
        "targets": sorted({e["target"] for e in evs if e.get("target")}),
        "indicators": indicators or {},
    }


def detect(events: list[Event], *, exfil_bytes_threshold: int = 1_000_000_000) -> list[dict[str, Any]]:
    events = sorted((e for e in events if e.get("time")), key=lambda e: aware(e["time"]))
    alerts: list[dict[str, Any]] = []
    fails = _failed_logins(events)

    # brute force: >=8 failures from one IP against one actor within 10 minutes
    by_pair: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in fails:
        by_pair[(e["src_ip"], e["actor"])].append(e)
    brute_pairs: dict[tuple[str, str], list[Event]] = {}
    for (ip, actor), evs in by_pair.items():
        win = _densest(evs, timedelta(minutes=10), 8)
        if win:
            brute_pairs[(ip, actor)] = win
            alerts.append(_alert(
                "brute_force", f"Brute-force login attempts against {actor} from {ip}", "high", 0.8, win,
                f"{len(win)} failed logins for '{actor}' from {ip} within 10 minutes.",
                {"failed_attempts": len(win), "window_minutes": 10}))

    # success after failures
    for (ip, actor), win in brute_pairs.items():
        last_fail = aware(win[-1]["time"])
        for e in events:
            if (e["type"] == "auth.login" and e["outcome"] == "success" and e["actor"] == actor
                    and e["src_ip"] == ip and last_fail <= aware(e["time"]) <= last_fail + timedelta(minutes=30)):
                alerts.append(_alert(
                    "success_after_failures", f"Successful login for {actor} from {ip} after repeated failures",
                    "critical", 0.9, win + [e],
                    "A successful authentication followed a burst of failures from the same source: "
                    "possible credential compromise.", {"failed_attempts": len(win)}))
                break

    # password spray: one IP failing against >=5 distinct actors in 15 min
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in fails:
        by_ip[e["src_ip"]].append(e)
    for ip, evs in by_ip.items():
        w = _densest_distinct(evs, timedelta(minutes=15), "actor", 5)
        if w:
            alerts.append(_alert(
                "password_spray", f"Password spraying from {ip}", "high", 0.75, w,
                f"{len({e['actor'] for e in w})} distinct accounts failed authentication from {ip} within 15 minutes.",
                {"distinct_accounts": len({e['actor'] for e in w})}))

    # off-hours privileged login
    for e in events:
        if (e["type"] == "auth.login" and e["outcome"] == "success" and e["payload"].get("privileged")
                and aware(e["time"]).hour < 5):
            alerts.append(_alert(
                "off_hours_privileged_login", f"Privileged login by {e['actor']} at {aware(e['time']):%H:%M} UTC",
                "medium", 0.45, [e], "Privileged authentication outside typical hours (00:00-05:00 UTC)."))

    # privilege escalation (admin grant); escalate if actor recently authenticated from a flagged IP
    flagged_ips = {ip for ip, _ in brute_pairs}
    for e in events:
        if e["type"] in ("iam.policy_change", "iam.role_assign") and e["payload"].get("grants_admin"):
            recent = [x for x in events if x["actor"] == e["actor"] and x["type"] == "auth.login"
                      and x["outcome"] == "success" and timedelta(0) <= aware(e["time"]) - aware(x["time"]) <= timedelta(hours=1)]
            tainted = any(x["src_ip"] in flagged_ips for x in recent)
            alerts.append(_alert(
                "privilege_escalation", f"Administrative privileges granted by {e['actor']}",
                "critical" if tainted else "high", 0.85 if tainted else 0.55, recent + [e],
                "An identity granted administrator-level permissions"
                + (" shortly after authenticating from a source with prior brute-force activity." if tainted else "."),
                {"tainted_by_bruteforce_source": tainted}))

    # port scan
    conns: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e["type"] == "net.connection":
            conns[e["src_ip"]].append(e)
    for ip, evs in conns.items():
        w = _densest_distinct(evs, timedelta(minutes=5), "dst_port", 15)
        if w:
            alerts.append(_alert("port_scan", f"Port scan from {ip}", "medium", 0.7, w,
                                 f"{len({e['payload'].get('dst_port') for e in w})} distinct destination ports probed within 5 minutes.",
                                 {"distinct_ports": len({e['payload'].get('dst_port') for e in w})}))

    # data exfil volume
    by_actor: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e["type"] == "data.access":
            by_actor[e["actor"]].append(e)
    for actor, evs in by_actor.items():
        total = sum(int(e["payload"].get("bytes_out", 0) or 0) for e in evs)
        if total >= exfil_bytes_threshold:
            alerts.append(_alert("data_exfiltration_volume", f"Unusually large data transfer by {actor}", "high", 0.5, evs,
                                 f"{total:,} bytes transferred out; threshold {exfil_bytes_threshold:,}.",
                                 {"bytes_out": total}))
    return alerts


def _densest(evs: list[Event], window: timedelta, minimum: int) -> list[Event] | None:
    evs = sorted(evs, key=lambda e: aware(e["time"]))
    best: list[Event] = []
    j = 0
    for i in range(len(evs)):
        while aware(evs[i]["time"]) - aware(evs[j]["time"]) > window:
            j += 1
        if i - j + 1 > len(best):
            best = evs[j:i + 1]
    return best if len(best) >= minimum else None


def _densest_distinct(evs: list[Event], window: timedelta, field: str, minimum: int) -> list[Event] | None:
    evs = sorted(evs, key=lambda e: aware(e["time"]))
    def val(e: Event):
        return e.get(field) if field in e else e["payload"].get(field)
    best: list[Event] = []
    j = 0
    for i in range(len(evs)):
        while aware(evs[i]["time"]) - aware(evs[j]["time"]) > window:
            j += 1
        w = evs[j:i + 1]
        if len({val(x) for x in w}) > len({val(x) for x in best}):
            best = w
    return best if len({val(x) for x in best}) >= minimum else None
