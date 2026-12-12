"""SENTINEL's rule engine: CIS-inspired configuration checks over inventory attributes.

Rule IDs are CYBERNOVA's own (CN-*). `reference` names the benchmark family the check is inspired by;
it is not a certification of conformance to any specific benchmark control.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

PASS, FAIL, UNKNOWN = "passed", "failed", "unknown"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    asset_types: tuple[str, ...]
    severity: str
    reference: str
    remediation: str
    check: Callable[[dict[str, Any]], bool | None]


def _b(cfg: dict, key: str, want: bool) -> bool | None:
    if key not in cfg:
        return None
    return bool(cfg[key]) is want


def _open_ingress(cfg: dict, ports: set[int] | None) -> bool | None:
    rules = cfg.get("ingress")
    if not isinstance(rules, list):
        return None
    for r in rules:
        if not isinstance(r, dict) or str(r.get("cidr", "")) not in ("0.0.0.0/0", "::/0"):
            continue
        port = r.get("port")
        if ports is None or str(port) in ("*", "all", "-1") or port in ports:
            return False
    return True


def _iam_wildcard(cfg: dict) -> bool | None:
    st = cfg.get("statements")
    if not isinstance(st, list):
        return None
    for s in st:
        if not isinstance(s, dict) or s.get("effect", "Allow") != "Allow":
            continue
        act, res = s.get("actions", s.get("action")), s.get("resources", s.get("resource"))
        act = act if isinstance(act, list) else [act]
        res = res if isinstance(res, list) else [res]
        if "*" in act and "*" in res:
            return False
    return True


RULES: list[Rule] = [
    Rule("CN-STO-001", "Storage bucket blocks public access", ("storage_bucket",), "high",
         "CIS cloud benchmarks: object storage", "Enable the public access block on the bucket/container.",
         lambda c: _b(c, "public_access_blocked", True)),
    Rule("CN-STO-002", "Storage bucket encrypted at rest", ("storage_bucket",), "medium",
         "CIS cloud benchmarks: object storage", "Enable default server-side encryption.",
         lambda c: _b(c, "encryption_at_rest", True)),
    Rule("CN-STO-003", "Storage bucket access logging enabled", ("storage_bucket",), "low",
         "CIS cloud benchmarks: logging", "Enable server access logging to a dedicated log bucket.",
         lambda c: _b(c, "logging_enabled", True)),
    Rule("CN-NET-001", "No unrestricted ingress to SSH/RDP", ("security_group", "firewall_rule"), "critical",
         "CIS cloud benchmarks: networking", "Restrict ports 22/3389 to trusted CIDR ranges or use a bastion/SSM.",
         lambda c: _open_ingress(c, {22, 3389})),
    Rule("CN-NET-002", "No unrestricted ingress on all ports", ("security_group", "firewall_rule"), "critical",
         "CIS cloud benchmarks: networking", "Remove allow-all ingress rules; permit only required ports.",
         lambda c: None if "ingress" not in c else (
             not any(isinstance(r, dict) and r.get("cidr") in ("0.0.0.0/0", "::/0")
                     and str(r.get("port")) in ("*", "all", "-1") for r in c["ingress"] if isinstance(c["ingress"], list)))),
    Rule("CN-IAM-001", "IAM policy avoids full wildcard permissions", ("iam_policy",), "high",
         "CIS cloud benchmarks: IAM least privilege", "Replace Action:* / Resource:* with scoped permissions.",
         _iam_wildcard),
    Rule("CN-IAM-002", "MFA enabled for human users", ("iam_user", "iam_account"), "high",
         "CIS cloud benchmarks: IAM", "Enforce MFA for all console users and the root/owner account.",
         lambda c: _b(c, "mfa_enabled", True)),
    Rule("CN-IAM-003", "Access keys rotated within 90 days", ("iam_user",), "medium",
         "CIS cloud benchmarks: IAM", "Rotate or disable access keys older than 90 days.",
         lambda c: None if "access_key_age_days" not in c else float(c["access_key_age_days"]) <= 90),
    Rule("CN-DB-001", "Database is not publicly accessible", ("database",), "critical",
         "CIS cloud benchmarks: databases", "Disable public accessibility; use private networking.",
         lambda c: _b(c, "publicly_accessible", False)),
    Rule("CN-DB-002", "Database encrypted at rest", ("database",), "high",
         "CIS cloud benchmarks: databases", "Enable storage encryption (requires snapshot restore on some engines).",
         lambda c: _b(c, "encryption_at_rest", True)),
    Rule("CN-DB-003", "Database backups retained at least 7 days", ("database",), "medium",
         "CIS cloud benchmarks: databases", "Set backup retention to 7+ days.",
         lambda c: None if "backup_retention_days" not in c else float(c["backup_retention_days"]) >= 7),
    Rule("CN-VM-001", "Compute instance requires IMDSv2", ("compute_instance",), "medium",
         "CIS cloud benchmarks: compute", "Require IMDSv2 tokens (HttpTokens=required).",
         lambda c: _b(c, "imds_v2_required", True)),
    Rule("CN-VM-002", "Compute instance disks encrypted", ("compute_instance",), "medium",
         "CIS cloud benchmarks: compute", "Encrypt attached volumes.", lambda c: _b(c, "disk_encrypted", True)),
    Rule("CN-CTR-001", "Container does not run privileged", ("container", "kubernetes_workload"), "critical",
         "CIS Docker / Kubernetes benchmarks", "Remove privileged mode; grant only specific capabilities.",
         lambda c: _b(c, "privileged", False)),
    Rule("CN-CTR-002", "Container runs as non-root", ("container", "kubernetes_workload"), "high",
         "CIS Docker / Kubernetes benchmarks", "Set a non-root USER / runAsNonRoot: true.",
         lambda c: _b(c, "run_as_root", False) if "run_as_root" in c else _b(c, "run_as_non_root", True)),
    Rule("CN-CTR-003", "Image is pinned (not :latest)", ("container", "kubernetes_workload"), "low",
         "CIS Docker benchmark", "Pin images by version tag or digest.",
         lambda c: None if "image" not in c else not str(c["image"]).endswith(":latest") and ":" in str(c["image"])),
    Rule("CN-K8S-001", "Workload does not use host network", ("kubernetes_workload",), "high",
         "CIS Kubernetes benchmark", "Disable hostNetwork.", lambda c: _b(c, "host_network", False)),
    Rule("CN-K8S-002", "Workload defines resource limits", ("kubernetes_workload",), "low",
         "CIS Kubernetes benchmark", "Set CPU/memory limits.", lambda c: _b(c, "resource_limits", True)),
    Rule("CN-LNX-001", "SSH root login disabled", ("linux_host",), "high",
         "CIS Linux benchmarks: SSH", "Set PermitRootLogin no in sshd_config.",
         lambda c: _b(c, "ssh_permit_root_login", False)),
    Rule("CN-LNX-002", "SSH password authentication disabled", ("linux_host",), "medium",
         "CIS Linux benchmarks: SSH", "Set PasswordAuthentication no; use keys.",
         lambda c: _b(c, "ssh_password_auth", False)),
    Rule("CN-LNX-003", "Host firewall enabled", ("linux_host",), "medium",
         "CIS Linux benchmarks: firewall", "Enable and configure ufw/nftables/firewalld.",
         lambda c: _b(c, "firewall_enabled", True)),
]
RULES_BY_ID = {r.id: r for r in RULES}


def evaluate_asset(asset_type: str, config: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for r in RULES:
        if asset_type not in r.asset_types:
            continue
        try:
            res = r.check(config or {})
        except (TypeError, ValueError):
            res = None
        out.append({
            "rule_id": r.id, "title": r.title, "severity": r.severity, "reference": r.reference,
            "remediation": r.remediation,
            "result": UNKNOWN if res is None else (PASS if res else FAIL),
        })
    return out


def score(results: list[dict[str, Any]]) -> dict[str, Any]:
    p = sum(1 for r in results if r["result"] == PASS)
    f = sum(1 for r in results if r["result"] == FAIL)
    u = sum(1 for r in results if r["result"] == UNKNOWN)
    return {"passed": p, "failed": f, "unknown": u, "score": round(100 * p / (p + f), 1) if p + f else None}
