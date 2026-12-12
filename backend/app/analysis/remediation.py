"""GUARDIAN: remediation planning, patch generation, risk assessment and dry-run simulation.

Action types are a closed allowlist. LLM output can never introduce a new action type.
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Risk = Literal["low", "medium", "high"]


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SetAssetQuarantine(_Args):
    asset_id: str = Field(min_length=1, max_length=36)
    quarantined: bool = True


class SetFindingStatus(_Args):
    finding_id: str = Field(min_length=1, max_length=36)
    status: Literal["open", "resolved", "accepted"]


class SetAlertStatus(_Args):
    alert_id: str = Field(min_length=1, max_length=36)
    status: Literal["new", "investigating", "resolved", "false_positive"]


class ConfigPatch(_Args):
    asset_name: str = Field(min_length=1, max_length=200)
    rule_id: str = Field(min_length=1, max_length=40)
    format: Literal["terraform", "cli", "yaml", "text"] = "text"


class DependencyUpgrade(_Args):
    package: str = Field(min_length=1, max_length=200)
    from_version: str = Field(default="", max_length=80)
    to_version: str = Field(min_length=1, max_length=80)
    target: str = Field(default="", max_length=300)


class RestrictIngress(_Args):
    asset_name: str = Field(min_length=1, max_length=200)
    port: str = Field(min_length=1, max_length=10)
    allowed_cidr: str = Field(min_length=1, max_length=64)


class RevokeAccess(_Args):
    principal: str = Field(min_length=1, max_length=200)
    scope: str = Field(default="all_sessions_and_keys", max_length=80)


ACTION_SPECS: dict[str, dict[str, Any]] = {
    "internal.set_asset_quarantine": {"args": SetAssetQuarantine, "executor": True, "consequential": True, "base_risk": "medium"},
    "internal.set_finding_status": {"args": SetFindingStatus, "executor": True, "consequential": False, "base_risk": "low"},
    "internal.set_alert_status": {"args": SetAlertStatus, "executor": True, "consequential": False, "base_risk": "low"},
    "config.patch": {"args": ConfigPatch, "executor": False, "consequential": True, "base_risk": "medium"},
    "dependency.upgrade": {"args": DependencyUpgrade, "executor": False, "consequential": True, "base_risk": "medium"},
    "network.restrict_ingress": {"args": RestrictIngress, "executor": False, "consequential": True, "base_risk": "high"},
    "iam.revoke_access": {"args": RevokeAccess, "executor": False, "consequential": True, "base_risk": "high"},
}

_RISK_ORDER = ["low", "medium", "high"]


def validate_action(action_type: str, args: dict[str, Any]) -> BaseModel:
    spec = ACTION_SPECS.get(action_type)
    if not spec:
        raise ValueError(f"Action type '{action_type}' is not in the allowlist")
    return spec["args"].model_validate(args)


def assess_risk(action_type: str, *, criticality: str = "medium", exposure: str = "unknown") -> tuple[Risk, str]:
    base = ACTION_SPECS[action_type]["base_risk"]
    idx = _RISK_ORDER.index(base)
    notes = [f"Base risk for {action_type}: {base}."]
    if criticality in ("high", "critical"):
        idx = min(idx + 1, 2)
        notes.append(f"Target asset criticality is {criticality}; change may affect important workloads.")
    if exposure == "public" and action_type != "internal.set_finding_status":
        notes.append("Target is internet-facing; verify no customer-facing traffic is interrupted.")
    if not ACTION_SPECS[action_type]["executor"]:
        notes.append("No automated executor: change is applied manually by an operator.")
    return _RISK_ORDER[idx], " ".join(notes)  # type: ignore[return-value]


PATCHES: dict[str, dict[str, str]] = {
    "CN-STO-001": {"terraform": 'resource "aws_s3_bucket_public_access_block" "{name}" {{\n  bucket                  = "{name}"\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}}'},
    "CN-STO-002": {"terraform": 'resource "aws_s3_bucket_server_side_encryption_configuration" "{name}" {{\n  bucket = "{name}"\n  rule {{ apply_server_side_encryption_by_default {{ sse_algorithm = "aws:kms" }} }}\n}}'},
    "CN-NET-001": {"cli": "# Replace 0.0.0.0/0 on ports 22/3389 with a trusted CIDR on {name}\naws ec2 revoke-security-group-ingress --group-id <sg-id> --protocol tcp --port 22 --cidr 0.0.0.0/0\naws ec2 authorize-security-group-ingress --group-id <sg-id> --protocol tcp --port 22 --cidr <TRUSTED_CIDR>"},
    "CN-DB-001": {"cli": "aws rds modify-db-instance --db-instance-identifier {name} --no-publicly-accessible --apply-immediately"},
    "CN-LNX-001": {"text": "# /etc/ssh/sshd_config on {name}\nPermitRootLogin no\n# then: sshd -t && systemctl reload sshd"},
    "CN-LNX-002": {"text": "# /etc/ssh/sshd_config on {name}\nPasswordAuthentication no\n# ensure key-based access works first, then: sshd -t && systemctl reload sshd"},
    "CN-CTR-001": {"yaml": "# securityContext for {name}\nsecurityContext:\n  privileged: false\n  allowPrivilegeEscalation: false"},
    "CN-CTR-002": {"yaml": "# securityContext for {name}\nsecurityContext:\n  runAsNonRoot: true\n  runAsUser: 10001"},
    "CN-K8S-001": {"yaml": "# pod spec for {name}\nhostNetwork: false"},
}


def render_patch(rule_id: str, asset_name: str, fmt: str = "text") -> str:
    variants = PATCHES.get(rule_id)
    if not variants:
        return f"# No template for {rule_id}. Review the finding remediation guidance for {asset_name}."
    body = variants.get(fmt) or next(iter(variants.values()))
    return body.format(name=asset_name)


def dry_run(action_type: str, args: dict[str, Any], *, current_state: dict[str, Any] | None = None) -> dict[str, Any]:
    """Simulate an action without any side effect. Always safe."""
    validated = validate_action(action_type, args).model_dump()
    spec = ACTION_SPECS[action_type]
    checks = [{"check": "action type allowlisted", "ok": True}, {"check": "arguments valid", "ok": True}]
    changes: list[dict[str, Any]] = []
    if action_type.startswith("internal."):
        for k, v in validated.items():
            if k.endswith("_id"):
                continue
            changes.append({"field": k, "from": (current_state or {}).get(k), "to": v})
        checks.append({"check": "target record exists", "ok": current_state is not None})
    else:
        changes.append({"field": "external_configuration", "from": "unchanged", "to": "operator-applied patch"})
        checks.append({"check": "automated executor available", "ok": False})
    return {"dry_run": True, "side_effects": False, "action_type": action_type, "arguments": validated,
            "would_change": changes, "checks": checks, "reversible": action_type.startswith("internal."),
            "execution_mode": "automatic" if spec["executor"] else "manual"}
