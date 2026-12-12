from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditEvent, User

_SENSITIVE = {"password", "token", "secret", "api_key", "authorization", "cookie"}


def _scrub(detail: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in detail.items():
        if k.lower() in _SENSITIVE:
            out[k] = "[redacted]"
        elif isinstance(v, dict):
            out[k] = _scrub(v)
        else:
            out[k] = v
    return out


def audit(
    db: Session,
    action: str,
    *,
    user: User | None = None,
    actor: str | None = None,
    resource_type: str = "",
    resource_id: str = "",
    outcome: str = "success",
    ip: str = "",
    detail: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditEvent:
    ev = AuditEvent(
        user_id=user.id if user else None,
        actor=actor or (user.email if user else "system"),
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip=ip,
        detail=_scrub(detail or {}),
    )
    db.add(ev)
    if commit:
        db.commit()
    return ev
