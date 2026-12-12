from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def norm_sev(value: Any, default: str = "medium") -> str:
    v = str(value or "").strip().lower()
    aliases = {"moderate": "medium", "important": "high", "negligible": "low", "unknown": default, "warning": "medium",
               "error": "high", "note": "low"}
    v = aliases.get(v, v)
    return v if v in SEV_RANK else default


def max_sev(values: list[str]) -> str:
    return max(values, key=lambda s: SEV_RANK.get(s, 0)) if values else "info"


def parse_time(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        s = str(value).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def iso(dt: datetime | None) -> str | None:
    dt = aware(dt)
    return dt.isoformat() if dt else None
