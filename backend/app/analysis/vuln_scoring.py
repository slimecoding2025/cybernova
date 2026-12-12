"""VULNERA's deterministic prioritisation model. Transparent, explainable, no LLM involved."""
from __future__ import annotations

from dataclasses import dataclass

from app.analysis.common import norm_sev

_BASE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.5}
_CRIT = {"critical": 8, "high": 5, "medium": 2, "low": 0}
_EXPO = {"public": 12, "internal": 3}


@dataclass
class Score:
    value: float
    tier: str
    factors: list[str]


def priority(
    *, severity: str, cvss: float | None, exploit_known: bool, exposure: str = "unknown",
    criticality: str = "medium", fix_available: bool = False,
) -> Score:
    sev = norm_sev(severity)
    base = cvss if cvss is not None else _BASE[sev]
    factors = [f"base severity {base:.1f}/10 ({'CVSS' if cvss is not None else sev})"]
    score = base * 6
    if exploit_known:
        score += 20
        factors.append("known exploitation indicator (+20)")
    e = _EXPO.get(exposure, 0)
    if e:
        score += e
        factors.append(f"{exposure} exposure (+{e})")
    c = _CRIT.get(criticality, 0)
    if c:
        score += c
        factors.append(f"{criticality} asset criticality (+{c})")
    if fix_available:
        score += 2
        factors.append("fix available (+2)")
    score = round(min(score, 100.0), 1)
    tier = "P0" if score >= 80 else "P1" if score >= 65 else "P2" if score >= 45 else "P3"
    return Score(score, tier, factors)
