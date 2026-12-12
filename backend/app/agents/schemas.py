"""Typed contracts. LLM outputs are validated against the *Output models; unknown fields are ignored."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Sev = Literal["info", "low", "medium", "high", "critical"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)


class AgentFinding(Strict):
    severity: Sev = "info"
    title: str = Field(max_length=300)
    detail: str = Field(default="", max_length=2000)
    refs: list[str] = Field(default_factory=list, max_length=20)
    assets: list[str] = Field(default_factory=list, max_length=20)
    origin: Literal["deterministic", "model"] = "deterministic"


class AgentInput(Strict):
    """Common input contract for every agent run."""
    task: str = Field(default="", max_length=4000)
    environment_ids: list[str] = Field(default_factory=list, max_length=50)
    focus: str = Field(default="", max_length=500)
    window_hours: int = Field(default=168, ge=1, le=24 * 90)
    dry_run: bool = True


class AgentResult(Strict):
    agent: str
    status: Literal["succeeded", "degraded", "failed"] = "succeeded"
    summary: str = ""
    findings: list[AgentFinding] = Field(default_factory=list)
    data: dict[str, Any] = Field(default_factory=dict)
    analysis: dict[str, Any] | None = None
    warnings: list[str] = Field(default_factory=list)
    provenance: Literal["demo", "scan", "mixed", "none"] = "none"


# ---- LLM output schemas (one per agent) ----
class Insight(Strict):
    title: str = Field(max_length=200)
    detail: str = Field(default="", max_length=1200)
    severity: Sev = "medium"
    refs: list[str] = Field(default_factory=list, max_length=10)


class OracleOutput(Strict):
    summary: str = Field(max_length=2500)
    risk_level: Sev = "medium"
    confidence: float = Field(default=0.5, ge=0, le=1)
    key_relationships: list[Insight] = Field(default_factory=list, max_length=8)
    assessments: list[Insight] = Field(default_factory=list, max_length=8)
    recommended_focus: list[str] = Field(default_factory=list, max_length=6)


class ScoutExposure(Strict):
    asset: str = Field(max_length=200)
    why: str = Field(max_length=500)
    severity: Sev = "medium"


class ScoutOutput(Strict):
    summary: str = Field(max_length=2000)
    notable_exposures: list[ScoutExposure] = Field(default_factory=list, max_length=10)
    relationship_observations: list[str] = Field(default_factory=list, max_length=8)
    recommended_checks: list[str] = Field(default_factory=list, max_length=6)


class VulneraPriority(Strict):
    cve_id: str = Field(max_length=40)
    rationale: str = Field(max_length=500)
    order: int = Field(default=0, ge=0, le=100)


class VulneraOutput(Strict):
    summary: str = Field(max_length=2000)
    prioritised_remediation: list[VulneraPriority] = Field(default_factory=list, max_length=10)
    quick_wins: list[str] = Field(default_factory=list, max_length=6)
    risks: list[str] = Field(default_factory=list, max_length=6)


class PhantomAssessment(Strict):
    rule: str = Field(max_length=60)
    likelihood_malicious: Literal["low", "medium", "high"] = "medium"
    rationale: str = Field(max_length=600)


class PhantomOutput(Strict):
    summary: str = Field(max_length=2000)
    assessments: list[PhantomAssessment] = Field(default_factory=list, max_length=10)
    detection_gaps: list[str] = Field(default_factory=list, max_length=6)


class SherlockHypothesis(Strict):
    hypothesis: str = Field(max_length=500)
    confidence: float = Field(ge=0, le=1)
    supporting_evidence_ids: list[str] = Field(default_factory=list, max_length=30)
    reasoning: str = Field(default="", max_length=800)


class SherlockOutput(Strict):
    narrative: str = Field(max_length=3000)
    root_cause_hypotheses: list[SherlockHypothesis] = Field(default_factory=list, max_length=5)
    open_questions: list[str] = Field(default_factory=list, max_length=6)


class SentinelGap(Strict):
    rule_id: str = Field(max_length=40)
    why_it_matters: str = Field(max_length=500)


class SentinelOutput(Strict):
    summary: str = Field(max_length=2000)
    priority_gaps: list[SentinelGap] = Field(default_factory=list, max_length=10)
    recommendations: list[str] = Field(default_factory=list, max_length=8)


class GuardianAction(Strict):
    action_type: str = Field(max_length=48)
    args: dict[str, Any] = Field(default_factory=dict)
    title: str = Field(max_length=300)
    rationale: str = Field(default="", max_length=800)


class GuardianOutput(Strict):
    summary: str = Field(max_length=2000)
    risk_commentary: list[str] = Field(default_factory=list, max_length=8)
    additional_actions: list[GuardianAction] = Field(default_factory=list, max_length=3)


class CommanderClassification(Strict):
    task_type: Literal[
        "full_assessment", "vulnerability_triage", "incident_investigation", "threat_hunt",
        "compliance_review", "remediation_planning", "discovery", "question",
    ]
    reasoning: str = Field(default="", max_length=400)


class CommanderReportOutput(Strict):
    executive_summary: str = Field(max_length=3000)
    key_risks: list[str] = Field(default_factory=list, max_length=8)
    next_steps: list[str] = Field(default_factory=list, max_length=8)
