"""COMMANDER: the only component that classifies tasks, plans, coordinates, validates and reports."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.agents.base import BaseAgent
from app.agents.schemas import CommanderClassification, CommanderReportOutput
from app.analysis import correlation
from app.analysis.common import SEV_RANK


@dataclass
class PlanStep:
    key: str  # unique step key, e.g. "phantom" or "oracle#2"
    agent: str
    depends_on: list[str] = field(default_factory=list)
    purpose: str = ""
    focus: str = ""


KEYWORDS: list[tuple[str, re.Pattern]] = [
    ("incident_investigation", re.compile(r"\b(investigat|incident|timeline|root cause|forensic|compromis|breach)\w*", re.I)),
    ("threat_hunt", re.compile(r"\b(threat|hunt|brute|anomal|suspicious|detect|login|attack)\w*", re.I)),
    ("vulnerability_triage", re.compile(r"\b(vulnerab|cve|patch|dependenc|trivy|osv|cvss)\w*", re.I)),
    ("compliance_review", re.compile(r"\b(complian|cis|benchmark|policy|misconfig|checkov|hardening)\w*", re.I)),
    ("remediation_planning", re.compile(r"\b(remediat|fix|mitigat|harden plan|respond|response)\w*", re.I)),
    ("discovery", re.compile(r"\b(discover|inventory|asset|exposure|exposed|attack surface|topology)\w*", re.I)),
    ("full_assessment", re.compile(r"\b(full|overall|complete|posture|assessment|everything|all agents)\b", re.I)),
]


def classify_heuristic(task: str) -> str:
    t = task or ""
    if re.search(r"\b(full|overall|complete|posture|assessment|everything|all agents)\b", t, re.I):
        return "full_assessment"
    for name, rx in KEYWORDS:
        if rx.search(t):
            return name
    return "question"


PLANS: dict[str, list[tuple[str, list[str], str]]] = {
    "full_assessment": [
        ("scout", [], "Map assets and exposure"), ("vulnera", [], "Prioritise vulnerabilities"),
        ("sentinel", [], "Evaluate compliance"), ("phantom", [], "Detect threats in events"),
        ("sherlock", ["phantom"], "Investigate detected activity"),
        ("oracle", ["scout", "vulnera", "sentinel", "phantom", "sherlock"], "Correlate across domains"),
        ("guardian", ["oracle", "vulnera", "sentinel", "phantom", "scout"], "Propose remediation"),
    ],
    "vulnerability_triage": [("scout", [], "Establish exposure context"), ("vulnera", [], "Prioritise vulnerabilities"),
                             ("guardian", ["scout", "vulnera"], "Propose fixes")],
    "incident_investigation": [("phantom", [], "Detect threats in events"), ("sherlock", ["phantom"], "Reconstruct timeline"),
                               ("oracle", ["phantom", "sherlock"], "Assess impact in context"),
                               ("guardian", ["oracle", "phantom", "sherlock"], "Propose containment")],
    "threat_hunt": [("phantom", [], "Detect threats in events"), ("sherlock", ["phantom"], "Correlate and build timeline")],
    "compliance_review": [("scout", [], "Establish asset context"), ("sentinel", [], "Evaluate compliance"),
                          ("guardian", ["sentinel", "scout"], "Propose fixes")],
    "remediation_planning": [("guardian", [], "Propose remediation from current findings")],
    "discovery": [("scout", [], "Map assets and exposure"), ("oracle", ["scout"], "Contextual assessment")],
    "question": [("oracle", [], "Answer from available security data")],
}

# Fan-in dependencies reference steps that exist in the plan only.


def build_plan(task_type: str) -> list[PlanStep]:
    return [PlanStep(key=a, agent=a, depends_on=list(d), purpose=p) for a, d, p in PLANS[task_type]]


class Commander(BaseAgent):
    key, number, name, role = "commander", 8, "COMMANDER", "Central Orchestrator"
    description = "Receives requests, selects agents, coordinates workflows, validates outputs and produces the final report."
    responsibilities = ["Receive user requests", "Understand task requirements", "Select appropriate agents",
                        "Coordinate multi-agent workflows", "Validate agent outputs", "Detect contradictory findings",
                        "Request additional investigation when needed", "Produce final structured reports"]
    reads = frozenset({"oracle", "scout", "vulnera", "sherlock", "phantom", "sentinel", "guardian"})
    writes = ["workflows", "workflow_steps"]
    output_schema = CommanderReportOutput
    classify_schema = CommanderClassification
    system_prompt = (
        "You are COMMANDER, the orchestrator of a defensive security team. You validate specialist outputs, note "
        "disagreements, and write a concise executive report. Use only facts from the supplied agent results. "
        "Flag demonstration data clearly and never present it as a verified detection.")

    def detect_contradictions(self, results: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        return correlation.find_contradictions(results)

    def followup_steps(self, contradictions: list[dict], existing: set[str]) -> list[PlanStep]:
        if not contradictions or "oracle#followup" in existing:
            return []
        focus = "; ".join(c["detail"] for c in contradictions[:3])[:500]
        deps = [a for c in contradictions for a in c["agents"]]
        return [PlanStep(key="oracle#followup", agent="oracle", depends_on=sorted(set(deps) & existing),
                         purpose="Resolve contradictory findings", focus=f"Resolve these contradictions using the data: {focus}")]

    def build_report(self, *, wf: dict[str, Any], results: dict[str, Any], contradictions: list[dict], usage: dict,
                     model_report: CommanderReportOutput | None, step_states: list[dict], elapsed_s: float) -> dict[str, Any]:
        findings: list[dict] = []
        seen: set[str] = set()
        for agent, r in results.items():
            for f in r.findings:
                k = f.title.lower()
                if k in seen:
                    continue
                seen.add(k)
                findings.append({**f.model_dump(), "agent": agent})
        findings.sort(key=lambda f: -SEV_RANK[f["severity"]])
        overall = findings[0]["severity"] if findings else "info"
        provs = {r.provenance for r in results.values() if r.provenance != "none"}
        prov = "none" if not provs else ("mixed" if len(provs) > 1 else next(iter(provs)))
        notice = None
        if prov in ("demo", "mixed"):
            notice = ("This report includes DEMONSTRATION data seeded for evaluation. Items sourced from demo data are not "
                      "verified detections of a real environment.")
        guardian = results.get("guardian")
        det_summary = " ".join(f"{a.upper()}: {r.summary}" for a, r in results.items() if r.summary)[:2500]
        return {
            "task": wf["task"], "task_type": wf["task_type"], "overall_risk": overall,
            "executive_summary": model_report.executive_summary if model_report else det_summary,
            "executive_summary_source": "model" if model_report else "deterministic",
            "key_risks": model_report.key_risks if model_report else [f["title"] for f in findings[:5]],
            "next_steps": model_report.next_steps if model_report else (
                ["Review and approve/reject the proposed remediation in the Response Center"] if guardian and guardian.data.get("proposals") else []),
            "provenance": prov, "data_notice": notice,
            "agents": [{"agent": a, "status": r.status, "summary": r.summary, "warnings": r.warnings, "findings": len(r.findings)} for a, r in results.items()],
            "findings": findings[:40], "finding_count": len(findings), "contradictions": contradictions,
            "proposal_ids": [p["proposal_id"] for p in (guardian.data.get("proposals", []) if guardian else []) if p.get("proposal_id")],
            "incident_ids": [i for i in [results["sherlock"].data.get("incident_id")] if i] if "sherlock" in results else [],
            "steps": step_states, "usage": usage, "elapsed_s": round(elapsed_s, 2),
        }
