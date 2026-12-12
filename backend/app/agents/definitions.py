"""The eight specialised agents. Each has its own tools, deterministic analysis core and output contract."""
from __future__ import annotations

from typing import Any

from app.agents.base import AgentContext, BaseAgent, data_block, model_finding
from app.agents.schemas import (
    AgentFinding,
    AgentResult,
    GuardianOutput,
    OracleOutput,
    PhantomOutput,
    ScoutOutput,
    SentinelOutput,
    SherlockOutput,
    VulneraOutput,
)
from app.agents.tools import ToolError
from app.analysis import correlation, remediation
from app.analysis.common import SEV_RANK, max_sev


def _agg_prov(*vals: str) -> str:
    s = {v for v in vals if v and v != "none"}
    return "none" if not s else ("mixed" if len(s) > 1 else next(iter(s)))


# ───────────────────────────── 01 ORACLE ─────────────────────────────
class Oracle(BaseAgent):
    key, number, name, role = "oracle", 1, "ORACLE", "Security Intelligence"
    description = "Builds contextual understanding of the environment and relates findings across domains."
    responsibilities = ["Understand infrastructure context", "Analyse security events", "Summarise intelligence",
                        "Identify relationships between findings", "Provide contextual assessments"]
    reads = frozenset({"scout", "vulnera", "phantom", "sentinel", "sherlock"})
    writes: list[str] = []
    output_schema = OracleOutput
    system_prompt = (
        "You are ORACLE, the security intelligence analyst. You receive inventory, vulnerabilities, configuration "
        "findings, alerts and upstream agent summaries. Explain how they relate (shared assets, exposure plus "
        "weakness, activity touching weak assets), assess overall risk, and name what deserves attention first. "
        "Reference items by the identifiers supplied. Prefer relationships supported by multiple data sources.")

    async def gather(self, ctx: AgentContext) -> dict[str, Any]:
        t = ctx.tools
        assets = t.call("list_assets", {})
        vulns = t.call("list_vulnerabilities", {"min_severity": "medium", "limit": 40})
        finds = t.call("list_findings", {"status": "failed", "limit": 60})
        alerts = t.call("list_alerts", {"limit": 30})
        rels = correlation.correlate(assets=assets["assets"], vulns=vulns["vulnerabilities"], findings=finds["findings"],
                                     alerts=alerts["alerts"])
        up = {k: {"summary": r.summary, "status": r.status, "top_findings": [f.title for f in r.findings[:5]]} for k, r in ctx.upstream.items()}
        prov = _agg_prov(assets["provenance"], vulns["provenance"], finds["provenance"], alerts["provenance"])
        return {"assets": assets["assets"], "vulns": vulns, "findings": finds["findings"], "alerts": alerts["alerts"],
                "relationships": rels, "upstream": up, "provenance": prov}

    def has_data(self, g): return bool(g["assets"] or g["vulns"]["vulnerabilities"] or g["findings"] or g["alerts"])

    def deterministic(self, g, ctx):
        crit = [v for v in g["vulns"]["vulnerabilities"] if v["severity"] == "critical"]
        sev = max_sev([v["severity"] for v in g["vulns"]["vulnerabilities"]] + [f["severity"] for f in g["findings"]] + [a["severity"] for a in g["alerts"]])
        res = AgentResult(agent=self.key, summary=(
            f"{len(g['assets'])} assets, {g['vulns']['total']} open vulnerabilities ({len(crit)} critical), "
            f"{len(g['findings'])} failed findings, {len(g['alerts'])} alerts; {len(g['relationships'])} cross-domain relationships."),
            data={"relationships": g["relationships"], "overall_severity": sev, "counts": {
                "assets": len(g["assets"]), "vulnerabilities": g["vulns"]["total"], "findings": len(g["findings"]), "alerts": len(g["alerts"])}})
        for r in g["relationships"][:10]:
            res.findings.append(AgentFinding(severity="high" if "internet" in r["relation"] else "medium", title=f"{r['relation']}: {r['asset']}",
                                             detail=r["reason"], refs=[r["from_ref"], r["to_ref"]], assets=[r["asset"]]))
        return res

    def prompt(self, g, ctx):
        compact = {"counts": {k: len(g[k]) for k in ("assets", "findings", "alerts")}, "top_vulns": g["vulns"]["vulnerabilities"][:12],
                   "failed_findings": g["findings"][:15], "alerts": g["alerts"][:10], "relationships": g["relationships"][:12],
                   "upstream_agents": g["upstream"], "exposed_assets": [a["name"] for a in g["assets"] if a["exposure"] == "public"]}
        return f"Task: {ctx.inp.task or 'Assess overall security posture'}\nFocus: {ctx.inp.focus or 'none'}\n{data_block('environment_data', compact)}"

    def merge(self, result, p: OracleOutput, g, ctx):
        result.summary = p.summary
        result.analysis = {**(result.analysis or {}), "risk_level": p.risk_level, "confidence": p.confidence,
                           "recommended_focus": p.recommended_focus}
        for i in p.key_relationships + p.assessments:
            result.findings.append(model_finding(i.severity, i.title, i.detail, i.refs))
        result.data["overall_severity"] = max_sev([result.data.get("overall_severity", "info"), p.risk_level])


# ───────────────────────────── 02 SCOUT ─────────────────────────────
class Scout(BaseAgent):
    key, number, name, role = "scout", 2, "SCOUT", "Cloud Discovery"
    description = "Maps registered infrastructure, detects exposure and configuration reachability."
    responsibilities = ["Discover registered infrastructure assets", "Analyse authorised cloud inventory",
                        "Identify exposed services", "Detect configuration exposure", "Map infrastructure relationships"]
    writes: list[str] = []
    output_schema = ScoutOutput
    system_prompt = (
        "You are SCOUT, the cloud discovery specialist. From the registered inventory and the deterministic exposure "
        "analysis, explain which assets are exposed and how, what is reachable indirectly through relationships, and "
        "which inventory gaps limit confidence. Only mention assets present in the data.")

    async def gather(self, ctx):
        ex = ctx.tools.call("analyse_exposure", {})
        return {**ex, "provenance": ex["provenance"]}

    def has_data(self, g): return g["summary"]["assets"] > 0

    def deterministic(self, g, ctx):
        res = AgentResult(agent=self.key, summary=(
            f"{g['summary']['assets']} registered assets; {g['summary']['exposed']} exposed directly, "
            f"{g['summary']['indirect']} indirectly via relationships." if g["summary"]["assets"] else
            "No registered assets in scope. Register an environment and upload an inventory to enable discovery analysis."),
            data={k: g[k] for k in ("nodes", "edges", "exposed", "indirectly_exposed", "summary", "unresolved_relationships")})
        for e in g["exposed"][:15]:
            res.findings.append(AgentFinding(severity=e["severity"], title=f"Exposed {e['asset_type']}: {e['asset']}",
                                             detail="; ".join(r["reason"] for r in e["reasons"]), assets=[e["asset"]]))
        for n in g["indirectly_exposed"][:10]:
            res.findings.append(AgentFinding(severity="medium", title=f"Indirectly exposed via relationship: {n}", assets=[n]))
        if g["unresolved_relationships"]:
            res.warnings.append(f"{len(g['unresolved_relationships'])} relationships reference assets missing from the inventory")
        return res

    def prompt(self, g, ctx):
        return f"Task: {ctx.inp.task or 'Describe exposure'}\n{data_block('exposure_analysis', {k: g[k] for k in ('exposed', 'indirectly_exposed', 'summary', 'edges')}, 6000)}"

    def merge(self, result, p: ScoutOutput, g, ctx):
        known = {n["id"] for n in g["nodes"]}
        result.summary = p.summary
        dropped = 0
        for e in p.notable_exposures:
            if e.asset in known:
                result.findings.append(model_finding(e.severity, f"Exposure: {e.asset}", e.why, assets=[e.asset]))
            else:
                dropped += 1
        if dropped:
            result.warnings.append(f"Discarded {dropped} model-referenced assets not present in inventory")
        result.data["model_observations"] = p.relationship_observations
        result.data["recommended_checks"] = p.recommended_checks


# ───────────────────────────── 03 VULNERA ─────────────────────────────
class Vulnera(BaseAgent):
    key, number, name, role = "vulnera", 3, "VULNERA", "Vulnerability Intelligence"
    description = "Interprets scanner output, scores exploit-weighted priority and orders remediation."
    responsibilities = ["Analyse vulnerability scanner results", "Interpret CVE information", "Examine dependency vulnerabilities",
                        "Evaluate severity and exploitability indicators", "Prioritise remediation"]
    writes = ["vulnerabilities.priority_score"]
    output_schema = VulneraOutput
    system_prompt = (
        "You are VULNERA, the vulnerability intelligence analyst. You receive a transparently scored, prioritised "
        "vulnerability list (CVSS, exposure, criticality, fix availability). Explain the order to fix things, "
        "identify quick wins (fix available, low blast radius) and systemic risks (same package across assets). "
        "Only reference CVE IDs present in the data. Do not claim exploitation unless exploit_known is true.")

    async def gather(self, ctx):
        return ctx.tools.call("score_vulnerabilities", {})

    def has_data(self, g): return g["total_open"] > 0

    def deterministic(self, g, ctx):
        t = g["tiers"]
        res = AgentResult(agent=self.key, summary=(
            f"{g['total_open']} open vulnerabilities: P0={t['P0']}, P1={t['P1']}, P2={t['P2']}, P3={t['P3']}."
            if g["total_open"] else "No open vulnerabilities in scope. Upload Trivy/OSV-Scanner JSON to populate this view."),
            data={"tiers": t, "top": g["top"], "total_open": g["total_open"]})
        for v in g["top"][:12]:
            res.findings.append(AgentFinding(
                severity=v["severity"], title=f"{v['tier']} {v['cve_id']} in {v['package']} {v['installed_version']}",
                detail="; ".join(v["factors"]) + (f". Fix: upgrade to {v['fixed_version']}." if v["fixed_version"] else ". No fixed version known."),
                refs=[v["cve_id"]], assets=[v["asset"]] if v["asset"] else []))
        return res

    def prompt(self, g, ctx):
        return f"Task: {ctx.inp.task or 'Prioritise remediation'}\n{data_block('scored_vulnerabilities', {'tiers': g['tiers'], 'top': g['top'][:20]})}"

    def merge(self, result, p: VulneraOutput, g, ctx):
        known = {v["cve_id"] for v in g["top"]}
        result.summary = p.summary
        order = [x for x in sorted(p.prioritised_remediation, key=lambda x: x.order) if x.cve_id in known]
        result.data["model_priority_order"] = [{"cve_id": x.cve_id, "rationale": x.rationale} for x in order]
        result.data["quick_wins"], result.data["systemic_risks"] = p.quick_wins, p.risks
        if len(order) != len(p.prioritised_remediation):
            result.warnings.append("Discarded model-referenced CVE IDs not present in scan data")


# ───────────────────────────── 04 SHERLOCK ─────────────────────────────
class Sherlock(BaseAgent):
    key, number, name, role = "sherlock", 4, "SHERLOCK", "Digital Investigation"
    description = "Correlates events, reconstructs timelines and proposes evidence-backed root causes."
    responsibilities = ["Analyse logs", "Correlate events", "Investigate alerts", "Build incident timelines",
                        "Identify possible root causes", "Produce evidence-backed investigations"]
    reads = frozenset({"phantom"})
    writes = ["incidents", "threat_alerts.status/incident_id"]
    output_schema = SherlockOutput
    system_prompt = (
        "You are SHERLOCK, the digital forensics analyst. You receive a reconstructed event timeline with evidence IDs "
        "and rule-derived hypotheses. Write a factual narrative, refine hypotheses with explicit reasoning, cite only "
        "evidence IDs that appear in the data, state what argues against each hypothesis, and list open questions. "
        "Distinguish observation from inference.")

    async def gather(self, ctx):
        # Make sure alerts exist for the window; investigate what is there.
        tl = ctx.tools.call("build_timeline", {"window_hours": ctx.inp.window_hours, "persist_incident": True})
        return tl

    def has_data(self, g): return bool(g["timeline"])

    def deterministic(self, g, ctx):
        res = AgentResult(agent=self.key, summary=(
            f"Timeline of {len(g['timeline'])} correlated events from {len(g['alerts'])} alert(s); {len(g['hypotheses'])} hypotheses."
            if g["timeline"] else "No alerts or correlated events to investigate in scope."),
            data={"timeline": g["timeline"], "hypotheses": g["hypotheses"], "incident_id": g["incident_id"],
                  "alerts": g["alerts"], "events_considered": g["events_considered"]})
        for h in g["hypotheses"]:
            res.findings.append(AgentFinding(severity="high" if h["confidence"] >= 0.65 else "medium", title=h["hypothesis"],
                                             detail=f"confidence {h['confidence']:.2f}; verify: " + "; ".join(h["verify_next"]), refs=h["supporting_evidence"][:10]))
        return res

    def prompt(self, g, ctx):
        return (f"Task: {ctx.inp.task or 'Investigate correlated alerts'}\n"
                + data_block("timeline", {"timeline": g["timeline"][:80], "alerts": g["alerts"], "rule_hypotheses": g["hypotheses"]}))

    def merge(self, result, p: SherlockOutput, g, ctx):
        known = set(g["known_evidence_ids"])
        result.data["narrative"] = p.narrative
        result.data["open_questions"] = p.open_questions
        clean = []
        for h in p.root_cause_hypotheses:
            ev = [e for e in h.supporting_evidence_ids if e in known]
            clean.append({"hypothesis": h.hypothesis, "confidence": h.confidence if ev else min(h.confidence, 0.3),
                          "supporting_evidence": ev, "reasoning": h.reasoning, "origin": "model"})
            result.findings.append(model_finding("medium", h.hypothesis, h.reasoning, ev[:10]))
        if clean:
            result.data["model_hypotheses"] = clean
        result.summary = p.narrative[:600]


# ───────────────────────────── 05 PHANTOM ─────────────────────────────
class Phantom(BaseAgent):
    key, number, name, role = "phantom", 5, "PHANTOM", "Threat Detection"
    description = "Detects authentication anomalies, spraying, escalation and reconnaissance in event data."
    responsibilities = ["Analyse authentication anomalies", "Identify suspicious behavioural patterns", "Detect unusual network events",
                        "Correlate security signals", "Identify possible malicious activity"]
    writes = ["threat_alerts"]
    output_schema = PhantomOutput
    system_prompt = (
        "You are PHANTOM, the threat detection analyst. Deterministic rules have produced alerts from log events. "
        "For each, assess how likely it reflects malicious activity versus benign causes (scanners, admin work, "
        "misconfigured clients), and point out detection gaps in the data. Do not escalate beyond the evidence.")

    async def gather(self, ctx):
        return ctx.tools.call("run_detection", {"window_hours": ctx.inp.window_hours, "persist": True})

    def has_data(self, g): return bool(g["alerts"])

    def deterministic(self, g, ctx):
        res = AgentResult(agent=self.key, summary=(
            f"{len(g['alerts'])} alert(s) from {g['events_analysed']} events." if g["events_analysed"] else
            "No log events in scope. Upload authentication/network events to enable detection."),
            data={"alerts": g["alerts"], "events_analysed": g["events_analysed"]})
        for a in g["alerts"]:
            res.findings.append(AgentFinding(severity=a["severity"], title=a["title"], detail=a["description"],
                                             refs=[a.get("alert_id", a["rule"])], assets=a["targets"][:10]))
        return res

    def prompt(self, g, ctx):
        slim = [{k: a[k] for k in ("rule", "title", "severity", "confidence", "description", "actors", "src_ips", "indicators")} for a in g["alerts"][:15]]
        return f"Task: {ctx.inp.task or 'Assess detected alerts'}\n{data_block('alerts', slim)}"

    def merge(self, result, p: PhantomOutput, g, ctx):
        known = {a["rule"] for a in g["alerts"]}
        result.summary = p.summary
        result.data["assessments"] = [a.model_dump() for a in p.assessments if a.rule in known]
        result.data["detection_gaps"] = p.detection_gaps


# ───────────────────────────── 06 SENTINEL ─────────────────────────────
class Sentinel(BaseAgent):
    key, number, name, role = "sentinel", 6, "SENTINEL", "Compliance Intelligence"
    description = "Evaluates configuration against CIS-inspired rules and reports compliance gaps."
    responsibilities = ["Evaluate configuration against security policies", "Analyse CIS benchmark results", "Identify compliance gaps",
                        "Generate compliance reports", "Recommend security improvements"]
    writes = ["security_findings (category=compliance)"]
    output_schema = SentinelOutput
    system_prompt = (
        "You are SENTINEL, the compliance analyst. Rule results are computed deterministically from asset configuration; "
        "controls whose attributes are missing are 'unknown', not failures. Explain which gaps matter most and why, "
        "and recommend an improvement sequence. Never claim certification against any benchmark.")

    async def gather(self, ctx):
        return ctx.tools.call("evaluate_compliance", {})

    def has_data(self, g): return bool(g["failed"])

    def deterministic(self, g, ctx):
        o = g["overall"]
        res = AgentResult(agent=self.key, summary=(
            f"Compliance score {o['score']}% ({o['passed']} passed, {o['failed']} failed, {o['unknown']} not evaluable)."
            if o["score"] is not None else "No evaluable controls: assets lack configuration attributes or no assets are registered."),
            data={"overall": o, "per_asset": g["per_asset"], "failed": g["failed"][:60]})
        for f in sorted(g["failed"], key=lambda x: -SEV_RANK[x["severity"]])[:20]:
            res.findings.append(AgentFinding(severity=f["severity"], title=f"{f['rule_id']} failed on {f['asset']}: {f['title']}",
                                             detail=f["remediation"], refs=[f["rule_id"]], assets=[f["asset"]]))
        return res

    def prompt(self, g, ctx):
        return f"Task: {ctx.inp.task or 'Compliance review'}\n{data_block('compliance_results', {'overall': g['overall'], 'failed': g['failed'][:30]})}"

    def merge(self, result, p: SentinelOutput, g, ctx):
        known = {f["rule_id"] for f in g["failed"]}
        result.summary = p.summary
        result.data["priority_gaps"] = [x.model_dump() for x in p.priority_gaps if x.rule_id in known]
        result.data["recommendations"] = p.recommendations


# ───────────────────────────── 07 GUARDIAN ─────────────────────────────
class Guardian(BaseAgent):
    key, number, name, role = "guardian", 7, "GUARDIAN", "Defensive Response"
    description = "Proposes remediation, generates fixes, assesses risk and always requires human approval."
    responsibilities = ["Propose remediation plans", "Generate configuration fixes", "Prepare defensive actions",
                        "Evaluate remediation risks", "Require human approval for consequential changes", "Maintain action audit trails"]
    reads = frozenset({"vulnera", "sentinel", "phantom", "scout", "sherlock"})
    writes = ["remediation_proposals (status proposed/dry_run_done only)"]
    output_schema = GuardianOutput
    MAX = 19
    system_prompt = (
        "You are GUARDIAN, the defensive response planner. Proposals have been generated and dry-run by deterministic "
        "logic. Comment on risk, sequencing and rollback considerations. You may suggest at most three additional "
        "actions using ONLY these action types: " + ", ".join(remediation.ACTION_SPECS) + ". Every action requires human "
        "approval; you cannot execute anything. Use identifiers from the data only.")

    async def gather(self, ctx):
        t, props, skipped = ctx.tools, [], 0
        assets = {a["name"]: a for a in t.call("list_assets", {})["assets"]}
        vulns = t.call("list_vulnerabilities", {"min_severity": "high", "limit": 30})["vulnerabilities"]
        finds = t.call("list_findings", {"status": "failed", "category": "compliance", "limit": 60})["findings"]
        alerts = [a for a in t.call("list_alerts", {"limit": 30})["alerts"] if a["status"] in ("new", "investigating") and SEV_RANK[a["severity"]] >= SEV_RANK["high"]]
        wanted: list[dict] = []
        for f in sorted(finds, key=lambda x: -SEV_RANK[x["severity"]]):
            if not f["asset"]:
                continue
            if f["rule_id"] == "CN-NET-001":
                wanted.append({"title": f"Restrict SSH/RDP ingress on {f['asset']}", "rationale": f["title"], "action_type": "network.restrict_ingress",
                               "args": {"asset_name": f["asset"], "port": "22", "allowed_cidr": "TRUSTED_CIDR_REQUIRED"}, "target_ref": f"{f['asset']}:CN-NET-001", "sev": f["severity"]})
            else:
                fmt = "terraform" if f["rule_id"].startswith(("CN-STO", "CN-DB")) else "yaml" if f["rule_id"].startswith(("CN-CTR", "CN-K8S")) else "cli" if f["rule_id"].startswith("CN-NET") else "text"
                wanted.append({"title": f"Fix {f['rule_id']} on {f['asset']}", "rationale": f["title"], "action_type": "config.patch",
                               "args": {"asset_name": f["asset"], "rule_id": f["rule_id"], "format": fmt}, "target_ref": f"{f['asset']}:{f['rule_id']}", "sev": f["severity"]})
        seen = set()
        for v in vulns:
            if v["fixed_version"] and v["priority_score"] >= 65 and (v["package"], v["target"]) not in seen:
                seen.add((v["package"], v["target"]))
                wanted.append({"title": f"Upgrade {v['package']} to {v['fixed_version']}", "rationale": f"{v['cve_id']} priority {v['priority_score']}",
                               "action_type": "dependency.upgrade", "args": {"package": v["package"], "from_version": v["installed_version"],
                                                                              "to_version": v["fixed_version"], "target": v["target"][:300]},
                               "target_ref": f"{v['package']}@{v['target']}", "sev": v["severity"]})
        for a in alerts:
            actors = (a.get("indicators") or {}).get("actors") or []
            if a["rule"] in ("success_after_failures", "privilege_escalation") and actors:
                wanted.append({"title": f"Revoke sessions and keys for {actors[0]}", "rationale": a["title"], "action_type": "iam.revoke_access",
                               "args": {"principal": actors[0]}, "target_ref": f"principal:{actors[0]}", "sev": a["severity"]})
            for tname in (a.get("related_assets") or []):
                if tname in assets:
                    wanted.append({"title": f"Quarantine {tname} pending investigation", "rationale": a["title"], "action_type": "internal.set_asset_quarantine",
                                   "args": {"asset_id": assets[tname]["id"], "quarantined": True}, "target_ref": f"asset:{tname}", "sev": a["severity"]})
        wanted.sort(key=lambda w: -SEV_RANK[w["sev"]])
        caps = {"config.patch": 6, "network.restrict_ingress": 2, "dependency.upgrade": 5, "iam.revoke_access": 3, "internal.set_asset_quarantine": 3}
        used: dict[str, int] = {}
        picked = []
        for w in wanted:
            if used.get(w["action_type"], 0) < caps.get(w["action_type"], 3):
                used[w["action_type"]] = used.get(w["action_type"], 0) + 1
                picked.append(w)
        for w in picked[: self.MAX]:
            try:
                r = t.call("propose_remediation", {"title": w["title"], "rationale": w["rationale"], "action_type": w["action_type"], "args": w["args"],
                                                   "target_ref": w["target_ref"], "workflow_id": ctx.workflow_id, "dry_run": ctx.inp.dry_run})
                props.append({**w, **r})
            except ToolError as exc:
                skipped += 1
                ctx.log("warning", f"proposal rejected: {exc}")
        prov = _agg_prov(*({"demo": "demo"}.get(a["source"], "scan") if "source" in a else "scan" for a in assets.values()))
        return {"proposals": props, "skipped": skipped, "assets": assets, "provenance": prov or "none",
                "inputs": {"vulns": len(vulns), "failed_findings": len(finds), "alerts": len(alerts)}}

    def has_data(self, g): return bool(g["proposals"])

    def deterministic(self, g, ctx):
        created = [p for p in g["proposals"] if p.get("created")]
        res = AgentResult(agent=self.key, summary=(
            f"{len(created)} new remediation proposals ({len(g['proposals']) - len(created)} already open). All require human approval; "
            f"dry-run {'executed' if ctx.inp.dry_run else 'skipped'}." if g["proposals"] else "No remediation proposals needed for the current findings."),
            data={"proposals": g["proposals"], "inputs": g["inputs"], "skipped": g["skipped"]})
        for p in g["proposals"]:
            res.findings.append(AgentFinding(severity=p["sev"], title=p["title"], detail=f"{p['action_type']} — risk {p.get('risk_level', '?')}; awaiting approval",
                                             refs=[p.get("proposal_id", "")]))
        return res

    def prompt(self, g, ctx):
        slim = [{k: p.get(k) for k in ("title", "action_type", "risk_level", "rationale", "target_ref")} for p in g["proposals"]]
        return f"Task: {ctx.inp.task or 'Review remediation plan'}\n{data_block('proposals', slim)}"

    def merge(self, result, p: GuardianOutput, g, ctx):
        result.summary = result.summary + " " + p.summary[:600]
        result.data["risk_commentary"] = p.risk_commentary
        accepted = 0
        for act in p.additional_actions[:3]:
            try:
                r = ctx.tools.call("propose_remediation", {"title": act.title, "rationale": act.rationale, "action_type": act.action_type,
                                                          "args": act.args, "target_ref": f"model:{act.title[:80]}", "workflow_id": ctx.workflow_id,
                                                          "dry_run": ctx.inp.dry_run})
                result.findings.append(model_finding("medium", act.title, "Model-suggested action (validated, awaiting approval)", [r.get("proposal_id", "")]))
                accepted += 1
            except ToolError:
                result.warnings.append("Discarded a model-suggested action that failed allowlist/argument/scope validation")
        result.data["model_actions_accepted"] = accepted


AGENT_CLASSES: list[type[BaseAgent]] = [Oracle, Scout, Vulnera, Sherlock, Phantom, Sentinel, Guardian]
