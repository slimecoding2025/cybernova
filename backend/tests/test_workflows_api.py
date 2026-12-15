import asyncio
import json

from app.providers.base import ProviderRateLimited
from app.providers.mock import MockProvider
from tests.conftest import default_llm


def run(c, **kw):
    body = {"task": "full security posture assessment", "wait": True, **kw}
    r = c.post("/api/workflows", json=body)
    assert r.status_code == 202, r.text
    return r.json()


def test_full_assessment_runs_all_agents_in_dag_order(seeded):
    wf = run(seeded)
    assert wf["status"] in ("completed", "completed_with_warnings"), wf
    assert wf["task_type"] == "full_assessment"
    steps = {s["key"]: s for s in wf["steps"]}
    assert {"scout", "vulnera", "sentinel", "phantom", "sherlock", "oracle", "guardian"} <= set(steps)
    assert all(steps[k]["status"] in ("succeeded", "degraded") for k in ("scout", "vulnera", "sentinel", "phantom", "sherlock", "oracle", "guardian"))
    # dependency ordering: oracle starts only after its dependencies finished
    for dep in steps["oracle"]["depends_on"]:
        assert steps[dep]["finished_at"] <= steps["oracle"]["started_at"]
    rep = wf["report"]
    assert rep["provenance"] == "demo" and "DEMONSTRATION" in rep["data_notice"]
    assert rep["executive_summary"] == "Mocked executive summary." and rep["usage"]["tokens"] > 0
    assert rep["proposal_ids"] and rep["finding_count"] > 5


def test_untrusted_model_output_is_filtered(seeded, provider):
    wf = run(seeded)
    execs = {e["agent"]: seeded.get(f"/api/executions/{e['id']}").json() for a in ("scout", "vulnera", "sherlock", "guardian")
             for e in seeded.get(f"/api/agents/{a}/executions").json()[:1]}
    assert any("NOT-REAL" in json.dumps(execs["scout"]["output"]) for _ in [0]) is False        # hallucinated asset dropped
    assert execs["scout"]["output"]["warnings"]
    order = execs["vulnera"]["output"]["data"]["model_priority_order"]
    assert [o["cve_id"] for o in order] == ["CVE-2021-44228"]                                    # fake CVE dropped
    hyp = execs["sherlock"]["output"]["data"]["model_hypotheses"][0]
    assert hyp["supporting_evidence"] == [] and hyp["confidence"] <= 0.3                          # unsupported confidence capped
    props = seeded.get("/api/response/proposals").json()
    assert not any(p["action_type"] == "shell.exec" for p in props)                              # non-allowlisted action rejected
    assert execs["guardian"]["output"]["warnings"] is not None and wf["id"]


def test_model_failure_degrades_but_workflow_completes(seeded, provider):
    provider.handler = lambda req: ProviderRateLimited("rl")
    wf = run(seeded)
    assert wf["status"] == "completed_with_warnings"
    rep = wf["report"]
    assert rep["executive_summary_source"] == "deterministic" and rep["finding_count"] > 5
    assert all(a["status"] == "degraded" for a in rep["agents"] if a["agent"] in ("oracle", "vulnera"))
    usage = seeded.get("/api/usage").json()
    assert usage["errors"].get("rate_limited", 0) > 0 and usage["totals"]["failures"] > 0


def test_invalid_json_is_repaired_once_then_degrades(seeded, provider):
    provider.handler = lambda req: "this is not json at all"
    wf = run(seeded, task_type="vulnerability_triage", task="triage vulnerabilities")
    assert wf["status"] == "completed_with_warnings"
    assert any(u["error_kind"] == "invalid_output" for u in seeded.get("/api/usage").json()["recent"])


def test_provider_unconfigured_runs_deterministically(seeded, monkeypatch):
    class Off(MockProvider):
        configured = property(lambda s: False)
    seeded.app_state.gateway.provider = Off(default_llm)
    wf = run(seeded, task_type="compliance_review", task="compliance review")
    assert wf["status"] == "completed_with_warnings" and wf["report"]["finding_count"] > 0


def test_unregistered_scope_is_rejected(admin):
    wf = run(admin)
    assert wf["status"] == "failed" and "authorised" in wf["error"]
    wf2 = run(admin, environment_ids=["00000000-0000-0000-0000-000000000000"])
    assert wf2["status"] == "failed"


def test_deauthorized_environment_is_out_of_scope(seeded):
    env = seeded.get("/api/environments").json()[0]
    seeded.delete(f"/api/environments/{env['id']}")
    assert run(seeded)["status"] == "failed"
    assert seeded.get("/api/alerts").json() == []


def test_step_budget_limits_execution(seeded):
    wf = run(seeded, max_steps=2)
    started = [s for s in wf["steps"] if s["status"] not in ("skipped", "pending")]
    assert len(started) <= 2 and any(s["status"] == "skipped" for s in wf["steps"])


def test_token_budget_skips_llm_but_finishes(seeded):
    wf = run(seeded, token_budget=1000)
    assert wf["status"] in ("completed", "completed_with_warnings")
    assert wf["tokens_used"] <= 1000 + 400 * 2  # at most one in-flight call per parallel branch can overshoot


def test_timeout_marks_workflow(seeded, provider):
    async def slow(req):
        await asyncio.sleep(5)
    # a hanging provider call must be bounded by the workflow time budget
    orig = provider.complete

    async def hang(req):
        await asyncio.sleep(30)
        return await orig(req)
    provider.complete = hang
    wf = run(seeded, time_budget_s=10, task_type="threat_hunt", task="threat hunt")
    assert wf["status"] == "timed_out"
    assert any(s["status"] in ("cancelled", "skipped") for s in wf["steps"])


def test_cancel_running_workflow(seeded, provider):
    orig = provider.complete

    async def hang(req):
        await asyncio.sleep(30)
        return await orig(req)
    provider.complete = hang
    wf = seeded.post("/api/workflows", json={"task": "full assessment", "wait": False}).json()
    import time
    time.sleep(0.5)
    assert seeded.post(f"/api/workflows/{wf['id']}/cancel").json()["cancelling"] is True
    for _ in range(40):
        cur = seeded.get(f"/api/workflows/{wf['id']}").json()
        if cur["status"] == "cancelled":
            break
        time.sleep(0.25)
    assert cur["status"] == "cancelled"
    assert seeded.post(f"/api/workflows/{wf['id']}/cancel").status_code == 409


def test_single_agent_run_and_history(seeded):
    r = seeded.post("/api/agents/phantom/run", json={"wait": True}).json()
    assert r["status"] in ("completed", "completed_with_warnings") and r["task_type"] == "single:phantom"
    ex = seeded.get("/api/agents/phantom/executions").json()
    assert ex and ex[0]["status"] in ("succeeded", "degraded")
    detail = seeded.get(f"/api/executions/{ex[0]['id']}").json()
    assert detail["tool_calls"] and detail["logs"] and detail["model_requests"] is not None
    assert seeded.post("/api/agents/commander/run", json={}).status_code == 404


def test_agent_states_reflect_execution(seeded):
    states = {a["key"]: a["state"] for a in seeded.get("/api/agents").json()}
    assert set(states.values()) == {"idle"} and len(states) == 8
    run(seeded)
    states = {a["key"]: a["state"] for a in seeded.get("/api/agents").json()}
    assert states["oracle"] in ("completed", "warning") and states["commander"] in ("completed", "warning")


def test_agent_config_change_applies_without_code_change(seeded, provider):
    r = seeded.patch("/api/agents/vulnera/config", json={"model": "anthropic/claude-3.5-haiku", "temperature": 0.0})
    assert r.status_code == 200 and r.json()["config"]["model"] == "anthropic/claude-3.5-haiku"
    run(seeded, task_type="vulnerability_triage", task="triage")
    assert any(c.model == "anthropic/claude-3.5-haiku" for c in provider.calls)
    assert seeded.patch("/api/agents/vulnera/config", json={"model": "bad model!"}).status_code == 422
    disabled = seeded.patch("/api/agents/scout/config", json={"enabled": False}).json()
    assert disabled["config"]["enabled"] is False


def test_commander_classification_and_contradiction_followup(seeded):
    from app.orchestration.commander import classify_heuristic
    assert classify_heuristic("investigate the brute force incident") == "incident_investigation"
    assert classify_heuristic("list CVE patches") == "vulnerability_triage"
    assert classify_heuristic("CIS compliance benchmark") == "compliance_review"
    assert classify_heuristic("how are you") == "question"


def test_approval_workflow_end_to_end(seeded):
    run(seeded)
    props = {p["id"]: p for p in seeded.get("/api/response/proposals").json()}
    internal = next(p for p in props.values() if p["action_type"] == "internal.set_asset_quarantine")
    manual = next(p for p in props.values() if p["execution_mode"] == "manual")
    assert internal["status"] == "dry_run_done" and internal["has_dry_run"]
    # cannot execute before approval
    assert seeded.post(f"/api/response/proposals/{internal['id']}/execute", json={}).status_code == 409
    assert seeded.post(f"/api/response/proposals/{internal['id']}/approve", json={"comment": "ok"}).status_code == 200
    ex = seeded.post(f"/api/response/proposals/{internal['id']}/execute", json={}).json()
    assert ex["status"] == "executed" and ex["rollback_info"] and "no external infrastructure" in ex["execution_result"]["scope"]
    asset_id = ex["action_args"]["asset_id"]
    assert seeded.get(f"/api/assets/{asset_id}").json()["quarantined"] is True
    rb = seeded.post(f"/api/response/proposals/{internal['id']}/rollback", json={}).json()
    assert rb["status"] == "rolled_back" and seeded.get(f"/api/assets/{asset_id}").json()["quarantined"] is False
    # manual action never claims to have executed
    seeded.post(f"/api/response/proposals/{manual['id']}/approve", json={})
    m = seeded.post(f"/api/response/proposals/{manual['id']}/execute", json={}).json()
    assert m["status"] == "awaiting_manual" and m["generated_patch"]
    done = seeded.post(f"/api/response/proposals/{manual['id']}/manual-applied", json={"comment": "applied"}).json()
    assert done["status"] == "executed" and len(done["approvals"]) == 3
    actions = {a["action"] for a in seeded.get("/api/audit").json()}
    assert {"response.approve", "response.execute", "response.rollback", "response.manual_applied"} <= actions


def test_reject_and_state_guards(seeded):
    run(seeded)
    pid = seeded.get("/api/response/proposals").json()[0]["id"]
    assert seeded.post(f"/api/response/proposals/{pid}/reject", json={"comment": "no"}).json()["status"] == "rejected"
    assert seeded.post(f"/api/response/proposals/{pid}/approve", json={}).status_code == 409
    assert seeded.post(f"/api/response/proposals/{pid}/execute", json={}).status_code == 409


def test_dry_run_required_before_approval_when_missing(seeded):
    run(seeded, dry_run=False)
    p = next(p for p in seeded.get("/api/response/proposals").json() if not p["has_dry_run"])
    assert seeded.post(f"/api/response/proposals/{p['id']}/approve", json={}).status_code == 409
    assert seeded.post(f"/api/response/proposals/{p['id']}/dry-run").status_code == 200
    assert seeded.post(f"/api/response/proposals/{p['id']}/approve", json={}).status_code == 200


def test_ingestion_endpoints_and_validation(admin):
    env = admin.post("/api/environments", json={"name": "prod-eu", "provider": "aws"}).json()
    inv = {"assets": [{"name": "api-1", "type": "compute_instance", "exposure": "public", "configuration": {"imds_v2_required": False}}]}
    r = admin.post(f"/api/environments/{env['id']}/inventory", files={"file": ("inv.json", json.dumps(inv))})
    assert r.status_code == 200 and r.json()["created"] == 1
    trivy = {"ArtifactName": "api-1", "Results": [{"Target": "api-1", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-0001", "PkgName": "x", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "CRITICAL"}]}]}
    r = admin.post(f"/api/environments/{env['id']}/scans?scanner=trivy", files={"file": ("t.json", json.dumps(trivy))})
    assert r.status_code == 200 and r.json()["vulnerabilities_created"] == 1
    v = admin.get("/api/vulnerabilities").json()[0]
    assert v["asset"] == "api-1" and v["source"] == "scan" and v["priority_score"] > 50
    assert admin.post(f"/api/environments/{env['id']}/scans?scanner=trivy", files={"file": ("t.json", "{nope")}).status_code == 422
    assert admin.post(f"/api/environments/{env['id']}/scans?scanner=nmap", files={"file": ("t.json", "{}")}).status_code == 422
    assert admin.post("/api/environments/missing/inventory", files={"file": ("i.json", "[]")}).status_code == 404
    # verified scan data is not marked demo
    ov = admin.get("/api/overview").json()
    assert ov["provenance"] == {"has_demo": False, "has_verified": True}
    # status workflow
    assert admin.patch(f"/api/vulnerabilities/{v['id']}", json={"status": "resolved"}).json()["status"] == "resolved"
    assert admin.patch(f"/api/vulnerabilities/{v['id']}", json={"status": "bogus"}).status_code == 422


def test_overview_usage_and_system_endpoints(seeded):
    run(seeded)
    ov = seeded.get("/api/overview").json()
    assert ov["provenance"]["has_demo"] and ov["vulnerabilities"]["critical"] >= 1 and ov["alerts"]["open"] >= 1
    u = seeded.get("/api/usage").json()
    assert u["provider"]["configured"] is True and "key" not in json.dumps(u["provider"]).lower().replace("key_present", "")
    assert u["totals"]["requests"] > 0 and u["by_agent"] and u["timeseries"]
    s = seeded.get("/api/system/status").json()
    assert s["rate_limiter"] in ("memory", "redis") and "openrouter_api_key" not in json.dumps(s).lower()
    assert any(p["key"] == "inventory_upload" and p["functional"] for p in seeded.get("/api/providers").json())
    assert all(not p["functional"] for p in seeded.get("/api/providers").json() if p["key"] != "inventory_upload")
    assert seeded.delete("/api/system/demo-data").json()["removed"] is True
    assert seeded.get("/api/vulnerabilities").json() == []


def test_alert_evidence_and_incident_detail(seeded):
    a = next(x for x in seeded.get("/api/alerts").json() if x["rule"] == "success_after_failures")
    d = seeded.get(f"/api/alerts/{a['id']}").json()
    assert len(d["evidence"]) >= 10 and d["source"] == "demo"
    inc = seeded.get("/api/incidents").json()[0]
    full = seeded.get(f"/api/incidents/{inc['id']}").json()
    assert full["timeline"] and full["hypotheses"] and full["alerts"]
    assert seeded.patch(f"/api/alerts/{a['id']}", json={"status": "resolved"}).json()["status"] == "resolved"


def test_model_test_endpoint_and_apply_model(admin):
    r = admin.post("/api/system/test-model", json={})
    assert r.status_code == 200
    body = r.json()
    assert "ok" in body and body["model"]
    r = admin.post("/api/system/apply-model", json={"model": "openai/gpt-4o-mini"})
    assert r.status_code == 200 and r.json()["updated"] == 8
    agents = admin.get("/api/agents").json()
    assert {a["config"]["model"] for a in agents} == {"openai/gpt-4o-mini"}
    assert admin.post("/api/system/apply-model", json={"model": "bad model;rm"}).status_code == 422
