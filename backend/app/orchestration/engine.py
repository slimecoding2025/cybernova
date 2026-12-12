"""Workflow engine: explicit state machine over a dependency DAG.

Guarantees: bounded steps, wall-clock budget, token budget, cancellation, per-step timeout, one retry of a
failed step, partial-result continuation, and a persisted trace (workflow + steps + executions).
"""
from __future__ import annotations

import asyncio
import time
from typing import Any

from sqlalchemy import select

from app.agents.base import AgentContext
from app.agents.registry import REGISTRY
from app.agents.schemas import AgentInput, AgentResult, CommanderReportOutput
from app.agents.tools import ToolRunner, scoped_env_ids
from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.models import Agent, AgentExecution, Workflow, WorkflowStep
from app.models.base import utcnow
from app.orchestration.commander import Commander, PlanStep, build_plan, classify_heuristic
from app.services.llm import Budget, LLMGateway, data_block_safe

log = get_logger("cybernova.engine")

TERMINAL = {"completed", "completed_with_warnings", "failed", "cancelled", "timed_out"}
STEP_RETRIES = 1
MAX_STEP_SECONDS = 180


def _trim(obj: Any, depth: int = 0) -> Any:
    """Bound persisted output size."""
    if isinstance(obj, list):
        return [_trim(x, depth + 1) for x in obj[:60]]
    if isinstance(obj, dict):
        return {k: _trim(v, depth + 1) for k, v in list(obj.items())[:60]}
    if isinstance(obj, str):
        return obj[:2500]
    return obj


class WorkflowEngine:
    def __init__(self, gateway: LLMGateway, db_factory, settings: Settings | None = None) -> None:
        self.gateway = gateway
        self.db_factory = db_factory
        self.s = settings or get_settings()
        self.tasks: dict[str, asyncio.Task] = {}
        self.commander = Commander()

    # ---------- configuration ----------
    def agent_cfg(self, key: str) -> dict[str, Any]:
        db = self.db_factory()
        try:
            agent = db.scalar(select(Agent).where(Agent.key == key))
            c = agent.config if agent else None
            if not c:
                return {"model": self.s.default_model, "temperature": 0.2, "max_tokens": 2048, "timeout_s": self.s.llm_timeout_s, "enabled": True}
            return {"model": c.model, "temperature": c.temperature, "max_tokens": c.max_tokens, "timeout_s": c.timeout_s,
                    "system_prompt_override": c.system_prompt_override, "prompt_price_per_mtok": c.prompt_price_per_mtok,
                    "completion_price_per_mtok": c.completion_price_per_mtok, "enabled": c.enabled}
        finally:
            db.close()

    # ---------- creation ----------
    async def create(self, *, task: str, user_id: str | None, environment_ids: list[str], dry_run: bool = True,
                     task_type: str | None = None, single_agent: str | None = None, window_hours: int = 168,
                     max_steps: int | None = None, time_budget_s: int | None = None, token_budget: int | None = None) -> Workflow:
        db = self.db_factory()
        try:
            env_ids = scoped_env_ids(db, environment_ids)
            if single_agent:
                ttype, plan = f"single:{single_agent}", [PlanStep(key=single_agent, agent=single_agent, purpose="Direct agent run")]
            else:
                ttype = task_type or classify_heuristic(task)
                if ttype == "question" and not task_type:
                    ttype = await self._llm_classify(task, ttype)
                plan = build_plan(ttype)
            wf = Workflow(
                created_by=user_id, task=task[:4000], task_type=ttype, status="pending", dry_run=dry_run,
                scope={"environment_ids": env_ids, "requested": environment_ids, "window_hours": window_hours},
                max_steps=min(max_steps or self.s.workflow_max_steps, 30), time_budget_s=min(time_budget_s or self.s.workflow_time_budget_s, 900),
                token_budget=min(token_budget or self.s.workflow_token_budget, 1_000_000),
                plan=[{"key": p.key, "agent": p.agent, "depends_on": p.depends_on, "purpose": p.purpose} for p in plan])
            if not env_ids:
                wf.status, wf.error = "failed", "No authorised environments in scope. Register an environment first."
                wf.finished_at = utcnow()
            db.add(wf)
            db.flush()
            for i, p in enumerate(plan):
                db.add(WorkflowStep(workflow_id=wf.id, seq=i, agent_key=p.key, depends_on=p.depends_on, purpose=p.purpose,
                                    status="skipped" if not env_ids else "pending"))
            db.commit()
            db.refresh(wf)
            return wf
        finally:
            db.close()

    async def _llm_classify(self, task: str, default: str) -> str:
        from app.agents.schemas import CommanderClassification
        cfg = self.agent_cfg("commander")
        out = await self.gateway.structured(
            agent_key="commander", execution_id=None, cfg=cfg,
            system="Classify the security task into exactly one task_type. " + Commander.system_prompt,
            user=data_block_safe("task", task, 1500), schema=CommanderClassification, budget=Budget(20_000))
        return out.parsed.task_type if out.ok and out.parsed else default  # type: ignore[union-attr]

    # ---------- lifecycle ----------
    def start(self, workflow_id: str) -> asyncio.Task:
        t = asyncio.create_task(self.run(workflow_id), name=f"workflow-{workflow_id}")
        self.tasks[workflow_id] = t
        t.add_done_callback(lambda _t, w=workflow_id: self.tasks.pop(w, None))
        return t

    def cancel(self, workflow_id: str) -> bool:
        t = self.tasks.get(workflow_id)
        if t and not t.done():
            t.cancel()
            return True
        return False

    def _set_wf(self, workflow_id: str, **fields: Any) -> None:
        db = self.db_factory()
        try:
            wf = db.get(Workflow, workflow_id)
            for k, v in fields.items():
                setattr(wf, k, v)
            db.commit()
        finally:
            db.close()

    def _set_step(self, workflow_id: str, key: str, **fields: Any) -> None:
        db = self.db_factory()
        try:
            st = db.scalar(select(WorkflowStep).where(WorkflowStep.workflow_id == workflow_id, WorkflowStep.agent_key == key))
            if st:
                for k, v in fields.items():
                    setattr(st, k, v)
                db.commit()
        finally:
            db.close()

    # ---------- execution ----------
    async def run(self, workflow_id: str) -> None:
        db = self.db_factory()
        try:
            wf = db.get(Workflow, workflow_id)
            if wf is None or wf.status != "pending":
                return
            wf_d = {"task": wf.task, "task_type": wf.task_type, "dry_run": wf.dry_run, "env_ids": list(wf.scope["environment_ids"]),
                    "window_hours": wf.scope.get("window_hours", 168), "max_steps": wf.max_steps, "time_budget_s": wf.time_budget_s,
                    "token_budget": wf.token_budget, "plan": list(wf.plan)}
        finally:
            db.close()
        self._set_wf(workflow_id, status="running", started_at=utcnow())
        t0 = time.monotonic()
        budget = Budget(wf_d["token_budget"])
        results: dict[str, AgentResult] = {}
        step_states: dict[str, dict] = {}
        plan = [PlanStep(**{k: p[k] for k in ("agent", "depends_on", "purpose")}, key=p["key"]) for p in wf_d["plan"]]
        status, error = "completed", None
        try:
            status = await self._execute_dag(workflow_id, wf_d, plan, results, step_states, budget, t0)
            contradictions = self.commander.detect_contradictions({a: r.data for a, r in results.items()})
            if contradictions and status in ("completed", "completed_with_warnings"):
                extra = self.commander.followup_steps(contradictions, set(results))
                started = sum(1 for s in step_states.values() if s["status"] != "skipped")
                if extra and started < wf_d["max_steps"] and time.monotonic() - t0 < wf_d["time_budget_s"]:
                    self._append_steps(workflow_id, extra)
                    await self._execute_dag(workflow_id, wf_d, extra, results, step_states, budget, t0, followup=True)
                    contradictions = self.commander.detect_contradictions({a: r.data for a, r in results.items() if "#" not in a})
                elif extra:
                    step_states["oracle#followup"] = {"status": "skipped", "reason": "step/time budget exhausted"}
            report = await self._final_report(workflow_id, wf_d, results, contradictions, step_states, budget, t0)
            if any(r.status != "succeeded" for r in results.values()) and status == "completed":
                status = "completed_with_warnings"
            self._finish(workflow_id, status, report, budget, results, None)
        except asyncio.CancelledError:
            self._mark_cancelled(workflow_id)
            report = await self._final_report_safe(workflow_id, wf_d, results, step_states, budget, t0)
            self._finish(workflow_id, "cancelled", report, budget, results, "Cancelled by operator")
            raise
        except Exception as exc:  # noqa: BLE001
            log.exception("workflow crashed")
            error = f"Workflow failed: {type(exc).__name__}"
            self._finish(workflow_id, "failed", None, budget, results, error)

    def _append_steps(self, workflow_id: str, steps: list[PlanStep]) -> None:
        db = self.db_factory()
        try:
            wf = db.get(Workflow, workflow_id)
            base = len(wf.steps)
            for i, p in enumerate(steps):
                db.add(WorkflowStep(workflow_id=workflow_id, seq=base + i, agent_key=p.key, depends_on=p.depends_on, purpose=p.purpose))
            wf.plan = [*wf.plan, *[{"key": p.key, "agent": p.agent, "depends_on": p.depends_on, "purpose": p.purpose} for p in steps]]
            db.commit()
        finally:
            db.close()

    async def _execute_dag(self, wid: str, wf: dict, plan: list[PlanStep], results: dict[str, AgentResult],
                           step_states: dict[str, dict], budget: Budget, t0: float, followup: bool = False) -> str:
        pending = {p.key: p for p in plan}
        running: dict[asyncio.Task, PlanStep] = {}
        attempts: dict[str, int] = {}
        started = sum(1 for s in step_states.values() if s["status"] not in ("skipped",))
        deadline = t0 + wf["time_budget_s"]
        try:
            while pending or running:
                for key in list(pending):
                    p = pending[key]
                    deps_missing = [d for d in p.depends_on if d in {q.key for q in plan} and d not in step_states]
                    if deps_missing:
                        continue
                    if started >= wf["max_steps"]:
                        step_states[key] = {"status": "skipped", "reason": "max_steps reached"}
                        self._set_step(wid, key, status="skipped")
                        del pending[key]
                        continue
                    del pending[key]
                    started += 1
                    attempts[key] = attempts.get(key, 0) + 1
                    upstream = {d: results[d] for d in p.depends_on if d in results}
                    task = asyncio.create_task(self._run_step(wid, wf, p, upstream, budget, deadline))
                    running[task] = p
                if not running:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                done, _ = await asyncio.wait(running.keys(), timeout=remaining, return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    raise TimeoutError
                for d in done:
                    p = running.pop(d)
                    try:
                        res, status = d.result()
                    except Exception as exc:  # noqa: BLE001
                        res, status = None, "failed"
                        log.warning("step %s raised %s", p.key, type(exc).__name__)
                    if status == "failed" and attempts[p.key] <= STEP_RETRIES and time.monotonic() < deadline and started < wf["max_steps"]:
                        started += 1
                        attempts[p.key] += 1
                        self._set_step(wid, p.key, status="pending")
                        upstream = {x: results[x] for x in p.depends_on if x in results}
                        running[asyncio.create_task(self._run_step(wid, wf, p, upstream, budget, deadline))] = p
                        continue
                    step_states[p.key] = {"status": status, "attempts": attempts[p.key]}
                    if res is not None:
                        results[p.key] = res
            return "completed"
        except TimeoutError:
            for t in running:
                t.cancel()
            await asyncio.gather(*running, return_exceptions=True)
            for _t, p in running.items():
                step_states[p.key] = {"status": "cancelled", "reason": "workflow time budget exceeded"}
                self._set_step(wid, p.key, status="cancelled", finished_at=utcnow())
            for key in pending:
                step_states[key] = {"status": "skipped", "reason": "time budget exceeded"}
                self._set_step(wid, key, status="skipped")
            return "timed_out"
        except asyncio.CancelledError:
            for t in running:
                t.cancel()
            await asyncio.gather(*running, return_exceptions=True)
            raise

    async def _run_step(self, wid: str, wf: dict, p: PlanStep, upstream: dict[str, AgentResult], budget: Budget, deadline: float):
        agent_key = p.agent
        cls = REGISTRY[agent_key]
        agent = cls()
        cfg = self.agent_cfg(agent_key)
        self._set_step(wid, p.key, status="running", started_at=utcnow())
        if not cfg.get("enabled", True):
            self._set_step(wid, p.key, status="skipped", finished_at=utcnow())
            return AgentResult(agent=agent_key, status="degraded", summary="Agent disabled by configuration", warnings=["agent disabled"]), "skipped"
        ex = AgentExecution(agent_key=agent_key, workflow_id=wid, status="running", model=cfg["model"],
                            input_summary={"task": wf["task"][:300], "step": p.key, "purpose": p.purpose, "upstream": sorted(upstream),
                                           "environment_ids": wf["env_ids"], "dry_run": wf["dry_run"]})
        db = self.db_factory()
        try:
            db.add(ex)
            db.commit()
            exec_id = ex.id
        finally:
            db.close()
        self._set_step(wid, p.key, execution_id=exec_id)
        inp = AgentInput(task=wf["task"], environment_ids=wf["env_ids"], focus=p.focus if hasattr(p, "focus") else "",
                         window_hours=wf["window_hours"], dry_run=wf["dry_run"])
        runner = ToolRunner(agent_key, self.db_factory, wf["env_ids"], wid)
        ctx = AgentContext(execution_id=exec_id, workflow_id=wid, inp=inp, env_ids=wf["env_ids"], tools=runner, gateway=self.gateway,
                           cfg=cfg, budget=budget, upstream={k: v for k, v in upstream.items() if k in cls.reads})
        t0 = time.monotonic()
        result: AgentResult | None = None
        status, error = "failed", None
        try:
            timeout = max(1.0, min(MAX_STEP_SECONDS, deadline - time.monotonic()))
            result = await asyncio.wait_for(agent.run(ctx), timeout=timeout)
            status = "succeeded" if result.status == "succeeded" else result.status
        except asyncio.CancelledError:
            status, error = "cancelled", "cancelled"
            self._persist_exec(exec_id, ctx, runner, None, status, error, t0)
            self._set_step(wid, p.key, status="cancelled", finished_at=utcnow())
            raise
        except TimeoutError:
            error = "Agent step timed out"
            ctx.log("error", error)
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {str(exc)[:200]}"
            ctx.log("error", "agent failed", error=error)
            log.warning("agent %s failed: %s", agent_key, error)
        self._persist_exec(exec_id, ctx, runner, result, status, error, t0)
        self._set_step(wid, p.key, status=status, finished_at=utcnow())
        if result is None:
            return None, "failed"
        return result, status

    def _persist_exec(self, exec_id: str, ctx: AgentContext, runner: ToolRunner, result: AgentResult | None, status: str,
                      error: str | None, t0: float) -> None:
        db = self.db_factory()
        try:
            ex = db.get(AgentExecution, exec_id)
            ex.status = "degraded" if status == "degraded" else status
            ex.logs, ex.tool_calls, ex.error = ctx.logs[-200:], runner.calls[-100:], error
            ex.latency_ms = int((time.monotonic() - t0) * 1000)
            ex.finished_at = utcnow()
            if result is not None:
                ex.output = _trim(result.model_dump(mode="json"))
                a = result.analysis or {}
                ex.prompt_tokens, ex.completion_tokens = int(a.get("prompt_tokens") or 0), int(a.get("completion_tokens") or 0)
                ex.cost_usd = a.get("cost_usd")
                ex.model = a.get("model") or ex.model
            db.commit()
        finally:
            db.close()

    def _mark_cancelled(self, wid: str) -> None:
        db = self.db_factory()
        try:
            for st in db.scalars(select(WorkflowStep).where(WorkflowStep.workflow_id == wid, WorkflowStep.status.in_(("pending", "running")))):
                st.status, st.finished_at = "cancelled", utcnow()
            db.commit()
        finally:
            db.close()

    async def _final_report_safe(self, *a):
        try:
            return await self._final_report(*a[:3], [], *a[3:])
        except Exception:  # noqa: BLE001
            return None

    async def _final_report(self, wid: str, wf: dict, results: dict[str, AgentResult], contradictions: list[dict],
                            step_states: dict, budget: Budget, t0: float) -> dict:
        model_report: CommanderReportOutput | None = None
        if results:
            ex_id = None
            cfg = self.agent_cfg("commander")
            slim = {a: {"status": r.status, "summary": r.summary, "top_findings": [f"[{f.severity}] {f.title}" for f in r.findings[:6]],
                        "warnings": r.warnings[:3]} for a, r in results.items()}
            from app.agents.base import COMMON_RULES
            db = self.db_factory()
            try:
                ex = AgentExecution(agent_key="commander", workflow_id=wid, status="running", model=cfg["model"],
                                    input_summary={"step": "synthesis", "agents": sorted(results)})
                db.add(ex)
                db.commit()
                ex_id = ex.id
            finally:
                db.close()
            c0 = time.monotonic()
            before = budget.tokens_used
            logs = [{"ts": utcnow().isoformat(), "level": "info", "msg": "validating agent outputs", "contradictions": len(contradictions)}]
            out = await self.gateway.structured(
                agent_key="commander", execution_id=ex_id, cfg=cfg, system=f"{COMMON_RULES}\n\n{Commander.system_prompt}",
                user=data_block_safe("agent_results", {"task": wf["task"], "results": slim, "contradictions": contradictions}, 7000),
                schema=CommanderReportOutput, budget=budget)
            if out.ok:
                model_report = out.parsed  # type: ignore[assignment]
            logs.append({"ts": utcnow().isoformat(), "level": "info", "msg": "synthesis finished", "model_ok": out.ok, "warnings": out.warnings})
            db = self.db_factory()
            try:
                ex = db.get(AgentExecution, ex_id)
                ex.status = "succeeded" if out.ok else "degraded"
                ex.logs, ex.finished_at, ex.latency_ms = logs, utcnow(), int((time.monotonic() - c0) * 1000)
                ex.prompt_tokens, ex.completion_tokens, ex.cost_usd, ex.model = out.prompt_tokens, out.completion_tokens, out.cost_usd, out.model
                ex.output = {"contradictions": contradictions, "model_synthesis": bool(out.ok), "tokens": budget.tokens_used - before}
                db.commit()
            finally:
                db.close()
        usage = {"tokens": budget.tokens_used, "cost_usd": round(budget.cost_usd, 6) if budget.cost_known else None,
                 "token_budget": wf["token_budget"], "steps_used": len([1 for s in step_states.values() if s["status"] != "skipped"]),
                 "max_steps": wf["max_steps"], "time_budget_s": wf["time_budget_s"]}
        states = [{"key": k, **v} for k, v in step_states.items()]
        return self.commander.build_report(wf=wf, results=results, contradictions=contradictions, usage=usage,
                                           model_report=model_report, step_states=states, elapsed_s=time.monotonic() - t0)

    def _finish(self, wid: str, status: str, report: dict | None, budget: Budget, results: dict[str, AgentResult], error: str | None) -> None:
        fields: dict[str, Any] = {"status": status, "report": report, "tokens_used": budget.tokens_used,
                                  "cost_usd": budget.cost_usd if budget.cost_known else None, "finished_at": utcnow(), "error": error}
        if report:
            fields["provenance"] = report["provenance"]
        self._set_wf(wid, **fields)
