from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, ClassVar

from pydantic import BaseModel

from app.agents.schemas import AgentFinding, AgentInput, AgentResult
from app.agents.tools import ALLOWLIST, ToolRunner
from app.models.base import utcnow
from app.services.llm import Budget, LLMGateway, wrap_untrusted

COMMON_RULES = (
    "You are one specialised agent inside CYBERNOVA, a defensive security platform. You only analyse data for "
    "environments the operator has registered and authorised. You never produce exploit code, never suggest "
    "attacking third-party systems, and never claim to have executed anything: all remediation is proposed and "
    "requires human approval. Base every statement on the supplied data; if the data is insufficient, say so. "
    "Do not invent assets, CVE IDs, evidence IDs or log entries."
)


@dataclass
class AgentContext:
    execution_id: str
    workflow_id: str | None
    inp: AgentInput
    env_ids: list[str]
    tools: ToolRunner
    gateway: LLMGateway
    cfg: dict[str, Any]
    budget: Budget
    upstream: dict[str, AgentResult] = field(default_factory=dict)
    logs: list[dict] = field(default_factory=list)

    def log(self, level: str, msg: str, **extra: Any) -> None:
        self.logs.append({"ts": utcnow().isoformat(), "level": level, "msg": msg, **extra})


def data_block(label: str, obj: Any, max_len: int = 7000) -> str:
    return wrap_untrusted(label, json.dumps(obj, default=str, separators=(",", ":")), max_len)


class BaseAgent:
    key: ClassVar[str]
    number: ClassVar[int]
    name: ClassVar[str]
    role: ClassVar[str]
    description: ClassVar[str]
    responsibilities: ClassVar[list[str]]
    system_prompt: ClassVar[str]
    output_schema: ClassVar[type[BaseModel] | None] = None
    reads: ClassVar[frozenset[str]] = frozenset()  # upstream agents whose results this agent may consume
    writes: ClassVar[list[str]] = []  # internal records this agent may create/update

    @classmethod
    def allowed_tools(cls) -> list[str]:
        return sorted(ALLOWLIST.get(cls.key, frozenset()))

    @classmethod
    def describe(cls) -> dict[str, Any]:
        return {
            "key": cls.key, "number": cls.number, "name": cls.name, "role": cls.role, "description": cls.description,
            "responsibilities": cls.responsibilities, "tools": cls.allowed_tools(), "reads_from": sorted(cls.reads),
            "permissions": {"writes": cls.writes, "can_execute_infrastructure_changes": False, "can_run_shell": False},
            "input_schema": AgentInput.model_json_schema(),
            "output_schema": cls.output_schema.model_json_schema() if cls.output_schema else None,
        }

    # ---- template method ----
    async def run(self, ctx: AgentContext) -> AgentResult:
        ctx.log("info", f"{self.name} started", task=ctx.inp.task[:200])
        gathered = await self.gather(ctx)
        result = self.deterministic(gathered, ctx)
        result.agent = self.key
        result.provenance = gathered.get("provenance", "none") if isinstance(gathered, dict) else "none"
        if not self.output_schema or not self.has_data(gathered):
            ctx.log("info", "no model call needed" if not self.has_data(gathered) else "no model stage")
            return result
        system = (ctx.cfg.get("system_prompt_override") or self.system_prompt)
        outcome = await ctx.gateway.structured(
            agent_key=self.key, execution_id=ctx.execution_id, cfg=ctx.cfg, system=f"{COMMON_RULES}\n\n{system}",
            user=self.prompt(gathered, ctx), schema=self.output_schema, budget=ctx.budget)
        ctx.log("info", "model stage finished", ok=outcome.ok, model=outcome.model, tokens=outcome.prompt_tokens + outcome.completion_tokens)
        result.analysis = {"model": outcome.model, "prompt_tokens": outcome.prompt_tokens,
                           "completion_tokens": outcome.completion_tokens, "cost_usd": outcome.cost_usd,
                           "latency_ms": outcome.latency_ms}
        if outcome.ok and outcome.parsed is not None:
            self.merge(result, outcome.parsed, gathered, ctx)
        else:
            result.status = "degraded"
            result.warnings.extend(outcome.warnings)
        return result

    # ---- hooks ----
    async def gather(self, ctx: AgentContext) -> dict[str, Any]:
        raise NotImplementedError

    def has_data(self, gathered: dict[str, Any]) -> bool:
        return True

    def deterministic(self, gathered: dict[str, Any], ctx: AgentContext) -> AgentResult:
        raise NotImplementedError

    def prompt(self, gathered: dict[str, Any], ctx: AgentContext) -> str:
        raise NotImplementedError

    def merge(self, result: AgentResult, parsed: BaseModel, gathered: dict[str, Any], ctx: AgentContext) -> None:
        raise NotImplementedError


def model_finding(sev: str, title: str, detail: str = "", refs: list[str] | None = None, assets: list[str] | None = None) -> AgentFinding:
    return AgentFinding(severity=sev, title=title[:300], detail=detail[:2000], refs=refs or [], assets=assets or [], origin="model")  # type: ignore[arg-type]
