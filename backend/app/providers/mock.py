"""Deterministic test double for the model provider. Used only by tests and explicit dev mode."""
from __future__ import annotations

import json
from collections.abc import Callable

from app.providers.base import LLMRequest, LLMResponse, ProviderError


class MockProvider:
    name = "mock"

    def __init__(self, handler: Callable[[LLMRequest], str | dict | Exception] | None = None) -> None:
        self.handler = handler or (lambda r: {})
        self.calls: list[LLMRequest] = []

    @property
    def configured(self) -> bool:
        return True

    async def complete(self, req: LLMRequest) -> LLMResponse:
        self.calls.append(req)
        out = self.handler(req)
        if isinstance(out, ProviderError):
            raise out
        if isinstance(out, Exception):
            raise out
        content = out if isinstance(out, str) else json.dumps(out)
        return LLMResponse(
            content=content, model=req.model, prompt_tokens=120, completion_tokens=80,
            cost_usd=None, latency_ms=5, provider="mock", request_id="mock-1",
        )
