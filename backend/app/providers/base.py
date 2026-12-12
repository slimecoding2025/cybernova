"""Model provider abstraction. Agents depend on this interface, never on a vendor SDK."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


class ProviderError(Exception):
    kind = "provider_error"
    retryable = False

    def __init__(self, message: str, *, status: int | None = None, attempts: int = 1) -> None:
        super().__init__(message)
        self.status = status
        self.attempts = attempts


class ProviderNotConfigured(ProviderError):
    kind = "not_configured"


class ProviderAuthError(ProviderError):
    kind = "auth"


class ProviderRateLimited(ProviderError):
    kind = "rate_limited"
    retryable = True

    def __init__(self, message: str, *, retry_after: float | None = None, **kw) -> None:
        super().__init__(message, **kw)
        self.retry_after = retry_after


class ProviderTimeout(ProviderError):
    kind = "timeout"
    retryable = True


class ProviderUnavailable(ProviderError):
    kind = "unavailable"
    retryable = True


class ProviderMalformedResponse(ProviderError):
    kind = "malformed_response"


@dataclass
class LLMRequest:
    system: str
    user: str
    model: str
    temperature: float = 0.2
    max_tokens: int = 2048
    timeout_s: float = 60.0
    json_mode: bool = True
    prompt_price_per_mtok: float | None = None
    completion_price_per_mtok: float | None = None


@dataclass
class LLMResponse:
    content: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float | None = None
    latency_ms: int = 0
    attempts: int = 1
    request_id: str | None = None
    provider: str = "openrouter"
    meta: dict = field(default_factory=dict)

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class LLMProvider(Protocol):
    name: str

    @property
    def configured(self) -> bool: ...

    async def complete(self, req: LLMRequest) -> LLMResponse: ...
