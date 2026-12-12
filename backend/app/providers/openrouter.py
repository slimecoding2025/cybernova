from __future__ import annotations

import asyncio
import random
import time

import httpx

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.providers.base import (
    LLMRequest,
    LLMResponse,
    ProviderAuthError,
    ProviderError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
    ProviderRateLimited,
    ProviderTimeout,
    ProviderUnavailable,
)

log = get_logger("cybernova.openrouter")


def estimate_cost(req: LLMRequest, prompt_tokens: int, completion_tokens: int) -> float | None:
    if req.prompt_price_per_mtok is None or req.completion_price_per_mtok is None:
        return None
    return (prompt_tokens * req.prompt_price_per_mtok + completion_tokens * req.completion_price_per_mtok) / 1_000_000


class OpenRouterProvider:
    """OpenRouter chat-completions client with retries, backoff and strict response validation."""

    name = "openrouter"

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep=asyncio.sleep,
    ) -> None:
        self._s = settings or get_settings()
        self._transport = transport
        self._sleep = sleep

    @property
    def configured(self) -> bool:
        return self._s.openrouter_configured

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._s.openrouter_api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": self._s.openrouter_site_url,
            "X-Title": self._s.openrouter_app_name,
        }

    @staticmethod
    def _backoff(attempt: int, retry_after: float | None) -> float:
        if retry_after is not None:
            return min(retry_after, 30.0)
        return min(0.5 * (2**attempt) + random.uniform(0, 0.25), 20.0)

    async def complete(self, req: LLMRequest) -> LLMResponse:
        if not self.configured:
            raise ProviderNotConfigured("OPENROUTER_API_KEY is not set")
        body: dict = {
            "model": req.model,
            "messages": [
                {"role": "system", "content": req.system},
                {"role": "user", "content": req.user},
            ],
            "temperature": req.temperature,
            "max_tokens": req.max_tokens,
            "usage": {"include": True},
        }
        if req.json_mode:
            body["response_format"] = {"type": "json_object"}

        max_attempts = max(1, self._s.llm_max_retries + 1)
        last: ProviderError | None = None
        t0 = time.perf_counter()
        for attempt in range(max_attempts):
            try:
                resp = await self._post(body, req.timeout_s)
                out = self._parse(resp, req)
                out.attempts = attempt + 1
                out.latency_ms = int((time.perf_counter() - t0) * 1000)
                return out
            except ProviderError as exc:
                exc.attempts = attempt + 1
                last = exc
                if not exc.retryable or attempt == max_attempts - 1:
                    raise
                delay = self._backoff(attempt, getattr(exc, "retry_after", None))
                log.warning("openrouter retry %s after %s (%.2fs)", attempt + 1, exc.kind, delay)
                await self._sleep(delay)
        assert last is not None  # pragma: no cover
        raise last

    async def _post(self, body: dict, timeout_s: float) -> httpx.Response:
        try:
            async with httpx.AsyncClient(
                base_url=self._s.openrouter_base_url, timeout=timeout_s, transport=self._transport
            ) as client:
                resp = await client.post("/chat/completions", json=body, headers=self._headers())
        except httpx.TimeoutException as exc:
            raise ProviderTimeout(f"OpenRouter timed out after {timeout_s}s") from exc
        except httpx.TransportError as exc:
            raise ProviderUnavailable(f"OpenRouter connection error: {type(exc).__name__}") from exc
        if resp.status_code in (401, 403):
            raise ProviderAuthError("OpenRouter rejected the API key", status=resp.status_code)
        if resp.status_code == 429:
            ra = resp.headers.get("retry-after")
            raise ProviderRateLimited(
                "OpenRouter rate limit", status=429, retry_after=float(ra) if ra and ra.isdigit() else None
            )
        if resp.status_code >= 500 or resp.status_code in (408, 409):
            raise ProviderUnavailable(f"OpenRouter upstream error {resp.status_code}", status=resp.status_code)
        if resp.status_code >= 400:
            raise ProviderError(f"OpenRouter request rejected ({resp.status_code})", status=resp.status_code)
        return resp

    def _parse(self, resp: httpx.Response, req: LLMRequest) -> LLMResponse:
        try:
            data = resp.json()
        except ValueError as exc:
            raise ProviderMalformedResponse("OpenRouter returned non-JSON body") from exc
        if not isinstance(data, dict):
            raise ProviderMalformedResponse("OpenRouter response is not an object")
        if "error" in data and not data.get("choices"):
            err = data["error"] if isinstance(data["error"], dict) else {}
            code = err.get("code")
            if code in (429, "429"):
                raise ProviderRateLimited("OpenRouter rate limit (in-body)", status=429)
            if isinstance(code, int) and code >= 500:
                raise ProviderUnavailable("OpenRouter upstream error (in-body)", status=code)
            raise ProviderError("OpenRouter returned an error", status=code if isinstance(code, int) else None)
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderMalformedResponse("OpenRouter response missing choices[0].message.content") from exc
        if not isinstance(content, str) or not content.strip():
            raise ProviderMalformedResponse("OpenRouter returned empty content")
        usage = data.get("usage") or {}
        pt = int(usage.get("prompt_tokens") or 0)
        ct = int(usage.get("completion_tokens") or 0)
        cost = usage.get("cost")
        cost_usd = float(cost) if isinstance(cost, (int, float)) else estimate_cost(req, pt, ct)
        return LLMResponse(
            content=content,
            model=str(data.get("model") or req.model),
            prompt_tokens=pt,
            completion_tokens=ct,
            cost_usd=cost_usd,
            request_id=str(data.get("id")) if data.get("id") else None,
        )
