import httpx
import pytest

from app.core.config import Settings
from app.providers.base import (
    LLMRequest,
    ProviderAuthError,
    ProviderMalformedResponse,
    ProviderNotConfigured,
    ProviderRateLimited,
    ProviderTimeout,
    ProviderUnavailable,
)
from app.providers.openrouter import OpenRouterProvider

REQ = LLMRequest(system="s", user="u", model="m/x", prompt_price_per_mtok=1.0, completion_price_per_mtok=2.0)


def prov(handler, key="k", retries=2):
    s = Settings(OPENROUTER_API_KEY=key, LLM_MAX_RETRIES=retries)
    sleeps = []

    async def fake_sleep(d):
        sleeps.append(d)

    p = OpenRouterProvider(s, transport=httpx.MockTransport(handler), sleep=fake_sleep)
    p.sleeps = sleeps
    return p


def ok(content='{"a":1}', **extra):
    return httpx.Response(200, json={"id": "g1", "model": "m/x", "choices": [{"message": {"content": content}}],
                                     "usage": {"prompt_tokens": 10, "completion_tokens": 5, **extra}})


async def test_success_tracks_tokens_and_estimates_cost():
    r = await prov(lambda req: ok()).complete(REQ)
    assert (r.prompt_tokens, r.completion_tokens) == (10, 5)
    assert r.cost_usd == pytest.approx(20 / 1_000_000)
    assert r.latency_ms >= 0 and r.request_id == "g1"


async def test_provider_reported_cost_wins():
    r = await prov(lambda req: ok(cost=0.5)).complete(REQ)
    assert r.cost_usd == 0.5


async def test_not_configured():
    with pytest.raises(ProviderNotConfigured):
        await prov(lambda r: ok(), key="").complete(REQ)


async def test_api_key_sent_only_as_header():
    seen = {}

    def h(req):
        seen["auth"] = req.headers["authorization"]
        seen["body"] = req.content.decode()
        return ok()
    await prov(h, key="sekret").complete(REQ)
    assert seen["auth"] == "Bearer sekret" and "sekret" not in seen["body"]


async def test_retries_429_with_backoff_then_succeeds():
    calls = []

    def h(req):
        calls.append(1)
        return httpx.Response(429, headers={"retry-after": "2"}) if len(calls) < 3 else ok()
    p = prov(h)
    r = await p.complete(REQ)
    assert len(calls) == 3 and r.attempts == 3 and p.sleeps == [2.0, 2.0]


async def test_exponential_backoff_on_5xx_and_gives_up():
    p = prov(lambda req: httpx.Response(503), retries=2)
    with pytest.raises(ProviderUnavailable) as e:
        await p.complete(REQ)
    assert e.value.attempts == 3 and len(p.sleeps) == 2 and p.sleeps[1] > p.sleeps[0]


async def test_auth_error_not_retried():
    p = prov(lambda req: httpx.Response(401))
    with pytest.raises(ProviderAuthError):
        await p.complete(REQ)
    assert p.sleeps == []


async def test_timeout_is_retried_then_raised():
    def h(req):
        raise httpx.ReadTimeout("slow")
    p = prov(h, retries=1)
    with pytest.raises(ProviderTimeout):
        await p.complete(REQ)
    assert len(p.sleeps) == 1


@pytest.mark.parametrize("body", [{"choices": []}, {"choices": [{"message": {"content": ""}}]}, ["x"]])
async def test_malformed_responses(body):
    with pytest.raises(ProviderMalformedResponse):
        await prov(lambda req: httpx.Response(200, json=body)).complete(REQ)


async def test_non_json_body():
    with pytest.raises(ProviderMalformedResponse):
        await prov(lambda req: httpx.Response(200, text="<html>")).complete(REQ)


async def test_in_body_rate_limit_error():
    p = prov(lambda req: httpx.Response(200, json={"error": {"code": 429, "message": "x"}}), retries=1)
    with pytest.raises(ProviderRateLimited):
        await p.complete(REQ)


def test_status_columns_fit_longest_values():
    """Regression: PostgreSQL enforces VARCHAR length (SQLite does not)."""
    from app.models import RemediationProposal, Workflow
    assert Workflow.__table__.c.status.type.length >= len("completed_with_warnings")
    assert RemediationProposal.__table__.c.status.type.length >= len("awaiting_manual")


def test_database_url_is_normalised_for_hosted_postgres(monkeypatch):
    from app.core.config import Settings
    for raw in ("postgres://u:p@h:5432/d", "postgresql://u:p@h:5432/d"):
        assert Settings(DATABASE_URL=raw).database_url == "postgresql+psycopg://u:p@h:5432/d"
    assert Settings(DATABASE_URL="sqlite:///x.db").database_url == "sqlite:///x.db"
