from __future__ import annotations

import os

import pytest

os.environ.update({"CYBERNOVA_ENV": "test", "DATABASE_URL": "sqlite://", "SECRET_KEY": "x" * 40, "CYBERNOVA_AUTO_MIGRATE": "false",
                   "RATE_LIMIT_PER_MINUTE": "100000", "LOGIN_RATE_LIMIT_PER_MINUTE": "100000", "OPENROUTER_API_KEY": "test-key",
                   "BOOTSTRAP_ADMIN_EMAIL": "admin@example.com", "BOOTSTRAP_ADMIN_PASSWORD": "Str0ng-Test-Passw0rd"})

from fastapi.testclient import TestClient  # noqa: E402

import app.core.db as dbmod  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.core.db import Base  # noqa: E402
from app.main import create_app  # noqa: E402
from app.providers.mock import MockProvider  # noqa: E402

ADMIN = ("admin@example.com", "Str0ng-Test-Passw0rd")


def default_llm(req):
    """Plausible structured replies keyed off the system prompt, so full workflows run offline."""
    s = req.system
    if "COMMANDER" in s and "task_type" in s:
        return {"task_type": "question", "reasoning": "x"}
    if "COMMANDER" in s:
        return {"executive_summary": "Mocked executive summary.", "key_risks": ["r1"], "next_steps": ["n1"]}
    if "ORACLE" in s:
        return {"summary": "Mock oracle summary", "risk_level": "high", "confidence": 0.7, "key_relationships": [], "assessments": [
            {"title": "Mock assessment", "detail": "d", "severity": "medium", "refs": []}], "recommended_focus": ["a"]}
    if "SCOUT" in s:
        return {"summary": "Mock scout", "notable_exposures": [{"asset": "sg-web", "why": "open", "severity": "high"}, {"asset": "NOT-REAL", "why": "x", "severity": "high"}],
                "relationship_observations": [], "recommended_checks": []}
    if "VULNERA" in s:
        return {"summary": "Mock vulnera", "prioritised_remediation": [{"cve_id": "CVE-2021-44228", "rationale": "r", "order": 1}, {"cve_id": "CVE-9999-0000", "rationale": "fake", "order": 2}],
                "quick_wins": [], "risks": []}
    if "SHERLOCK" in s:
        return {"narrative": "Mock narrative", "root_cause_hypotheses": [{"hypothesis": "h", "confidence": 0.9, "supporting_evidence_ids": ["fake-id"], "reasoning": "r"}], "open_questions": []}
    if "PHANTOM" in s:
        return {"summary": "Mock phantom", "assessments": [], "detection_gaps": []}
    if "SENTINEL" in s:
        return {"summary": "Mock sentinel", "priority_gaps": [], "recommendations": []}
    if "GUARDIAN" in s:
        return {"summary": "Mock guardian", "risk_commentary": [], "additional_actions": [
            {"action_type": "shell.exec", "args": {"cmd": "rm -rf /"}, "title": "evil", "rationale": ""}]}
    return {}


@pytest.fixture()
def provider():
    return MockProvider(default_llm)


@pytest.fixture()
def client(provider):
    get_settings.cache_clear()
    dbmod.configure_engine("sqlite://")
    Base.metadata.drop_all(dbmod.engine)
    Base.metadata.create_all(dbmod.engine)
    app = create_app(provider, auto_migrate=False)
    with TestClient(app) as c:
        c.app_state = app.state
        yield c


def login(c: TestClient, email=ADMIN[0], password=ADMIN[1]):
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return r.json()


@pytest.fixture()
def admin(client):
    login(client)
    return client


@pytest.fixture()
def seeded(admin):
    assert admin.post("/api/system/demo-data").json()["seeded"] is True
    return admin


def make_user(c: TestClient, email: str, role: str):
    r = c.post("/api/auth/users", json={"email": email, "password": "Another-Str0ng-Pass1", "role": role, "display_name": role})
    assert r.status_code == 201, r.text
