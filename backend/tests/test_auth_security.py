from fastapi.testclient import TestClient

from app.main import create_app
from tests.conftest import ADMIN, login, make_user


def test_requires_authentication(client):
    assert client.get("/api/agents").status_code == 401
    assert client.get("/api/overview").status_code == 401


def test_login_failure_is_generic_and_audited(client):
    r = client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "whatever-12345"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid credentials"
    login(client)
    audits = client.get("/api/audit").json()
    assert any(a["action"] == "auth.login" and a["outcome"] == "failure" for a in audits)


def test_cookie_flags_and_session(client):
    r = client.post("/api/auth/login", json={"email": ADMIN[0], "password": ADMIN[1]})
    sc = r.headers["set-cookie"].lower()
    assert "httponly" in sc and "samesite=lax" in sc
    assert "password" not in r.text.lower()


def test_csrf_required_on_mutations(client):
    client.post("/api/auth/login", json={"email": ADMIN[0], "password": ADMIN[1]})  # no csrf header set
    r = client.post("/api/environments", json={"name": "env-x", "provider": "aws"})
    assert r.status_code == 403 and "CSRF" in r.json()["detail"]
    assert client.get("/api/agents").status_code == 200  # safe methods fine


def test_account_lockout(client):
    for _ in range(5):
        client.post("/api/auth/login", json={"email": ADMIN[0], "password": "wrong-password-1"})
    r = client.post("/api/auth/login", json={"email": ADMIN[0], "password": ADMIN[1]})
    assert r.status_code == 401 and "locked" in r.json()["detail"].lower()


def test_rbac_viewer_cannot_mutate_or_see_audit(admin):
    make_user(admin, "viewer@example.com", "viewer")
    admin.post("/api/auth/logout")
    admin.cookies.clear()
    login(admin, "viewer@example.com", "Another-Str0ng-Pass1")
    assert admin.get("/api/agents").status_code == 200
    assert admin.post("/api/environments", json={"name": "env-v", "provider": "aws"}).status_code == 403
    assert admin.get("/api/audit").status_code == 403
    assert admin.patch("/api/agents/oracle/config", json={"model": "x/y-model"}).status_code == 403
    assert admin.post("/api/workflows", json={"task": "full assessment"}).status_code == 403


def test_analyst_cannot_approve(seeded):
    make_user(seeded, "analyst@example.com", "analyst")
    seeded.post("/api/workflows", json={"task": "remediation planning", "task_type": "remediation_planning", "wait": True})
    pid = seeded.get("/api/response/proposals").json()[0]["id"]
    seeded.post("/api/auth/logout")
    seeded.cookies.clear()
    login(seeded, "analyst@example.com", "Another-Str0ng-Pass1")
    assert seeded.post(f"/api/response/proposals/{pid}/approve", json={}).status_code == 403


def test_logout_revokes_session(admin):
    admin.post("/api/auth/logout")
    assert admin.get("/api/auth/me").status_code == 401


def test_security_headers(client):
    r = client.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-request-id"]


def test_rate_limit_triggers(provider, monkeypatch):
    monkeypatch.setenv("LOGIN_RATE_LIMIT_PER_MINUTE", "3")
    from app.core.config import get_settings
    get_settings.cache_clear()
    import app.core.db as dbmod
    from app.core.db import Base
    dbmod.configure_engine("sqlite://")
    Base.metadata.create_all(dbmod.engine)
    with TestClient(create_app(provider, auto_migrate=False)) as c:
        codes = [c.post("/api/auth/login", json={"email": "a@example.com", "password": "x"}).status_code for _ in range(6)]
    assert 429 in codes
    get_settings.cache_clear()


def test_validation_errors_are_safe(admin):
    r = admin.post("/api/environments", json={"name": "x", "provider": "nope"})
    assert r.status_code == 422 and "errors" in r.json()


def test_weak_password_rejected(admin):
    r = admin.post("/api/auth/users", json={"email": "w@example.com", "password": "short", "role": "viewer"})
    assert r.status_code == 422


def test_delete_account_requires_password_and_removes_user(admin):
    from tests.conftest import ADMIN
    make_user_email = "temp-analyst@example.com"
    admin.post("/api/auth/users", json={"email": make_user_email, "password": "Another-Str0ng-Pass1", "role": "analyst", "display_name": "T"})
    from fastapi.testclient import TestClient
    c2 = TestClient(admin.app)
    r = c2.post("/api/auth/login", json={"email": make_user_email, "password": "Another-Str0ng-Pass1"})
    c2.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    assert c2.request("DELETE", "/api/auth/me", json={"password": "wrong-password-xx"}).status_code == 400
    assert c2.request("DELETE", "/api/auth/me", json={"password": "Another-Str0ng-Pass1"}).status_code == 200
    assert c2.get("/api/auth/me").status_code == 401
    assert c2.post("/api/auth/login", json={"email": make_user_email, "password": "Another-Str0ng-Pass1"}).status_code == 401
    users = admin.get("/api/auth/users").json()
    assert make_user_email not in [u["email"] for u in users]
    assert ADMIN[0] in [u["email"] for u in users]


def test_last_admin_cannot_delete_account(admin):
    from tests.conftest import ADMIN
    r = admin.request("DELETE", "/api/auth/me", json={"password": ADMIN[1]})
    assert r.status_code == 409


def test_delete_account_anonymises_when_approvals_exist(seeded):
    from sqlalchemy import select

    from app.core import db as dbmod
    from app.models import ApprovalRecord, RemediationProposal, User
    from tests.conftest import ADMIN
    seeded.post("/api/auth/users", json={"email": "second-admin@example.com", "password": "Another-Str0ng-Pass1", "role": "admin", "display_name": "S"})
    with dbmod.SessionLocal() as db:
        me = db.scalar(select(User).where(User.email == ADMIN[0]))
        p = RemediationProposal(title="t", action_type="config.patch", target_ref="x")
        db.add(p)
        db.flush()
        db.add(ApprovalRecord(proposal_id=p.id, user_id=me.id, decision="reject"))
        db.commit()
    r = seeded.request("DELETE", "/api/auth/me", json={"password": ADMIN[1]})
    assert r.status_code == 200 and r.json()["anonymised"] is True
    with dbmod.SessionLocal() as db:
        u = db.scalar(select(User).where(User.email.like("deleted-%")))
        assert u is not None and u.is_active is False and u.display_name == "Deleted user"
