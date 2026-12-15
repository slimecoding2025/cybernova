from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import SESSION_COOKIE, get_session, require
from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.middleware import client_ip
from app.core.security import hash_password, new_token, token_hash, validate_password_strength, verify_password
from app.models import ApprovalRecord, AuditEvent, CloudEnvironment, Role, User, UserSession, Workflow

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


def user_out(u: User) -> dict:
    return {"id": u.id, "email": u.email, "display_name": u.display_name, "role": u.role.name,
            "permissions": u.role.permissions, "is_active": u.is_active, "preferences": u.preferences or {},
            "last_login_at": u.last_login_at}


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    s, ip = get_settings(), client_ip(request)
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    now = datetime.now(UTC)
    locked = bool(user and user.locked_until and user.locked_until.replace(tzinfo=user.locked_until.tzinfo or UTC) > now)
    ok = verify_password(body.password, user.password_hash if user else None)  # constant work either way
    if not user or locked or not ok or not user.is_active:
        if user and not locked:
            user.failed_logins += 1
            if user.failed_logins >= s.max_failed_logins:
                user.locked_until = now + timedelta(minutes=s.lockout_minutes)
                user.failed_logins = 0
            db.commit()
        audit(db, "auth.login", actor=body.email.lower(), outcome="failure", ip=ip, detail={"locked": locked})
        raise HTTPException(401, "Invalid credentials" if not locked else "Account temporarily locked")
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now
    token, csrf = new_token(), new_token()
    db.add(UserSession(user_id=user.id, token_hash=token_hash(token), csrf_token=csrf, created_at=now,
                       expires_at=now + timedelta(minutes=s.session_ttl_minutes), ip=ip,
                       user_agent=request.headers.get("user-agent", "")[:255]))
    db.commit()
    audit(db, "auth.login", user=user, ip=ip)
    response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=s.cookie_secure, samesite="lax",
                        max_age=s.session_ttl_minutes * 60, path="/")
    return {"user": user_out(user), "csrf_token": csrf}


@router.post("/logout")
def logout(request: Request, response: Response, sess: UserSession = Depends(get_session), db: Session = Depends(get_db)):
    sess.revoked = True
    db.commit()
    audit(db, "auth.logout", user=sess.user, ip=client_ip(request))
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(sess: UserSession = Depends(get_session)):
    return {"user": user_out(sess.user), "csrf_token": sess.csrf_token}


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


@router.post("/password")
def change_password(body: PasswordIn, request: Request, sess: UserSession = Depends(get_session), db: Session = Depends(get_db)):
    user = sess.user
    if not verify_password(body.current_password, user.password_hash):
        audit(db, "auth.password_change", user=user, outcome="failure", ip=client_ip(request))
        raise HTTPException(400, "Current password is incorrect")
    problem = validate_password_strength(body.new_password)
    if problem:
        raise HTTPException(422, problem)
    user.password_hash = hash_password(body.new_password)
    for other in db.scalars(select(UserSession).where(UserSession.user_id == user.id, UserSession.id != sess.id)):
        other.revoked = True
    db.commit()
    audit(db, "auth.password_change", user=user, ip=client_ip(request))
    return {"ok": True}


class DeleteAccountIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)


@router.delete("/me")
def delete_account(body: DeleteAccountIn, request: Request, response: Response, sess: UserSession = Depends(get_session), db: Session = Depends(get_db)):
    """Self-service account deletion. Requires the current password.

    The last active administrator cannot delete itself. If the user has recorded approval
    decisions, the row is anonymised (so the approval history stays intact) instead of removed.
    """
    user = sess.user
    if not verify_password(body.password, user.password_hash):
        audit(db, "account.delete", user=user, outcome="failure", ip=client_ip(request), detail={"reason": "bad_password"})
        raise HTTPException(400, "Password is incorrect")
    if user.role.name == "admin":
        others = db.scalars(select(User).join(Role).where(Role.name == "admin", User.is_active.is_(True), User.id != user.id)).first()
        if not others:
            raise HTTPException(409, "You are the last active administrator. Create or promote another admin first.")
    uid, ip = user.id, client_ip(request)
    audit(db, "account.delete", actor="deleted-user", resource_type="user", resource_id=uid, ip=ip)
    for s_ in db.scalars(select(UserSession).where(UserSession.user_id == uid)):
        db.delete(s_)
    for e in db.scalars(select(AuditEvent).where(AuditEvent.user_id == uid)):
        e.user_id, e.actor = None, "deleted-user"
    for w in db.scalars(select(Workflow).where(Workflow.created_by == uid)):
        w.created_by = None
    for env in db.scalars(select(CloudEnvironment).where(CloudEnvironment.created_by == uid)):
        env.created_by = None
    has_approvals = db.scalars(select(ApprovalRecord).where(ApprovalRecord.user_id == uid)).first() is not None
    if has_approvals:
        user.email, user.display_name = f"deleted-{uid[:8]}@deleted.invalid", "Deleted user"
        user.password_hash, user.is_active, user.preferences = hash_password(new_token()), False, {}
    else:
        db.delete(user)
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True, "anonymised": has_approvals}


class UserCreate(BaseModel):
    email: EmailStr
    display_name: str = Field(default="", max_length=80)
    password: str = Field(max_length=256)
    role: str = Field(pattern="^(admin|analyst|approver|viewer)$")


class UserPatch(BaseModel):
    role: str | None = Field(None, pattern="^(admin|analyst|approver|viewer)$")
    is_active: bool | None = None


@router.get("/users")
def list_users(admin: User = Depends(require("manage_users")), db: Session = Depends(get_db)):
    return [user_out(u) for u in db.scalars(select(User).order_by(User.created_at))]


@router.post("/users", status_code=201)
def create_user(body: UserCreate, request: Request, admin: User = Depends(require("manage_users")), db: Session = Depends(get_db)):
    problem = validate_password_strength(body.password)
    if problem:
        raise HTTPException(422, problem)
    if db.scalar(select(User).where(User.email == body.email.lower())):
        raise HTTPException(409, "User already exists")
    role = db.scalar(select(Role).where(Role.name == body.role))
    u = User(email=body.email.lower(), display_name=body.display_name, password_hash=hash_password(body.password), role_id=role.id)
    db.add(u)
    db.commit()
    audit(db, "user.create", user=admin, resource_type="user", resource_id=u.id, ip=client_ip(request), detail={"role": body.role})
    return user_out(u)


@router.patch("/users/{user_id}")
def patch_user(user_id: str, body: UserPatch, request: Request, admin: User = Depends(require("manage_users")), db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == admin.id and (body.is_active is False or (body.role and body.role != "admin")):
        raise HTTPException(400, "You cannot demote or deactivate your own account")
    if body.role:
        u.role_id = db.scalar(select(Role).where(Role.name == body.role)).id
    if body.is_active is not None:
        u.is_active = body.is_active
        if not body.is_active:
            for s_ in db.scalars(select(UserSession).where(UserSession.user_id == u.id)):
                s_.revoked = True
    db.commit()
    audit(db, "user.update", user=admin, resource_type="user", resource_id=u.id, ip=client_ip(request), detail=body.model_dump(exclude_none=True))
    return user_out(u)
