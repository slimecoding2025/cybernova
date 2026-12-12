"""Authentication, CSRF and RBAC dependencies. All authorization is enforced server-side."""
from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.security import constant_time_eq, token_hash
from app.models import User, UserSession

SESSION_COOKIE = "cybernova_session"
CSRF_HEADER = "x-csrf-token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def get_session(request: Request, db: Session = Depends(get_db)) -> UserSession:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(401, "Authentication required")
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == token_hash(token)))
    if not sess or sess.revoked or _aware(sess.expires_at) < datetime.now(UTC) or not sess.user.is_active:
        raise HTTPException(401, "Session expired or invalid")
    if request.method not in SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not constant_time_eq(sent, sess.csrf_token):
            raise HTTPException(403, "CSRF validation failed")
    return sess


def current_user(sess: UserSession = Depends(get_session)) -> User:
    return sess.user


def require(*permissions: str) -> Callable[..., User]:
    def dep(user: User = Depends(current_user)) -> User:
        have = set(user.role.permissions or [])
        missing = [p for p in permissions if p not in have]
        if missing:
            raise HTTPException(403, f"Missing permission: {', '.join(missing)}")
        return user

    return dep
