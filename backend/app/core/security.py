"""Password hashing, session tokens, permissions."""
from __future__ import annotations

import hashlib
import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

_hasher = PasswordHasher()

PERMISSIONS = {
    "read": "View all dashboards and data",
    "run_workflows": "Launch multi-agent workflows",
    "manage_assets": "Register environments and ingest data",
    "approve_response": "Approve, reject and execute remediation proposals",
    "manage_agents": "Change agent model configuration",
    "manage_users": "Manage users and roles",
    "view_audit": "Read the audit log",
}

DEFAULT_ROLES: dict[str, tuple[str, list[str]]] = {
    "admin": ("Full administrative access", list(PERMISSIONS)),
    "analyst": ("Operate workflows, ingest data and change finding state",
                ["read", "run_workflows", "manage_assets"]),
    "approver": ("Analyst plus authority to approve remediation",
                 ["read", "run_workflows", "manage_assets", "approve_response", "view_audit"]),
    "viewer": ("Read-only access", ["read"]),
}


def hash_password(password: str) -> str:
    return _hasher.hash(password)


# A dummy hash lets us spend equal time for unknown users (anti user-enumeration).
_DUMMY_HASH = _hasher.hash("cybernova-dummy-password")


def verify_password(password: str, hashed: str | None) -> bool:
    try:
        return _hasher.verify(hashed or _DUMMY_HASH, password) and hashed is not None
    except (VerifyMismatchError, InvalidHashError):
        return False


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def validate_password_strength(password: str) -> str | None:
    if len(password) < 12:
        return "Password must be at least 12 characters"
    if password.lower() == password or password.upper() == password:
        return "Password must mix upper and lower case"
    if not any(c.isdigit() for c in password):
        return "Password must contain a digit"
    return None
