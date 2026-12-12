from __future__ import annotations

import os

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.registry import ORDERED
from app.core.audit import audit
from app.core.config import get_settings
from app.core.security import DEFAULT_ROLES, hash_password, validate_password_strength
from app.models import Agent, AgentConfig, Role, User


def init_roles(db: Session) -> None:
    for name, (desc, perms) in DEFAULT_ROLES.items():
        role = db.scalar(select(Role).where(Role.name == name))
        if role is None:
            db.add(Role(name=name, description=desc, permissions=perms))
        else:
            role.permissions, role.description = perms, desc
    db.commit()


def init_agents(db: Session) -> None:
    s = get_settings()
    for cls in ORDERED:
        agent = db.scalar(select(Agent).where(Agent.key == cls.key))
        if agent is None:
            agent = Agent(key=cls.key, number=cls.number, name=cls.name, role=cls.role, description=cls.description)
            db.add(agent)
            db.flush()
        else:
            agent.number, agent.name, agent.role, agent.description = cls.number, cls.name, cls.role, cls.description
        if agent.config is None:
            model = os.getenv(f"MODEL_{cls.key.upper()}") or s.default_model
            db.add(AgentConfig(agent_id=agent.id, model=model, temperature=0.2 if cls.key != "commander" else 0.1,
                               max_tokens=3072 if cls.key in ("commander", "sherlock", "oracle") else 2048, timeout_s=s.llm_timeout_s))
    db.commit()


def bootstrap_admin(db: Session) -> bool:
    s = get_settings()
    if not (s.bootstrap_admin_email and s.bootstrap_admin_password):
        return False
    if db.scalar(select(User).where(User.email == s.bootstrap_admin_email.lower())):
        return False
    problem = validate_password_strength(s.bootstrap_admin_password)
    if problem:
        raise RuntimeError(f"BOOTSTRAP_ADMIN_PASSWORD rejected: {problem}")
    role = db.scalar(select(Role).where(Role.name == "admin"))
    user = User(email=s.bootstrap_admin_email.lower(), display_name="Administrator",
                password_hash=hash_password(s.bootstrap_admin_password), role_id=role.id)
    db.add(user)
    db.commit()
    audit(db, "user.bootstrap_admin", actor="system", resource_type="user", resource_id=user.id)
    return True


def initialise(db: Session) -> None:
    init_roles(db)
    init_agents(db)
    bootstrap_admin(db)
