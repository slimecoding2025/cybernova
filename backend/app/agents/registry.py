from __future__ import annotations

from app.agents.base import BaseAgent
from app.agents.definitions import AGENT_CLASSES
from app.orchestration.commander import Commander

ALL_AGENT_CLASSES: list[type[BaseAgent]] = [*AGENT_CLASSES, Commander]
REGISTRY: dict[str, type[BaseAgent]] = {c.key: c for c in ALL_AGENT_CLASSES}
ORDERED = sorted(ALL_AGENT_CLASSES, key=lambda c: c.number)


def get_agent(key: str) -> BaseAgent:
    return REGISTRY[key]()
