"""Optional live OSV.dev lookups. Disabled unless OSV_ENABLED=true; only queries packages already in the DB."""
from __future__ import annotations

import os

import httpx


def osv_enabled() -> bool:
    return os.getenv("OSV_ENABLED", "false").lower() == "true"


async def query_package(name: str, version: str, ecosystem: str, *, transport: httpx.AsyncBaseTransport | None = None) -> dict:
    if not osv_enabled():
        return {"enabled": False, "note": "OSV lookups are disabled (set OSV_ENABLED=true to allow outbound queries)"}
    async with httpx.AsyncClient(timeout=10.0, transport=transport) as c:
        r = await c.post("https://api.osv.dev/v1/query", json={"package": {"name": name, "ecosystem": ecosystem}, "version": version})
        r.raise_for_status()
        vulns = r.json().get("vulns", [])
    return {"enabled": True, "count": len(vulns), "ids": [v.get("id") for v in vulns][:25]}
