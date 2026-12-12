from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

import app.core.db as dbmod
from app import __version__
from app.api import auth, environments, response, security_data, system, workflows
from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger, request_id_var
from app.core.middleware import BodySizeLimitMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware
from app.core.ratelimit import RateLimiter
from app.orchestration.engine import WorkflowEngine
from app.providers.base import LLMProvider
from app.providers.openrouter import OpenRouterProvider
from app.services.bootstrap import initialise
from app.services.llm import LLMGateway

log = get_logger("cybernova")


def run_migrations() -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "alembic"))
    command.upgrade(cfg, "head")


def _session():
    return dbmod.SessionLocal()


def create_app(provider: LLMProvider | None = None, *, auto_migrate: bool | None = None) -> FastAPI:
    configure_logging()
    settings = get_settings()
    settings.validate_for_runtime()
    limiter = RateLimiter(settings.redis_url)
    gateway = LLMGateway(provider or OpenRouterProvider(settings), _session)
    engine = WorkflowEngine(gateway, _session, settings)
    migrate = auto_migrate if auto_migrate is not None else os.getenv("CYBERNOVA_AUTO_MIGRATE", "true").lower() == "true"

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if migrate:
            run_migrations()
        db = _session()
        try:
            initialise(db)
            if settings.seed_demo_data:
                from app.seed.demo import seed_demo
                seed_demo(db)
        finally:
            db.close()
        log.info("CYBERNOVA %s started (env=%s, openrouter=%s)", __version__, settings.env, settings.openrouter_configured)
        yield
        for wid in list(engine.tasks):
            engine.cancel(wid)

    app = FastAPI(title="CYBERNOVA API", version=__version__, lifespan=lifespan,
                  docs_url=None if settings.is_production else "/docs", redoc_url=None, openapi_url=None if settings.is_production else "/openapi.json")
    app.state.engine, app.state.gateway, app.state.limiter = engine, gateway, limiter

    app.add_middleware(BodySizeLimitMiddleware)
    app.add_middleware(RateLimitMiddleware, limiter=limiter)
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origin_list, allow_credentials=True,
                       allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Content-Type", "X-CSRF-Token", "X-Request-ID"])
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError):
        errs = [{"field": ".".join(str(p) for p in e["loc"][1:]), "message": e["msg"]} for e in exc.errors()][:10]
        return JSONResponse({"detail": "Validation failed", "errors": errs}, status_code=422)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception):
        log.exception("unhandled error")
        return JSONResponse({"detail": "Internal server error", "request_id": request_id_var.get()}, status_code=500)

    for r in (auth.router, environments.router, security_data.router, workflows.router, response.router, system.router):
        app.include_router(r)

    static = Path(os.getenv("CYBERNOVA_STATIC_DIR", "/app/static"))
    if static.is_dir():
        app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        async def spa(path: str):
            if path.startswith("api/"):
                return JSONResponse({"detail": "Not found"}, status_code=404)
            f = (static / path).resolve()
            if path and static in f.parents and f.is_file():
                return FileResponse(f)
            return FileResponse(static / "index.html")

    return app


def app_factory() -> FastAPI:
    return create_app()
