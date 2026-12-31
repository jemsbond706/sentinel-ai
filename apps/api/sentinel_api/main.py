import os
from typing import Literal

import psycopg
from fastapi import FastAPI, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from redis.exceptions import RedisError

from .activity_api import router as activity_router
from .ai import router as ai_router
from .ai_defense import router as ai_defense_router
from .approvals import router as approvals_router
from .auth import router
from .boards import router as boards_router
from .collector_api import router as collector_router
from .collectors import agent_router as collector_agent_router
from .collectors import router as collectors_router
from .custom_dashboards import router as custom_dashboards_router
from .dashboard_api import router as dashboard_router
from .dashboard_brief import router as dashboard_brief_router
from .discover import router as discover_router
from .iam import router as iam_router
from .sources import router as sources_router
from .pentest import import_router as pentest_import_router
from .topology import router as topology_router
from .pentest import router as pentest_router
from .inventory import router as inventory_router
from .knowledge import router as knowledge_router
from .knowledge import upload_router as knowledge_upload_router
from .metrics import router as metrics_router
from .assessment import router as assessment_router
from .automation import router as automation_router
from .features import router as features_router
from .control_audit import router as control_audit_router
from .control_audit import upload_router as control_audit_upload_router
from .defense import router as defense_router
from .redteam_ai import router as redteam_ai_router
from .ai_redteam import router as ai_redteam_router
from .pentagi import router as pentagi_router
from .malware import router as malware_router
from .malware import upload_router as malware_upload_router
from .monitoring import router as monitoring_router
from .monitoring_worker import lifespan
from .incidents import reference_router as incident_reference_router
from .incidents import router as incidents_router
from .platform import router as platform_router
from .platform import systems_router
from .scope import router as scope_router
from .syslog_api import router as syslog_router
from .telegram import router as telegram_router
from .webscan import router as webscan_router
from .siem import router as siem_router
from .threat_map import router as threat_map_router
from .live_maps import router as live_maps_router
from .agent import router as agent_router
from .intel_api import router as intel_router
from .kb_api import router as kb_router
from .preferences import router as preferences_router
from .vulnerabilities import router as vulnerabilities_router
from . import (
    assistant,
    assurance,
    autopilot,
    briefing,
    cache,
    casework,
    coverage,
    datacenter,
    detections,
    engine,
    exchange,
    forecast,
    healing,
    insight,
    ioc_catalog,
    file_ai,
    investigate,
    mailer,
    mfa,
    passport,
    purple,
    purple_lab,
    rule_center,
    schedule,
    second_look,
    twin,
)
from .storage import connect_postgres, connect_redis, tenant

# The list of every route and field helps a stranger more than an operator: only on when asked for.
DOCS = os.getenv("API_DOCS", "false") == "true"
app = FastAPI(
    title="Nazar",
    lifespan=lifespan,
    openapi_url="/openapi.json" if DOCS else None,
)

# Swagger UI and ReDoc load their assets from a CDN, so they get a relaxed policy; every other
# response is JSON and may not be framed, sniffed or used to load anything.
DOC_PATHS = ("/docs", "/redoc")
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"


@app.exception_handler(psycopg.DataError)
def wrong_value(_: Request, __: Exception) -> JSONResponse:
    """Text the database cannot hold (a NUL byte) is a mistake in the request, not a failure of the server."""
    return JSONResponse({"detail": {"code": "invalid_value"}}, status_code=422)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    tenant.set({})  # filled in by inventory.membership once it is known who asks
    if b"%00" in request.scope.get("query_string", b"") or "\x00" in request.url.path:
        response = wrong_value(request, ValueError())
    else:
        response = await call_next(request)
    changed = getattr(request.state, "changed_org", None)
    if changed and response.status_code < 400:
        cache.forget(changed)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if not request.url.path.startswith(DOC_PATHS):
        response.headers["Content-Security-Policy"] = API_CSP
    return response


app.include_router(router)
app.include_router(inventory_router)
app.include_router(monitoring_router)
app.include_router(collector_router)
app.include_router(collectors_router)
app.include_router(collector_agent_router)
app.include_router(dashboard_router)
app.include_router(custom_dashboards_router)
app.include_router(boards_router)
app.include_router(discover_router)
app.include_router(sources_router)
app.include_router(iam_router)
app.include_router(approvals_router)
app.include_router(dashboard_brief_router)
app.include_router(pentest_router)
app.include_router(topology_router)
app.include_router(pentest_import_router)
app.include_router(ai_router)
app.include_router(ai_defense_router)
app.include_router(ai_redteam_router)
app.include_router(pentagi_router)
app.include_router(knowledge_router)
app.include_router(knowledge_upload_router)
app.include_router(activity_router)
app.include_router(scope_router)
app.include_router(incidents_router)
app.include_router(incident_reference_router)
app.include_router(vulnerabilities_router)
app.include_router(syslog_router)
app.include_router(platform_router)
app.include_router(systems_router)
app.include_router(telegram_router)
app.include_router(metrics_router)
app.include_router(webscan_router)
app.include_router(siem_router)
app.include_router(threat_map_router)
app.include_router(live_maps_router)
app.include_router(agent_router)
app.include_router(intel_router)
app.include_router(kb_router)
app.include_router(preferences_router)
app.include_router(automation_router)
app.include_router(features_router)
app.include_router(assessment_router)
app.include_router(control_audit_upload_router)
app.include_router(control_audit_router)
app.include_router(malware_upload_router)
app.include_router(malware_router)
app.include_router(defense_router)
app.include_router(redteam_ai_router)
for module in (exchange, assurance, autopilot, second_look, schedule, forecast, passport, coverage, datacenter, twin, detections, purple, investigate, casework, engine, healing, insight, assistant, briefing, mfa, mailer, rule_center, purple_lab, ioc_catalog, file_ai):  # fmt: skip
    app.include_router(module.router)
app.include_router(engine.ingest_router)
app.include_router(assurance.exercises)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, error: RequestValidationError):
    if request.url.path in {"/auth/login", "/collector"}:
        return JSONResponse(
            {
                "detail": "Invalid login payload"
                if request.url.path == "/auth/login"
                else "Invalid collector policy"
            },
            status_code=422,
            headers={"Cache-Control": "no-store"},
        )
    if request.url.path.startswith(
        (
            "/knowledge",
            "/ai",
            "/scope",
            "/incidents",
            "/vulnerabilities",
            "/syslog",
            "/platform",
            "/systems",
            "/auth/password",
            "/telegram",
            "/webscans",
            "/agent",
            "/intel",
            "/preferences",
            "/collectors",
            "/collector-agent",
            "/pentest",
            "/automation",
            "/malware",
            "/assessment",
            "/control-audit",
            "/datasources",
            "/iam",
            "/approvals",
            "/passport",
            "/coverage",
            "/datacenter",
            "/alert-groups",
            "/maintenance",
            "/schedule",
            "/assurance",
            "/exercises",
            "/twin",
            "/detections",
            "/investigations",
            "/evidence",
            "/lessons",
            "/handovers",
            "/calendar",
            "/engine",
            "/ingest",
            "/healing",
            "/insight",
            "/briefings",
            "/auth/mfa",
            "/mail",
        )
    ):
        # Never echo questions or document metadata back in validation errors.
        return JSONResponse(
            {"detail": "Invalid request"},
            status_code=422,
            headers={"Cache-Control": "no-store"},
        )
    return await request_validation_exception_handler(request, error)


class Readiness(BaseModel):
    status: Literal["ready", "unavailable"]
    checks: dict[str, Literal["up", "down"]]


def postgres_is_ready() -> bool:
    try:
        with connect_postgres() as connection:
            return connection.execute("SELECT 1").fetchone() == (1,)
    except psycopg.Error:
        return False


def redis_is_ready() -> bool:
    try:
        with connect_redis() as client:
            return bool(client.ping())
    except (RedisError, ValueError):
        return False


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/ready", responses={503: {"model": Readiness}})
def readiness(response: Response) -> Readiness:
    checks = {
        "postgres": "up" if postgres_is_ready() else "down",
        "redis": "up" if redis_is_ready() else "down",
    }
    if "down" in checks.values():
        response.status_code = 503
        return Readiness(status="unavailable", checks=checks)
    return Readiness(status="ready", checks=checks)
