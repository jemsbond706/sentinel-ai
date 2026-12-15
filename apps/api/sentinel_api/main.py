from typing import Literal

import psycopg
from fastapi import FastAPI, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from redis.exceptions import RedisError

from .auth import router
from .collector_api import router as collector_router
from .inventory import router as inventory_router
from .live_api import router as live_router
from .security_api import router as security_router
from .monitoring import router as monitoring_router
from .monitoring_worker import lifespan
from .storage import connect_postgres, connect_redis

app = FastAPI(title="Sentinel AI", lifespan=lifespan)
app.include_router(router)
app.include_router(inventory_router)
app.include_router(monitoring_router)
app.include_router(collector_router)
app.include_router(live_router)
app.include_router(security_router)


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
