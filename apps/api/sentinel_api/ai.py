"""AI Model Manager: provider status, per-organization model selection and usage metering."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field
from sentinel_ai_gateway import (
    GatewayConfig,
    InferenceQueue,
    Provider,
    ProviderError,
    build_provider,
    load_config,
    valid_model_name,
)

from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .activity import write_event
from .storage import connect_postgres

router = APIRouter(
    prefix="/ai",
    tags=["ai"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


@cache
def config() -> GatewayConfig:
    return load_config()


@cache
def provider() -> Provider | None:
    return build_provider(config())


@cache
def queue() -> InferenceQueue:
    return InferenceQueue(max_concurrent=config().max_concurrent, wait_seconds=30)


def canonical(name: str) -> str:
    """Ollama lists an untagged model as ``name:latest``; treat both spellings as the same model."""
    return name if ":" in name.rsplit("/", 1)[-1] else f"{name}:latest"


@dataclass(frozen=True)
class Models:
    chat: str
    embedding: str


def default_models() -> Models:
    current = provider()
    if current is not None and current.name == "mock":
        return Models("mock-chat", "mock-embed")
    return Models(config().chat_model, config().embedding_model)


def org_models(connection, org_id) -> Models:
    row = connection.execute(
        "SELECT chat_model, embedding_model FROM ai_settings WHERE org_id = %s",
        (org_id,),
    ).fetchone()
    defaults = default_models()
    if not row or provider() is None or provider().name == "mock":
        return defaults
    return Models(row[0], row[1])


def record_usage(
    org_id,
    actor_id,
    operation: Literal["chat", "embed"],
    model: str,
    *,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    duration_ms: int = 0,
    error: str | None = None,
) -> None:
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO ai_usage (org_id, actor_id, operation, model, prompt_tokens,
                   completion_tokens, duration_ms, outcome, error)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                org_id,
                actor_id,
                operation,
                model[:120],
                prompt_tokens,
                completion_tokens,
                duration_ms,
                "error" if error else "ok",
                error,
            ),
        )


def audit(
    connection, org_id, actor_id, action: str, document_id=None, detail: str = ""
):
    connection.execute(
        """INSERT INTO ai_audit (org_id, actor_id, action, document_id, detail)
           VALUES (%s, %s, %s, %s, %s)""",
        (org_id, actor_id, action, document_id, detail[:200]),
    )


def capabilities(name: str) -> list[str]:
    current = provider()
    if current is None:
        return []
    try:
        return list(current.capabilities(name))
    except ProviderError:
        return []


@router.get("/status")
def status(member: Member):
    current = provider()
    settings = config()
    with connect_postgres() as connection:
        models = org_models(connection, member.org_id)
    base = {
        "provider": settings.provider,
        "role": member.role,
        "selected": {"chat": models.chat, "embedding": models.embedding},
        "limits": {
            "timeout_seconds": settings.timeout_seconds,
            "max_concurrent": settings.max_concurrent,
            "context_tokens": settings.context_tokens,
            "max_answer_tokens": settings.max_answer_tokens,
        },
        "external": "not_available",
    }
    if current is None:
        return {
            **base,
            "reachable": False,
            "error": "disabled",
            "version": None,
            "models": [],
            "checks": {"chat": "disabled", "embedding": "disabled"},
        }
    state = current.status()
    loaded = {item.name: item for item in state.loaded}
    installed = {canonical(item.name) for item in state.models}

    def check(name: str, needed: str) -> str:
        if not state.reachable:
            return "unreachable"
        if canonical(name) not in installed:
            return "missing"
        return "ready" if needed in capabilities(name) else "incompatible"

    return {
        **base,
        "reachable": state.reachable,
        "error": state.error,
        "version": state.version,
        "models": [
            {
                "name": item.name,
                "size_bytes": item.size_bytes,
                "family": item.family,
                "parameter_size": item.parameter_size,
                "quantization": item.quantization,
                "loaded": item.name in loaded,
                "gpu_share": loaded[item.name].gpu_share
                if item.name in loaded
                else None,
            }
            for item in state.models
        ],
        "checks": {
            "chat": check(models.chat, "completion"),
            "embedding": check(models.embedding, "embedding"),
        },
    }


class ModelSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    chat_model: str = Field(min_length=1, max_length=165)
    embedding_model: str = Field(min_length=1, max_length=165)


@router.put("/settings")
def save_settings(payload: ModelSelection, member: Admin):
    current = provider()
    if current is None or current.name == "mock":
        raise HTTPException(409, "Model selection requires a connected local provider")
    names = (payload.chat_model, payload.embedding_model)
    if not all(valid_model_name(name) for name in names):
        raise HTTPException(422, "Invalid model name")
    state = current.status()
    if not state.reachable:
        raise HTTPException(503, "Model server unreachable")
    installed = {canonical(item.name) for item in state.models}
    if not {canonical(name) for name in names} <= installed:
        raise HTTPException(422, "Model is not installed on the model server")
    if "completion" not in capabilities(payload.chat_model):
        raise HTTPException(422, "Chat model does not support text generation")
    if "embedding" not in capabilities(payload.embedding_model):
        raise HTTPException(422, "Embedding model does not support embeddings")
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO ai_settings (org_id, chat_model, embedding_model, updated_by)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (org_id) DO UPDATE SET chat_model = EXCLUDED.chat_model,
                   embedding_model = EXCLUDED.embedding_model,
                   updated_by = EXCLUDED.updated_by, updated_at = clock_timestamp()""",
            (member.org_id, *names, member.actor_id),
        )
        audit(
            connection,
            member.org_id,
            member.actor_id,
            "settings",
            detail=f"chat={names[0]} embedding={names[1]}",
        )
    write_event(
        member.org_id,
        "ai",
        "models.saved",
        f"AI models set: chat {names[0]}, embedding {names[1]}",
        actor=member.username,
    )
    return {"chat": names[0], "embedding": names[1]}


@router.get("/usage")
def usage(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        totals = cursor.execute(
            """SELECT operation, model, count(*) AS requests,
                      count(*) FILTER (WHERE outcome = 'error') AS errors,
                      coalesce(sum(prompt_tokens), 0) AS prompt_tokens,
                      coalesce(sum(completion_tokens), 0) AS completion_tokens,
                      coalesce(round(avg(duration_ms)), 0)::int AS avg_ms
               FROM ai_usage WHERE org_id = %s AND occurred_at > now() - interval '24 hours'
               GROUP BY operation, model ORDER BY operation, model""",
            (member.org_id,),
        ).fetchall()
        stale = cursor.execute(
            """SELECT count(*) AS chunks FROM knowledge_chunks
               WHERE org_id = %s AND embedding_model IS DISTINCT FROM %s""",
            (member.org_id, org_models(connection, member.org_id).embedding),
        ).fetchone()
    return {
        "window_hours": 24,
        "totals": totals,
        "chunks_without_current_embedding": stale["chunks"],
    }


@router.get("/audit")
def ai_audit(member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT e.id, a.username AS actor, e.action, e.document_id, e.detail, e.occurred_at
               FROM ai_audit e LEFT JOIN local_accounts a ON a.id = e.actor_id
               WHERE e.org_id = %s ORDER BY e.id DESC LIMIT 100""",
            (member.org_id,),
        ).fetchall()
