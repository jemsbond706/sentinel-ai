"""AI Knowledge Center: secure upload, sandboxed parsing, indexing, hybrid search and RAG."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Query,
    Request,
)
from fastapi.concurrency import run_in_threadpool
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field
from redis.exceptions import RedisError
from sentinel_ai_gateway import ChatMessage, ProviderError

from . import ai, ai_firewall, rag
from .auth import BoundedBodyRoute, increment_attempts, no_cache
from .inventory import Admin, Member
from .activity import write_event
from .storage import connect_postgres, connect_redis

MAX_UPLOAD_BYTES = int(os.getenv("KNOWLEDGE_MAX_UPLOAD_MB", "10")) * 1024 * 1024
PARSE_TIMEOUT = 30
EMBED_BATCH = 16
ASK_LIMIT_PER_MINUTE = 20
MIN_SIMILARITY = float(os.getenv("RAG_MIN_SIMILARITY", "0.45"))
PARSER = Path(__file__).with_name("knowledge_parse.py")

Category = Literal[
    "penetration_testing",
    "network_engineering",
    "system_administration",
    "cyber_defense",
    "digital_forensics",
    "ai_security",
    "devsecops",
    "programming",
    "vendor_documentation",
    "vulnerability_intelligence",
    "security_standards",
]
TYPES = {".pdf": "application/pdf", ".txt": "text/plain"}
SAFE_NAME = re.compile(r"[^\w.\- ()]+", re.UNICODE)

router = APIRouter(
    prefix="/knowledge",
    tags=["knowledge"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
# Uploads need a larger body limit than the JSON routes, enforced while streaming below.
upload_router = APIRouter(
    prefix="/knowledge", tags=["knowledge"], dependencies=[Depends(no_cache)]
)


def safe_filename(name: str) -> str:
    name = unicodedata.normalize("NFKC", Path(name.replace("\\", "/")).name)
    name = SAFE_NAME.sub("_", name).strip(" .")
    return name[:120]


def media_type_for(filename: str, declared: str, head: bytes) -> str:
    """Extension, declared Content-Type and file signature must all agree."""
    media_type = TYPES.get(Path(filename).suffix.lower())
    if media_type is None:
        raise HTTPException(415, "Only PDF and TXT files are accepted")
    if declared != media_type:
        raise HTTPException(415, "Content-Type does not match the file extension")
    if (media_type == "application/pdf") != head.startswith(b"%PDF-"):
        raise HTTPException(415, "File content does not match its type")
    return media_type


class ParseError(Exception):
    pass


def parse_document(media_type: str, data: bytes) -> dict:
    """Parse in a separate, resource-limited interpreter with an empty environment."""
    try:
        completed = subprocess.run(
            [sys.executable, "-I", str(PARSER), media_type],
            input=data,
            capture_output=True,
            timeout=PARSE_TIMEOUT,
            env={},
            cwd="/",
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise ParseError("timeout") from error
    if completed.returncode != 0 or len(completed.stdout) > 8 * 1024 * 1024:
        raise ParseError("parser_failed")
    try:
        result = json.loads(completed.stdout)
    except ValueError as error:
        raise ParseError("parser_failed") from error
    if "error" in result:
        raise ParseError(str(result["error"])[:40])
    return result


async def read_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared and (not declared.isdigit() or int(declared) > MAX_UPLOAD_BYTES):
        raise HTTPException(413, "File too large")
    body = bytearray()
    async for part in request.stream():
        body += part
        if len(body) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "File too large")
    if not body:
        raise HTTPException(422, "Empty file")
    return bytes(body)


def vector_literal(values: list[float]) -> str:
    return "[" + ",".join(f"{value:.7g}" for value in values) + "]"


def embed_document(org_id: UUID, actor_id: UUID | None, document_id: UUID) -> None:
    """Embed chunks that lack an embedding from the organization's current model."""
    provider = ai_firewall.guard(ai.provider(), org_id, actor_id)
    with connect_postgres() as connection:
        model = ai.org_models(connection, org_id).embedding
        rows = connection.execute(
            """SELECT ordinal, content FROM knowledge_chunks
               WHERE org_id = %s AND document_id = %s
                 AND embedding_model IS DISTINCT FROM %s ORDER BY ordinal""",
            (org_id, document_id, model),
        ).fetchall()
    if provider is None:
        finish(org_id, document_id, "keyword_only", "ai_disabled")
        return
    tokens = duration = 0
    try:
        for start in range(0, len(rows), EMBED_BATCH):
            batch = rows[start : start + EMBED_BATCH]
            with ai.queue():
                result = provider.embed(model, [row[1] for row in batch])
            tokens += result.prompt_tokens
            duration += result.duration_ms
            with connect_postgres() as connection, connection.cursor() as cursor:
                cursor.executemany(
                    """UPDATE knowledge_chunks SET embedding = %s::vector, embedding_model = %s
                       WHERE org_id = %s AND document_id = %s AND ordinal = %s""",
                    [
                        (vector_literal(vector), model, org_id, document_id, row[0])
                        for row, vector in zip(batch, result.vectors, strict=True)
                    ],
                )
    except ProviderError as error:
        ai.record_usage(
            org_id,
            actor_id,
            "embed",
            model,
            prompt_tokens=tokens,
            duration_ms=duration,
            error=error.code,
        )
        finish(org_id, document_id, "keyword_only", f"embedding_{error.code}")
        return
    except psycopg.Error:
        finish(org_id, document_id, "keyword_only", "embedding_storage_failed")
        return
    ai.record_usage(
        org_id, actor_id, "embed", model, prompt_tokens=tokens, duration_ms=duration
    )
    finish(org_id, document_id, "indexed", None)


def finish(org_id: UUID, document_id: UUID, status: str, error: str | None) -> None:
    with connect_postgres() as connection:
        row = connection.execute(
            """UPDATE knowledge_documents SET status = %s, error = %s, indexed_at = clock_timestamp()
               WHERE org_id = %s AND id = %s RETURNING title""",
            (status, error, org_id, document_id),
        ).fetchone()
    if row:
        write_event(
            org_id,
            "knowledge",
            f"document.{status}",
            f"Document {row[0]} "
            + (
                "indexed with embeddings"
                if status == "indexed"
                else f"searchable by keyword only ({error})"
            ),
            level="info" if status == "indexed" else "warning",
            details={"document_id": document_id},
        )


def store_document(member, filename, title, category, media_type, data) -> dict:
    digest = hashlib.sha256(data).hexdigest()
    with connect_postgres() as connection:
        existing = connection.execute(
            "SELECT id FROM knowledge_documents WHERE org_id = %s AND sha256 = %s",
            (member.org_id, digest),
        ).fetchone()
    if existing:
        raise HTTPException(409, {"code": "duplicate", "document_id": str(existing[0])})
    try:
        parsed = parse_document(media_type, data)
    except ParseError as error:
        raise HTTPException(
            422, {"code": "unparseable", "reason": str(error)}
        ) from error
    pages = [(page, text) for page, text in parsed["pages"]]
    chunks = rag.chunk_pages(pages)
    if not chunks:
        raise HTTPException(422, {"code": "no_text", "reason": "no_extractable_text"})
    document_id = uuid4()
    meta_title = (parsed.get("meta") or {}).get("title")
    title = rag.clean(title or meta_title or Path(filename).stem)[:200] or filename
    flagged = sum(chunk.flagged for chunk in chunks)
    try:
        with connect_postgres() as connection, connection.cursor() as cursor:
            cursor.execute(
                """INSERT INTO knowledge_documents (org_id, id, title, filename, media_type,
                       category, sha256, size_bytes, page_count, chunk_count, flagged_chunks,
                       status, uploaded_by)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'processing', %s)""",
                (
                    member.org_id,
                    document_id,
                    title,
                    filename,
                    media_type,
                    category,
                    digest,
                    len(data),
                    sum(1 for page, _ in pages if page) or None,
                    len(chunks),
                    flagged,
                    member.actor_id,
                ),
            )
            cursor.executemany(
                """INSERT INTO knowledge_chunks (org_id, document_id, ordinal, page, content, flagged)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                [
                    (
                        member.org_id,
                        document_id,
                        c.ordinal,
                        c.page,
                        c.content,
                        c.flagged,
                    )
                    for c in chunks
                ],
            )
            ai.audit(
                connection,
                member.org_id,
                member.actor_id,
                "upload",
                document_id,
                f"{media_type} {len(data)} bytes, {len(chunks)} chunks, {flagged} flagged",
            )
    except psycopg.errors.UniqueViolation as error:
        raise HTTPException(409, {"code": "duplicate"}) from error
    write_event(
        member.org_id,
        "knowledge",
        "document.uploaded",
        f"Document {title} uploaded: {len(chunks)} chunks"
        + (f", {flagged} flagged as possible prompt injection" if flagged else ""),
        level="security" if flagged else "info",
        actor=member.username,
        details={"document_id": document_id, "bytes": len(data), "type": media_type},
    )
    return {
        "id": str(document_id),
        "title": title,
        "chunks": len(chunks),
        "flagged_chunks": flagged,
        "status": "processing",
    }


@upload_router.post("/documents", status_code=202)
async def upload(
    request: Request,
    member: Admin,
    background: BackgroundTasks,
    filename: Annotated[str, Query(min_length=1, max_length=200)],
    category: Category,
    title: Annotated[str | None, Query(max_length=200)] = None,
):
    name = safe_filename(filename)
    declared = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if not name:
        raise HTTPException(422, "Invalid file name")
    data = await read_body(request)
    media_type = media_type_for(name, declared, data[:8])
    created = await run_in_threadpool(
        store_document, member, name, title, category, media_type, data
    )
    background.add_task(
        embed_document, member.org_id, member.actor_id, UUID(created["id"])
    )
    return created


DOCUMENT_FIELDS = """id, title, filename, media_type, category, size_bytes, page_count,
    chunk_count, flagged_chunks, status, error, uploaded_at, indexed_at"""


@router.get("/documents")
def list_documents(
    member: Member,
    category: Category | None = None,
    q: Annotated[str, Query(max_length=120)] = "",
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=10000)] = 0,
):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            f"""SELECT {DOCUMENT_FIELDS} FROM knowledge_documents
                WHERE org_id = %s AND (%s::text IS NULL OR category = %s)
                  AND (%s = '' OR strpos(lower(title), lower(%s)) > 0
                       OR strpos(lower(filename), lower(%s)) > 0)
                ORDER BY uploaded_at DESC, id LIMIT %s OFFSET %s""",
            (member.org_id, category, category, q, q, q, limit, offset),
        ).fetchall()


@router.get("/documents/{document_id}")
def get_document(document_id: UUID, member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        row = cursor.execute(
            f"SELECT {DOCUMENT_FIELDS} FROM knowledge_documents WHERE org_id = %s AND id = %s",
            (member.org_id, document_id),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Document not found")
    return row


@router.delete("/documents/{document_id}", status_code=204)
def delete_document(document_id: UUID, member: Admin):
    with connect_postgres() as connection:
        # Chunks, embeddings and the full-text index entries are removed by ON DELETE CASCADE.
        deleted = connection.execute(
            "DELETE FROM knowledge_documents WHERE org_id = %s AND id = %s RETURNING title",
            (member.org_id, document_id),
        ).fetchone()
        if not deleted:
            raise HTTPException(404, "Document not found")
        ai.audit(connection, member.org_id, member.actor_id, "delete", document_id)
    write_event(
        member.org_id,
        "knowledge",
        "document.deleted",
        f"Document {deleted[0]} deleted with its index",
        level="warning",
        actor=member.username,
        details={"document_id": document_id},
    )


@router.post("/reindex", status_code=202)
def reindex(member: Admin, background: BackgroundTasks):
    if ai.provider() is None:
        raise HTTPException(409, "AI provider is disabled")
    with connect_postgres() as connection:
        model = ai.org_models(connection, member.org_id).embedding
        # Also recover documents left in "processing" by an API restart mid-indexing.
        rows = connection.execute(
            """SELECT document_id FROM knowledge_chunks
               WHERE org_id = %s AND embedding_model IS DISTINCT FROM %s
               UNION
               SELECT id FROM knowledge_documents
               WHERE org_id = %s AND status = 'processing'
                 AND uploaded_at < clock_timestamp() - interval '10 minutes'
               LIMIT 200""",
            (member.org_id, model, member.org_id),
        ).fetchall()
        for (document_id,) in rows:
            connection.execute(
                "UPDATE knowledge_documents SET status = 'processing' WHERE org_id = %s AND id = %s",
                (member.org_id, document_id),
            )
        ai.audit(
            connection,
            member.org_id,
            member.actor_id,
            "reindex",
            detail=f"{len(rows)} documents",
        )
    for (document_id,) in rows:
        background.add_task(embed_document, member.org_id, member.actor_id, document_id)
    write_event(
        member.org_id,
        "knowledge",
        "reindex.started",
        f"Reindex started for {len(rows)} documents",
        actor=member.username,
    )
    return {"documents": len(rows)}


class SearchInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    query: str = Field(min_length=2, max_length=rag.MAX_QUESTION)
    category: Category | None = None
    document_id: UUID | None = None
    top_k: int = Field(default=6, ge=1, le=10)


CANDIDATE_SQL = """SELECT c.document_id::text, c.ordinal, d.title, c.page, c.content,
    c.flagged, d.category {extra}
    FROM knowledge_chunks c
    JOIN knowledge_documents d ON d.org_id = c.org_id AND d.id = c.document_id
    WHERE c.org_id = %(org)s
      AND (%(category)s::text IS NULL OR d.category = %(category)s)
      AND (%(document)s::uuid IS NULL OR c.document_id = %(document)s)"""


def retrieve(
    member, payload: SearchInput
) -> tuple[list[rag.Candidate], list[str], bool, str | None]:
    """Hybrid retrieval scoped to the caller's organization.
    Returns candidates, query terms, whether vectors were used, and an AI error code."""
    terms = rag.query_terms(payload.query)
    params = {
        "org": member.org_id,
        "category": payload.category,
        "document": payload.document_id,
        "limit": 20,
    }
    keyword: list[rag.Candidate] = []
    vector: list[rag.Candidate] = []
    ai_error = None
    with connect_postgres() as connection:
        if terms:
            rows = connection.execute(
                CANDIDATE_SQL.format(extra="")
                + """ AND c.tsv @@ to_tsquery('simple', %(terms)s)
                    ORDER BY ts_rank_cd(c.tsv, to_tsquery('simple', %(terms)s)) DESC,
                             c.document_id, c.ordinal LIMIT %(limit)s""",
                {**params, "terms": rag.tsquery(terms)},
            ).fetchall()
            keyword = [rag.Candidate(*row) for row in rows]
        provider = ai_firewall.guard(
            ai.provider(), member.org_id, member.actor_id, member.username
        )
        model = ai.org_models(connection, member.org_id).embedding
    if provider is not None:
        try:
            with ai.queue():
                result = provider.embed(model, [payload.query])
            ai.record_usage(
                member.org_id,
                member.actor_id,
                "embed",
                model,
                prompt_tokens=result.prompt_tokens,
                duration_ms=result.duration_ms,
            )
            with connect_postgres() as connection:
                rows = connection.execute(
                    CANDIDATE_SQL.format(
                        extra=", 1 - (c.embedding <=> %(vector)s::vector)"
                    )
                    + """ AND c.embedding_model = %(model)s AND c.embedding IS NOT NULL
                        AND vector_dims(c.embedding) = %(dims)s
                        ORDER BY c.embedding <=> %(vector)s::vector, c.document_id, c.ordinal
                        LIMIT %(limit)s""",
                    {
                        **params,
                        "vector": vector_literal(result.vectors[0]),
                        "model": model,
                        "dims": len(result.vectors[0]),
                    },
                ).fetchall()
            vector = [rag.Candidate(*row[:7], similarity=float(row[7])) for row in rows]
        except ProviderError as error:
            ai.record_usage(
                member.org_id, member.actor_id, "embed", model, error=error.code
            )
            ai_error = error.code
    return rag.fuse(keyword, vector, terms), terms, bool(vector), ai_error


def present(item: rag.Candidate, label: str | None = None) -> dict:
    return {
        "label": label,
        "document_id": item.document_id,
        "title": item.title,
        "category": item.category,
        "page": item.page,
        "excerpt": rag.excerpt(item.content),
        "similarity": None if item.similarity is None else round(item.similarity, 3),
        "keyword_coverage": round(item.coverage, 2),
        "flagged": item.flagged,
    }


@router.post("/search")
def search(payload: SearchInput, member: Member):
    candidates, terms, vectors, ai_error = retrieve(member, payload)
    relevant = [c for c in candidates if rag.has_evidence(c, terms, MIN_SIMILARITY)]
    return {
        "mode": "hybrid" if vectors else "keyword",
        "ai_error": ai_error,
        "results": [present(item) for item in relevant[: payload.top_k]],
    }


def limit_questions(org_id: UUID) -> None:
    try:
        with connect_redis() as client:
            count = increment_attempts(client, f"sentinel:ask:{org_id}")
    except RedisError as error:
        raise HTTPException(503, "Rate limiter unavailable") from error
    if count > ASK_LIMIT_PER_MINUTE:
        raise HTTPException(429, "Too many questions", headers={"Retry-After": "60"})


@router.post("/ask")
def ask(payload: SearchInput, member: Member):
    if not member.can("knowledge", "view"):  # the answer quotes the documents
        raise HTTPException(
            403,
            {"code": "permission_denied", "module": "knowledge", "action": "view"},
        )
    limit_questions(member.org_id)
    candidates, terms, vectors, ai_error = retrieve(member, payload)
    relevant = [c for c in candidates if rag.has_evidence(c, terms, MIN_SIMILARITY)]
    settings = ai.config()
    budget = max(2000, (settings.context_tokens - settings.max_answer_tokens - 700) * 3)
    sources, withheld = rag.select_sources(relevant, budget, payload.top_k)
    base = {
        "retrieval": "hybrid" if vectors else "keyword",
        "verified_findings": [],
        "assumptions": [],
        "recommendations": [],
        "sources": [present(s.candidate, s.label) for s in sources],
        "withheld_sources": withheld,
        "warnings": ["flagged_sources_withheld"] if withheld else [],
        "model": None,
    }
    with connect_postgres() as connection:
        chat_model = ai.org_models(connection, member.org_id).chat
        outcome = "insufficient" if not sources else "pending"
        ai.audit(
            connection,
            member.org_id,
            member.actor_id,
            "ask",
            detail=f"retrieved={len(sources)} withheld={withheld}",
        )
    # The question itself is never logged.
    write_event(
        member.org_id,
        "ai",
        "ask",
        f"Question asked: {len(sources)} sources retrieved, {withheld} withheld",
        level="security" if withheld else "info",
        actor=member.username,
        details={"retrieved": len(sources), "withheld": withheld},
    )
    if outcome == "insufficient":
        return {
            **base,
            "status": "insufficient_evidence",
            "answer": None,
            "confidence": "none",
            "grounded": False,
        }
    provider = ai_firewall.guard(
        ai.provider(), member.org_id, member.actor_id, member.username
    )
    if provider is None or ai_error in {"unreachable", "timeout", "busy"}:
        return {
            **base,
            "status": "ai_unavailable",
            "answer": None,
            "confidence": "none",
            "grounded": False,
            "ai_error": ai_error or "disabled",
        }
    messages = [
        ChatMessage("system", rag.SYSTEM_PROMPT),
        ChatMessage("user", rag.build_prompt(payload.query, sources)),
    ]
    try:
        with ai.queue():
            result = provider.chat(
                chat_model,
                messages,
                schema=rag.answer_schema([s.label for s in sources]),
                max_tokens=settings.max_answer_tokens,
                context_tokens=settings.context_tokens,
            )
    except ProviderError as error:
        ai.record_usage(
            member.org_id, member.actor_id, "chat", chat_model, error=error.code
        )
        return {
            **base,
            "status": "ai_unavailable",
            "answer": None,
            "confidence": "none",
            "grounded": False,
            "ai_error": error.code,
        }
    ai.record_usage(
        member.org_id,
        member.actor_id,
        "chat",
        chat_model,
        prompt_tokens=result.prompt_tokens,
        completion_tokens=result.completion_tokens,
        duration_ms=result.duration_ms,
    )
    answer = rag.validate_answer(result.text, {s.label for s in sources})
    return {
        **base,
        "status": "answered",
        "answer": answer.answer,
        "assumptions": answer.assumptions,
        "recommendations": answer.recommendations,
        "cited": answer.cited,
        # A mock answer is never real evidence, whatever the retrieval scores say.
        "confidence": "low"
        if provider.name == "mock"
        else rag.confidence(answer, sources, MIN_SIMILARITY),
        "grounded": bool(answer.cited),
        "warnings": sorted(
            set(base["warnings"] + answer.warnings)
            | ({"mock_provider"} if provider.name == "mock" else set())
        ),
        "model": chat_model,
        "usage": {
            "prompt_tokens": result.prompt_tokens,
            "completion_tokens": result.completion_tokens,
            "duration_ms": result.duration_ms,
        },
    }
