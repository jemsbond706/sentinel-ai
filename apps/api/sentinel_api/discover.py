"""Discover (`/discover`): search, field statistics, charts, export, saved searches and universal search
over every data set the caller's role and branch scope allow."""

from __future__ import annotations

import csv
import io
import json
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_network
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi import Query as Param
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from . import datasets, nql
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .datasets import DATASETS, Aggregate, Query, TimeRange, dataset_for, resolve
from .inventory import Member
from .storage import carried, connect_postgres

router = APIRouter(
    prefix="/discover",
    tags=["discover"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
MAX_OFFSET = 10_000
EXPORT_ROWS = 10_000
Name = Annotated[str, Field(max_length=60)]


class Search(Query):
    columns: Annotated[list[Name], Field(max_length=20)] = []
    sort: Name | None = None
    descending: bool = True
    limit: Annotated[int, Field(ge=1, le=200)] = 50
    offset: Annotated[int, Field(ge=0, le=MAX_OFFSET)] = 0
    histogram: bool = True


class Stats(Query):
    field: Name


@router.get("/datasets")
def list_datasets(member: Member) -> dict:
    return {
        "datasets": [
            {
                "key": d.key,
                "time": bool(d.time),
                "columns": d.columns,
                "sort": d.sort,
                "workspaces": [
                    w
                    for w, keys in datasets.WORKSPACE_DATASETS.items()
                    if d.key in keys
                ],
                "fields": [
                    {
                        "name": f.name,
                        "type": f.type,
                        "values": f.values,
                        "group": f.group,
                    }
                    for f in d.fields.values()
                ],
            }
            for d in DATASETS.values()
            if member.can(d.module, "view")
        ],
        "aliases": datasets.ALIASES,
        "can_export": member.can("discover", "export"),
        "can_ask": member.can("ai", "execute"),
    }


@router.post("/validate")
def validate(payload: Query, member: Member) -> dict:
    datasets.Plan(member, payload)
    return {
        "ok": True,
        "nql": " AND ".join(
            p
            for p in [
                payload.query.strip(),
                *(f.text() for f in payload.filters if f.enabled),
            ]
            if p
        ),
    }


@router.post("/search")
def search(payload: Search, member: Member) -> dict:
    return datasets.search(
        member, payload, payload.columns, payload.sort, payload.descending, payload.limit, payload.offset,
        payload.histogram,
    )  # fmt: skip


@router.post("/record")
def record(payload: Query, member: Member, id: str = Param(max_length=60)) -> dict:
    """Every field of one record (the row a person opened), within the same scope rules."""
    data = dataset_for(member, payload.dataset)
    params: dict = {"o": member.org_id, "id": id}
    where = f"{data.org} = %(o)s AND {data.id}::text = %(id)s"
    if member.units is not None:
        where += f" AND {data.scope}"
        params["units"] = member.units
    select = ", ".join(
        f"{datasets.output(f)} AS c{i}" for i, f in enumerate(data.fields.values())
    )
    order = f"ORDER BY {data.time} DESC" if data.time else ""
    row = datasets.run(
        lambda c: c.execute(
            f"SELECT {select} FROM {data.source} WHERE {where} {order} LIMIT 1", params
        ).fetchone()
    )
    if not row:
        raise HTTPException(404, {"code": "not_found"})
    return {
        "record": {
            f.name: datasets.cell(row[f"c{i}"])
            for i, f in enumerate(data.fields.values())
        }
    }


@router.post("/field")
def field_stats(payload: Stats, member: Member) -> dict:
    data = dataset_for(member, payload.dataset)
    f = resolve(data, payload.field)
    if not f:
        raise HTTPException(422, {"code": "unknown_field", "detail": payload.field})
    plan = datasets.Plan(member, payload)
    base = f"FROM {data.source} WHERE {plan.sql}"
    column = datasets.output(f)

    def read(cursor):
        extra = (
            f", min({f.sql}) AS low, max({f.sql}) AS high, round(avg({f.sql})::numeric, 2) AS mean"
            if f.type == "number"
            else ""
        )
        row = cursor.execute(
            f"SELECT count(*) AS total, count({f.sql}) AS present, count(DISTINCT {f.sql}) AS uniques{extra} {base}",
            plan.params,
        ).fetchone()
        top = (
            cursor.execute(
                f"""SELECT {column} AS value, count(*) AS n {base} AND {f.sql} IS NOT NULL
                    GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10""",
                plan.params,
            ).fetchall()
            if f.group
            else []
        )
        return {
            **{k: datasets.number(v) for k, v in row.items()},
            "top": [{"value": datasets.cell(r["value"]), "n": r["n"]} for r in top],
        }

    return {"field": f.name, "type": f.type, **datasets.run(read)}


@router.post("/aggregate")
def chart(payload: Aggregate, member: Member) -> dict:
    return datasets.aggregate(member, payload)


def safe_cell(value) -> str:
    text = "" if value is None else str(value)
    # A spreadsheet runs a cell that starts with these; logs are written by outsiders.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.post("/export")
def export(payload: Search, member: Member) -> Response:
    dataset_for(member, payload.dataset)
    got = datasets.search(
        member,
        payload,
        payload.columns,
        payload.sort,
        payload.descending,
        EXPORT_ROWS,
        0,
    )
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(got["columns"])
    for row in got["rows"]:
        writer.writerow([safe_cell(row[c]) for c in got["columns"]])
    write_event(
        member.org_id, "security", "data.exported", f"{member.username} exported {len(got['rows'])} rows of {payload.dataset}",
        level="security", actor=member.username, details={"dataset": payload.dataset, "rows": len(got["rows"])},
    )  # fmt: skip
    return Response(
        "\ufeff" + out.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="nazar-{payload.dataset}.csv"',
            "X-Total-Rows": str(got["total"]),
            "X-Truncated": str(got["total"] > len(got["rows"])).lower(),
            "Cache-Control": "no-store",
        },
    )


# ---------- universal search ----------


def as_query(text: str, data) -> str:
    """A bare address searches the address fields; anything else is NQL, or a phrase when it does not parse."""
    try:
        ip_network(text, strict=False)
        ips = [f.name for f in data.fields.values() if f.type == "ip"]
        return " OR ".join([*(f"{name}:{text}" for name in ips), nql.quote(text)])
    except ValueError:
        pass
    try:
        nql.compile_query(text, datasets.catalog(data), data.text)
        return text
    except nql.NqlError:
        return nql.quote(text)


@router.get("/universal")
def universal(
    member: Member,
    q: str = Param(min_length=2, max_length=200),
    last: Literal["24h", "7d", "30d", "90d"] = "30d",
    workspace: Literal["system", "blue", "red", "ai"] | None = None,
) -> dict:
    text = q.strip()
    allowed = [
        d
        for d in DATASETS.values()
        if d.key not in ("availability", "ai_models")
        and member.can(d.module, "view")
        and (not workspace or d.key in datasets.WORKSPACE_DATASETS[workspace])
    ]

    def one(data) -> dict:
        try:
            got = datasets.search(
                member, Query(dataset=data.key, query=as_query(text, data), time=TimeRange(last=last)),
                [], None, True, 5, 0,
            )  # fmt: skip
            return {
                "dataset": data.key,
                "total": got["total"],
                "rows": got["rows"],
                "columns": got["columns"],
            }
        except HTTPException as error:
            code = (
                error.detail.get("code") if isinstance(error.detail, dict) else "error"
            )
            return {
                "dataset": data.key,
                "total": None,
                "rows": [],
                "columns": [],
                "error": code,
            }

    with ThreadPoolExecutor(max_workers=4) as pool:
        groups = list(pool.map(carried(one), allowed))
    if member.can("dashboards", "view"):
        rows = datasets.run(
            lambda c: c.execute(
                """SELECT id::text AS _id, name, category FROM custom_dashboards
                   WHERE org_id = %(o)s AND deleted_at IS NULL AND (visibility = 'org' OR created_by = %(a)s)
                     AND (%(w)s::text IS NULL OR workspace = %(w)s) AND name ILIKE %(q)s ORDER BY updated_at DESC LIMIT 5""",
                {
                    "o": member.org_id,
                    "a": member.actor_id,
                    "q": f"%{nql.like(text)}%",
                    "w": workspace,
                },
            ).fetchall()
        )
        groups.append(
            {
                "dataset": "dashboards",
                "total": len(rows),
                "rows": rows,
                "columns": ["name", "category"],
            }
        )
    if member.can("iam", "view") and member.units is None:
        rows = datasets.run(
            lambda c: c.execute(
                """SELECT a.id::text AS _id, a.username, concat_ws(' ', a.first_name, a.last_name) AS name
                   FROM memberships m JOIN local_accounts a ON a.id = m.account_id
                   WHERE m.org_id = %(o)s AND (a.username ILIKE %(q)s OR concat_ws(' ', a.first_name, a.last_name) ILIKE %(q)s)
                   ORDER BY 2 LIMIT 5""",
                {"o": member.org_id, "q": f"%{nql.like(text)}%"},
            ).fetchall()
        )
        groups.append(
            {
                "dataset": "users",
                "total": len(rows),
                "rows": rows,
                "columns": ["username", "name"],
            }
        )
    return {"q": text, "last": last, "groups": groups}


# ---------- saved searches ----------


class SavedInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=120)]
    shared: bool = False
    body: Search


@router.get("/saved")
def saved(member: Member) -> dict:
    rows = datasets.run(
        lambda c: c.execute(
            """SELECT s.id, s.name, s.shared, s.body, s.owner_id = %(a)s AS mine, a.username AS owner
               FROM saved_searches s JOIN local_accounts a ON a.id = s.owner_id
               WHERE s.org_id = %(o)s AND (s.owner_id = %(a)s OR s.shared) ORDER BY lower(s.name) LIMIT 300""",
            {"o": member.org_id, "a": member.actor_id},
        ).fetchall()
    )
    return {
        "searches": [
            r for r in rows if member.can(DATASETS[r["body"]["dataset"]].module, "view")
        ]
    }


@router.post("/saved", status_code=201)
def save_search(payload: SavedInput, member: Member) -> dict:
    datasets.Plan(member, payload.body)  # only a search that runs can be saved
    new = uuid4()
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            if (
                cursor.execute(
                    "SELECT count(*) AS n FROM saved_searches WHERE org_id = %s AND owner_id = %s",
                    (member.org_id, member.actor_id),
                ).fetchone()["n"]
                >= 200
            ):
                raise HTTPException(409, {"code": "too_many"})
            cursor.execute(
                "INSERT INTO saved_searches (org_id, id, owner_id, name, shared, body) VALUES (%s, %s, %s, %s, %s, %s)",
                (member.org_id, new, member.actor_id, payload.name, payload.shared,
                 Jsonb(json.loads(payload.body.model_dump_json()))),
            )  # fmt: skip
    except UniqueViolation as error:
        raise HTTPException(409, {"code": "duplicate_name"}) from error
    except psycopg.Error as error:
        raise HTTPException(503, {"code": "database_unavailable"}) from error
    return {"id": new}


@router.delete("/saved/{search_id}", status_code=204)
def delete_search(search_id: UUID, member: Member) -> None:
    try:
        with connect_postgres() as connection:
            gone = connection.execute(
                "DELETE FROM saved_searches WHERE org_id = %s AND id = %s AND owner_id = %s",
                (member.org_id, search_id, member.actor_id),
            ).rowcount
    except psycopg.Error as error:
        raise HTTPException(503, {"code": "database_unavailable"}) from error
    if not gone:
        raise HTTPException(404, {"code": "not_found"})
