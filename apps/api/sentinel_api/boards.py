"""Dashboards (`/dashboards`): the library, the panels' data, the builder and the attention ranking."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from fastapi import Query as Param
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from . import dashboard_api, datasets, metrics, priority, sources
from . import pulse as pulses
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .cache import cached
from .board_templates import TEMPLATES, WORKSPACES, template
from .datasets import Aggregate, Filter, Metric, TimeRange
from .inventory import Member, Membership
from .storage import carried, connect_postgres


class BoardRoute(BoundedBodyRoute):
    limit = 256 * 1024  # a dashboard with 40 panels and its queries


router = APIRouter(
    prefix="/dashboards",
    tags=["dashboards"],
    route_class=BoardRoute,
    dependencies=[Depends(no_cache)],
)
MAX_PANELS = 40
MAX_BOARDS = 3000
KEEP_VERSIONS = 50
TRASH_DAYS = 30
Short = Annotated[str, Field(max_length=60)]
Viz = Literal[
    "stat", "gauge", "line", "area", "stacked", "bars", "hbar", "donut", "treemap", "heatmap", "sankey", "table", "state", "map", "progress", "advice", "bars3d"]  # fmt: skip
NEEDS_GROUPS = {
    "state": 1,
    "map": 1,
    "progress": 1,
    "hbar": 1,
    "donut": 1,
    "treemap": 1,
    "heatmap": 2,
    "bars3d": 2,
    "sankey": 2,
}
OVER_TIME = {"line", "area", "stacked", "bars", "state"}
Workspace = Literal["system", "blue", "red", "ai"]


class Panel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, Field(min_length=1, max_length=40)]
    type: Literal["query", "source", "metrics", "advice", "posture"] = "query"
    title: str | dict[Literal["uz", "ru", "en"], str]
    viz: Viz
    x: Annotated[int, Field(ge=0, le=23)] = 0
    y: Annotated[int, Field(ge=0, le=400)] = 0
    w: Annotated[int, Field(ge=2, le=24)] = 8
    h: Annotated[int, Field(ge=2, le=40)] = 8
    # Built-in data sets
    dataset: Short = ""
    query: Annotated[str, Field(max_length=2000)] = ""
    metric: Metric = Metric()
    by: Annotated[list[Short], Field(max_length=2)] = []
    over_time: bool = False
    limit: Annotated[int, Field(ge=1, le=100)] = 10
    columns: Annotated[list[Short], Field(max_length=20)] = []
    sort: Short | None = None
    ascending: bool = False
    all_time: bool = (
        False  # current state (open findings) rather than what happened in the window
    )
    # Server metrics from Prometheus
    series: (
        Literal[
            "traffic", "cpu_ram", "resources", "gpu", "servers",
            "interfaces", "storage", "hardware", "services", "containers", "gpus",
        ]
        | None
    ) = None  # fmt: skip
    # An external data source and its stored statement
    source_id: UUID | None = None
    statement: Annotated[str, Field(max_length=4000)] = ""
    # Display
    unit: Annotated[str, Field(max_length=12)] = ""
    warn: float | None = None
    critical: float | None = None
    good: Literal["up", "down"] | None = None
    pinned: bool = False
    icon: Annotated[str, Field(pattern=r"^[a-z]{0,20}$")] = ""
    tint: Literal["", "blue", "teal", "amber", "red", "purple", "green"] = ""

    @model_validator(mode="after")
    def shape(self):
        title = (
            [self.title] if isinstance(self.title, str) else list(self.title.values())
        )
        if not title or any(not 1 <= len(t) <= 120 for t in title):
            raise ValueError("title")
        if self.x + self.w > 24:
            raise ValueError("width")
        if (
            self.type == "query"
            and self.viz != "table"
            and len(self.by) < NEEDS_GROUPS.get(self.viz, 0)
        ):
            raise ValueError("groups")
        if self.type == "metrics" and not self.series:
            raise ValueError("series")
        if self.type == "source" and (not self.source_id or not self.statement.strip()):
            raise ValueError("source")
        return self


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    last: Annotated[
        str,
        Field(
            pattern=r"^(5m|15m|30m|1h|3h|6h|12h|24h|7d|30d|90d|today|yesterday|week|month)$"
        ),
    ] = "24h"
    refresh: Literal[0, 5, 10, 30, 60, 300, 900] = 60
    filters: Annotated[list[Filter], Field(max_length=20)] = []


class BoardInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=120)]
    description: Annotated[str, Field(max_length=500)] = ""
    category: Annotated[str, Field(pattern=r"^[a-z_-]{2,40}$")] = "custom"
    folder: Annotated[str, Field(max_length=80)] = ""
    tags: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=30)]], Field(max_length=12)
    ] = []
    visibility: Literal["private", "org"] = "private"
    workspace: Workspace = "system"
    layout: Annotated[list[Panel], Field(max_length=MAX_PANELS)] = []
    settings: Settings = Settings()


class BoardUpdate(BoardInput):
    workspace: Workspace | None = None  # type: ignore[assignment]  # left out: it stays where it is
    version: int
    locked: bool = False


def fail(status: int, code: str, **more) -> HTTPException:
    return HTTPException(
        status, {"code": code, **more}, headers={"Cache-Control": "no-store"}
    )


def database(work):
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            return work(cursor)
    except psycopg.Error as error:
        raise fail(503, "database_unavailable") from error


# ---------- older layouts ----------

_OLD = {
    "events_timeline": {"dataset": "events", "over_time": True, "title": {"uz": "Hodisalar", "en": "Events", "ru": "События"}},
    "open_incidents": {"dataset": "incidents", "query": "incident.active:true", "title": {"uz": "Ochiq insidentlar", "en": "Open incidents", "ru": "Открытые инциденты"}},
    "attackers": {"dataset": "events", "query": "event.family:attack", "metric": {"op": "unique", "field": "source.ip"}, "title": {"uz": "Hujum manbalari", "en": "Attack sources", "ru": "Источники атак"}},
    "log_sources": {"dataset": "logs", "metric": {"op": "unique", "field": "device.name"}, "title": {"uz": "Log manbalari", "en": "Log sources", "ru": "Источники журналов"}},
    "attacks_severity": {"dataset": "events", "query": "event.family:attack", "by": ["severity"], "title": {"uz": "Hujumlar darajasi", "en": "Attacks by severity", "ru": "Атаки по уровню"}},
    "vulns_severity": {"dataset": "vulnerabilities", "query": "finding.active:true", "by": ["severity"], "all_time": True, "title": {"uz": "Zaifliklar darajasi", "en": "Vulnerabilities by severity", "ru": "Уязвимости по уровню"}},
    "posture": {"type": "posture", "viz": "gauge", "good": "up", "warn": 85, "critical": 60, "title": {"uz": "Xavfsizlik ko‘rsatkichi", "en": "Security posture", "ru": "Уровень защищённости"}},
    "automation_rules": {"dataset": "automation_rules", "query": "rule.enabled:true", "title": {"uz": "Faol SOAR qoidalari", "en": "Active SOAR rules", "ru": "Активные правила SOAR"}},
    "active_playbooks": {"dataset": "playbook_runs", "all_time": True, "title": {"uz": "Boshlangan playbooklar", "en": "Playbooks started", "ru": "Запущенные плейбуки"}},
    "risk_assets": {"dataset": "vulnerabilities", "query": "finding.active:true", "by": ["device.name"], "all_time": True, "title": {"uz": "Xavfli qurilmalar", "en": "Risky assets", "ru": "Рискованные активы"}},
}  # fmt: skip
# Figures of the first dashboard studio that no ready dashboard draws.
EXTRA_PANELS = {
    "blue": ("posture", "automation_rules", "active_playbooks", "attacks_severity")
}
_SIZE = {"sm": 6, "md": 12, "lg": 24}


def upgrade(layout: list[dict]) -> list[dict]:
    """Widgets saved by the first dashboard studio, as panels of this engine (the row is not rewritten)."""
    out, x, y = [], 0, 0
    for item in layout:
        if "widget" not in item:
            out.append(item)
            continue
        spec = _OLD.get(item["widget"])
        if not spec:
            continue
        w = _SIZE.get(item.get("size", "md"), 12)
        if x + w > 24:
            x, y = 0, y + 8
        viz = {
            "line": "line",
            "table": "hbar",
            "stat": "stat",
            "donut": "donut",
            "gauge": "gauge",
        }.get(item["viz"], "bars" if spec.get("over_time") else "hbar")
        out.append(
            {
                "type": "query",
                **spec,
                "id": item["id"],
                "viz": viz,
                "x": x,
                "y": y,
                "w": w,
                "h": 8,
            }
        )
        x += w
    return out


# ---------- access ----------


def readable(member: Membership, layout: list[dict]) -> bool:
    """At least one panel's data must be open to this person."""
    return not layout or any(
        p.get("type") == "source"
        or (p.get("type") == "posture" and member.can("siem", "view"))
        or (
            p.get("type") == "metrics"
            and (member.can("monitoring", "view") or member.can("ai", "view"))
        )
        or (
            p.get("dataset") in datasets.DATASETS
            and member.can(datasets.DATASETS[p["dataset"]].module, "view")
        )
        for p in layout
    )


COLUMNS = """d.id, d.name, d.description, d.category, d.folder, d.tags, d.visibility, d.workspace, d.layout, d.settings, d.version,
    d.locked, d.archived_at, d.deleted_at, d.created_at, d.updated_at, d.created_by, o.username AS owner"""


def load(member: Membership, board_id: str, trash: bool = False) -> dict:
    if board_id.startswith("tpl:"):
        got = template(board_id[4:])
        if not got or not readable(member, got["layout"]):
            raise fail(404, "not_found")
        return {
            **got,
            "template": True,
            "can_edit": False,
            "version": 0,
            "visibility": "org",
            "tags": [],
            "folder": "",
        }
    try:
        key = UUID(board_id)
    except ValueError as error:
        raise fail(404, "not_found") from error
    row = database(
        lambda c: c.execute(
            f"""SELECT {COLUMNS} FROM custom_dashboards d LEFT JOIN local_accounts o ON o.id = d.created_by
                WHERE d.org_id = %s AND d.id = %s AND (d.visibility = 'org' OR d.created_by = %s)
                  {"" if trash else "AND d.deleted_at IS NULL"}""",
            (member.org_id, key, member.actor_id),
        ).fetchone()
    )
    if not row:
        raise fail(404, "not_found")
    row["layout"] = upgrade(row["layout"])
    if not readable(member, row["layout"]):
        raise fail(404, "not_found")
    return {
        **row,
        "template": False,
        "can_edit": may_edit(member, row),
        "signals": priority.signals_of(row["layout"]),
    }


def may_edit(member: Membership, row: dict) -> bool:
    if not member.can("dashboards", "edit"):
        return False
    return (
        row["created_by"] == member.actor_id
        or (not row["locked"] and member.can("dashboards", "manage"))
        or member.role == "admin"
    )


def editable(member: Membership, board_id: str, trash: bool = False) -> dict:
    row = load(member, board_id, trash)
    if row["template"]:
        raise fail(409, "template_readonly")
    if not row["can_edit"]:
        raise fail(403, "not_owner")
    return row


# ---------- panel data ----------


class View(BaseModel):
    """What the screen adds to the stored dashboard: its time range and its filters."""

    model_config = ConfigDict(extra="forbid")

    time: TimeRange = TimeRange()
    filters: Annotated[list[Filter], Field(max_length=30)] = []
    panels: (
        Annotated[
            list[Annotated[str, Field(max_length=40)]], Field(max_length=MAX_PANELS)
        ]
        | None
    ) = None
    workspace: Workspace | None = None
    page: Annotated[int, Field(ge=0, le=1000)] = 0  # of table panels
    size: Annotated[int, Field(ge=1, le=100)] | None = None


class Preview(BaseModel):
    model_config = ConfigDict(extra="forbid")

    panel: Panel
    workspace: Workspace | None = None
    time: TimeRange = TimeRange()
    filters: Annotated[list[Filter], Field(max_length=30)] = []


def metric_panel(member: Membership, panel: Panel, view: View) -> dict:
    if not member.can("monitoring", "view") and not member.can("ai", "view"):
        raise fail(403, "permission_denied", module="monitoring")
    if member.units is not None:
        raise fail(403, "scope_not_supported")
    start, end = view.time.window()
    skipped = [f.field for f in view.filters if f.enabled]
    if panel.series == "servers" and panel.viz == "hbar":
        rows = [
            {"k": [r["name"]], "v": r["cpu"]}
            for r in metrics.load(member)
            if r["cpu"] is not None
        ][: panel.limit]
        return {
            "kind": "chart", "rows": rows, "total": None, "records": len(rows), "from": start, "to": end,
            "ignored": skipped, "took_ms": 0, "latest": end if rows else None,
        }  # fmt: skip
    if panel.viz in ("stat", "gauge") and panel.series in metrics.RANGES:
        now = metrics.series(
            member, panel.series, end.timestamp() - 600, end.timestamp(), 60
        )
        value = next((r["v"] for r in reversed(now) if r["v"] is not None), None)
        return {
            "kind": "chart", "rows": [], "total": value, "records": len(now), "from": start, "to": end,
            "bucket": None, "ignored": skipped, "took_ms": 0,
        }  # fmt: skip
    if panel.series == "resources" and panel.viz in ("hbar", "progress"):
        # The latest value of each resource, in a fixed order; what nobody exports is simply not listed.
        latest = {
            r["k"]: r["v"]
            for r in metrics.series(
                member, "resources", end.timestamp() - 600, end.timestamp(), 60
            )
            if r["v"] is not None
        }
        rows = [
            {"k": [name], "v": latest.get(name)}
            for name in ("GPU", "CPU", "RAM", "VRAM")
        ]
        return {
            "kind": "chart", "rows": rows, "total": None, "records": len(latest), "from": start, "to": end,
            "ignored": skipped, "took_ms": 0, "latest": end,
        }  # fmt: skip
    if panel.series == "servers" or panel.series in metrics.TABLES:
        if panel.series == "servers":
            columns = [
                "server.name",
                "server.cpu",
                "server.memory",
                "server.disk",
                "status",
            ]
            rows = [
                {
                    "_id": r["instance"], "server.name": r["name"], "server.cpu": r["cpu"], "server.memory": r["memory"],
                    "server.disk": r["disk"], "status": "online" if r["up"] else "offline",
                }
                for r in metrics.load(member)
            ]  # fmt: skip
        else:
            columns, rows = metrics.table(member, panel.series, 100)
        return {
            "kind": "table", "columns": columns, "rows": rows, "total": len(rows),
            "from": start, "to": end, "ignored": skipped, "took_ms": 0,
        }  # fmt: skip
    # Whole steps, so that samples of two refreshes land on the same places.
    step = int(max(datasets.bucket_seconds(start, end, 120), 30))
    rows = metrics.series(
        member,
        panel.series,
        start.timestamp() // step * step,
        end.timestamp() // step * step,
        step,
    )
    points = [{**r, "t": datetime.fromtimestamp(r["t"], UTC)} for r in rows]
    values = [r["v"] for r in rows if r["v"] is not None]
    return {
        "kind": "chart", "rows": points, "total": values[-1] if values else None, "records": len(values), "from": start, "to": end,
        "bucket": step, "ignored": skipped, "took_ms": 0, "latest": points[-1]["t"] if points else None,
    }  # fmt: skip


def panel_data(member: Membership, panel: Panel, view: View) -> dict:
    if (
        panel.type != "query"
    ):  # advice is personal, metrics and external sources have their own limits
        return fresh_panel(member, panel, view)
    # Where the panel stands and what it is called do not change its numbers.
    what = panel.model_dump_json(exclude={"id", "title", "x", "y", "w", "h", "pinned", "icon", "tint"})  # fmt: skip
    asked = view.model_dump_json(exclude={"panels", "workspace"})
    return cached(member, "panel", lambda: fresh_panel(member, panel, view), what, asked)  # fmt: skip


def fresh_panel(member: Membership, panel: Panel, view: View) -> dict:
    if panel.type == "source":
        return {
            "kind": "source",
            **sources.run_saved(member, panel.source_id, panel.statement),
        }
    if panel.type == "posture":
        if not member.can("siem", "view"):
            raise fail(403, "permission_denied", module="siem")
        if member.units is not None:
            raise fail(403, "scope_not_supported")
        score, (start, end) = (
            dashboard_api.security(member)["posture"]["score"],
            view.time.window(),
        )
        return {
            "kind": "chart", "rows": [], "total": score, "records": 1, "from": start, "to": end,
            "bucket": None, "ignored": [f.field for f in view.filters if f.enabled], "took_ms": 0,
        }  # fmt: skip
    if panel.type == "advice":
        return {"kind": "advice", **ranked(member, view.workspace, 6)}
    if panel.type == "metrics":
        return metric_panel(member, panel, view)
    time = view.time
    if panel.all_time:
        now = datetime.now(UTC)
        time = TimeRange(start=now - timedelta(days=399), end=now)
    if panel.viz == "table":
        got = datasets.search(
            member, datasets.Query(dataset=panel.dataset, query=panel.query, filters=view.filters, time=time, real=True),
            panel.columns, panel.sort, not panel.ascending, view.size or panel.limit, view.page * (view.size or panel.limit), lenient=True,
        )  # fmt: skip
        return {"kind": "table", **got}
    got = datasets.aggregate(
        member,
        Aggregate(
            dataset=panel.dataset, query=panel.query, filters=view.filters, time=time, real=True, metric=panel.metric,
            by=panel.by, over_time=panel.viz in OVER_TIME, limit=panel.limit, ascending=panel.ascending,
            compare=panel.viz == "stat" and not panel.all_time,
        ),
        lenient=True,
    )  # fmt: skip
    return {"kind": "chart", **got}


def problem(error: HTTPException) -> dict:
    detail = error.detail if isinstance(error.detail, dict) else {"code": "error"}
    return {"error": {"status": error.status_code, **detail}}


def draw(member: Membership, layout: list[dict], view: View) -> dict[str, dict]:
    """Every requested panel on its own: one that fails answers with its error and the rest still draw."""
    wanted = [p for p in layout if view.panels is None or p["id"] in view.panels]

    def one(raw: dict) -> dict:
        try:
            return panel_data(member, Panel.model_validate(raw), view)
        except ValidationError:
            return {"error": {"status": 422, "code": "broken_panel"}}
        except HTTPException as error:
            return problem(error)

    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(
            zip([p["id"] for p in wanted], pool.map(carried(one), wanted), strict=True)
        )


@router.post("/panels/query")
def preview(payload: Preview, member: Member) -> dict:
    check_sources(member, [payload.panel])
    return panel_data(
        member,
        payload.panel,
        View(time=payload.time, filters=payload.filters, workspace=payload.workspace),
    )


def check_sources(
    member: Membership, layout: list[Panel], known: list[dict] | None = None
) -> None:
    """Writing a statement for an external source is its own right; keeping one that is already there is not."""
    kept = {(str(p.get("source_id")), p.get("statement")) for p in known or []}
    for panel in layout:
        if (
            panel.type == "source"
            and (str(panel.source_id), panel.statement) not in kept
            and not member.can("datasources", "execute")
        ):
            raise fail(403, "permission_denied", module="datasources", action="execute")
        if panel.type == "query":
            dataset = datasets.dataset_for(member, panel.dataset)
            datasets.Plan(
                member, datasets.Query(dataset=panel.dataset, query=panel.query)
            )
            for name in [
                *panel.by,
                *panel.columns,
                *([panel.metric.field] if panel.metric.field else []),
            ]:
                if not datasets.resolve(dataset, name):
                    raise fail(422, "unknown_field", detail=name)


# ---------- library ----------


def facts_and_weights(member: Membership) -> tuple[dict, dict]:
    row = database(
        lambda c: c.execute(
            "SELECT weights FROM dashboard_priority WHERE org_id = %s", (member.org_id,)
        ).fetchone()
    )
    return cached(member, "signals", lambda: priority.collect(member)), row[
        "weights"
    ] if row else priority.WEIGHTS


def marks_of(member: Membership) -> dict[str, dict]:
    rows = database(
        lambda c: c.execute(
            """SELECT board, favorite, views, viewed_at, snoozed_until, useful, shown_score, shown_at
               FROM dashboard_marks WHERE org_id = %s AND account_id = %s""",
            (member.org_id, member.actor_id),
        ).fetchall()
    )
    return {r["board"]: r for r in rows}


def rank(member: Membership, boards: list[dict]) -> list[dict]:
    facts, weights = facts_and_weights(member)
    marks, now = marks_of(member), datetime.now(UTC)
    moved = []
    for board in boards:
        mark = marks.get(str(board["id"]), {})
        liked = 1.0 if mark.get("favorite") else min((mark.get("views") or 0) / 10, 0.7)
        if mark.get("useful") is False:
            liked = 0.0
        got = priority.score(board["signals"], facts, weights, liked)
        shown = priority.steady(
            mark.get("shown_score"), mark.get("shown_at"), got["score"], now
        )
        if shown != mark.get("shown_score"):
            moved.append((member.org_id, member.actor_id, str(board["id"]), shown, now))
        board["priority"] = {**got, "score": shown, "level": priority.level(shown)}
        board["mark"] = {
            "favorite": bool(mark.get("favorite")),
            "views": mark.get("views") or 0,
            "viewed_at": mark.get("viewed_at"),
            "snoozed_until": mark.get("snoozed_until"),
            "useful": mark.get("useful"),
        }
    if moved:
        database(
            lambda c: c.executemany(
                """INSERT INTO dashboard_marks (org_id, account_id, board, shown_score, shown_at)
                   VALUES (%s, %s, %s, %s, %s) ON CONFLICT (org_id, account_id, board)
                   DO UPDATE SET shown_score = EXCLUDED.shown_score, shown_at = EXCLUDED.shown_at""",
                moved,
            )
        )
    return boards


def words(value) -> str:
    return " ".join(value.values()) if isinstance(value, dict) else str(value or "")


Section = Literal[
    "recommended",
    "all",
    "mine",
    "favorites",
    "recent",
    "shared",
    "templates",
    "archived",
    "trash",
]


@router.get("")
def library(
    member: Member,
    section: Section = "all",
    workspace: Workspace | None = None,
    q: str = Param("", max_length=100),
    category: str = Param("", max_length=40),
    folder: str = Param("", max_length=80),
    limit: int = Param(48, ge=1, le=200),
    offset: int = Param(0, ge=0, le=MAX_BOARDS),
) -> dict:
    where = {
        "archived": "d.archived_at IS NOT NULL AND d.deleted_at IS NULL",
        "trash": "d.deleted_at IS NOT NULL AND d.created_by = %(a)s",
    }.get(section, "d.archived_at IS NULL AND d.deleted_at IS NULL")
    rows = database(
        lambda c: c.execute(
            f"""SELECT {COLUMNS} FROM custom_dashboards d LEFT JOIN local_accounts o ON o.id = d.created_by
                WHERE d.org_id = %(o)s AND (d.visibility = 'org' OR d.created_by = %(a)s) AND {where}
                ORDER BY d.updated_at DESC LIMIT {MAX_BOARDS}""",
            {"o": member.org_id, "a": member.actor_id},
        ).fetchall()
    )
    boards = []
    for row in rows:
        row["layout"] = upgrade(row["layout"])
        if readable(member, row["layout"]):
            boards.append(
                {
                    **row,
                    "template": False,
                    "can_edit": may_edit(member, row),
                    "signals": priority.signals_of(row["layout"]),
                }
            )
    if section not in ("archived", "trash", "mine", "shared"):
        boards += [
            {
                **t,
                "template": True,
                "can_edit": False,
                "owner": None,
                "folder": "",
                "tags": [],
                "visibility": "org",
                "version": 0,
            }
            for t in (template(key) for key in TEMPLATES)
            if readable(member, t["layout"])
        ]
    if workspace:
        boards = [
            b
            for b in boards
            if workspace in (b.get("workspaces") or [b.get("workspace")])
        ]
    rank(member, boards)
    now = datetime.now(UTC)
    keep = {
        "mine": lambda b: b.get("created_by") == member.actor_id,
        "shared": lambda b: b.get("created_by") != member.actor_id,
        "favorites": lambda b: b["mark"]["favorite"],
        "recent": lambda b: b["mark"]["viewed_at"] is not None,
        "templates": lambda b: b["template"],
        "recommended": lambda b: (
            b["priority"]["reasons"]
            and not (b["mark"]["snoozed_until"] and b["mark"]["snoozed_until"] > now)
        ),
    }.get(section, lambda b: True)
    needle = q.strip().lower()
    found = [
        b
        for b in boards
        if keep(b)
        and (not category or b["category"] == category)
        and (not folder or b["folder"] == folder)
        and (
            not needle
            or needle
            in " ".join(
                [words(b["name"]), words(b["description"]), b["category"], *b["tags"]]
            ).lower()
        )
    ]
    if section == "recent":
        found.sort(key=lambda b: b["mark"]["viewed_at"], reverse=True)
    else:
        found.sort(
            key=lambda b: (
                -b["priority"]["score"],
                not b["mark"]["favorite"],
                len(b["signals"]),
                words(b["name"]).lower(),
            )
        )
    page = found[offset : offset + limit]
    for board in page:
        board["panels"] = len(board["layout"])
        board["datasets"] = sorted(
            {p.get("dataset") or "source" for p in board["layout"]}
        )
        board["shape"] = [
            {"x": p["x"], "y": p["y"], "w": p["w"], "h": p["h"], "viz": p["viz"]}
            for p in board["layout"]
        ]
        del board["layout"]
        board.pop("created_by", None)
    return {
        "dashboards": page,
        "total": len(found),
        "categories": sorted({b["category"] for b in boards}),
        "folders": sorted({b["folder"] for b in boards if b["folder"]}),
        "can_create": member.can("dashboards", "create"),
        "can_export": member.can("dashboards", "export"),
        "can_ask": member.can("ai", "execute"),
    }


def ranked(member: Membership, workspace: str | None, limit: int) -> dict:
    """The few problems to look at first and the dashboard that shows each, for one workspace or for all."""
    boards = [
        t for t in (template(key) for key in TEMPLATES) if readable(member, t["layout"])
    ]
    if workspace:
        boards = [
            b for b in boards if workspace in b["workspaces"] and not b["overview"]
        ]
    now, items, seen = datetime.now(UTC), [], set()
    # Specific dashboards first: an overview repeats what the others already say.
    for board in sorted(
        rank(member, boards),
        key=lambda b: (-b["priority"]["score"], b["overview"], len(b["signals"])),
    ):
        got = board["priority"]
        main = board["signals"][0]
        snoozed = board["mark"]["snoozed_until"]
        if (
            not got["reasons"]
            or main in seen
            or (snoozed and snoozed > now)
            or got["score"] < 25
        ):
            continue
        seen.add(main)
        items.append(
            {
                "id": board["id"],
                "name": board["name"],
                "category": board["category"],
                **got,
            }
        )
        if len(items) == limit:
            break
    return {
        "items": items,
        "checked": sorted({s for b in boards for s in b["signals"]}),
        "unavailable": sorted(
            {s for b in boards for s in b["priority"]["unavailable"]}
        ),
        "generated_at": now,
        "method": "rules",
    }


@router.get("/attention")
def attention(
    member: Member,
    workspace: Workspace | None = None,
    limit: int = Param(5, ge=1, le=10),
) -> dict:
    return ranked(member, workspace, limit)


@router.get("/pulse")
def pulse(member: Member, workspace: Workspace) -> dict:
    """Coverage and freshness beside the first dashboard of a workspace."""
    return pulses.read(member, workspace)


@router.get("/catalog")
def catalog(member: Member, workspace: Workspace) -> dict:
    """Ready panels of one workspace for the builder: everything its dashboards draw, each once."""
    found: dict[str, dict] = {}
    extra = [
        {**p, "id": k, "w": 6, "h": 8}
        for k, p in _OLD.items()
        if k in EXTRA_PANELS.get(workspace, ())
    ]
    boards = [template(key) for key in TEMPLATES if workspace in WORKSPACES[key]]
    for panel in [*(p for b in boards for p in b["layout"]), *extra]:
        if panel.get("type", "query") != "query" or member.can(
            datasets.DATASETS[panel["dataset"]].module, "view"
        ):
            found.setdefault(
                json.dumps(
                    [
                        panel["title"]["en"],
                        panel.get("viz"),
                        panel.get("query"),
                        panel.get("series"),
                    ]
                ),
                {
                    "viz": "stat",
                    "type": "query",
                    **{k: v for k, v in panel.items() if k not in ("x", "y", "id")},
                },
            )
    return {"panels": list(found.values())}


@router.get("/priority/weights")
def get_weights(member: Member) -> dict:
    row = database(
        lambda c: c.execute(
            "SELECT weights FROM dashboard_priority WHERE org_id = %s", (member.org_id,)
        ).fetchone()
    )
    return {
        "weights": row["weights"] if row else priority.WEIGHTS,
        "defaults": priority.WEIGHTS,
    }


@router.put("/priority/weights")
def set_weights(payload: dict[str, int], member: Member) -> dict:
    try:
        weights = priority.clean_weights(payload)
    except ValueError as error:
        raise fail(422, "bad_weights") from error
    database(
        lambda c: c.execute(
            """INSERT INTO dashboard_priority (org_id, weights) VALUES (%s, %s)
               ON CONFLICT (org_id) DO UPDATE SET weights = EXCLUDED.weights""",
            (member.org_id, Jsonb(weights)),
        )
    )
    log(member, "dashboard.weights", "Dashboard priority weights changed")
    return {"weights": weights}


# ---------- one dashboard ----------


def log(member: Membership, event: str, text: str, **details) -> None:
    write_event(
        member.org_id, "system", event, text, actor=member.username, details=details
    )


@router.get("/{board_id}")
def get_board(board_id: str, member: Member) -> dict:
    row = load(member, board_id)
    row.pop("created_by", None)
    mark = marks_of(member).get(str(row["id"]), {})
    return {
        **row,
        "favorite": bool(mark.get("favorite")),
        "can_create": member.can("dashboards", "create"),
    }


@router.post("/{board_id}/panels/data")
def board_data(board_id: str, payload: View, member: Member) -> dict:
    board = load(member, board_id)
    payload.workspace = payload.workspace or board["workspace"]
    return {
        "panels": draw(member, board["layout"], payload),
        "at": datetime.now(UTC),
    }


def dump(layout: list[Panel]) -> list[dict]:
    return [json.loads(p.model_dump_json()) for p in layout]


def unique_ids(layout: list[Panel]) -> None:
    if len({p.id for p in layout}) != len(layout):
        raise fail(422, "duplicate_panel")


@router.post("", status_code=201)
def create_board(payload: BoardInput, member: Member) -> dict:
    unique_ids(payload.layout)
    check_sources(member, payload.layout)
    if payload.visibility == "org" and not member.can("dashboards", "share"):
        raise fail(403, "permission_denied", module="dashboards", action="share")
    new = uuid4()

    def work(c):
        if (
            c.execute(
                "SELECT count(*) AS n FROM custom_dashboards WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()["n"]
            >= MAX_BOARDS
        ):
            raise fail(409, "too_many")
        c.execute(
            """INSERT INTO custom_dashboards (org_id, id, name, description, category, folder, tags, visibility,
                   created_by, layout, settings, workspace) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (member.org_id, new, payload.name, payload.description, payload.category, payload.folder, payload.tags,
             payload.visibility, member.actor_id, Jsonb(dump(payload.layout)), Jsonb(json.loads(payload.settings.model_dump_json())), payload.workspace),
        )  # fmt: skip

    database(work)
    log(
        member,
        "dashboard.create",
        f"Dashboard created: {payload.name}",
        panels=len(payload.layout),
    )
    return {"id": new, "version": 1}


class Copy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=120)]
    workspace: Workspace | None = None


@router.post("/{board_id}/copy", status_code=201)
def copy_board(board_id: str, payload: Copy, member: Member) -> dict:
    if not member.can("dashboards", "create"):
        raise fail(403, "permission_denied", module="dashboards", action="create")
    row = load(member, board_id)
    layout = [Panel.model_validate(p) for p in row["layout"]]
    # Panels over data this person cannot read are left out of their copy.
    mine = [
        p
        for p in layout
        if p.type != "query" or member.can(datasets.DATASETS[p.dataset].module, "view")
    ]
    check_sources(member, mine, row["layout"])
    new = uuid4()
    database(
        lambda c: c.execute(
            """INSERT INTO custom_dashboards (org_id, id, name, description, category, visibility, created_by, layout, settings, workspace)
               VALUES (%s, %s, %s, %s, %s, 'private', %s, %s, %s, %s)""",
            (
                member.org_id,
                new,
                payload.name,
                "" if row["template"] else row["description"],
                row["category"],
                member.actor_id,
                Jsonb(dump(mine)),
                Jsonb(row["settings"]),
                payload.workspace or row["workspace"],
            ),
        )  # fmt: skip
    )
    log(member, "dashboard.copy", f"Dashboard copied: {payload.name}")
    return {"id": new, "version": 1}


@router.put("/{board_id}")
def update_board(board_id: str, payload: BoardUpdate, member: Member) -> dict:
    current = editable(member, board_id)
    unique_ids(payload.layout)
    check_sources(member, payload.layout, current["layout"])
    if (
        payload.visibility == "org"
        and current["visibility"] != "org"
        and not member.can("dashboards", "share")
    ):
        raise fail(403, "permission_denied", module="dashboards", action="share")
    if (
        payload.locked != current["locked"]
        and current["created_by"] != member.actor_id
        and member.role != "admin"
    ):
        raise fail(403, "not_owner")

    def work(c):
        row = c.execute(
            "SELECT version, name, layout, settings FROM custom_dashboards WHERE org_id = %s AND id = %s FOR UPDATE",
            (member.org_id, current["id"]),
        ).fetchone()
        if not row or row["version"] != payload.version:
            # Someone saved in the meantime: never overwrite their work silently.
            raise fail(409, "changed_elsewhere", version=row and row["version"])
        c.execute(
            """INSERT INTO dashboard_versions (org_id, dashboard_id, version, name, layout, settings, saved_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING""",
            (
                member.org_id,
                current["id"],
                row["version"],
                row["name"],
                Jsonb(row["layout"]),
                Jsonb(row["settings"]),
                member.username,
            ),
        )
        c.execute(
            "DELETE FROM dashboard_versions WHERE org_id = %s AND dashboard_id = %s AND version <= %s",
            (member.org_id, current["id"], row["version"] - KEEP_VERSIONS),
        )
        c.execute(
            """UPDATE custom_dashboards SET name = %s, description = %s, category = %s, folder = %s, tags = %s,
                      visibility = %s, layout = %s, settings = %s, locked = %s, workspace = %s, version = version + 1, updated_at = now()
               WHERE org_id = %s AND id = %s""",
            (payload.name, payload.description, payload.category, payload.folder, payload.tags, payload.visibility,
             Jsonb(dump(payload.layout)), Jsonb(json.loads(payload.settings.model_dump_json())), payload.locked, payload.workspace or current["workspace"],
             member.org_id, current["id"]),
        )  # fmt: skip

    database(work)
    log(
        member,
        "dashboard.update",
        f"Dashboard saved: {payload.name}",
        version=payload.version + 1,
    )
    return {"id": current["id"], "version": payload.version + 1}


class State(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: Literal["active", "archived", "trash"]


@router.put("/{board_id}/state", status_code=204)
def set_state(board_id: str, payload: State, member: Member) -> None:
    row = editable(member, board_id, trash=True)
    database(
        lambda c: c.execute(
            """UPDATE custom_dashboards SET archived_at = CASE WHEN %(s)s = 'archived' THEN now() END,
                      deleted_at = CASE WHEN %(s)s = 'trash' THEN now() END WHERE org_id = %(o)s AND id = %(i)s""",
            {"s": payload.state, "o": member.org_id, "i": row["id"]},
        )
    )
    log(member, "dashboard.state", f"Dashboard {row['name']}: {payload.state}")


@router.delete("/{board_id}", status_code=204)
def delete_board(board_id: str, member: Member) -> None:
    """Removes for good, and only what is already in the recycle bin."""
    row = editable(member, board_id, trash=True)
    if not row["deleted_at"]:
        raise fail(409, "not_in_trash")
    database(
        lambda c: c.execute(
            "DELETE FROM custom_dashboards WHERE org_id = %s AND id = %s",
            (member.org_id, row["id"]),
        )
    )
    log(member, "dashboard.delete", f"Dashboard deleted for good: {row['name']}")


@router.get("/{board_id}/versions")
def versions(board_id: str, member: Member) -> dict:
    row = load(member, board_id)
    if row["template"]:
        return {"versions": []}
    rows = database(
        lambda c: c.execute(
            """SELECT version, name, saved_by, saved_at, jsonb_array_length(layout) AS panels FROM dashboard_versions
               WHERE org_id = %s AND dashboard_id = %s ORDER BY version DESC""",
            (member.org_id, row["id"]),
        ).fetchall()
    )
    return {"current": row["version"], "versions": rows}


@router.post("/{board_id}/versions/{version}/restore")
def restore(board_id: str, version: int, member: Member) -> dict:
    current = editable(member, board_id)
    old = database(
        lambda c: c.execute(
            "SELECT name, layout, settings FROM dashboard_versions WHERE org_id = %s AND dashboard_id = %s AND version = %s",
            (member.org_id, current["id"], version),
        ).fetchone()
    )
    if not old:
        raise fail(404, "not_found")
    # Restoring is itself a new version, so it can be undone.
    return update_board(
        board_id,
        BoardUpdate(
            name=old["name"], description=current["description"], category=current["category"], folder=current["folder"],
            tags=current["tags"], visibility=current["visibility"], locked=current["locked"], version=current["version"],
            layout=[Panel.model_validate(p) for p in upgrade(old["layout"])], settings=Settings.model_validate(old["settings"]),
        ),
        member,
    )  # fmt: skip


@router.get("/{board_id}/export")
def export_board(board_id: str, member: Member) -> dict:
    if not member.can("dashboards", "export"):
        raise fail(403, "permission_denied", module="dashboards", action="export")
    row = load(member, board_id)
    return {
        "nazar_dashboard": 1,
        **{k: row[k] for k in ("name", "description", "category", "tags", "settings")},
        # Statements for external sources stay here: they may describe a private database.
        "layout": [p for p in row["layout"] if p.get("type") != "source"],
    }


class Import(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nazar_dashboard: Literal[1]
    name: str | dict[Literal["uz", "ru", "en"], str]
    description: str | dict[Literal["uz", "ru", "en"], str] = ""
    category: str = "custom"
    workspace: Workspace = "system"
    tags: list[str] = []
    settings: Settings = Settings()
    layout: Annotated[list[Panel], Field(max_length=MAX_PANELS)]


@router.post("/import", status_code=201)
def import_board(payload: Import, member: Member) -> dict:
    first = lambda v: v if isinstance(v, str) else next(iter(v.values()), "")  # noqa: E731
    try:
        board = BoardInput(
            name=first(payload.name), description=first(payload.description),
            category=payload.category if re.fullmatch(r"[a-z_-]{2,40}", payload.category) else "custom",
            tags=payload.tags, settings=payload.settings, layout=payload.layout, workspace=payload.workspace,
        )  # fmt: skip
    except ValidationError as error:
        raise fail(422, "bad_file") from error
    return create_board(board, member)


# ---------- personal marks ----------


def mark(member: Membership, board_id: str, column: str, value) -> None:
    key = str(load(member, board_id)["id"])
    database(
        lambda c: c.execute(
            f"""INSERT INTO dashboard_marks (org_id, account_id, board, {column}) VALUES (%s, %s, %s, %s)
                ON CONFLICT (org_id, account_id, board) DO UPDATE SET {column} = EXCLUDED.{column}""",
            (member.org_id, member.actor_id, key, value),
        )
    )


class Flag(BaseModel):
    model_config = ConfigDict(extra="forbid")

    on: bool


class Snooze(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hours: Annotated[int, Field(ge=0, le=168)]


@router.post("/{board_id}/favorite", status_code=204)
def favorite(board_id: str, payload: Flag, member: Member) -> None:
    mark(member, board_id, "favorite", payload.on)


@router.post("/{board_id}/feedback", status_code=204)
def feedback(board_id: str, payload: Flag, member: Member) -> None:
    mark(member, board_id, "useful", payload.on)


@router.post("/{board_id}/snooze", status_code=204)
def snooze(board_id: str, payload: Snooze, member: Member) -> None:
    mark(
        member,
        board_id,
        "snoozed_until",
        datetime.now(UTC) + timedelta(hours=payload.hours),
    )


@router.post("/{board_id}/view", status_code=204)
def viewed(board_id: str, member: Member) -> None:
    key = str(load(member, board_id)["id"])
    database(
        lambda c: c.execute(
            """INSERT INTO dashboard_marks (org_id, account_id, board, views, viewed_at) VALUES (%s, %s, %s, 1, now())
               ON CONFLICT (org_id, account_id, board) DO UPDATE SET views = dashboard_marks.views + 1, viewed_at = now()""",
            (member.org_id, member.actor_id, key),
        )
    )
