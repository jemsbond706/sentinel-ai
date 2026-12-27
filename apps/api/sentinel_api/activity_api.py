from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from psycopg.rows import dict_row

from . import activity
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/activity",
    tags=["activity log"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

LevelFilter = Annotated[
    list[activity.Level] | None, Query(max_length=len(activity.LEVELS))
]


@router.get("")
def list_events(
    member: Member,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
    level: LevelFilter = None,
    category: Annotated[str | None, Query(pattern=r"^[a-z]{2,20}$")] = None,
    q: Annotated[str, Query(max_length=120)] = "",
    archived: bool = False,
):
    events = activity.read_events(
        member.org_id,
        limit=limit,
        levels=set(level) if level else None,
        category=category,
        query=q.strip(),
        can=member.can,
        archived=archived,
    )
    return {
        "events": events,
        "stats": activity.stats(member.org_id),
        "role": member.role,
    }


@router.get("/integrity")
def integrity(member: Admin) -> dict:
    """Whether the log is still exactly what was written."""
    with connect_postgres() as connection:
        anchors = {r[0] for r in connection.execute("SELECT head FROM activity_anchors WHERE org_id = %s ORDER BY id DESC LIMIT 1", (member.org_id,)).fetchall()}  # fmt: skip
    return activity.verify(member.org_id, anchors)


@router.get("/resets")
def resets(member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT r.id, a.username AS actor, r.bytes_removed, r.occurred_at
               FROM activity_log_resets r LEFT JOIN local_accounts a ON a.id = r.actor_id
               WHERE r.org_id = %s ORDER BY r.id DESC LIMIT 20""",
            (member.org_id,),
        ).fetchall()


@router.delete("", status_code=204)
def clear_log(member: Admin):
    removed = activity.clear(member.org_id)
    # Recorded in PostgreSQL (append-only for this service) and as the first entry of the new file.
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO activity_log_resets (org_id, actor_id, bytes_removed)
               VALUES (%s, %s, %s)""",
            (member.org_id, member.actor_id, removed),
        )
    activity.write_event(
        member.org_id,
        "auth",
        "sign_in.log_cleared",
        f"{member.username} cleared the activity log; the earlier entries were set aside",
        level="security",
        actor=member.username,
        details={"bytes": removed},
    )
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
