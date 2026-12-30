"""Identity and access of one organization (`/iam`): people, roles, structure, sessions, audit.

Limits that hold for every administrator here:
  * nobody changes their own role, scope or status, and nobody hands out a right they do not have;
  * platform operators are managed only by platform operators;
  * the last organization administrator cannot be removed.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.errors import ForeignKeyViolation, UniqueViolation
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator
from redis.exceptions import RedisError

from .board_templates import WORKSPACES
from . import approvals, directory, mfa, permissions
from .activity import write_event
from .auth import BoundedBodyRoute, Mode, no_cache, revoke_sessions, session_index
from .credentials import derive_password, normalize_username, valid_username
from .inventory import Member, Membership
from .platform import one_time_password
from .storage import connect_postgres, connect_redis

router = APIRouter(
    prefix="/iam",
    tags=["iam"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
UnitKind = Literal["regional_office", "branch", "department", "division", "team"]
Text = Annotated[str, Field(max_length=80)]


def fail(status: int, code: str) -> HTTPException:
    return HTTPException(status, {"code": code}, headers={"Cache-Control": "no-store"})


def database(work):
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            return work(cursor)
    except UniqueViolation as error:
        raise fail(409, "duplicate") from error
    except ForeignKeyViolation as error:
        raise fail(409, "in_use") from error
    except psycopg.Error as error:
        raise fail(503, "database_unavailable") from error


def audit(cursor, member: Membership, action: str, target: str, **details) -> None:
    cursor.execute(
        "INSERT INTO iam_audit (org_id, actor, action, target, details) VALUES (%s, %s, %s, %s, %s)",
        (member.org_id, member.username, action, target, Jsonb(details)),
    )


def end_sessions(account_id) -> bool:
    try:
        revoke_sessions(account_id)
        return True
    except RedisError:
        return False


# ---------- myself ----------


@router.get("/me")
def me(member: Member) -> dict:
    row = database(
        lambda c: c.execute(
            """SELECT a.username, a.first_name, a.last_name, a.middle_name, a.email, a.position, a.experience_mode AS mode,
                      a.session_minutes, a.expires_at, m.role, m.role_key, m.scope, m.home_dashboard, m.modules, m.workspaces,
                      r.name AS custom_role, r.dashboard AS custom_dashboard, coalesce(o.display_name, o.slug) AS organization,
                      -- Only demonstration devices: then every figure is one, and the pages say so.
                      EXISTS (SELECT 1 FROM assets s WHERE s.org_id = m.org_id AND s.simulated)
                        AND NOT EXISTS (SELECT 1 FROM assets s WHERE s.org_id = m.org_id AND NOT s.simulated) AS simulated,
                      (SELECT d.workspace FROM custom_dashboards d WHERE d.org_id = m.org_id
                          AND d.id::text = coalesce(m.home_dashboard, r.dashboard)) AS home_workspace
               FROM local_accounts a JOIN memberships m ON m.account_id = a.id JOIN organizations o ON o.id = m.org_id
               LEFT JOIN org_roles r ON r.org_id = m.org_id AND r.id = m.custom_role_id WHERE a.id = %s""",
            (member.actor_id,),
        ).fetchone()
    )
    key = row["role_key"] or ("org_admin" if row["role"] == "admin" else "viewer")
    chosen = row["home_dashboard"] or row["custom_dashboard"] or ""
    home = row["home_dashboard"] or row["custom_dashboard"] or permissions.ROLES[key][1]
    return {
        **{
            k: row[k]
            for k in (
                "username",
                "first_name",
                "last_name",
                "middle_name",
                "email",
                "position",
                "mode",
                "organization",
                "scope",
                "session_minutes",
                "expires_at",
            )
        },
        "role_key": None if row["custom_role"] else key,
        "role_name": row["custom_role"],
        "home_dashboard": home,
        # Set only when an administrator picked the dashboard: the workspace it opens in.
        "home_workspace": row["home_workspace"]
        or (WORKSPACES.get(chosen.removeprefix("tpl:")) or (None,))[0],
        "simulated": row["simulated"],
        "permissions": {m: sorted(a) for m, a in member.matrix.items()},
        "workspaces": permissions.workspaces_of(member.matrix),
    }


# ---------- roles ----------


@router.get("/roles")
def roles(member: Member) -> dict:
    custom = database(
        lambda c: c.execute(
            """SELECT r.id, r.name, r.permissions, r.mode, r.dashboard,
                      (SELECT count(*) FROM memberships m WHERE m.org_id = r.org_id AND m.custom_role_id = r.id) AS people
               FROM org_roles r WHERE r.org_id = %s ORDER BY lower(r.name)""",
            (member.org_id,),
        ).fetchall()
    )
    return {
        "modules": permissions.MODULES,
        "actions": permissions.ACTIONS,
        "standard": [
            {
                "key": k,
                "mode": mode,
                "dashboard": board,
                "permissions": {m: list(a) for m, a in matrix.items()},
            }
            for k, (mode, board, matrix) in permissions.ROLES.items()
        ],
        "custom": custom,
        "mine": {m: sorted(a) for m, a in member.matrix.items()},
        "can_manage": member.can("iam", "manage"),
    }


class RoleInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: Annotated[str, Field(min_length=2, max_length=80)]
    permissions: dict[str, list[str]]
    mode: Mode = "professional"
    dashboard: Annotated[str, Field(max_length=80)] = "tpl:executive"

    @field_validator("permissions")
    @classmethod
    def matrix(cls, value):
        return permissions.clean_matrix(value)


def within_mine(member: Membership, matrix: dict) -> None:
    if not permissions.covers(member.matrix, matrix):
        raise fail(403, "more_than_mine")


@router.post("/roles", status_code=201)
def create_role(payload: RoleInput, member: Member) -> dict:
    within_mine(member, payload.permissions)
    new = uuid4()

    def work(c):
        if (
            c.execute(
                "SELECT count(*) AS n FROM org_roles WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()["n"]
            >= 100
        ):
            raise fail(409, "too_many")
        c.execute(
            "INSERT INTO org_roles (org_id, id, name, permissions, mode, dashboard) VALUES (%s, %s, %s, %s, %s, %s)",
            (
                member.org_id,
                new,
                payload.name,
                Jsonb(payload.permissions),
                payload.mode,
                payload.dashboard,
            ),
        )
        audit(c, member, "role.created", payload.name, permissions=payload.permissions)

    database(work)
    return {"id": new}


@router.put("/roles/{role_id}", status_code=204)
def update_role(role_id: UUID, payload: RoleInput, member: Member) -> None:
    within_mine(member, payload.permissions)

    def work(c):
        if c.execute(
            "SELECT 1 FROM memberships WHERE account_id = %s AND custom_role_id = %s",
            (member.actor_id, role_id),
        ).fetchone():
            raise fail(403, "own_role")
        old = c.execute(
            "SELECT permissions FROM org_roles WHERE org_id = %s AND id = %s FOR UPDATE",
            (member.org_id, role_id),
        ).fetchone()
        if not old:
            raise fail(404, "not_found")
        c.execute(
            "UPDATE org_roles SET name = %s, permissions = %s, mode = %s, dashboard = %s, updated_at = now() WHERE org_id = %s AND id = %s",
            (
                payload.name,
                Jsonb(payload.permissions),
                payload.mode,
                payload.dashboard,
                member.org_id,
                role_id,
            ),
        )
        audit(
            c,
            member,
            "role.updated",
            payload.name,
            before=old["permissions"],
            after=payload.permissions,
        )

    database(work)


@router.delete("/roles/{role_id}", status_code=204)
def delete_role(role_id: UUID, member: Member) -> None:
    def work(c):
        row = c.execute(
            "DELETE FROM org_roles WHERE org_id = %s AND id = %s RETURNING name",
            (member.org_id, role_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        audit(c, member, "role.deleted", row["name"])

    database(work)


# ---------- structure ----------


class UnitInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: Annotated[str, Field(min_length=1, max_length=120)]
    kind: UnitKind
    parent_id: UUID | None = None


@router.get("/units")
def units(member: Member) -> dict:
    def work(c):
        return {
            "units": c.execute(
                """SELECT u.id, u.parent_id, u.kind, u.name,
                          (SELECT count(*) FROM assets a WHERE a.org_id = u.org_id AND a.unit_id = u.id) AS assets,
                          (SELECT count(*) FROM member_units m WHERE m.org_id = u.org_id AND m.unit_id = u.id) AS people
                   FROM org_units u WHERE u.org_id = %s ORDER BY lower(u.name)""",
                (member.org_id,),
            ).fetchall(),
            "assets": c.execute(
                "SELECT id, name, host(address) AS address, unit_id FROM assets WHERE org_id = %s ORDER BY lower(name) LIMIT 1000",
                (member.org_id,),
            ).fetchall(),
        }

    return database(work)


@router.post("/units", status_code=201)
def create_unit(payload: UnitInput, member: Member) -> dict:
    new = uuid4()

    def work(c):
        if (
            c.execute(
                "SELECT count(*) AS n FROM org_units WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()["n"]
            >= 2000
        ):
            raise fail(409, "too_many")
        c.execute(
            "INSERT INTO org_units (org_id, id, parent_id, kind, name) VALUES (%s, %s, %s, %s, %s)",
            (member.org_id, new, payload.parent_id, payload.kind, payload.name),
        )
        audit(c, member, "unit.created", payload.name, kind=payload.kind)

    database(work)
    return {"id": new}


@router.put("/units/{unit_id}", status_code=204)
def update_unit(unit_id: UUID, payload: UnitInput, member: Member) -> None:
    def work(c):
        if payload.parent_id:
            below = c.execute(
                """WITH RECURSIVE t AS (SELECT %(u)s::uuid AS id UNION
                     SELECT x.id FROM org_units x JOIN t ON x.parent_id = t.id WHERE x.org_id = %(o)s)
                   SELECT 1 FROM t WHERE id = %(p)s""",
                {"u": unit_id, "o": member.org_id, "p": payload.parent_id},
            ).fetchone()
            if below:
                raise fail(409, "loop")
        if not c.execute(
            "UPDATE org_units SET name = %s, kind = %s, parent_id = %s WHERE org_id = %s AND id = %s RETURNING 1",
            (payload.name, payload.kind, payload.parent_id, member.org_id, unit_id),
        ).fetchone():
            raise fail(404, "not_found")
        audit(c, member, "unit.updated", payload.name)

    database(work)


@router.delete("/units/{unit_id}", status_code=204)
def delete_unit(unit_id: UUID, member: Member) -> None:
    def work(c):
        row = c.execute(
            "DELETE FROM org_units WHERE org_id = %s AND id = %s RETURNING name",
            (member.org_id, unit_id),
        ).fetchone()
        if not row:
            raise fail(404, "not_found")
        audit(c, member, "unit.deleted", row["name"])

    database(work)


class Placement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ids: Annotated[list[UUID], Field(min_length=1, max_length=100)]
    unit_id: UUID | None


@router.put("/placement", status_code=204)
def place_assets(payload: Placement, member: Member) -> None:
    def work(c):
        n = c.execute(
            "UPDATE assets SET unit_id = %s WHERE org_id = %s AND id = ANY(%s)",
            (payload.unit_id, member.org_id, payload.asset_ids),
        ).rowcount
        audit(c, member, "assets.placed", str(payload.unit_id or "-"), assets=n)

    database(work)


# ---------- people ----------


class Person(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    first_name: Text = ""
    last_name: Text = ""
    middle_name: Text = ""
    email: Annotated[
        str, Field(max_length=200, pattern=r"^$|^[^@\s]+@[^@\s]+\.[^@\s]+$")
    ] = ""
    phone: Annotated[str, Field(max_length=40, pattern=r"^[0-9+()\- ]*$")] = ""
    employee_id: Annotated[str, Field(max_length=40)] = ""
    position: Annotated[str, Field(max_length=120)] = ""
    role_key: Annotated[str, Field(max_length=40)] | None = "viewer"
    custom_role_id: UUID | None = None
    # Left out: the mode and dashboard that belong to the role.
    mode: Mode | None = None
    home_dashboard: (
        Annotated[str, Field(max_length=80, pattern=r"^(tpl:[a-z-]+|[0-9a-f-]{36})$")]
        | None
    ) = None
    scope: Literal["organization", "units"] = "organization"
    units: Annotated[list[UUID], Field(max_length=200)] = []
    modules: Annotated[list[str], Field(max_length=40)] | None = None
    workspaces: (
        Annotated[
            list[Literal["system", "blue", "red", "ai", "command"]], Field(max_length=5)
        ]
        | None
    ) = None
    allow_export: bool = True
    allow_ai: bool = True
    expires_at: AwareDatetime | None = None
    session_minutes: Annotated[int, Field(ge=5, le=1440)] | None = None
    disabled: bool = False
    # ldap: the password is that of the company directory; the rights are still given here.
    auth_source: Literal["local", "ldap"] = "local"

    @field_validator("modules")
    @classmethod
    def known_modules(cls, value):
        if value is not None and any(m not in permissions.MODULES for m in value):
            raise ValueError("modules")
        return value


class NewPerson(Person):
    username: Annotated[str, Field(min_length=3, max_length=64)]

    @field_validator("username")
    @classmethod
    def clean(cls, value):
        value = normalize_username(value)
        if not valid_username(value):
            raise ValueError("username")
        return value


PEOPLE = """SELECT a.id, a.username, a.first_name, a.last_name, a.middle_name, a.email, a.phone, a.employee_id, a.position, a.auth_source,
       a.experience_mode AS mode, a.disabled, a.must_change_password, a.expires_at, a.session_minutes, a.platform_operator,
       a.created_at, m.role, coalesce(m.role_key, CASE WHEN m.role = 'admin' THEN 'org_admin' ELSE 'viewer' END) AS role_key,
       m.custom_role_id, r.name AS custom_role, m.scope, m.modules, m.workspaces, m.allow_export, m.allow_ai, m.home_dashboard,
       coalesce((SELECT array_agg(u.unit_id) FROM member_units u WHERE u.account_id = a.id AND u.org_id = m.org_id), '{}') AS units
  FROM memberships m JOIN local_accounts a ON a.id = m.account_id
  LEFT JOIN org_roles r ON r.org_id = m.org_id AND r.id = m.custom_role_id WHERE m.org_id = %(o)s"""


@router.get("/users")
def people(member: Member) -> dict:
    rows = database(
        lambda c: c.execute(
            PEOPLE + " ORDER BY a.username LIMIT 5000", {"o": member.org_id}
        ).fetchall()
    )
    live: dict = {}
    try:
        with connect_redis() as client:
            pipe = client.pipeline()
            for row in rows:
                pipe.smembers(session_index(row["id"]))
            sets = pipe.execute()
            pipe = client.pipeline()
            for keys in sets:
                pipe.exists(*keys) if keys else pipe.exists("sentinel:none")
            live = dict(zip([r["id"] for r in rows], pipe.execute(), strict=True))
    except RedisError:
        live = {}
    for row in rows:
        # None: the session store did not answer, which is not the same as nobody being signed in.
        row["sessions"] = live.get(row["id"])
    return {
        "users": rows,
        "me": member.actor_id,
        "can_manage": member.can("iam", "manage"),
    }


def role_of(
    c, member: Membership, payload: Person
) -> tuple[str, str | None, dict, str]:
    """(legacy role, role key, matrix, default mode) of the chosen role."""
    if payload.custom_role_id:
        row = c.execute(
            "SELECT permissions, mode FROM org_roles WHERE org_id = %s AND id = %s",
            (member.org_id, payload.custom_role_id),
        ).fetchone()
        if not row:
            raise fail(404, "role_not_found")
        return "viewer", None, row["permissions"], row["mode"]
    role = permissions.ROLES.get(payload.role_key or "")
    if not role:
        raise fail(422, "role_not_found")
    return (
        ("admin" if payload.role_key == "org_admin" else "viewer"),
        payload.role_key,
        role[2],
        role[0],
    )


def write_membership(
    c, org_id, account_id, payload: Person, legacy: str, key: str | None
) -> None:
    c.execute(
        """INSERT INTO memberships (account_id, org_id, role, role_key, custom_role_id, scope, modules, allow_export,
               allow_ai, home_dashboard, workspaces) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
           ON CONFLICT (account_id) DO UPDATE SET role = EXCLUDED.role, role_key = EXCLUDED.role_key,
               custom_role_id = EXCLUDED.custom_role_id, scope = EXCLUDED.scope, modules = EXCLUDED.modules,
               allow_export = EXCLUDED.allow_export, allow_ai = EXCLUDED.allow_ai, home_dashboard = EXCLUDED.home_dashboard, workspaces = EXCLUDED.workspaces""",
        (account_id, org_id, legacy, key, payload.custom_role_id, payload.scope, payload.modules, payload.allow_export,
         payload.allow_ai, payload.home_dashboard, payload.workspaces),
    )  # fmt: skip
    c.execute("DELETE FROM member_units WHERE account_id = %s", (account_id,))
    for unit in set(payload.units) if payload.scope == "units" else ():
        c.execute(
            "INSERT INTO member_units VALUES (%s, %s, %s)", (account_id, org_id, unit)
        )


def directory_ready(source: str) -> None:
    if source == "ldap" and not directory.ready():
        raise fail(409, "directory_missing")


def elevated(key: str | None) -> bool:
    return key == "org_admin"


@router.post("/users", status_code=201)
def create_person(payload: NewPerson, member: Member) -> dict:
    password, salt, new = one_time_password(), secrets.token_bytes(16), uuid4()
    directory_ready(payload.auth_source)

    def work(c):
        legacy, key, matrix, mode = role_of(c, member, payload)
        within_mine(member, matrix)
        waiting = None
        granted = payload
        if elevated(key) and approvals.needed(c, member.org_id, "role.elevate"):
            # The account starts as a viewer; administrator rights arrive with the second person's approval.
            legacy, key = "viewer", "viewer"
            granted = payload.model_copy(update={"role_key": "viewer"})
        c.execute(
            """INSERT INTO local_accounts (id, username, password_salt, password_hash, experience_mode, must_change_password,
                   first_name, last_name, middle_name, email, phone, employee_id, position, expires_at, session_minutes, disabled, auth_source)
               VALUES (%s, %s, %s, %s, %s, true, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (new, payload.username, salt, derive_password(password, salt), payload.mode or mode, payload.first_name,
             payload.last_name, payload.middle_name, payload.email, payload.phone, payload.employee_id, payload.position,
             payload.expires_at, payload.session_minutes, payload.disabled, payload.auth_source),
        )  # fmt: skip
        write_membership(c, member.org_id, new, granted, legacy, key)
        if granted is not payload:
            waiting = approvals.ask(
                c,
                member,
                "role.elevate",
                f"Make {payload.username} organization administrator",
                {"account_id": str(new)},
            )
        audit(
            c,
            member,
            "user.created",
            payload.username,
            role=key or str(payload.custom_role_id),
            scope=payload.scope,
        )
        return waiting, mfa.issue_if_due(c, new)

    waiting, code = database(work)
    write_event(
        member.org_id,
        "auth",
        "account.created",
        f"Account {payload.username} added",
        level="security",
        actor=member.username,
    )
    # The only moment this password exists outside its hash.
    return {
        "id": new,
        "username": payload.username,
        "one_time_password": password if payload.auth_source == "local" else None,
        "enrollment_code": code,
        "approval": waiting,
    }


def subject(c, member: Membership, account_id: UUID) -> dict:
    row = c.execute(
        PEOPLE + " AND a.id = %(a)s FOR UPDATE OF m, a",
        {"o": member.org_id, "a": account_id},
    ).fetchone()
    if not row:
        raise fail(404, "not_found")
    if row["platform_operator"] and account_id != member.actor_id:
        raise fail(403, "platform_operator")
    # Someone with more rights than mine is not mine to manage.
    theirs = permissions.matrix_of(row["role_key"], row["role"], None)
    if row["custom_role_id"]:
        theirs = c.execute(
            "SELECT permissions FROM org_roles WHERE org_id = %s AND id = %s",
            (member.org_id, row["custom_role_id"]),
        ).fetchone()["permissions"]
    if account_id != member.actor_id:
        within_mine(member, theirs)
    return row


def last_admin(c, org_id, account_id) -> bool:
    return not c.execute(
        """SELECT 1 FROM memberships m JOIN local_accounts a ON a.id = m.account_id
           WHERE m.org_id = %s AND m.role = 'admin' AND a.id <> %s AND NOT a.disabled
             AND (a.expires_at IS NULL OR a.expires_at > now())""",
        (org_id, account_id),
    ).fetchone()


@router.put("/users/{account_id}")
def update_person(account_id: UUID, payload: Person, member: Member) -> dict:
    myself = account_id == member.actor_id

    def work(c):
        old = subject(c, member, account_id)
        if payload.auth_source != old["auth_source"]:
            directory_ready(payload.auth_source)
        legacy, key, matrix, mode = role_of(c, member, payload)
        access = (
            key,
            payload.custom_role_id,
            payload.scope,
            sorted(payload.units),
            payload.modules,
            sorted(payload.workspaces or [])
            if payload.workspaces is not None
            else None,
            payload.allow_export,
            payload.allow_ai,
            payload.disabled,
            payload.expires_at,
            payload.auth_source,
        )
        before = (
            None if old["custom_role_id"] else old["role_key"],
            old["custom_role_id"],
            old["scope"],
            sorted(old["units"]),
            old["modules"],
            sorted(old["workspaces"]) if old["workspaces"] is not None else None,
            old["allow_export"],
            old["allow_ai"],
            old["disabled"],
            old["expires_at"],
            old["auth_source"],
        )
        changed = access != before
        if myself and changed:
            raise fail(403, "own_access")
        within_mine(member, matrix)
        gone = payload.disabled or (
            payload.expires_at is not None and payload.expires_at <= datetime.now(UTC)
        )
        if (
            old["role"] == "admin"
            and (legacy != "admin" or gone)
            and last_admin(c, member.org_id, account_id)
        ):
            raise fail(409, "last_admin")
        waiting, granted = None, payload
        if (
            elevated(key)
            and old["role"] != "admin"
            and approvals.needed(c, member.org_id, "role.elevate")
        ):
            legacy, key = (
                old["role"],
                None if old["custom_role_id"] else old["role_key"],
            )
            granted = payload.model_copy(
                update={"role_key": key, "custom_role_id": old["custom_role_id"]}
            )
            waiting = approvals.ask(
                c,
                member,
                "role.elevate",
                f"Make {old['username']} organization administrator",
                {"account_id": str(account_id)},
            )
        c.execute(
            """UPDATE local_accounts SET experience_mode = %s, first_name = %s, last_name = %s, middle_name = %s, email = %s,
                      phone = %s, employee_id = %s, position = %s, expires_at = %s, session_minutes = %s, disabled = %s, auth_source = %s WHERE id = %s""",
            (payload.mode or mode, payload.first_name, payload.last_name, payload.middle_name, payload.email, payload.phone,
             payload.employee_id, payload.position, payload.expires_at, payload.session_minutes, payload.disabled, payload.auth_source, account_id),
        )  # fmt: skip
        write_membership(c, member.org_id, account_id, granted, legacy, key)
        audit(
            c,
            member,
            "user.updated",
            old["username"],
            before=[str(v) for v in before],
            after=[str(v) for v in access],
            access_changed=changed,
        )
        return changed, waiting, old["username"]

    changed, waiting, name = database(work)
    # Rights are read on every request, so they apply at once; ending the sessions also refreshes what is on screen.
    ended = end_sessions(account_id) if changed else True
    write_event(
        member.org_id,
        "auth",
        "account.updated",
        f"Account {name} changed",
        level="security",
        actor=member.username,
        details={"access_changed": changed},
    )
    return {"approval": waiting, "sessions_ended": ended}


def make_admin(c, member: Membership, payload: dict) -> None:
    row = c.execute(
        """UPDATE memberships SET role = 'admin', role_key = 'org_admin', custom_role_id = NULL, scope = 'organization'
           WHERE org_id = %s AND account_id = %s RETURNING account_id""",
        (member.org_id, payload["account_id"]),
    ).fetchone()
    if not row:
        raise fail(404, "not_found")
    within_mine(member, permissions.ROLES["org_admin"][2])
    audit(c, member, "role.elevated", str(row["account_id"]))
    end_sessions(row["account_id"])


approvals.HANDLERS["role.elevate"] = make_admin


@router.post("/users/{account_id}/reset-password")
def reset_password(account_id: UUID, member: Member) -> dict:
    if account_id == member.actor_id:
        raise fail(409, "own_password")
    password, salt = one_time_password(), secrets.token_bytes(16)

    def work(c):
        row = subject(c, member, account_id)
        if row["auth_source"] != "local":
            raise fail(409, "directory_account")
        c.execute(
            "UPDATE local_accounts SET password_salt = %s, password_hash = %s, must_change_password = true WHERE id = %s",
            (salt, derive_password(password, salt), account_id),
        )
        audit(c, member, "user.password_reset", row["username"])
        return row["username"]

    name = database(work)
    return {
        "username": name,
        "one_time_password": password,
        "sessions_ended": end_sessions(account_id),
    }


@router.post("/users/{account_id}/enrollment-code")
def enrollment_code(account_id: UUID, member: Member) -> dict:
    """For an administrator who has to set up the second factor. Nobody can issue their own."""
    if account_id == member.actor_id:
        raise fail(409, "own_enrollment")

    def work(c):
        row = subject(c, member, account_id)
        code = mfa.issue_if_due(c, account_id)
        if not code:
            raise fail(409, "enrollment_not_needed")
        audit(c, member, "user.enrollment_code", row["username"])
        return row["username"], code

    name, code = database(work)
    write_event(member.org_id, "auth", "account.enrollment_code", f"Enrollment code for two-step sign-in issued for {name}", level="security", actor=member.username)  # fmt: skip
    return {"username": name, "enrollment_code": code}


@router.post("/users/{account_id}/end-sessions")
def end(account_id: UUID, member: Member) -> dict:
    def work(c):
        row = subject(c, member, account_id)
        audit(c, member, "user.sessions_ended", row["username"])

    database(work)
    if not end_sessions(account_id):
        raise fail(503, "sessions_unavailable")
    return {"ended": True}


@router.get("/audit")
def audit_log(member: Member) -> dict:
    return {
        "events": database(
            lambda c: c.execute(
                "SELECT id, at, actor, action, target, details FROM iam_audit WHERE org_id = %s ORDER BY id DESC LIMIT 300",
                (member.org_id,),
            ).fetchall()
        )
    }
