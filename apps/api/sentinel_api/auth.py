import re
import secrets
from threading import BoundedSemaphore
from typing import Annotated, Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from redis.exceptions import RedisError

from .credentials import (
    MAX_PASSWORD,
    MIN_PASSWORD,
    derive_password,
    SESSION_SECONDS,
    digest,
    normalize_username,
    valid_username,
    verify_password,
)
from .activity import write_event
from .storage import connect_postgres, connect_redis

JSON_BODY_BYTES = 8192
LOGIN_WINDOW_SECONDS = 60
INSTANCE_LOGIN_LIMIT = 30
ACCOUNT_LOGIN_LIMIT = 10
password_workers = BoundedSemaphore(4)


# A NUL character written the JSON way. An even number of backslashes before it means the text "\\u0000", which is fine.
NUL = re.compile(rb"(?<!\\)(?:\\\\)*\\u0000|\x00")


def refuse_nul(data: bytes) -> None:
    """PostgreSQL text cannot hold NUL. Said here once, so that no route reports a failure of the database for it."""
    if NUL.search(data):
        raise HTTPException(422, {"code": "invalid_value"}, headers={"Cache-Control": "no-store"})  # fmt: skip


class BoundedBodyRoute(APIRoute):
    limit = JSON_BODY_BYTES
    # Reports and logs of other systems are cleaned by their own readers instead.
    foreign_text = ("/ingest", "/collector-agent", "/import")

    def get_route_handler(self):
        handler = super().get_route_handler()
        if self.body_field is None:
            return handler

        async def limited_handler(request: Request):
            received, body = 0, bytearray()
            kind = request.headers.get("content-type", "")
            strict = "json" in kind and not any(p in request.url.path for p in self.foreign_text)  # fmt: skip

            async def receive():
                nonlocal received
                message = await request.receive()
                received += len(message.get("body", b""))
                if received > self.limit:
                    raise HTTPException(
                        413,
                        "Request payload too large",
                        headers={"Cache-Control": "no-store"},
                    )
                if strict:
                    body.extend(message.get("body", b""))
                    if not message.get("more_body"):
                        refuse_nul(bytes(body))
                return message

            return await handler(Request(request.scope, receive))

        return limited_handler


router = APIRouter(prefix="/auth", tags=["auth"], route_class=BoundedBodyRoute)
bearer = HTTPBearer(auto_error=False)
Bearer = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]


class LoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: SecretStr = Field(min_length=1, max_length=MAX_PASSWORD)
    # Second factor: an authenticator code or a recovery code, when the account uses one.
    code: SecretStr | None = Field(None, max_length=20)


Mode = Literal["easy", "professional", "expert"]
Theme = Literal[
    "nazar",
    "cyber-dark",
    "cyber-blue",
    "cyber-green",
    "cyber-purple",
    "graphite",
    "enterprise-light",
    "oled-black",
    "command-center",
    "cyberpunk",
]


class Session(BaseModel):
    access_token: str
    expires_in: int = SESSION_SECONDS
    mode: Mode = "professional"
    # The mode is always the one assigned with the account; browsers must not upload their own.
    mode_saved: bool = True
    # The account's saved theme (see preferences.py); None until the person picks one.
    theme: Theme | None = None
    password_change_required: bool = False


class Account(BaseModel):
    id: UUID
    username: str
    mode: Mode = "professional"
    platform_operator: bool = False
    password_change_required: bool = False


def unauthorized() -> HTTPException:
    return HTTPException(
        401,
        "Invalid credentials or session",
        headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
    )


def unavailable() -> HTTPException:
    return HTTPException(
        503,
        "Authentication temporarily unavailable",
        headers={"Cache-Control": "no-store"},
    )


def no_cache(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def session_key(credentials: HTTPAuthorizationCredentials | None) -> str:
    if not credentials or not re.fullmatch(
        r"[A-Za-z0-9_-]{43}", credentials.credentials
    ):
        raise unauthorized()
    return "sentinel:session:" + digest(credentials.credentials)


def increment_attempts(client, key: str) -> int:
    with client.pipeline() as transaction:
        transaction.incr(key)
        transaction.expire(key, LOGIN_WINDOW_SECONDS, nx=True)
        count, _ = transaction.execute()
    return count


def too_many_attempts(wait: int) -> HTTPException:
    return HTTPException(
        429,
        "Try again later",
        headers={"Retry-After": str(wait), "Cache-Control": "no-store"},
    )


def limit_attempts(username: str) -> None:
    with connect_redis() as client:
        if increment_attempts(client, "sentinel:login:global") > INSTANCE_LOGIN_LIMIT:
            raise too_many_attempts(LOGIN_WINDOW_SECONDS)
        key = "sentinel:login:" + digest(username)
        if increment_attempts(client, key) > ACCOUNT_LOGIN_LIMIT:
            raise too_many_attempts(LOGIN_WINDOW_SECONDS)


def check_password(password: str, salt: bytes, expected: bytes) -> bool:
    if not password_workers.acquire(blocking=False):
        raise too_many_attempts(1)
    try:
        return verify_password(password, salt, expected)
    finally:
        password_workers.release()


@router.post("/login", dependencies=[Depends(no_cache)])
def login(payload: LoginInput) -> Session:
    from . import mfa

    username = normalize_username(payload.username)
    if not valid_username(username):
        raise unauthorized()

    try:
        limit_attempts(username)
        with connect_postgres() as connection:
            row = connection.execute(
                """SELECT a.id, a.password_salt, a.password_hash,
                          a.experience_mode,
                          a.disabled OR COALESCE(a.expires_at <= now(), false),
                          a.must_change_password, p.theme, a.session_minutes
                   FROM local_accounts a
                   LEFT JOIN user_preferences p ON p.account_id = a.id
                   WHERE a.username = %s""",
                (username,),
            ).fetchone()

        salt, expected = (row[1], row[2]) if row else (bytes(16), bytes(32))
        if (
            not check_password(payload.password.get_secret_value(), salt, expected)
            or not row
        ):
            if row:
                log_sign_in(row[0], username, ok=False)
            raise unauthorized()
        if row[4]:
            # A disabled account gets the same answer as a wrong password: no account enumeration.
            log_sign_in(row[0], username, ok=False, disabled=True)
            raise unauthorized()

        # The password was right, so saying that a code is needed tells nothing to a stranger.
        with connect_postgres() as connection:
            if mfa.required(connection, row[0]):
                if not payload.code:
                    raise HTTPException(
                        401,
                        {"code": "mfa_required"},
                        headers={"Cache-Control": "no-store"},
                    )
                if not mfa.verify(connection, row[0], payload.code.get_secret_value()):
                    log_sign_in(row[0], username, ok=False)
                    raise HTTPException(
                        401,
                        {"code": "mfa_wrong"},
                        headers={"Cache-Control": "no-store"},
                    )

        # An account may have a shorter (or longer) session than the default, set by its administrator.
        seconds = row[7] * 60 if row[7] else SESSION_SECONDS
        token = secrets.token_urlsafe(32)
        with connect_redis() as client:
            key = "sentinel:session:" + digest(token)
            index = session_index(row[0])
            with client.pipeline() as transaction:
                transaction.set(key, str(row[0]), ex=seconds)
                # Per-account index, so disabling an account or changing its password ends every session.
                transaction.sadd(index, key)
                transaction.expire(index, max(seconds, SESSION_SECONDS, 86400))
                transaction.execute()
    except (psycopg.Error, RedisError) as error:
        raise unavailable() from error

    log_sign_in(row[0], username, ok=True)
    return Session(
        access_token=token,
        expires_in=seconds,
        mode=row[3],
        mode_saved=True,
        theme=row[6],
        password_change_required=row[5],
    )


def session_index(account_id) -> str:
    return f"sentinel:account-sessions:{account_id}"


def revoke_sessions(account_id, keep: str | None = None) -> None:
    """End every session of an account (optionally except the current one). Raises RedisError."""
    with connect_redis() as client:
        index = session_index(account_id)
        keys = [
            k.decode() if isinstance(k, bytes) else k for k in client.smembers(index)
        ]
        doomed = [k for k in keys if k != keep]
        if doomed:
            with client.pipeline() as transaction:
                transaction.delete(*doomed)
                transaction.srem(index, *doomed)
                transaction.execute()


def log_sign_in(account_id, username: str, ok: bool, disabled: bool = False) -> None:
    """Record sign-ins in the account's organization log. Never logs the password."""
    try:
        with connect_postgres() as connection:
            org = connection.execute(
                "SELECT org_id FROM memberships WHERE account_id = %s", (account_id,)
            ).fetchone()
    except psycopg.Error:
        return
    if org:
        write_event(
            org[0],
            "auth",
            "sign_in.succeeded" if ok else "sign_in.failed",
            f"{username} signed in"
            if ok
            else f"Refused sign-in for {username}: account disabled"
            if disabled
            else f"Failed sign-in for {username}: wrong password",
            level="info" if ok else "security",
            actor=username,
        )


@router.get("/me", dependencies=[Depends(no_cache)])
def account(credentials: Bearer) -> Account:
    key = session_key(credentials)
    try:
        with connect_redis() as client:
            account_id = client.get(key)
        if not account_id:
            raise unauthorized()

        with connect_postgres() as connection:
            row = connection.execute(
                """SELECT id, username, experience_mode, platform_operator, must_change_password
                   FROM local_accounts WHERE id = %s AND NOT disabled
                     AND (expires_at IS NULL OR expires_at > now())""",
                (account_id,),
            ).fetchone()
    except (psycopg.Error, RedisError) as error:
        raise unavailable() from error
    if not row:
        raise unauthorized()
    return Account(
        id=row[0],
        username=row[1],
        mode=row[2],
        platform_operator=row[3],
        password_change_required=row[4],
    )


@router.post("/logout", status_code=204, dependencies=[Depends(no_cache)])
def logout(credentials: Bearer) -> None:
    key = session_key(credentials)
    try:
        with connect_redis() as client:
            client.delete(key)
    except RedisError as error:
        raise unavailable() from error


class PasswordInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr = Field(min_length=1, max_length=MAX_PASSWORD)
    new_password: SecretStr = Field(min_length=MIN_PASSWORD, max_length=MAX_PASSWORD)


@router.post("/password", status_code=204, dependencies=[Depends(no_cache)])
def change_password(
    payload: PasswordInput,
    credentials: Bearer,
    user: Annotated[Account, Depends(account)],
) -> None:
    """Replace the password (also the one-time password an operator issued). Other sessions end.

    The session is a dependency, so an anonymous caller gets 401 before the body is even validated."""
    key = session_key(credentials)
    current = payload.current_password.get_secret_value()
    new = payload.new_password.get_secret_value()
    if new == current:
        raise HTTPException(
            422, {"code": "same_password"}, headers={"Cache-Control": "no-store"}
        )
    try:
        limit_attempts(user.username)
        with connect_postgres() as connection:
            row = connection.execute(
                "SELECT password_salt, password_hash FROM local_accounts WHERE id = %s",
                (user.id,),
            ).fetchone()
        if not row or not check_password(current, row[0], row[1]):
            raise HTTPException(
                403, {"code": "wrong_password"}, headers={"Cache-Control": "no-store"}
            )
        salt = secrets.token_bytes(16)
        with connect_postgres() as connection:
            connection.execute(
                """UPDATE local_accounts SET password_salt = %s, password_hash = %s,
                          must_change_password = false WHERE id = %s""",
                (salt, derive_password(new, salt), user.id),
            )
        revoke_sessions(user.id, keep=key)
    except (psycopg.Error, RedisError) as error:
        raise unavailable() from error
    org = None
    try:
        with connect_postgres() as connection:
            org = connection.execute(
                "SELECT org_id FROM memberships WHERE account_id = %s", (user.id,)
            ).fetchone()
    except psycopg.Error:
        pass
    if org:
        write_event(
            org[0],
            "auth",
            "password.changed",
            f"{user.username} changed their password; other sessions were ended",
            level="security",
            actor=user.username,
        )
