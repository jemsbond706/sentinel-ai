import hmac
import os
import re
import secrets
from ipaddress import ip_address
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
# One address may use only a part of what the whole instance allows.
ADDRESS_LOGIN_LIMIT = 20
# A browser that signed in to this account before. Its attempts are counted apart from those of strangers, so nobody can
# keep a person out by typing wrong passwords. For everyone else the three limits above stay as they are.
DEVICE_LOGIN_LIMIT = 5
DEVICE_SECONDS = 180 * 86400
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
    # Given by an earlier sign-in to this browser; see DEVICE_LOGIN_LIMIT.
    device: SecretStr | None = Field(None, max_length=43)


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
    mfa_setup_required: bool = False
    device: str | None = None


class Account(BaseModel):
    id: UUID
    username: str
    mode: Mode = "professional"
    platform_operator: bool = False
    password_change_required: bool = False
    # The policy asks for a second factor and there is none yet: only the page that sets it up opens.
    mfa_setup_required: bool = False


def mfa_policy() -> str:
    """admins (default): administrators and platform operators; everyone; off."""
    value = os.getenv("MFA_REQUIRED", "admins")
    return value if value in ("admins", "everyone", "off") else "admins"


# Needs `a` (local_accounts). True while the policy asks for a second factor that is not set up.
MFA_MISSING = """(%(mfa)s <> 'off' AND NOT EXISTS (SELECT 1 FROM account_mfa f WHERE f.account_id = a.id AND f.confirmed_at IS NOT NULL)
    AND (%(mfa)s = 'everyone' OR a.platform_operator OR EXISTS (SELECT 1 FROM memberships q WHERE q.account_id = a.id AND q.role = 'admin')))"""


def open_to(user: Account) -> Account:
    """Everything but the password and second-factor pages passes here."""
    code = "password_change_required" if user.password_change_required else "mfa_setup_required" if user.mfa_setup_required else None  # fmt: skip
    if code:
        raise HTTPException(403, {"code": code}, headers={"Cache-Control": "no-store"})
    return user


def client_address(request: Request) -> str | None:
    """Who is really asking. The web server says so and proves with WEB_PROXY_KEY that it is the web server."""
    key = os.getenv("WEB_PROXY_KEY", "")
    given = request.headers.get("x-nazar-proxy-key", "")
    if key and hmac.compare_digest(given.encode(), key.encode()):
        value = request.headers.get("x-nazar-client", "")
    else:
        value = request.client.host if request.client else ""
    try:
        return str(ip_address(value))
    except ValueError:
        return None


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


def device_key(token: str) -> str:
    return "sentinel:device:" + digest(token)


def known_device(client, username: str, token: str | None) -> str | None:
    """The key of a browser that signed in to exactly this account before."""
    if not token or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return None
    key = device_key(token)
    return key if client.get(key) == digest(username) else None


def limit_attempts(username: str, address: str | None = None, device: str | None = None) -> bool:  # fmt: skip
    """Counts one attempt. True for a known browser. The narrow limits come first, so attempts they refuse do not use up
    what everybody shares."""
    with connect_redis() as client:
        if key := known_device(client, username, device):
            if increment_attempts(client, "sentinel:login:device:" + digest(device)) > DEVICE_LOGIN_LIMIT:  # fmt: skip
                # Guessing from a stolen browser: from now on it is a stranger.
                client.delete(key)
                raise too_many_attempts(LOGIN_WINDOW_SECONDS)
            return True
        for key, limit in (
            ("sentinel:login:address:" + digest(address) if address else None, ADDRESS_LOGIN_LIMIT),
            ("sentinel:login:" + digest(username), ACCOUNT_LOGIN_LIMIT),
            ("sentinel:login:global", INSTANCE_LOGIN_LIMIT),
        ):  # fmt: skip
            if key and increment_attempts(client, key) > limit:
                raise too_many_attempts(LOGIN_WINDOW_SECONDS)
    return False


def check_password(password: str, salt: bytes, expected: bytes) -> bool:
    if not password_workers.acquire(blocking=False):
        raise too_many_attempts(1)
    try:
        return verify_password(password, salt, expected)
    finally:
        password_workers.release()


def password_ok(source: str, username: str, password: str, salt: bytes, expected: bytes) -> bool:  # fmt: skip
    """The same question for every place that asks for a password again."""
    if source != "ldap":
        return check_password(password, salt, expected)
    from . import directory

    if not password_workers.acquire(blocking=False):
        raise too_many_attempts(1)
    try:
        return directory.accepts(username, password)
    except directory.DirectoryError as error:
        raise unavailable() from error
    finally:
        password_workers.release()


@router.post("/login", dependencies=[Depends(no_cache)])
def login(payload: LoginInput, request: Request) -> Session:
    from . import mfa

    username = normalize_username(payload.username)
    if not valid_username(username):
        raise unauthorized()

    address = client_address(request)
    given = payload.device.get_secret_value() if payload.device else None
    try:
        known = limit_attempts(username, address, given)
        with connect_postgres() as connection:
            row = connection.execute(
                """SELECT a.id, a.password_salt, a.password_hash,
                          a.experience_mode,
                          a.disabled OR COALESCE(a.expires_at <= now(), false),
                          a.must_change_password, p.theme, a.session_minutes, a.auth_source,
                          """
                + MFA_MISSING
                + """
                   FROM local_accounts a
                   LEFT JOIN user_preferences p ON p.account_id = a.id
                   WHERE a.username = %(name)s""",
                {"name": username, "mfa": mfa_policy()},
            ).fetchone()

        salt, expected = (row[1], row[2]) if row else (bytes(16), bytes(32))
        if (
            not password_ok(
                row[8] if row else "local",
                username,
                payload.password.get_secret_value(),
                salt,
                expected,
            )
            or not row
        ):
            if row:
                log_sign_in(row[0], username, ok=False, address=address, known=known)
            raise unauthorized()
        if row[4]:
            # A disabled account gets the same answer as a wrong password: no account enumeration.
            log_sign_in(
                row[0], username, ok=False, disabled=True, address=address, known=known
            )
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
                    log_sign_in(
                        row[0], username, ok=False, address=address, known=known
                    )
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
                device = given if known else secrets.token_urlsafe(32)
                transaction.set(device_key(device), digest(username), ex=DEVICE_SECONDS)
                transaction.execute()
    except (psycopg.Error, RedisError) as error:
        raise unavailable() from error

    log_sign_in(row[0], username, ok=True, address=address, known=known)
    return Session(
        access_token=token,
        expires_in=seconds,
        mode=row[3],
        mode_saved=True,
        theme=row[6],
        password_change_required=row[5] and row[8] == "local",
        mfa_setup_required=row[9],
        device=device,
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


def log_sign_in(account_id, username: str, ok: bool, disabled: bool = False, address: str | None = None, known: bool = False) -> None:  # fmt: skip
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
            details={"address": address or "unknown", "known_browser": known},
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
                """SELECT id, username, experience_mode, platform_operator,
                          must_change_password AND auth_source = 'local',
                          """
                + MFA_MISSING
                + """
                   FROM local_accounts a WHERE id = %(id)s AND NOT disabled
                     AND (expires_at IS NULL OR expires_at > now())""",
                {"id": account_id, "mfa": mfa_policy()},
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
        mfa_setup_required=row[5],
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
                "SELECT password_salt, password_hash, auth_source FROM local_accounts WHERE id = %s",
                (user.id,),
            ).fetchone()
        if row and row[2] != "local":
            raise HTTPException(409, {"code": "directory_account"}, headers={"Cache-Control": "no-store"})  # fmt: skip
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
