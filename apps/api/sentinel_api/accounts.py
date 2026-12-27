import argparse
import secrets
import signal
import sys
import uuid
from getpass import getpass
from pathlib import Path

from psycopg.errors import InsufficientPrivilege, UniqueViolation

from .credentials import (
    MAX_PASSWORD,
    MIN_PASSWORD,
    derive_password,
    normalize_username,
    valid_username,
)
from . import roles
from .storage import connect_owner


def migrate() -> None:
    migrations = Path(__file__).with_name("migrations")
    with connect_owner() as connection:
        # Requests are cut off after two seconds. A new index on millions of rows takes longer, and an update that is
        # cut off would keep the API from starting at all.
        connection.execute("SET LOCAL statement_timeout = 0")
        connection.execute("SELECT pg_advisory_xact_lock(48120401)")
        for migration in sorted(migrations.glob("*.sql")):
            connection.execute(migration.read_text(encoding="utf-8"))
        roles.apply(connection)


MODES = ("easy", "professional", "expert")


def create_user(username: str, password: str, mode: str = "professional") -> None:
    username = normalize_username(username)
    if not valid_username(username):
        raise ValueError("Use 3–64 letters, digits, dots, underscores or hyphens.")
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ValueError(f"Use a password of {MIN_PASSWORD}–{MAX_PASSWORD} characters.")
    if mode not in MODES:
        raise ValueError("Mode must be easy, professional or expert.")

    salt = secrets.token_bytes(16)
    password_hash = derive_password(password, salt)
    try:
        with connect_owner() as connection:
            connection.execute(
                """INSERT INTO local_accounts (id, username, password_salt, password_hash, experience_mode)
                   VALUES (%s, %s, %s, %s, %s)""",
                (uuid.uuid4(), username, salt, password_hash, mode),
            )
    except UniqueViolation as error:
        raise ValueError("That username already exists.") from error


def reset_mfa(username: str) -> None:
    """For a lost phone. Only someone with access to the server can run it; the password still protects the account."""
    with connect_owner() as connection:
        row = connection.execute(
            """DELETE FROM account_mfa m USING local_accounts a
               WHERE a.id = m.account_id AND a.username = %s RETURNING a.id""",
            (normalize_username(username),),
        ).fetchone()
    if not row:
        raise ValueError("This account has no second factor.")


def enrollment_code(username: str) -> str:
    """What an administrator types, besides the password, to set up two-step sign-in for the first time."""
    from . import mfa

    with connect_owner() as connection:
        row = connection.execute(
            "SELECT id FROM local_accounts WHERE username = %s",
            (normalize_username(username),),
        ).fetchone()
        if not row:
            raise ValueError("Account does not exist.")
        if mfa.required(connection, row[0]):
            raise ValueError("This account already has a second factor.")
        return mfa.issue(connection, row[0])


def set_mode(username: str, mode: str) -> None:
    if mode not in MODES:
        raise ValueError("Mode must be easy, professional or expert.")
    with connect_owner() as connection:
        changed = connection.execute(
            "UPDATE local_accounts SET experience_mode = %s WHERE username = %s",
            (mode, normalize_username(username)),
        ).rowcount
    if not changed:
        raise ValueError("Account does not exist.")


def set_operator(username: str, enabled: bool) -> None:
    """Platform operators manage every organization. Granted only here, on the server, never via the API."""
    with connect_owner() as connection:
        changed = connection.execute(
            "UPDATE local_accounts SET platform_operator = %s WHERE username = %s",
            (enabled, normalize_username(username)),
        ).rowcount
    if not changed:
        raise ValueError("Account does not exist.")


def assign_membership(slug: str, username: str, role: str) -> None:
    if not valid_username(slug):
        raise ValueError("Invalid organization slug.")
    with connect_owner() as connection:
        account = connection.execute(
            "SELECT id FROM local_accounts WHERE username = %s",
            (normalize_username(username),),
        ).fetchone()
        if not account:
            raise ValueError("Account does not exist.")
        org = connection.execute(
            """INSERT INTO organizations VALUES (%s, %s)
               ON CONFLICT (slug) DO UPDATE SET slug = EXCLUDED.slug RETURNING id""",
            (uuid.uuid4(), slug),
        ).fetchone()
        result = connection.execute(
            """INSERT INTO memberships VALUES (%s, %s, %s)
               ON CONFLICT (account_id) DO UPDATE SET role = EXCLUDED.role
               WHERE memberships.org_id = EXCLUDED.org_id""",
            (account[0], org[0], role),
        )
        if result.rowcount != 1:
            raise ValueError("Account already belongs to another organization.")


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("migrate").add_argument(
        "--stay",
        action="store_true",
        help="Say that it is done in /tmp/migrated and wait, as a service of Compose.",
    )
    create = commands.add_parser("create-user")
    create.add_argument("username")
    create.add_argument("--password-stdin", action="store_true")
    create.add_argument(
        "--mode",
        choices=MODES,
        default="professional",
        help="Experience mode opened at sign-in (display only; the role decides permissions).",
    )
    for name in ("grant-operator", "revoke-operator"):
        commands.add_parser(name).add_argument("username")
    mfa = commands.add_parser(
        "reset-mfa", help="Turn off two-step sign-in for a person who lost the phone."
    )
    mfa.add_argument("username")
    commands.add_parser(
        "enrollment-code",
        help="A code for the first set-up of two-step sign-in. Hand it over apart from the password.",
    ).add_argument("username")
    mode = commands.add_parser("set-mode")
    mode.add_argument("username")
    mode.add_argument("mode", choices=MODES)
    membership = commands.add_parser("assign-membership")
    membership.add_argument("slug")
    membership.add_argument("username")
    membership.add_argument("role", choices=("admin", "viewer"))
    args = parser.parse_args()

    if args.command == "migrate":
        migrate()
        if args.stay:
            Path("/tmp/migrated").touch()
            print("Database is up to date.", flush=True)
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
            while True:
                signal.pause()
        return

    if args.command in ("grant-operator", "revoke-operator"):
        try:
            set_operator(args.username, args.command == "grant-operator")
        except InsufficientPrivilege:
            parser.error(
                "Run this in the `migrate` service: the API may not make operators."
            )
        except ValueError as error:
            parser.error(str(error))
        return

    if args.command == "reset-mfa":
        try:
            reset_mfa(args.username)
        except ValueError as error:
            parser.error(str(error))
        return

    if args.command == "enrollment-code":
        try:
            print(enrollment_code(args.username))
        except ValueError as error:
            parser.error(str(error))
        return

    if args.command == "set-mode":
        try:
            set_mode(args.username, args.mode)
        except ValueError as error:
            parser.error(str(error))
        return

    if args.command == "assign-membership":
        try:
            assign_membership(args.slug, args.username, args.role)
        except ValueError as error:
            parser.error(str(error))
        return

    if args.password_stdin:
        password = sys.stdin.readline(MAX_PASSWORD + 2).removesuffix("\n")
    else:
        password = getpass("Local password: ")
        if password != getpass("Confirm password: "):
            parser.error("Passwords do not match.")
    try:
        create_user(args.username, password, args.mode)
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
