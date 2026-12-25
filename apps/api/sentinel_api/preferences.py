"""Per-account interface preferences (experience mode and theme).

The web app used to keep these only in browser cookies; now the account carries them, so they follow
the person to every browser. The interface mode is assigned by an administrator (Settings, Users) and cannot be
changed here.
"""

from typing import Annotated, get_args

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, model_validator

from .auth import (
    Account,
    BoundedBodyRoute,
    Mode,
    Theme,
    account,
    no_cache,
    unavailable,
)
from .storage import connect_postgres

THEMES: tuple[str, ...] = get_args(Theme)

router = APIRouter(
    prefix="/preferences",
    tags=["preferences"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)


class Preferences(BaseModel):
    mode: Mode
    # False when `mode` is only the one assigned with the account, not the person's own choice.
    mode_saved: bool = False
    theme: Theme | None = None


class PreferencesInput(BaseModel):
    """A field left out keeps its stored value; an explicit null clears it (mode then falls back to the
    assigned one, theme to the web default)."""

    model_config = ConfigDict(extra="forbid")

    mode: Mode | None = None
    theme: Theme | None = None

    @model_validator(mode="after")
    def something_to_change(self):
        if not self.model_fields_set:
            raise ValueError("mode or theme is required")
        return self


def effective(assigned: Mode, mode: Mode | None, theme: Theme | None) -> Preferences:
    return Preferences(mode=mode or assigned, mode_saved=mode is not None, theme=theme)


def signed_in(user: Annotated[Account, Depends(account)]) -> Account:
    if user.password_change_required:
        # A one-time password only opens the password-change form.
        raise HTTPException(403, {"code": "password_change_required"})
    return user


User = Annotated[Account, Depends(signed_in)]


@router.get("")
def read(user: User) -> Preferences:
    try:
        with connect_postgres() as connection:
            row = connection.execute(
                "SELECT mode, theme FROM user_preferences WHERE account_id = %s",
                (user.id,),
            ).fetchone()
    except psycopg.Error as error:
        raise unavailable() from error
    return effective(user.mode, *(row or (None, None)))


@router.put("")
def save(payload: PreferencesInput, user: User) -> Preferences:
    """Store the fields given; a field left out keeps its stored value, an explicit null clears it."""
    sent = payload.model_fields_set
    if "mode" in sent:
        raise HTTPException(403, {"code": "mode_assigned"})
    try:
        with connect_postgres() as connection:
            row = connection.execute(
                """INSERT INTO user_preferences (account_id, mode, theme)
                   VALUES (%(id)s, %(mode)s, %(theme)s)
                   ON CONFLICT (account_id) DO UPDATE SET
                       mode = CASE WHEN %(set_mode)s THEN EXCLUDED.mode
                                   ELSE user_preferences.mode END,
                       theme = CASE WHEN %(set_theme)s THEN EXCLUDED.theme
                                    ELSE user_preferences.theme END,
                       updated_at = clock_timestamp()
                   RETURNING mode, theme""",
                {
                    "id": user.id,
                    "mode": payload.mode,
                    "theme": payload.theme,
                    "set_mode": "mode" in sent,
                    "set_theme": "theme" in sent,
                },
            ).fetchone()
    except psycopg.Error as error:
        raise unavailable() from error
    return effective(user.mode, *row)
