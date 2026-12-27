"""Per-organization feature toggles: an administrator turns optional modules on or off in one
place, and the web shell hides a disabled module from the navigation.

A module absent from `org_features` is enabled (opt-out), so an organization starts with every
module on. Only the optional modules below can be switched off — core modules (overview, status,
alerts, device inventory, incidents, SIEM) are never listed and cannot be disabled.
"""

from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel

from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/features",
    tags=["features"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

# feature key -> zone. Keys match the web navigation ids (NavId), so the shell can hide a disabled
# module directly. Keep this list in step with apps/web/app/features-catalog.ts.
CATALOG: dict[str, str] = {
    "threatMap": "blue",
    "hunting": "blue",
    "malware": "blue",
    "defense": "blue",
    "mitre": "blue",
    "learning": "blue",
    "integrations": "blue",
    "topology": "system",
    "redteamAi": "red",
    "webscan": "red",
    "pentest": "red",
    "lab": "red",
    "knowledge": "ai",
    "aiModels": "ai",
    "aiShield": "ai",
}


class Toggle(BaseModel):
    enabled: bool


def state_for(connection, org_id) -> dict[str, bool]:
    """Every catalog module's enabled state for one organization (default True)."""
    with connection.cursor(row_factory=dict_row) as cursor:
        rows = cursor.execute(
            "SELECT feature, enabled FROM org_features WHERE org_id = %s",
            (org_id,),
        ).fetchall()
    override = {row["feature"]: row["enabled"] for row in rows}
    return {key: override.get(key, True) for key in CATALOG}


@router.get("")
def list_features(member: Member) -> dict:
    with connect_postgres() as connection:
        state = state_for(connection, member.org_id)
    return {
        "features": state,
        "disabled": sorted(key for key, enabled in state.items() if not enabled),
        "catalog": [{"key": key, "zone": zone} for key, zone in CATALOG.items()],
    }


@router.put("/{feature}")
def set_feature(feature: str, payload: Toggle, member: Admin) -> dict:
    if feature not in CATALOG:
        raise HTTPException(404, "Unknown feature")
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO org_features (org_id, feature, enabled, updated_at)
               VALUES (%s, %s, %s, now())
               ON CONFLICT (org_id, feature)
               DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now()""",
            (member.org_id, feature, payload.enabled),
        )
    write_event(
        member.org_id,
        "automation",
        "feature.toggle",
        f"{feature} {'enabled' if payload.enabled else 'disabled'}",
        actor=member.username,
        details={"feature": feature, "enabled": payload.enabled},
    )
    return {"key": feature, "enabled": payload.enabled}
