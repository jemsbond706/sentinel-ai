"""Data centre monitoring (`/datacenter`): power, cooling, environment, racks and what they have in common.

Read only by construction: dc_protocols.py can ask a device and nothing else. A value that is missing or old is shown as
unknown and never counted as good; PUE and the other figures appear only when every reading they need is there.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query
from psycopg.types.json import Jsonb
from pydantic import Field, StringConstraints

from . import dc_protocols, vault
from .auth import BoundedBodyRoute, no_cache
from .cache import cached, forget
from .common import Strict, Text, database, fail, log, now, one
from .credentials import digest
from .drivers import SourceError
from .inventory import Member

router = APIRouter(prefix="/datacenter", tags=["datacenter"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
KEEP_DAYS = 90
AHEAD = timedelta(minutes=10)  # how far a clock may run ahead
STALE = 900  # seconds; or three times the reading interval when that is longer

SECTIONS = {
    "power": ("utility", "ups", "generator", "ats", "pdu", "battery"),
    "cooling": ("precision_ac", "crac", "crah", "chiller", "fan"),
    "environment": ("climate_sensor", "leak_sensor", "smoke_sensor", "fire_panel", "door_sensor"),
    "server_room": ("server_hardware", "storage_hardware"),
}  # fmt: skip
KIND_SECTION = {k: s for s, kinds in SECTIONS.items() for k in kinds}
EquipmentKind = Literal["utility", "ups", "generator", "ats", "pdu", "battery", "precision_ac", "crac", "crah", "chiller", "fan", "climate_sensor", "leak_sensor", "smoke_sensor", "fire_panel", "door_sensor", "server_hardware", "storage_hardware"]  # fmt: skip

# metric -> (unit, low critical, low warning, high warning, high critical). A state is 0 or 1 and has no unit.
# The limits are common starting points, not the maker's: each point can carry its own.
METRICS: dict[str, tuple] = {
    "mains_present": ("", 0, None, None, None), "on_battery": ("", None, None, None, 1), "battery_fault": ("", None, None, None, 1),
    "input_voltage": ("V", 187, 198, 242, 253), "output_voltage": ("V", 187, 198, 242, 253), "current": ("A", None, None, None, None), "frequency": ("Hz", 47, 49, 51, 53),
    "power": ("kW", None, None, None, None), "energy": ("kWh", None, None, None, None), "load": ("%", None, None, 80, 95),
    "battery_charge": ("%", 20, 50, None, None), "runtime": ("min", 5, 15, None, None), "battery_voltage": ("V", None, None, None, None), "battery_temperature": ("°C", None, None, 30, 40),
    "generator_running": ("", None, None, None, None), "fuel": ("%", 15, 30, None, None), "active_source": ("", None, None, None, None),
    "cooling_running": ("", 0, None, None, None), "cooling_fault": ("", None, None, None, 1), "supply_temperature": ("°C", None, None, 25, 30), "return_temperature": ("°C", None, None, 38, 45), "setpoint": ("°C", None, None, None, None), "airflow": ("m³/h", None, None, None, None), "fan_speed": ("%", None, None, None, None),
    "temperature": ("°C", 10, 15, 27, 32), "humidity": ("%", 10, 20, 70, 80), "water_leak": ("", None, None, None, 1), "smoke": ("", None, None, None, 1), "fire_alarm": ("", None, None, None, 1), "door_open": ("", None, None, 1, None),
    "inlet_temperature": ("°C", None, None, 27, 32), "health_ok": ("", 0, None, None, None), "psu_ok": ("", 0, None, None, None), "disk_ok": ("", 0, None, None, None),
}  # fmt: skip
STATES = {k for k, v in METRICS.items() if not v[0]} - {"active_source"}
LIMITS = ("low_critical", "low_warning", "high_warning", "high_critical")

# Ready point lists from published interfaces. RFC 1628 is the UPS MIB of the IETF; the Redfish places follow the DMTF
# schemas Thermal and Power. Whether a given device fills them in is only known by asking that device.
U = "1.3.6.1.2.1.33.1"
PROFILES = {
    "ups_rfc1628": {"protocol": "snmp", "kind": "ups", "source": "IETF RFC 1628 (UPS-MIB)", "points": [
        {"metric": "on_battery", "address": {"oid": f"{U}.4.1.0"}, "states": {"5": 1, "3": 0, "4": 0, "6": 0, "7": 0}},
        {"metric": "battery_fault", "address": {"oid": f"{U}.2.1.0"}, "states": {"2": 0, "3": 1, "4": 1}},
        {"metric": "runtime", "address": {"oid": f"{U}.2.3.0"}}, {"metric": "battery_charge", "address": {"oid": f"{U}.2.4.0"}},
        {"metric": "battery_voltage", "address": {"oid": f"{U}.2.5.0"}, "scale": 0.1}, {"metric": "battery_temperature", "address": {"oid": f"{U}.2.7.0"}},
        {"metric": "frequency", "address": {"oid": f"{U}.3.3.1.2.1"}, "scale": 0.1}, {"metric": "input_voltage", "address": {"oid": f"{U}.3.3.1.3.1"}},
        {"metric": "output_voltage", "address": {"oid": f"{U}.4.4.1.2.1"}}, {"metric": "current", "address": {"oid": f"{U}.4.4.1.3.1"}, "scale": 0.1},
        {"metric": "power", "address": {"oid": f"{U}.4.4.1.4.1"}, "scale": 0.001}, {"metric": "load", "address": {"oid": f"{U}.4.4.1.5.1"}}]},
    "ups_nut": {"protocol": "nut", "kind": "ups", "source": "Network UPS Tools (docs/nut-names.txt)", "points": [
        {"metric": "on_battery", "address": {"ups": "ups", "var": "ups.status", "flag": "OB"}}, {"metric": "battery_fault", "address": {"ups": "ups", "var": "ups.status", "flag": "RB"}},
        {"metric": "battery_charge", "address": {"ups": "ups", "var": "battery.charge"}}, {"metric": "runtime", "address": {"ups": "ups", "var": "battery.runtime"}, "scale": 0.0166667},
        {"metric": "battery_voltage", "address": {"ups": "ups", "var": "battery.voltage"}}, {"metric": "load", "address": {"ups": "ups", "var": "ups.load"}},
        {"metric": "input_voltage", "address": {"ups": "ups", "var": "input.voltage"}}, {"metric": "output_voltage", "address": {"ups": "ups", "var": "output.voltage"}}]},
    "redfish_server": {"protocol": "redfish", "kind": "server_hardware", "source": "DMTF Redfish DSP0268 (ComputerSystem, Thermal, Power)", "points": [
        {"metric": "health_ok", "address": {"path": "/redfish/v1/Systems/1", "pointer": "Status.Health"}, "states": {"OK": 1, "Warning": 0, "Critical": 0}},
        {"metric": "inlet_temperature", "address": {"path": "/redfish/v1/Chassis/1/Thermal", "pointer": "Temperatures[0].ReadingCelsius"}},
        {"metric": "power", "address": {"path": "/redfish/v1/Chassis/1/Power", "pointer": "PowerControl[0].PowerConsumedWatts"}, "scale": 0.001},
        {"metric": "psu_ok", "address": {"path": "/redfish/v1/Chassis/1/Power", "pointer": "PowerSupplies[0].Status.Health"}, "states": {"OK": 1, "Warning": 0, "Critical": 0}}]},
    "ipmi_telegraf": {"protocol": "webhook", "kind": "server_hardware", "source": "Telegraf inputs.ipmi_sensor", "points": [
        {"metric": "inlet_temperature", "address": {"key": "ipmi_sensor.value,name=inlet_temp"}}, {"metric": "power", "address": {"key": "ipmi_sensor.value,name=sys_power"}, "scale": 0.001}]},
}  # fmt: skip


# ---------- readings ----------


def level(point: dict, value: float) -> str | None:
    """critical, high or None, by the limits of the point."""
    lc, lw, hw, hc = (point[k] for k in LIMITS)
    if (lc is not None and value <= lc) or (hc is not None and value >= hc):
        return "critical"
    if (lw is not None and value <= lw) or (hw is not None and value >= hw):
        return "high"
    return None


def calm(point: dict, value: float) -> bool:
    """Back inside the limits by a margin, so a value trembling at a limit does not open an alarm every minute."""
    if point["metric"] in STATES:
        return level(point, value) is None
    edge = lambda limit: max(abs(limit) * 0.02, 0.1)  # noqa: E731
    low = point["low_warning"] if point["low_warning"] is not None else point["low_critical"]  # fmt: skip
    high = point["high_warning"] if point["high_warning"] is not None else point["high_critical"]  # fmt: skip
    return (low is None or value > low + edge(low)) and (
        high is None or value < high - edge(high)
    )


def translate(point: dict, raw) -> float | None:
    """The device's own value in Nazar's unit, or None when it is not one the point knows."""
    if point["states"]:
        return dc_protocols.number(point["states"].get(str(raw).strip()))
    got = dc_protocols.number(raw)
    if got is None:
        return None
    value = got * point["scale"] + point["shift"]
    if point["metric"] in STATES:
        return value if value in (0.0, 1.0) else None
    return value


def store(
    c, point: dict, value: float, at: datetime, origin: str = "production"
) -> str:
    """Keeps one reading under the time it was measured, and opens or closes its alarm.

    Returns stored, duplicate, old (the current reading is retained) or stale (kept and shown
    with its time, but says nothing about now and neither opens nor closes an alarm)."""
    is_fresh = fresh(
        {"at": at, "interval_seconds": point.get("interval_seconds")}, now()
    )
    key = {"o": point["org_id"], "e": point["equipment_id"], "m": point["metric"], "v": value, "at": at, "g": origin, "fresh": is_fresh}  # fmt: skip
    # The same measurement read again is not a new one. A real reading takes the place of a simulated one of that moment.
    if not c.execute(
        """INSERT INTO dc_readings (org_id, equipment_id, metric, at, value, origin) VALUES (%(o)s, %(e)s, %(m)s, %(at)s, %(v)s, %(g)s)
           ON CONFLICT (org_id, equipment_id, metric, at) DO UPDATE SET value = EXCLUDED.value, origin = EXCLUDED.origin, received_at = now()
             WHERE EXCLUDED.origin = 'production' AND dc_readings.origin <> 'production'""", key).rowcount:  # fmt: skip
        return "duplicate"
    # A fresh change of origin is allowed even if its reading is a little older.
    # A stale reading from another origin belongs to history, not the current point.
    if not c.execute(
        """UPDATE dc_points SET value = %(v)s, at = %(at)s, origin = %(g)s, received_at = now()
           WHERE org_id = %(o)s AND equipment_id = %(e)s AND metric = %(m)s
             AND (at IS NULL OR (origin IS NOT DISTINCT FROM %(g)s AND at < %(at)s)
                  OR (%(fresh)s AND origin IS DISTINCT FROM %(g)s))""",
        key,
    ).rowcount:
        return "old"  # kept in the history; it says nothing about now
    if not is_fresh:
        return "stale"
    # Retire an alarm of the previous origin only on a fresh transition, not on silence.
    c.execute("UPDATE dc_alarms SET cleared_at = greatest(now(), opened_at) WHERE org_id = %(o)s AND equipment_id = %(e)s AND metric = %(m)s AND cleared_at IS NULL AND origin <> %(g)s", key)  # fmt: skip
    now_is = level(point, value)
    if now_is:
        c.execute(
            """INSERT INTO dc_alarms (org_id, id, equipment_id, metric, severity, value, opened_at, origin) VALUES (%(o)s, %(id)s, %(e)s, %(m)s, %(s)s, %(v)s, %(at)s, %(g)s)
               ON CONFLICT (org_id, equipment_id, metric) WHERE cleared_at IS NULL
               DO UPDATE SET value = EXCLUDED.value, severity = CASE WHEN EXCLUDED.severity = 'critical' THEN 'critical' ELSE dc_alarms.severity END""",
            {**key, "id": uuid4(), "s": now_is},
        )
    elif calm(point, value):
        c.execute("UPDATE dc_alarms SET cleared_at = %(at)s WHERE org_id = %(o)s AND equipment_id = %(e)s AND metric = %(m)s AND cleared_at IS NULL", key)  # fmt: skip
    return "stored"


def origin_of(source: dict) -> str:
    return "synthetic" if source["synthetic"] else "production"


def possible(at: datetime) -> bool:
    """A time the measurement can have. A wrong clock or time zone gives one in the future."""
    return now() - timedelta(days=KEEP_DAYS) < at < now() + AHEAD


def points_of(c, source: dict) -> list[dict]:
    return c.execute("SELECT p.*, s.interval_seconds FROM dc_points p JOIN dc_sources s ON s.org_id = p.org_id AND s.id = p.source_id WHERE p.org_id = %s AND p.source_id = %s", (source["org_id"], source["id"])).fetchall()  # fmt: skip


def remember(c, source: dict, error: str | None) -> None:
    c.execute(
        """UPDATE dc_sources SET last_try_at = now(), last_error = %(e)s, last_ok_at = CASE WHEN %(e)s::text IS NULL THEN now() ELSE last_ok_at END,
             failures = CASE WHEN %(e)s::text IS NULL THEN 0 ELSE failures + 1 END,
             next_try_at = now() + CASE WHEN %(e)s::text IS NULL THEN make_interval(secs => interval_seconds)
               ELSE make_interval(secs => least(3600, interval_seconds * power(2, least(failures, 6))::int)) END
           WHERE org_id = %(o)s AND id = %(i)s""",
        {"e": error, "o": source["org_id"], "i": source["id"]},
    )
    if error:
        p = (source["org_id"], source["id"])
        c.execute("INSERT INTO dc_source_errors (org_id, source_id, code) VALUES (%s, %s, %s)", (*p, error))  # fmt: skip
        c.execute("DELETE FROM dc_source_errors WHERE org_id = %s AND source_id = %s AND at < now() - interval '30 days'", p)  # fmt: skip


def bound(source: dict) -> str:
    return f"datacenter:{source['org_id']}:{source['id']}"


def ask(source: dict, points: list[dict]) -> dict:
    """(value, time of the measurement or None) by (equipment, metric), translated. Raises SourceError."""
    try:
        secret = vault.unseal(source["secret"], bound(source)) if source["secret"] else ""  # fmt: skip
    except vault.VaultError as error:
        raise SourceError(error.code) from error
    by = {(p["equipment_id"], p["metric"]): p for p in points}
    raw = dc_protocols.read(source, secret, {k: p["address"] for k, p in by.items()})
    return {k: (translate(by[k], v.value), v.at) for k, v in raw.items()}


def poll(source: dict) -> dict:
    points = database(lambda c: points_of(c, source))
    if not points:
        database(lambda c: remember(c, source, None))
        return {"points": 0, "stored": 0}
    try:
        got = ask(source, points)
    except SourceError as error:
        code = error.code
        database(lambda c: remember(c, source, code))
        return {"error": error.code}
    asked, by = now(), {(p["equipment_id"], p["metric"]): p for p in points}
    known = {k: (v, at or asked) for k, (v, at) in got.items() if v is not None}
    good = {k: x for k, x in known.items() if possible(x[1])}

    def work(c):
        done = [
            store(c, by[k], v, at, origin_of(source)) for k, (v, at) in good.items()
        ]
        remember(c, source, None if good else "bad_time" if known else "no_values")
        if good and len(good) < len(
            known
        ):  # part of it: the source works, and its errors say what was left out
            c.execute("INSERT INTO dc_source_errors (org_id, source_id, code) SELECT %(o)s, %(i)s, 'bad_time' WHERE NOT EXISTS (SELECT 1 FROM dc_source_errors WHERE org_id = %(o)s AND source_id = %(i)s AND code = 'bad_time' AND at > now() - interval '1 hour')", {"o": source["org_id"], "i": source["id"]})  # fmt: skip
        return sum(x != "duplicate" for x in done)

    stored = database(work)
    forget(source["org_id"])
    return {"points": len(points), "stored": stored}


def due() -> int:
    """Called by the worker. A source is taken by one worker only, and a failing one waits longer each time."""
    rows = database(
        lambda c: c.execute(
            """UPDATE dc_sources SET next_try_at = now() + interval '2 minutes' WHERE (org_id, id) IN (SELECT org_id, id FROM dc_sources
                 WHERE enabled AND protocol <> 'webhook' AND (next_try_at IS NULL OR next_try_at <= now()) ORDER BY next_try_at NULLS FIRST LIMIT 20 FOR UPDATE SKIP LOCKED) RETURNING *"""
        ).fetchall()
    )
    for row in rows:
        poll(row)
    return len(rows)


def tidy() -> None:
    database(lambda c: c.execute("DELETE FROM dc_readings WHERE (org_id, equipment_id, metric, at) IN (SELECT org_id, equipment_id, metric, at FROM dc_readings WHERE at < now() - make_interval(days => %s) LIMIT 20000)", (KEEP_DAYS,)))  # fmt: skip


def deliver(source_id: UUID, token_hash: str, body: str) -> dict | None:
    """A webhook delivery. None: no such source, so the caller answers as for any unknown address."""
    source = database(lambda c: c.execute("SELECT * FROM dc_sources WHERE id = %s AND token_hash = %s", (source_id, token_hash)).fetchone())  # fmt: skip
    if not source:
        return None
    if not source["enabled"]:
        raise fail(409, "disabled")
    try:
        items = dc_protocols.delivered(body)
    except SourceError as error:
        code = error.code
        database(lambda c: remember(c, source, code))
        raise fail(422, "unreadable", where=error.code) from error
    from .engine import Rejected, moment

    count = {"received": len(items), "stored": 0, "duplicates": 0, "rejected": 0, "unmatched": 0}  # fmt: skip

    def work(c):
        points = points_of(c, source)
        for key, raw, when in items:
            mine = [p for p in points if dc_protocols.fits(p["address"]["key"], key)]
            if not mine:
                count["unmatched"] += 1
            for p in mine:
                value = translate(p, raw)
                try:
                    at = moment(when) if when else now()
                except Rejected:
                    at = None
                if value is None or at is None or not possible(at):
                    count["rejected"] += 1
                    continue
                count["duplicates" if store(c, p, value, at, origin_of(source)) == "duplicate" else "stored"] += 1  # fmt: skip
        remember(c, source, None)

    database(work)
    forget(source["org_id"])
    return count


# ---------- reading it back ----------


def fresh(point: dict, at: datetime) -> bool:
    wait = max(STALE, 3 * (point["interval_seconds"] or 0))
    return point["at"] is not None and at - point["at"] <= timedelta(seconds=wait)


def link(source: dict, last: datetime | None) -> str:
    """What is really known about a connection. An answer to a test proves the connection, not the readings."""
    if source["last_error"]:
        return "error"
    if last is not None:
        wait = max(STALE, 3 * (source["interval_seconds"] or 0))
        if now() - last > timedelta(seconds=wait):
            return "stale"
        return "synthetic" if source["synthetic"] else "receiving"
    return "confirmed" if source["last_ok_at"] else "not_connected"


def everything(c, org_id, units=None) -> dict:
    """`units`: only the rooms of these branches, for a person limited to them. A room without a branch is the head office's."""
    p = {"o": org_id, "u": units}
    many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
    at = now()
    rooms = many("SELECT r.id, r.name, u.name AS unit FROM dc_rooms r LEFT JOIN org_units u ON u.org_id = r.org_id AND u.id = r.unit_id WHERE r.org_id = %(o)s AND (%(u)s::uuid[] IS NULL OR r.unit_id = ANY(%(u)s)) ORDER BY r.name")  # fmt: skip
    p["r"] = [r["id"] for r in rooms]
    racks = many("SELECT id, room_id, name, units, max_kw FROM dc_racks WHERE org_id = %(o)s AND room_id = ANY(%(r)s) ORDER BY name")  # fmt: skip
    items = many("""SELECT i.rack_id, i.asset_id, i.position, i.height, a.name, a.kind, host(a.address) AS address, l.reachable, l.observed_at FROM dc_rack_items i
        JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id LEFT JOIN LATERAL (SELECT reachable, observed_at FROM monitoring_samples WHERE org_id = a.org_id AND asset_id = a.id ORDER BY observed_at DESC LIMIT 1) l ON true
        WHERE i.org_id = %(o)s AND (%(u)s::uuid[] IS NULL OR a.unit_id = ANY(%(u)s)) ORDER BY i.position DESC""")  # fmt: skip
    equipment = many("SELECT id, room_id, rack_id, kind, name, model, asset_id, meters FROM dc_equipment WHERE org_id = %(o)s AND room_id = ANY(%(r)s) ORDER BY name")  # fmt: skip
    points = many("""SELECT p.equipment_id, p.metric, p.source_id, p.value, p.at, p.low_critical, p.low_warning, p.high_warning, p.high_critical, s.interval_seconds, s.name AS source,
          coalesce(p.origin, CASE WHEN s.synthetic THEN 'synthetic' WHEN s.id IS NOT NULL THEN 'production' ELSE 'unknown' END) AS origin
        FROM dc_points p LEFT JOIN dc_sources s ON s.org_id = p.org_id AND s.id = p.source_id WHERE p.org_id = %(o)s""")  # fmt: skip
    alarms = many("""SELECT x.id, x.equipment_id, e.name, e.kind, r.name AS room, x.metric, x.severity, x.value, x.origin, x.opened_at, x.cleared_at, x.acknowledged_at FROM dc_alarms x
        JOIN dc_equipment e ON e.org_id = x.org_id AND e.id = x.equipment_id JOIN dc_rooms r ON r.org_id = e.org_id AND r.id = e.room_id
        WHERE x.org_id = %(o)s AND e.room_id = ANY(%(r)s) AND (x.cleared_at IS NULL OR x.cleared_at > now() - interval '7 days') ORDER BY x.cleared_at IS NOT NULL, x.severity, x.opened_at DESC LIMIT 200""")  # fmt: skip
    by: dict = {}
    for x in points:
        ok = fresh(x, at)
        by.setdefault(x["equipment_id"], {})[x["metric"]] = {
            "value": round(x["value"], 2) if x["value"] is not None else None, "at": x["at"], "fresh": ok, "unit": METRICS[x["metric"]][0], "source": x["source"], "origin": x["origin"],
            "state": "unknown" if not ok else level(x, x["value"]) or "good",
        }  # fmt: skip
    for e in equipment:
        e["section"], e["readings"] = KIND_SECTION[e["kind"]], by.get(e["id"], {})
        e["origin"] = blend(r["origin"] for r in e["readings"].values())
        states = [r["state"] for r in e["readings"].values()]
        e["state"] = next((s for s in ("critical", "high") if s in states), "unknown" if "unknown" in states or not states else "good")  # fmt: skip
    for r in racks:
        r["items"] = [i for i in items if i["rack_id"] == r["id"]]
        r["used"] = sum(i["height"] for i in r["items"])
        inside = [e for e in equipment if e["rack_id"] == r["id"]]
        r["origin"] = blend(x["origin"] for e in inside for x in e["readings"].values())
        side = "synthetic" if r["origin"] == "synthetic" else "production"
        temps = [v for e in inside for k in ("temperature", "inlet_temperature") if (v := reading(e, k, side)) is not None]  # fmt: skip
        powers = [reading(e, "power", side) for e in inside if e["kind"] == "pdu" and "power" in e["readings"]]  # fmt: skip
        r["temperature"] = max(temps, default=None)
        # One meter of another origin is a missing one: half a rack is not the power of a rack.
        r["power"] = round(sum(powers), 2) if powers and None not in powers else None
        r["equipment"] = [e["id"] for e in inside]
    return {"rooms": rooms, "racks": racks, "equipment": equipment, "alarms": alarms, "at": at}  # fmt: skip


def blend(origins) -> str | None:
    """The one origin of all of them, "mixed" for several, None for nothing."""
    found = set(origins)
    return found.pop() if len(found) == 1 else "mixed" if found else None


def reading(e: dict, metric: str, origin: str) -> float | None:
    """The value only while it is fresh, and only of this origin."""
    r = e["readings"].get(metric)
    return r["value"] if r and r["fresh"] and r["origin"] == origin else None


def figure(value, missing: str | None = None, origin: str = "production", **inputs) -> dict:  # fmt: skip
    return {"value": value, "missing": missing if value is None else None, "origin": origin, "inputs": inputs}  # fmt: skip


def kpis(c, org_id, d: dict, origin: str = "production") -> dict[str, dict]:
    """The figures of one origin. Real and simulated inputs are never added up: such a figure is left out and says why."""
    eq = d["equipment"]
    fig = lambda value, missing=None, **inputs: figure(value, missing, origin, **inputs)  # noqa: E731  # fmt: skip
    other = lambda chosen, *metrics: any(x["origin"] != origin for e in chosen for m in metrics if (x := e["readings"].get(m)))  # noqa: E731  # fmt: skip

    def least(chosen, *metrics) -> str:
        """Why there is nothing to show for these readings."""
        return "other_origin" if other(chosen, *metrics) else "no_source"

    meters = [e for e in eq if e["meters"]]

    def total(kind: str):
        chosen = [e for e in meters if e["meters"] == kind]
        got = [reading(e, "power", origin) for e in chosen]
        return (sum(got), None) if got and None not in got else (None, "stale_power" if got else f"no_{kind}_meter")  # fmt: skip

    (facility, why1), (it, why2) = total("facility"), total("it")
    sides = blend(x["origin"] for e in meters if (x := e["readings"].get("power")))
    if sides == "mixed":
        why1 = "mixed_origin"
    elif sides and sides != origin:
        why1 = "other_origin"
    pue = facility / it if facility is not None and it else None
    # Less than 1 cannot be: the meters do not measure what they were marked as.
    wrong = "impossible_pue" if pue is not None and pue < 1 else None

    def share(section: str, metrics: tuple, good: float):
        """Part of the readings of 30 days with the good state. Too few readings give no figure."""
        ids = [e["id"] for e in eq if e["section"] == section and set(metrics) & set(e["readings"])]  # fmt: skip
        row = c.execute(
            "SELECT count(*) FILTER (WHERE origin = %s) AS n, count(*) FILTER (WHERE origin = %s AND value = %s) AS good, count(*) AS every FROM dc_readings WHERE org_id = %s AND equipment_id = ANY(%s) AND metric = ANY(%s) AND at > now() - interval '30 days'",
            (origin, origin, good, org_id, ids, list(metrics)),
        ).fetchone()  # fmt: skip
        why = "no_source" if not ids else "few_readings" if row["n"] or not row["every"] else "other_origin"  # fmt: skip
        return fig(round(100 * row["good"] / row["n"], 2) if row["n"] >= 100 else None, why, readings=row["n"])  # fmt: skip

    stores = [e for e in eq if e["kind"] in ("ups", "battery")]
    charge = [v for e in stores if (v := reading(e, "battery_charge", origin)) is not None]  # fmt: skip
    runtime = [v for e in eq if e["kind"] == "ups" and (v := reading(e, "runtime", origin)) is not None]  # fmt: skip
    units, used = sum(r["units"] for r in d["racks"]), sum(r["used"] for r in d["racks"])  # fmt: skip
    known = [r for r in d["racks"] if r["max_kw"] and r["power"] is not None and (r["origin"] == "synthetic") == (origin == "synthetic")]  # fmt: skip
    heat = ("temperature", "inlet_temperature")
    temps = [v for e in eq for k in heat if (v := reading(e, k, origin)) is not None]
    cooling = [e for e in eq if e["section"] == "cooling" and not other([e], "cooling_running")]  # fmt: skip
    on = [reading(e, "cooling_running", origin) for e in cooling]
    return {
        "pue": fig(round(pue, 2) if pue and not wrong and sides == origin else None, wrong or why1 or why2 or "no_it_load", facility=facility, it=it),
        "power_availability": share("power", ("mains_present",), 1),
        "cooling_availability": share("cooling", ("cooling_running",), 1),
        "battery": fig(min(charge) if charge else None, least(stores, "battery_charge"), runtime=min(runtime) if runtime else None),
        "rack_space": fig(round(100 * used / units) if units else None, "no_racks", used=used, units=units),
        "rack_power": fig(round(100 * sum(r["power"] for r in known) / sum(r["max_kw"] for r in known)) if known else None, "other_origin" if any(r["power"] is not None for r in d["racks"]) else "no_rack_power", racks=len(known), of=len(d["racks"])),
        "hottest": fig(max(temps) if temps else None, least(eq, *heat)),
        # N+1 only when every unit is known to run and more than one does.
        "cooling_redundancy": fig(sum(v == 1 for v in on) if on and None not in on else None, "stale" if on else least(eq, "cooling_running"), units=len(cooling)),
    }  # fmt: skip


def energy(c, org_id, units=None, origin: str = "production") -> list[dict]:
    """kWh per day of the facility meters, from average power. A day with under 20 hours of readings of this origin from
    every meter is left out, so a day is never half real and half simulated."""
    return c.execute(
        """WITH m AS (SELECT e.id FROM dc_equipment e JOIN dc_rooms r ON r.org_id = e.org_id AND r.id = e.room_id WHERE e.org_id = %(o)s AND e.meters = 'facility' AND (%(u)s::uuid[] IS NULL OR r.unit_id = ANY(%(u)s)))
           SELECT day, round(sum(kw * 24)::numeric, 1)::float AS kwh FROM (
             SELECT (at AT TIME ZONE 'utc')::date AS day, equipment_id, avg(value) AS kw, count(DISTINCT date_trunc('hour', at)) AS hours FROM dc_readings
             WHERE org_id = %(o)s AND metric = 'power' AND origin = %(g)s AND at > now() - interval '30 days' AND equipment_id IN (SELECT id FROM m) GROUP BY 1, 2) x
           GROUP BY day HAVING min(hours) >= 20 AND count(*) = (SELECT count(*) FROM m) ORDER BY day""",
        {"o": org_id, "u": units, "g": origin},
    ).fetchall()


@router.get("")
def overview(member: Member) -> dict:
    def work(c):
        org, units = member.org_id, member.units
        d = everything(c, org, units)
        tried = any(x["origin"] == "synthetic" for e in d["equipment"] for x in e["readings"].values())  # fmt: skip
        sources = c.execute("""SELECT s.id, s.name, s.protocol, s.host, s.port, s.enabled, s.synthetic, s.interval_seconds, s.last_ok_at, s.last_error, s.failures, s.next_try_at, (SELECT max(p.at) FROM dc_points p WHERE p.org_id = s.org_id AND p.source_id = s.id) AS last_reading_at FROM dc_sources s
            WHERE s.org_id = %(o)s AND (%(u)s::uuid[] IS NULL OR EXISTS (SELECT 1 FROM dc_points p JOIN dc_equipment e ON e.org_id = p.org_id AND e.id = p.equipment_id WHERE p.org_id = s.org_id AND p.source_id = s.id AND e.room_id = ANY(%(r)s))) ORDER BY s.name""", {"o": org, "u": units, "r": [r["id"] for r in d["rooms"]]}).fetchall()  # fmt: skip
        for s in sources:
            s["link"] = link(s, s["last_reading_at"])
            if (
                units is not None
            ):  # a source can serve several branches: its address is the head office's business
                s["host"], s["port"] = "", 0
        return {**d, "kpi": kpis(c, org, d), "energy": energy(c, org, units), "sources": sources,
            # The same figures of the simulators, by themselves and never inside the real ones.
            "trial": {"kpi": kpis(c, org, d, "synthetic"), "energy": energy(c, org, units, "synthetic")} if tried else None,
            "can_edit": member.can("datacenter", "edit") and units is None, "can_configure": member.can("datacenter", "configure") and units is None, "can_acknowledge": member.can("datacenter", "acknowledge")}  # fmt: skip

    return cached(member, "datacenter", lambda: database(work))


@router.get("/catalog")
def catalog(member: Member) -> dict:
    return {
        "sections": SECTIONS, "metrics": {k: {"unit": v[0], "limits": dict(zip(LIMITS, v[1:], strict=True)), "state": k in STATES} for k, v in METRICS.items()},
        "protocols": {k: {"port": v[0], "needs": v[1]} for k, v in dc_protocols.PROTOCOLS.items()}, "profiles": PROFILES, "secrets_ready": vault.ready(),
    }  # fmt: skip


def mine(c, member, equipment_id: UUID) -> dict:
    """The equipment, if it stands in a room of the person's branches."""
    row = one(c, "dc_equipment", member.org_id, equipment_id)
    if member.units is not None and one(c, "dc_rooms", member.org_id, row["room_id"])["unit_id"] not in member.units:  # fmt: skip
        raise fail(404, "not_found")
    return row


@router.get("/equipment/{equipment_id}")
def equipment(equipment_id: UUID, member: Member, hours: Annotated[int, Query(ge=1, le=2160)] = 24) -> dict:  # fmt: skip
    def work(c):
        row = mine(c, member, equipment_id)
        row.pop("org_id")
        p = {"o": member.org_id, "e": equipment_id, "h": hours, "s": max(60, hours * 3600 // 120)}  # fmt: skip
        series = c.execute(
            """SELECT metric, origin, date_bin(make_interval(secs => %(s)s), at, '2000-01-01') AS t, round(avg(value)::numeric, 2)::float AS v, min(value) AS low, max(value) AS high
               FROM dc_readings WHERE org_id = %(o)s AND equipment_id = %(e)s AND at > now() - make_interval(hours => %(h)s) GROUP BY 1, 2, 3 ORDER BY 1, 3, 2""",
            p,
        ).fetchall()
        points = c.execute("SELECT p.metric, p.source_id, s.name AS source, p.address, p.scale, p.shift, p.states, p.low_critical, p.low_warning, p.high_warning, p.high_critical, p.value, p.at, p.received_at, p.origin FROM dc_points p LEFT JOIN dc_sources s ON s.org_id = p.org_id AND s.id = p.source_id WHERE p.org_id = %(o)s AND p.equipment_id = %(e)s ORDER BY p.metric", p).fetchall()  # fmt: skip
        alarms = c.execute("SELECT id, metric, severity, value, origin, opened_at, cleared_at, acknowledged_at FROM dc_alarms WHERE org_id = %(o)s AND equipment_id = %(e)s ORDER BY opened_at DESC LIMIT 50", p).fetchall()  # fmt: skip
        feeds = c.execute("SELECT id, target_id, alternative FROM twin_links WHERE org_id = %(o)s AND source_id = %(e)s AND valid_to IS NULL", p).fetchall()  # fmt: skip
        # One line, one origin: that of the value shown now.
        side = {x["metric"]: x["origin"] for x in points}
        out: dict = {}
        for r in series:
            if r.pop("origin") == side.get(r["metric"]):
                out.setdefault(r.pop("metric"), []).append(r)
        return {
            **row,
            "points": points,
            "series": out,
            "alarms": alarms,
            "feeds": feeds,
        }

    return database(work)


# ---------- describing it ----------


class RoomInput(Strict):
    name: Text(120, 1)
    unit_id: UUID | None = None


class RackInput(Strict):
    room_id: UUID
    name: Text(80, 1)
    units: Annotated[int, Field(ge=1, le=60)] = 42
    max_kw: Annotated[float, Field(gt=0, le=200)] | None = None


class EquipmentInput(Strict):
    room_id: UUID
    rack_id: UUID | None = None
    kind: EquipmentKind
    name: Text(120, 1)
    model: Text(120) = ""
    asset_id: UUID | None = None
    meters: Literal["facility", "it"] | None = None
    # What it gets its power from. Several are interchangeable (A and B feeds): it stops only when all of them do.
    feeds: Annotated[list[UUID], Field(max_length=6)] = []


def save(member, table: str, row_id: UUID, values: dict, create: bool) -> None:
    names = ", ".join(values)

    def work(c):
        if not create:
            one(c, table, member.org_id, row_id, lock=True)
        for key, owner in (("room_id", "dc_rooms"), ("rack_id", "dc_racks"), ("unit_id", "org_units"), ("asset_id", "assets")):  # fmt: skip
            if values.get(key):
                one(c, owner, member.org_id, values[key])
        if values.get("rack_id") and one(c, "dc_racks", member.org_id, values["rack_id"])["room_id"] != values["room_id"]:  # fmt: skip
            raise fail(422, "rack_elsewhere")
        place = " AND room_id = %(room_id)s" if "room_id" in values else ""
        if c.execute(f"SELECT 1 FROM {table} WHERE org_id = %(o)s AND lower(name) = lower(%(name)s) AND id <> %(i)s{place}", {"o": member.org_id, "i": row_id, **values}).fetchone():  # fmt: skip
            raise fail(409, "name_taken")
        if table == "dc_racks" and not create:
            top = c.execute("SELECT max(position + height - 1) AS top FROM dc_rack_items WHERE org_id = %s AND rack_id = %s", (member.org_id, row_id)).fetchone()["top"]  # fmt: skip
            if top and top > values["units"]:
                raise fail(409, "rack_too_small")
        c.execute(
            f"""INSERT INTO {table} (org_id, id, {names}) VALUES (%(o)s, %(i)s, {", ".join(f"%({k})s" for k in values)})
                ON CONFLICT (org_id, id) DO UPDATE SET {", ".join(f"{k} = EXCLUDED.{k}" for k in values)}""",
            {"o": member.org_id, "i": row_id, **values},
        )

    database(work)
    log(member, "inventory", "datacenter.saved", str(values["name"]), table=table)


@router.post("/rooms", status_code=201)
def add_room(payload: RoomInput, member: Member) -> dict:
    new = uuid4()
    save(member, "dc_rooms", new, payload.model_dump(), True)
    return {"id": new}


@router.put("/rooms/{item_id}", status_code=204)
def change_room(item_id: UUID, payload: RoomInput, member: Member) -> None:
    save(member, "dc_rooms", item_id, payload.model_dump(), False)


@router.post("/racks", status_code=201)
def add_rack(payload: RackInput, member: Member) -> dict:
    new = uuid4()
    save(member, "dc_racks", new, payload.model_dump(), True)
    return {"id": new}


@router.put("/racks/{item_id}", status_code=204)
def change_rack(item_id: UUID, payload: RackInput, member: Member) -> None:
    save(member, "dc_racks", item_id, payload.model_dump(), False)


def feed(member, equipment_id: UUID, feeds: list[UUID]) -> None:
    def work(c):
        if equipment_id in feeds:
            raise fail(422, "invalid")
        for f in feeds:
            one(c, "dc_equipment", member.org_id, f)
        c.execute("UPDATE twin_links SET valid_to = now() WHERE org_id = %s AND source_id = %s AND valid_to IS NULL AND evidence = 'power feed'", (member.org_id, equipment_id))  # fmt: skip
        for f in dict.fromkeys(feeds):
            c.execute("INSERT INTO twin_links (org_id, id, source_id, target_id, alternative, evidence, created_by) VALUES (%s, %s, %s, %s, %s, 'power feed', %s)", (member.org_id, uuid4(), equipment_id, f, "power" if len(feeds) > 1 else None, member.actor_id))  # fmt: skip

    database(work)


@router.post("/equipment", status_code=201)
def add_equipment(payload: EquipmentInput, member: Member) -> dict:
    new, values = uuid4(), payload.model_dump(exclude={"feeds"})
    save(member, "dc_equipment", new, values, True)
    feed(member, new, payload.feeds)
    return {"id": new}


@router.put("/equipment/{item_id}", status_code=204)
def change_equipment(item_id: UUID, payload: EquipmentInput, member: Member) -> None:
    save(member, "dc_equipment", item_id, payload.model_dump(exclude={"feeds"}), False)
    feed(member, item_id, payload.feeds)


REMOVE = {"rooms": "dc_rooms", "racks": "dc_racks", "equipment": "dc_equipment", "sources": "dc_sources"}  # fmt: skip


@router.delete("/{what}/{item_id}", status_code=204)
def remove(what: Literal["rooms", "racks", "equipment", "sources"], item_id: UUID, member: Member) -> None:  # fmt: skip
    """A room or rack that still holds something is not removed with everything in it by accident."""

    def work(c):
        row = one(c, REMOVE[what], member.org_id, item_id, lock=True)
        p = {"o": member.org_id, "i": item_id}
        full = {
            "rooms": "SELECT 1 FROM dc_racks WHERE org_id = %(o)s AND room_id = %(i)s UNION ALL SELECT 1 FROM dc_equipment WHERE org_id = %(o)s AND room_id = %(i)s",
            "racks": "SELECT 1 FROM dc_rack_items WHERE org_id = %(o)s AND rack_id = %(i)s",
        }.get(what)  # fmt: skip
        if full and c.execute(full, p).fetchone():
            raise fail(409, "not_empty")
        c.execute("UPDATE twin_links SET valid_to = now() WHERE org_id = %(o)s AND valid_to IS NULL AND %(i)s IN (source_id, target_id)", p)  # fmt: skip
        c.execute(f"DELETE FROM {REMOVE[what]} WHERE org_id = %(o)s AND id = %(i)s", p)
        return row["name"]

    log(member, "inventory", "datacenter.removed", database(work), table=REMOVE[what])


class ItemInput(Strict):
    asset_id: UUID
    position: Annotated[int, Field(ge=1, le=60)]
    height: Annotated[int, Field(ge=1, le=60)] = 1


@router.put("/racks/{rack_id}/items", status_code=204)
def place(rack_id: UUID, payload: ItemInput, member: Member) -> None:
    """Puts a device into the rack or moves it. `position` is its lowest unit."""

    def work(c):
        rack = one(c, "dc_racks", member.org_id, rack_id, lock=True)
        one(c, "assets", member.org_id, payload.asset_id)
        if payload.position + payload.height - 1 > rack["units"]:
            raise fail(422, "outside_rack")
        p = {"o": member.org_id, "r": rack_id, "a": payload.asset_id, "p": payload.position, "h": payload.height}  # fmt: skip
        if c.execute("SELECT 1 FROM dc_rack_items WHERE org_id = %(o)s AND rack_id = %(r)s AND asset_id <> %(a)s AND position < %(p)s + %(h)s AND %(p)s < position + height", p).fetchone():  # fmt: skip
            raise fail(409, "units_taken")
        c.execute("INSERT INTO dc_rack_items (org_id, rack_id, asset_id, position, height) VALUES (%(o)s, %(r)s, %(a)s, %(p)s, %(h)s) ON CONFLICT (org_id, asset_id) DO UPDATE SET rack_id = EXCLUDED.rack_id, position = EXCLUDED.position, height = EXCLUDED.height", p)  # fmt: skip

    database(work)


@router.delete("/racks/{rack_id}/items/{asset_id}", status_code=204)
def take_out(rack_id: UUID, asset_id: UUID, member: Member) -> None:
    if not database(lambda c: c.execute("DELETE FROM dc_rack_items WHERE org_id = %s AND rack_id = %s AND asset_id = %s", (member.org_id, rack_id, asset_id)).rowcount):  # fmt: skip
        raise fail(404, "not_found")


# ---------- where the readings come from ----------


class SourceInput(Strict):
    name: Text(80, 1)
    protocol: Literal["snmp", "modbus", "redfish", "rest", "prometheus", "zabbix", "influxdb", "nut", "webhook"]  # fmt: skip
    host: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:-]{0,253}$")] = ""
    port: Annotated[int, Field(ge=0, le=65535)] = 0
    username: Text(120) = ""
    # None keeps the stored one. SNMP needs two: the authentication and the privacy password.
    secret: Annotated[str, StringConstraints(max_length=500)] | None = None
    second_secret: Annotated[str, StringConstraints(max_length=500)] | None = None
    options: dict[Literal["auth", "priv", "org"], Text(80)] = {}
    tls: Literal["verify", "off"] = "verify"
    ca_cert: Text(20000) = ""
    interval_seconds: Annotated[int, Field(ge=30, le=86400)] = 60
    timeout_seconds: Annotated[int, Field(ge=1, le=30)] = 5
    enabled: bool = True
    # A simulator or a recording. Its readings are drawn like any other and always carry this mark.
    synthetic: bool = False


def keep_source(member, source_id: UUID, payload: SourceInput, create: bool) -> str | None:  # fmt: skip
    push = payload.protocol == "webhook"
    if not push and not payload.host:
        raise fail(422, "setting_missing", field="host")
    if payload.options.get("auth", "SHA-256") not in dc_protocols.AUTH or payload.options.get("priv", "AES-128") not in dc_protocols.PRIV:  # fmt: skip
        raise fail(422, "setting_invalid", field="options")
    token = secrets.token_urlsafe(32) if push and create else None
    values = payload.model_dump(exclude={"secret", "second_secret", "options"})
    values["port"] = payload.port or dc_protocols.PROTOCOLS[payload.protocol][0]

    def work(c):
        old = None if create else one(c, "dc_sources", member.org_id, source_id, lock=True)  # fmt: skip
        if old and old["protocol"] != payload.protocol:
            raise fail(409, "protocol_fixed")  # its points speak the old one
        if c.execute("SELECT 1 FROM dc_sources WHERE org_id = %s AND lower(name) = lower(%s) AND id <> %s", (member.org_id, payload.name, source_id)).fetchone():  # fmt: skip
            raise fail(409, "name_taken")
        sealed = old["secret"] if old else None
        if payload.secret:
            text = json.dumps({"auth": payload.secret, "priv": payload.second_secret or payload.secret}) if payload.protocol == "snmp" else payload.secret  # fmt: skip
            try:
                sealed = vault.seal(text, f"datacenter:{member.org_id}:{source_id}")
            except vault.VaultError as error:
                raise fail(409, error.code) from error
        elif old and sealed and (old["host"], old["port"], old["tls"]) != (payload.host, values["port"], payload.tls):  # fmt: skip
            # A stored password must not travel to an address its owner never typed it for.
            raise fail(409, "secret_needed")
        every = {**values, "options": Jsonb(payload.options), "secret": sealed, "token_hash": digest(token) if token else old["token_hash"] if old else None}  # fmt: skip
        c.execute(
            f"""INSERT INTO dc_sources (org_id, id, {", ".join(every)}) VALUES (%(o)s, %(i)s, {", ".join(f"%({k})s" for k in every)})
                ON CONFLICT (org_id, id) DO UPDATE SET next_try_at = NULL, {", ".join(f"{k} = EXCLUDED.{k}" for k in every)}""",
            {"o": member.org_id, "i": source_id, **every},
        )

        if old and payload.synthetic and not old["synthetic"]:
            # It turns out to be a simulator: what it said before may not stay among the real figures either.
            key = {"o": member.org_id, "i": source_id}
            mine = "(org_id, equipment_id, metric) IN (SELECT org_id, equipment_id, metric FROM dc_points WHERE org_id = %(o)s AND source_id = %(i)s)"
            c.execute(f"UPDATE dc_readings SET origin = 'unknown' WHERE origin = 'production' AND {mine}", key)  # fmt: skip
            c.execute(f"UPDATE dc_alarms SET origin = 'unknown', cleared_at = coalesce(cleared_at, greatest(now(), opened_at)) WHERE origin = 'production' AND {mine}", key)  # fmt: skip
            c.execute("UPDATE dc_points SET origin = 'unknown' WHERE org_id = %(o)s AND source_id = %(i)s AND origin = 'production'", key)  # fmt: skip

    database(work)
    log(member, "security", "datacenter.source", payload.name, level="security", protocol=payload.protocol)  # fmt: skip
    return token


@router.post("/sources", status_code=201)
def add_source(payload: SourceInput, member: Member) -> dict:
    new = uuid4()
    token = keep_source(member, new, payload, True)
    return {"id": new, "token": token, "path": f"/ingest/{new}" if token else None}


@router.put("/sources/{source_id}", status_code=204)
def change_source(source_id: UUID, payload: SourceInput, member: Member) -> None:
    keep_source(member, source_id, payload, False)


@router.get("/sources/{source_id}")
def read_source(source_id: UUID, member: Member) -> dict:
    def work(c):
        row = one(c, "dc_sources", member.org_id, source_id)
        errors = c.execute("SELECT at, code FROM dc_source_errors WHERE org_id = %s AND source_id = %s ORDER BY at DESC LIMIT 50", (member.org_id, source_id)).fetchall()  # fmt: skip
        points = c.execute("SELECT p.equipment_id, e.name AS equipment, p.metric, p.value, p.at FROM dc_points p JOIN dc_equipment e ON e.org_id = p.org_id AND e.id = p.equipment_id WHERE p.org_id = %s AND p.source_id = %s ORDER BY 2, 3", (member.org_id, source_id)).fetchall()  # fmt: skip
        has = row.pop("secret") is not None
        row.pop("token_hash"), row.pop("org_id")
        return {**row, "has_secret": has, "errors": errors, "points": points}

    return database(work)


@router.post("/sources/{source_id}/test")
def test(source_id: UUID, member: Member) -> dict:
    """Reads every point once and stores nothing."""

    def load(c):
        source = one(c, "dc_sources", member.org_id, source_id)
        return source, points_of(c, source), {e["id"]: e["name"] for e in c.execute("SELECT id, name FROM dc_equipment WHERE org_id = %s", (member.org_id,))}  # fmt: skip

    source, points, names = database(load)
    if source["protocol"] == "webhook":
        raise fail(409, "nothing_to_test")
    if not points:
        return {"ok": False, "error": "no_points"}
    try:
        got = ask(source, points)
    except SourceError as error:
        return {"ok": False, "error": error.code}
    rows = [{"equipment": names[p["equipment_id"]], "metric": p["metric"], "value": got.get((p["equipment_id"], p["metric"]), (None, None))[0], "at": got.get((p["equipment_id"], p["metric"]), (None, None))[1]} for p in points]  # fmt: skip
    if any(r["value"] is not None for r in rows):
        database(lambda c: c.execute("UPDATE dc_sources SET last_ok_at = coalesce(last_ok_at, now()), last_error = NULL WHERE org_id = %s AND id = %s", (member.org_id, source_id)))  # fmt: skip
    return {"ok": any(r["value"] is not None for r in rows), "error": None, "readings": rows}  # fmt: skip


class PointInput(Strict):
    metric: Text(40, 1)
    source_id: UUID
    address: dict[Text(20, 1), str | int | None]
    scale: Annotated[float, Field(ge=-1e6, le=1e6)] = 1
    shift: Annotated[float, Field(ge=-1e6, le=1e6)] = 0
    states: dict[Text(40, 1), Annotated[float, Field(ge=-1e6, le=1e6)]] | None = None
    # Not given: the usual limits of the metric. Given: exactly these, where null means no such limit.
    limits: dict[Literal["low_critical", "low_warning", "high_warning", "high_critical"], float | None] | None = None  # fmt: skip


@router.put("/equipment/{equipment_id}/points", status_code=204)
def keep_points(equipment_id: UUID, payload: list[PointInput], member: Member) -> None:
    """The whole list of what is read from one piece of equipment. History of a metric that stays is kept."""
    if len(payload) > 40 or len({p.metric for p in payload}) != len(payload):
        raise fail(422, "invalid")

    def work(c):
        one(c, "dc_equipment", member.org_id, equipment_id, lock=True)
        for p in payload:
            if p.metric not in METRICS:
                raise fail(422, "unknown_metric", field=p.metric)
            source = one(c, "dc_sources", member.org_id, p.source_id)
            try:
                address = dc_protocols.check_address(source["protocol"], p.address)
            except ValueError as error:
                raise fail(422, "bad_address_field", field=f"{p.metric}: {error}") from error  # fmt: skip
            limits = dict(zip(LIMITS, METRICS[p.metric][1:], strict=True)) if p.limits is None else {k: p.limits.get(k) for k in LIMITS}  # fmt: skip
            order = [limits[k] for k in LIMITS if limits[k] is not None]
            if order != sorted(order):
                raise fail(422, "limits_order", field=p.metric)
            values = {"source_id": p.source_id, "address": Jsonb(address), "scale": p.scale, "shift": p.shift, "states": Jsonb(p.states) if p.states else None, **limits}  # fmt: skip
            c.execute(
                f"""INSERT INTO dc_points (org_id, equipment_id, metric, {", ".join(values)}) VALUES (%(o)s, %(e)s, %(m)s, {", ".join(f"%({k})s" for k in values)})
                    ON CONFLICT (org_id, equipment_id, metric) DO UPDATE SET {", ".join(f"{k} = EXCLUDED.{k}" for k in values)}""",
                {"o": member.org_id, "e": equipment_id, "m": p.metric, **values},
            )
        kept = [p.metric for p in payload]
        c.execute("DELETE FROM dc_points WHERE org_id = %s AND equipment_id = %s AND metric <> ALL(%s)", (member.org_id, equipment_id, kept))  # fmt: skip
        c.execute("UPDATE dc_alarms SET cleared_at = now() WHERE org_id = %s AND equipment_id = %s AND cleared_at IS NULL AND metric <> ALL(%s)", (member.org_id, equipment_id, kept))  # fmt: skip
        c.execute("UPDATE dc_sources SET next_try_at = NULL WHERE org_id = %s AND id = ANY(%s)", (member.org_id, [p.source_id for p in payload]))  # fmt: skip

    database(work)
    log(member, "inventory", "datacenter.points", f"{len(payload)} readings described", equipment=str(equipment_id))  # fmt: skip


@router.post("/alarms/{alarm_id}/acknowledge", status_code=204)
def acknowledge(alarm_id: UUID, member: Member) -> None:
    """Someone has seen it. The alarm stays until the reading is good again."""

    def work(c):
        mine(c, member, one(c, "dc_alarms", member.org_id, alarm_id, lock=True)["equipment_id"])  # fmt: skip
        c.execute("UPDATE dc_alarms SET acknowledged_at = now(), acknowledged_by = %s WHERE org_id = %s AND id = %s AND acknowledged_at IS NULL", (member.actor_id, member.org_id, alarm_id))  # fmt: skip

    database(work)
    log(member, "monitoring", "datacenter.acknowledged", "Data centre alarm acknowledged")  # fmt: skip
