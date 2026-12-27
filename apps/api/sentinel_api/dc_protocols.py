"""Reading data centre equipment. Every function here only asks: SNMP get, Modbus function codes 1 to 4, HTTP GET, one
Flux query. There is no code that writes a register, sets an object or sends a command.

`read(source, points)` returns {key of the caller: Measured}. A point that has no answer is simply missing: the caller
must show it as unknown. A store such as Zabbix or InfluxDB answers with what it measured earlier, so its own time comes
along; a device answers with what it measures now and its time is None. An address is checked against the approved networks before anything is sent.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
import socket
import struct
from datetime import UTC, datetime
from typing import NamedTuple

from . import engine
from .drivers import Http, Prometheus, SourceError, Target, Zabbix, allowed_address

PROTOCOLS = {  # protocol -> (default port, what an address needs)
    "snmp": (161, ("oid",)),
    "modbus": (502, ("table", "register")),
    "redfish": (443, ("path", "pointer")),
    "rest": (443, ("path", "pointer")),
    "prometheus": (9090, ("query",)),
    "zabbix": (443, ("item",)),
    "influxdb": (8086, ("query",)),
    "nut": (3493, ("ups", "var")),
    "webhook": (0, ("key",)),
}
OID = re.compile(r"\d+(\.\d+){3,60}")
PATH = re.compile(r"/[\w/.~$&=?%:,()'-]{0,300}")
KINDS = {"u16": ("H", 1), "s16": ("h", 1), "u32": ("I", 2), "s32": ("i", 2), "f32": ("f", 2)}  # fmt: skip
TABLES = {"coil": 1, "discrete": 2, "holding": 3, "input": 4}


def check_address(protocol: str, address: dict) -> dict:
    """The address of one point in its protocol, cleaned, or ValueError naming the wrong field."""

    def need(key: str, good) -> None:
        value = address.get(key)
        if not (isinstance(value, str) and good(value)):
            raise ValueError(key)

    if protocol == "snmp":
        need("oid", lambda v: OID.fullmatch(v.lstrip(".")))
        return {"oid": address["oid"].lstrip(".")}
    if protocol == "modbus":
        need("table", lambda v: v in TABLES)
        out: dict = {"table": address["table"]}
        for key, low, high, usual in (
            ("register", 0, 65535, None),
            ("unit", 0, 247, 1),
        ):
            try:
                number = int(address.get(key) if address.get(key) not in (None, "") else usual)  # type: ignore[arg-type]  # fmt: skip
            except (TypeError, ValueError) as error:
                raise ValueError(key) from error
            if not low <= number <= high:
                raise ValueError(key)
            out[key] = number
        kind = address.get("type") or "u16"
        if kind not in KINDS:
            raise ValueError("type")
        order = address.get("order") or "big"
        if order not in ("big", "swapped"):
            raise ValueError("order")
        return {**out, "type": kind, "order": order}
    if protocol in ("redfish", "rest"):
        need("path", lambda v: PATH.fullmatch(v) and ".." not in v)
        need("pointer", lambda v: 0 < len(v) <= 200)
        return {"path": address["path"], "pointer": address["pointer"]}
    if protocol == "zabbix":
        need("item", lambda v: re.fullmatch(r"\d{1,20}", v))
        return {"item": address["item"]}
    if protocol == "nut":
        need("ups", lambda v: re.fullmatch(r"[A-Za-z0-9._-]{1,60}", v))
        need("var", lambda v: re.fullmatch(r"[a-z0-9]+(\.[a-z0-9_-]+){1,6}", v))
        flag = address.get("flag") or None  # one word of ups.status, such as OB or LB
        if flag is not None and not re.fullmatch(r"[A-Z]{2,10}", str(flag)):
            raise ValueError("flag")
        return {k: v for k, v in (("ups", address["ups"]), ("var", address["var"]), ("flag", flag)) if v}  # fmt: skip
    if protocol == "influxdb":
        # Flux can also write and call other servers; a reading needs neither.
        need("query", lambda v: v.strip().startswith("from(") and len(v) <= 1000 and not re.search(r"\b(to|http|import|sql|requests)\b", v))  # fmt: skip
        return {"query": address["query"].strip()}
    if protocol == "prometheus":
        need("query", lambda v: 0 < len(v) <= 500)
        return {"query": address["query"]}
    need("key", lambda v: 0 < len(v) <= 200)
    return {"key": address["key"].strip()}


class Measured(NamedTuple):
    value: object
    at: datetime | None = (
        None  # when it was measured; None: just now, by the device itself
    )


def number(value) -> float | None:
    if isinstance(value, bool):
        return float(value)
    try:
        got = float(value)
    except (TypeError, ValueError):
        return None
    return got if got == got and abs(got) != float("inf") else None


# ---------- SNMP ----------

AUTH = {"SHA": "usmHMACSHAAuthProtocol", "SHA-256": "usmHMAC192SHA256AuthProtocol", "SHA-512": "usmHMAC384SHA512AuthProtocol"}  # fmt: skip
PRIV = {"AES-128": "usmAesCfb128Protocol", "AES-256": "usmAesBlumenthalCfb256Protocol", "AES-256-C": "usmAesCfb256Protocol"}  # fmt: skip


async def _snmp(t: Target, options: dict, oids: list[str]) -> dict[str, object]:
    from pysnmp.hlapi.v3arch import asyncio as snmp

    try:
        keys = json.loads(t.secret or "{}")
    except ValueError:
        keys = {"auth": t.secret}
    user = snmp.UsmUserData(
        t.username, authKey=keys.get("auth"), privKey=keys.get("priv") or keys.get("auth"),
        authProtocol=getattr(snmp, AUTH[options.get("auth", "SHA-256")]), privProtocol=getattr(snmp, PRIV[options.get("priv", "AES-128")]),
    )  # fmt: skip
    engine_, out = snmp.SnmpEngine(), {}
    try:
        target = await snmp.UdpTransportTarget.create((t.address, t.port), timeout=t.query_timeout, retries=1)  # fmt: skip
        for i in range(0, len(oids), 10):
            wrong, status, _, binds = await snmp.get_cmd(
                engine_, user, target, snmp.ContextData(),
                *(snmp.ObjectType(snmp.ObjectIdentity(o)) for o in oids[i : i + 10]),
            )  # fmt: skip
            if wrong:
                text = str(wrong).lower()
                raise SourceError("timeout" if "timeout" in text or "no snmp response" in text else "auth_failed" if re.search("digest|usm|user|decrypt|authoriz", text) else "bad_answer")  # fmt: skip
            if status:
                raise SourceError("denied" if "auth" in status.prettyPrint().lower() else "bad_answer")  # fmt: skip
            for name, value in binds:
                if value.__class__.__name__ not in ("NoSuchObject", "NoSuchInstance", "EndOfMibView"):  # fmt: skip
                    out[str(name).lstrip(".")] = value.prettyPrint()
    except SourceError:
        raise
    except Exception as error:  # noqa: BLE001 - pysnmp raises many internal types; only a safe code leaves here
        raise SourceError("bad_answer") from error
    finally:
        engine_.close_dispatcher()
    return out


def snmp(t, options, points):
    if not t.username or not t.secret:
        raise SourceError(
            "auth_failed"
        )  # version 3 with authentication and encryption only
    got = asyncio.run(_snmp(t, options, sorted({p["oid"] for p in points.values()})))
    return {k: got[p["oid"]] for k, p in points.items() if p["oid"] in got}


# ---------- Modbus TCP ----------


def modbus_ask(s: socket.socket, turn: int, unit: int, code: int, start: int, count: int) -> bytes:  # fmt: skip
    if code not in (1, 2, 3, 4):  # reading functions; nothing else may ever be sent
        raise SourceError("read_only")
    s.sendall(struct.pack(">HHHBBHH", turn, 0, 6, unit, code, start, count))

    def take(n: int) -> bytes:
        data = b""
        while len(data) < n:
            more = s.recv(n - len(data))
            if not more:
                raise SourceError("bad_answer")
            data += more
        return data

    back, protocol, length, _ = struct.unpack(">HHHB", take(7))
    if back != turn or protocol or not 2 <= length <= 260:
        raise SourceError("bad_answer")
    body = take(length - 1)
    if body[0] & 0x80:
        raise SourceError("bad_statement")  # the device has no such register
    if body[0] != code or body[1] != len(body) - 2:
        raise SourceError("bad_answer")
    return body[2:]


def modbus(t, options, points):
    out = {}
    try:
        with socket.create_connection((t.address, t.port), t.connect_timeout) as s:
            s.settimeout(t.query_timeout)
            for turn, (key, p) in enumerate(points.items(), 1):
                code = TABLES[p["table"]]
                letter, words = KINDS[p["type"]] if code > 2 else ("", 1)
                try:
                    data = modbus_ask(s, turn, p["unit"], code, p["register"], words)
                except SourceError as error:
                    if error.code == "bad_statement":
                        continue
                    raise
                if code <= 2:
                    out[key] = data[0] & 1
                    continue
                if len(data) != 2 * words:
                    raise SourceError("bad_answer")
                if words == 2 and p["order"] == "swapped":
                    data = data[2:] + data[:2]
                out[key] = struct.unpack(">" + letter, data)[0]
    except TimeoutError as error:
        raise SourceError("timeout") from error
    except OSError as error:
        raise SourceError("connect_failed") from error
    return out


# ---------- HTTP ----------


def pages(t, options, points):
    """Redfish and any JSON API: each path is asked once, each point is a place in the answer."""
    client = Http()
    client.auth = "basic" if t.username else "bearer" if t.secret else "none"
    got: dict = {}
    for path in {p["path"] for p in points.values()}:
        got[path] = client.json(t, path, headers={"Accept": "application/json"})
    return {k: v for k, p in points.items() if (v := engine.dig(got[p["path"]], p["pointer"])) is not None}  # fmt: skip


def prometheus(t, options, points):
    client, out = Prometheus(), {}
    client.auth = "basic" if t.username else "bearer"
    for key, p in points.items():
        rows = client.run(t, p["query"])["rows"]
        if len(rows) != 1:  # two series would be two different things under one name
            continue
        # The answer carries the time of the question. timestamp() gives that of the sample behind it.
        stamps = client.run(t, f"timestamp({p['query']}\n)")["rows"]
        if len(stamps) == 1 and (at := number(stamps[0][-1])):
            out[key] = Measured(rows[0][-1], datetime.fromtimestamp(at, UTC))
    return out


def zabbix(t, options, points):
    ids = sorted({p["item"] for p in points.values()})
    rows = Zabbix().call(t, "item.get", {"itemids": ids, "output": ["itemid", "lastvalue", "lastclock", "state"]})  # fmt: skip
    got = {}
    for r in rows or []:
        clock = number(r.get("lastclock"))
        # lastclock 0: the item exists and has never been read. State 1: Zabbix itself cannot read it now.
        if clock and str(r.get("state", "0")) == "0":
            got[r["itemid"]] = Measured(r["lastvalue"], datetime.fromtimestamp(clock, UTC))  # fmt: skip
    return {k: got[p["item"]] for k, p in points.items() if p["item"] in got}


def flux_time(row: dict) -> datetime | None:
    try:
        at = datetime.fromisoformat(row.get("_time") or "")
    except ValueError:
        return None
    return at if at.tzinfo else None


def influxdb(t, options, points):
    client, out, timeless = Http(), {}, False
    client.auth = "token"
    for key, p in points.items():
        text = client.request(
            t, "POST", "/api/v2/query", params={"org": options.get("org", "")},
            json={"query": p["query"], "type": "flux"}, headers={"Accept": "application/csv"},
        ).text  # fmt: skip
        rows = [r for r in csv.DictReader(io.StringIO(text.strip())) if r.get("_value")]
        timed = [(at, r["_value"]) for r in rows if (at := flux_time(r))]
        timeless = timeless or bool(rows) and not timed
        if timed:
            at, value = max(timed, key=lambda x: x[0])
            out[key] = Measured(value, at)
    if timeless and not out:
        raise SourceError(
            "no_time"
        )  # mean() and the like drop _time: nobody can say how old such a value is
    return out


# ---------- Network UPS Tools ----------


def nut(t, options, points):
    """`LIST VAR` of each UPS and nothing else: the protocol also has SET and INSTCMD, which are not written here."""
    got: dict = {}
    try:
        with socket.create_connection((t.address, t.port), t.connect_timeout) as s:
            s.settimeout(t.query_timeout)
            lines = s.makefile("r", encoding="utf-8", errors="replace", newline="\n")
            for ups in sorted({p["ups"] for p in points.values()}):
                s.sendall(f"LIST VAR {ups}\n".encode())
                first = lines.readline(1000).strip()
                if first == "ERR DATA-STALE" or first == "ERR DRIVER-NOT-CONNECTED":
                    continue  # the daemon itself has lost the UPS: its values are unknown, not old
                if first.startswith("ERR"):
                    raise SourceError("auth_failed" if "ACCESS" in first else "bad_statement")  # fmt: skip
                if first != f"BEGIN LIST VAR {ups}":
                    raise SourceError("bad_answer")
                for _ in range(1000):
                    line = lines.readline(2000)
                    if not line or line.startswith("END LIST"):
                        break
                    if m := re.fullmatch(r'VAR (\S+) (\S+) "((?:[^"\\]|\\.)*)"', line.strip()):  # fmt: skip
                        got[m[1], m[2]] = re.sub(r"\\(.)", r"\1", m[3])
    except TimeoutError as error:
        raise SourceError("timeout") from error
    except OSError as error:
        raise SourceError("connect_failed") from error
    out = {}
    for key, p in points.items():
        value = got.get((p["ups"], p["var"]))
        if value is None:
            continue
        if flag := p.get("flag"):
            words = set(value.split())
            # "WAIT", or no word about the power at all: the driver has not asked the UPS yet. That is unknown, and
            # answering 0 would show a UPS on battery as one in order.
            if "WAIT" in words or not words & {"OL", "OB", "OFF", "BYPASS"}:
                continue
            value = int(flag in words)
        out[key] = value
    return out


READERS = {"nut": nut, "snmp": snmp, "modbus": modbus, "redfish": pages, "rest": pages, "prometheus": prometheus, "zabbix": zabbix, "influxdb": influxdb}  # fmt: skip


def read(source: dict, secret: str, points: dict) -> dict:
    """`points`: {key: address}. Raises SourceError when the source as a whole does not answer."""
    where = allowed_address(source["host"], source["port"])
    t = Target(source["host"], where, source["port"], username=source["username"], secret=secret, tls=source["tls"],
        ca_cert=source["ca_cert"], connect_timeout=source["timeout_seconds"], query_timeout=source["timeout_seconds"])  # fmt: skip
    got = READERS[source["protocol"]](t, source["options"], points)
    return {k: v if isinstance(v, Measured) else Measured(v) for k, v in got.items()}


# ---------- what arrives by itself ----------


def delivered(body: str) -> list[tuple[str, object, object]]:
    """(key, value, time) of a delivery: Nazar's own list, or what Telegraf's HTTP output sends as JSON.

    Telegraf has read-only inputs for IPMI, BACnet gateways, MQTT and hundreds of devices. Its key here is
    `measurement.field` followed by the tags that tell two devices apart: `ipmi_sensor.value,name=inlet_temp`.
    """
    try:
        data = json.loads(body)
    except (ValueError, RecursionError) as error:
        raise SourceError("bad_answer") from error
    metrics = data.get("metrics", [data] if "fields" in data else None) if isinstance(data, dict) else None  # fmt: skip
    if metrics is None:
        rows = data.get("readings") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise SourceError("bad_answer")
        return [(str(r["key"])[:200], r.get("value"), r.get("time")) for r in rows[:5000] if isinstance(r, dict) and r.get("key")]  # fmt: skip
    out = []
    for m in metrics[:5000] if isinstance(metrics, list) else []:
        if not isinstance(m, dict) or not isinstance(m.get("fields"), dict):
            continue
        tags = m.get("tags") if isinstance(m.get("tags"), dict) else {}
        tail = "".join(f",{k}={v}" for k, v in sorted(tags.items()))
        for field, value in m["fields"].items():
            name = f"{m.get('name')}.{field}"
            out.append((name + tail, value, m.get("timestamp")))
    return out


def fits(wanted: str, key: str) -> bool:
    """Every part of the wanted key is in the delivered one, so a point names only the tags that matter to it."""
    first, *tags = wanted.split(",")
    name, *have = key.split(",")
    return first == name and set(tags) <= set(have)
