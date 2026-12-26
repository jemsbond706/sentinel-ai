"""The data centre against other people's software: net-snmp as a UPS, pymodbus as a chiller, an HTTP server with
answers shaped by the Redfish schemas. No real device has been asked: REAL DEVICE VERIFICATION REQUIRED."""

import asyncio
import json
import shutil
import socket
import struct
import subprocess
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from sentinel_api import datacenter, dc_protocols
    from sentinel_api.drivers import SourceError
    from sentinel_api.storage import connect_postgres

from tests.test_intelligence_live import TABLES

DC = ("dc_alarms", "dc_readings", "dc_points", "dc_source_errors", "dc_rack_items", "dc_equipment", "dc_racks", "dc_rooms", "dc_sources")  # fmt: skip
UPS = Path(__file__).with_name("fixtures") / "snmpd-ups.conf"
REDFISH = {
    "/redfish/v1/Systems/1": {"@odata.type": "#ComputerSystem.v1_20_0.ComputerSystem", "Id": "1", "Status": {"State": "Enabled", "Health": "Warning"}},
    "/redfish/v1/Chassis/1/Thermal": {"@odata.type": "#Thermal.v1_7_1.Thermal", "Temperatures": [{"Name": "Inlet", "ReadingCelsius": 23, "Status": {"Health": "OK"}}]},
    "/redfish/v1/Chassis/1/Power": {"@odata.type": "#Power.v1_7_1.Power", "PowerControl": [{"PowerConsumedWatts": 344}], "PowerSupplies": [{"Status": {"Health": "OK"}}]},
}  # fmt: skip


def free_port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Bmc(BaseHTTPRequestHandler):
    asked = []

    def do_GET(self):
        type(self).asked.append((self.command, self.path))
        body = json.dumps(REDFISH.get(self.path, {})).encode()
        good = self.headers.get("Authorization", "").startswith("Basic ")
        self.send_response(200 if good and self.path in REDFISH else 401 if not good else 404)  # fmt: skip
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        type(self).asked.append((self.command, self.path))
        self.send_error(500)

    do_PATCH = do_PUT = do_DELETE = do_POST

    def log_message(self, *_):
        pass


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class DataCenter(unittest.TestCase):
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.enterClassContext(mock.patch.dict("os.environ", {"DATASOURCE_ALLOWED_CIDRS": "127.0.0.0/8"}))  # fmt: skip

    @classmethod
    def tearDownClass(cls):
        with connect_postgres() as c:
            for table in (*DC, *TABLES):
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([cls.org, cls.other],))  # fmt: skip
        test_live.Live.tearDownClass.__func__(cls)

    def setUp(self):
        with connect_postgres() as c:
            for table in (*DC, "twin_links", "twin_nodes"):
                c.execute(f"DELETE FROM {table} WHERE org_id = %s", (self.org,))
        self.room = self.add("rooms", name="Hall A")

    def add(self, what, who=None, expect=201, **body):
        return self.call(who or self.admin, "POST", f"/datacenter/{what}", body, expect).json().get("id")  # fmt: skip

    def source(self, protocol, port=0, **more):
        got = self.call(self.admin, "POST", "/datacenter/sources", {"name": f"{protocol}-{port}", "protocol": protocol, "host": "" if protocol == "webhook" else "127.0.0.1", "port": port, "tls": "off", "timeout_seconds": 2, **more}, 201).json()  # fmt: skip
        return got

    def points(self, equipment, source, rows, expect=204):
        return self.call(self.admin, "PUT", f"/datacenter/equipment/{equipment}/points", [{"source_id": source, **r} for r in rows], expect)  # fmt: skip

    def see(self, who=None):
        return self.call(who or self.admin, "GET", "/datacenter", expect=200).json()

    def ready_poll(self, source):
        with connect_postgres() as c:
            c.execute("UPDATE dc_sources SET next_try_at = now() + interval '1 day' WHERE id <> %s", (source,))  # fmt: skip
        datacenter.due()

    def reading(self, equipment, metric, value, ago=0, origin="production"):
        """One reading the way the worker stores it."""
        with connect_postgres() as c:
            from psycopg.rows import dict_row

            with c.cursor(row_factory=dict_row) as cur:
                point = cur.execute("SELECT * FROM dc_points WHERE equipment_id = %s AND metric = %s", (equipment, metric)).fetchone()  # fmt: skip
                return datacenter.store(cur, point, value, datacenter.now() - timedelta(seconds=ago), origin)  # fmt: skip

    def metered(self, kind="ups", name="U1", metrics=("battery_charge",), **more):
        hook = getattr(self, "hook", None) or self.source("webhook", name=f"hook-{name}")["id"]  # fmt: skip
        self.hook = hook
        item = self.add("equipment", room_id=self.room, kind=kind, name=name, **more)
        self.points(item, hook, [{"metric": m, "address": {"key": f"{name}.{m}"}} for m in metrics])  # fmt: skip
        return item

    # ---------- protocols ----------

    @unittest.skipUnless(shutil.which("snmpd"), "needs net-snmp (apt install snmpd)")
    def test_a_ups_is_read_over_snmp_version_3(self):
        port = free_port(socket.SOCK_DGRAM)
        daemon = subprocess.Popen(["snmpd", "-f", "-C", "-c", str(UPS), "-Lf", "/dev/null", f"udp:127.0.0.1:{port}"])  # fmt: skip
        self.addCleanup(daemon.wait)
        self.addCleanup(daemon.terminate)
        time.sleep(1)
        source = self.source("snmp", port, username="nazar", secret="synthetic-auth-1", second_secret="synthetic-priv-1", options={"auth": "SHA-256", "priv": "AES-128"})["id"]  # fmt: skip
        ups = self.add("equipment", room_id=self.room, kind="ups", name="UPS 1")
        self.points(ups, source, datacenter.PROFILES["ups_rfc1628"]["points"])
        tried = self.call(self.admin, "POST", f"/datacenter/sources/{source}/test", expect=200).json()  # fmt: skip
        self.assertTrue(tried["ok"], tried)
        self.assertIsNone(self.see()["equipment"][0]["readings"]["load"]["value"], "a test stores nothing")  # fmt: skip
        self.ready_poll(source)
        got = {k: r["value"] for k, r in self.see()["equipment"][0]["readings"].items()}
        self.assertEqual(got, {"on_battery": 0, "battery_fault": 0, "runtime": 42, "battery_charge": 87, "battery_voltage": 273, "battery_temperature": 24, "frequency": 49.9, "input_voltage": 228, "power": 5.4, "load": 61, "output_voltage": None, "current": None})  # fmt: skip
        # A wrong password is named, counted and tried again later; the last values stay with their time.
        self.call(self.admin, "PUT", f"/datacenter/sources/{source}", {"name": "s", "protocol": "snmp", "host": "127.0.0.1", "port": port, "tls": "off", "timeout_seconds": 2, "username": "nazar", "secret": "wrong-password-1"}, 204)  # fmt: skip
        self.ready_poll(source)
        row = self.see()["sources"][0]
        self.assertEqual((row["last_error"], row["failures"]), ("auth_failed", 1))
        self.assertNotIn("wrong-password", json.dumps(self.call(self.admin, "GET", f"/datacenter/sources/{source}").json()))  # fmt: skip

    def test_a_chiller_is_read_over_modbus(self):
        from pymodbus.server import ModbusTcpServer
        from pymodbus.simulator import DataType, SimData, SimDevice

        port, box = free_port(), {}
        high, low = struct.unpack(">HH", struct.pack(">f", 7.25))
        device = SimDevice(3, simdata=[SimData(10, values=[215, 65486, high, low, low, high, 1], datatype=DataType.REGISTERS)])  # fmt: skip

        def serve():
            async def main():
                box["server"], box["loop"] = ModbusTcpServer(device, address=("127.0.0.1", port)), asyncio.get_running_loop()  # fmt: skip
                await box["server"].serve_forever()

            asyncio.run(main())

        threading.Thread(target=serve, daemon=True).start()
        time.sleep(0.7)
        self.addCleanup(lambda: asyncio.run_coroutine_threadsafe(box["server"].shutdown(), box["loop"]).result(5))  # fmt: skip
        source = self.source("modbus", port)["id"]
        chiller = self.add("equipment", room_id=self.room, kind="chiller", name="CH 1")
        at = lambda register, **more: {"table": "holding", "register": register, "unit": 3, **more}  # noqa: E731  # fmt: skip
        self.points(chiller, source, [
            {"metric": "supply_temperature", "address": at(10), "scale": 0.1}, {"metric": "setpoint", "address": at(11, type="s16"), "scale": 0.1},
            {"metric": "return_temperature", "address": at(12, type="f32")}, {"metric": "airflow", "address": at(14, type="f32", order="swapped")},
            {"metric": "cooling_running", "address": at(16)}, {"metric": "fan_speed", "address": at(900)}])  # fmt: skip
        self.ready_poll(source)
        got = {k: r["value"] for k, r in self.see()["equipment"][0]["readings"].items()}
        self.assertEqual(got, {"supply_temperature": 21.5, "setpoint": -5, "return_temperature": 7.25, "airflow": 7.25, "cooling_running": 1, "fan_speed": None})  # fmt: skip

    def test_the_modbus_reader_cannot_write(self):
        for code in (5, 6, 15, 16, 22, 23, 43):
            with self.assertRaises(SourceError) as got:
                dc_protocols.modbus_ask(None, 1, 1, code, 0, 1)
            self.assertEqual(got.exception.code, "read_only")
        text = Path(dc_protocols.__file__).read_text("utf-8")
        self.assertNotIn("set_cmd", text)
        self.assertNotRegex(text, r'"(PUT|PATCH|DELETE)"')

    def test_a_server_is_read_over_redfish_with_gets_only(self):
        web = HTTPServer(("127.0.0.1", 0), Bmc)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        self.addCleanup(web.shutdown)
        source = self.source("redfish", web.server_port, username="monitor", secret="synthetic")["id"]  # fmt: skip
        server = self.add("equipment", room_id=self.room, kind="server_hardware", name="SR 1")  # fmt: skip
        self.points(server, source, datacenter.PROFILES["redfish_server"]["points"])
        self.ready_poll(source)
        d = self.see()
        got = {k: r["value"] for k, r in d["equipment"][0]["readings"].items()}
        self.assertEqual(got, {"health_ok": 0, "inlet_temperature": 23, "power": 0.34, "psu_ok": 1})  # fmt: skip
        self.assertEqual([(a["metric"], a["severity"]) for a in d["alarms"]], [("health_ok", "critical")])  # fmt: skip
        self.assertEqual({m for m, _ in Bmc.asked}, {"GET"})

    def test_what_telegraf_sends_is_understood(self):
        made = self.source("webhook")
        server = self.add("equipment", room_id=self.room, kind="server_hardware", name="IPMI 1")  # fmt: skip
        self.points(server, made["id"], datacenter.PROFILES["ipmi_telegraf"]["points"])
        send = lambda body, token=made["token"]: self.client.post(made["path"], content=body, headers={"Authorization": f"Bearer {token}"})  # noqa: E731  # fmt: skip
        stamp = int(time.time())
        body = {"metrics": [{"name": "ipmi_sensor", "tags": {"host": "t1", "name": "inlet_temp", "unit": "degrees_c"}, "fields": {"value": 24.5, "status": 1}, "timestamp": stamp}, {"name": "ipmi_sensor", "tags": {"name": "sys_power"}, "fields": {"value": 310}, "timestamp": stamp}]}  # fmt: skip
        self.assertEqual(send(json.dumps(body)).json(), {"received": 3, "stored": 2, "duplicates": 0, "rejected": 0, "unmatched": 1})  # fmt: skip
        self.assertEqual(send(json.dumps(body)).json()["duplicates"], 2)
        got = {k: r["value"] for k, r in self.see()["equipment"][0]["readings"].items()}
        self.assertEqual(got, {"inlet_temperature": 24.5, "power": 0.31})
        self.assertEqual(
            send(
                "{",
            ).status_code,
            422,
        )
        self.assertEqual(send("{}", "A" * 43).status_code, 401)

    def test_an_address_outside_the_approved_networks_is_never_asked(self):
        source = self.source("modbus", 502, host="192.0.2.77")["id"]
        item = self.add("equipment", room_id=self.room, kind="ups", name="far")
        self.points(item, source, [{"metric": "load", "address": {"table": "input", "register": 1}}])  # fmt: skip
        got = self.call(self.admin, "POST", f"/datacenter/sources/{source}/test").json()
        self.assertEqual(got, {"ok": False, "error": "address_not_allowed"})

    # ---------- meaning ----------

    def test_alarms_open_worsen_and_close_with_a_margin(self):
        ups = self.metered()
        steps = [(90, None), (50, "high"), (18, "critical"), (45, "critical"), (50.5, "critical"), (60, None), (40, "high")]  # fmt: skip
        for i, (value, wanted) in enumerate(steps):
            self.reading(ups, "battery_charge", value, 100 - i)
            open_ = [a for a in self.see()["alarms"] if not a["cleared_at"]]
            self.assertEqual([a["severity"] for a in open_], [wanted] if wanted else [], value)  # fmt: skip
        self.assertEqual(len(self.see()["alarms"]), 2)
        self.assertEqual(self.reading(ups, "battery_charge", 1, 5000), "old", "a late reading says nothing about now")  # fmt: skip
        alarm = next(a for a in self.see()["alarms"] if not a["cleared_at"])
        self.call(self.people["guest"], "POST", f"/datacenter/alarms/{alarm['id']}/acknowledge", expect=403)  # fmt: skip
        self.call(self.people["datacenter_engineer"], "POST", f"/datacenter/alarms/{alarm['id']}/acknowledge", expect=204)  # fmt: skip
        self.assertIsNone(next(a for a in self.see()["alarms"] if a["id"] == alarm["id"])["cleared_at"])  # fmt: skip

    def test_old_and_missing_values_are_unknown_never_good(self):
        ups = self.metered(metrics=("battery_charge", "load"))
        self.reading(ups, "battery_charge", 95, 3600)
        e = self.see()["equipment"][0]
        self.assertEqual((e["state"], e["readings"]["battery_charge"]["state"], e["readings"]["load"]["value"]), ("unknown", "unknown", None))  # fmt: skip
        self.assertIsNone(self.see()["kpi"]["battery"]["value"])
        self.assertEqual([datacenter.translate({"metric": "smoke", "states": None, "scale": 1, "shift": 0}, v) for v in ("0", 1, 7, "x", None, "nan")], [0, 1, None, None, None, None])  # fmt: skip

    def test_stale_origin_change_keeps_current_point_and_open_alarm(self):
        ups = self.metered()
        at = datetime.now(UTC)
        with mock.patch.object(datacenter, "now", return_value=at):
            self.assertEqual(self.reading(ups, "battery_charge", 5, 60, "synthetic"), "stored")  # fmt: skip
            initial = self.see()
            point = initial["equipment"][0]["readings"]["battery_charge"]
            alarm = initial["alarms"][0]
            self.assertEqual((point["origin"], point["value"], alarm["origin"]), ("synthetic", 5, "synthetic"))  # fmt: skip
            self.assertEqual(self.reading(ups, "battery_charge", 95, 3600), "old")
            d = self.see()
            self.assertEqual(d["equipment"][0]["readings"]["battery_charge"], point)
            self.assertEqual(d["alarms"][0]["id"], alarm["id"])
            self.assertIsNone(d["alarms"][0]["cleared_at"])
            self.assertIsNone(d["kpi"]["battery"]["value"])
            # Preserve the intentional rule: a fresh real value may be slightly older.
            self.assertEqual(self.reading(ups, "battery_charge", 95, 120), "stored")
            d = self.see()
            self.assertEqual(d["kpi"]["battery"]["value"], 95)
            self.assertIsNotNone(d["alarms"][0]["cleared_at"])
        with connect_postgres() as c:
            self.assertEqual(
                c.execute(
                    "SELECT count(*) FROM dc_readings WHERE equipment_id = %s",
                    (ups,),
                ).fetchone()[0],
                3,
            )

    def test_newer_but_stale_other_origin_is_not_recovery(self):
        ups = self.metered()
        at = datetime.now(UTC)
        with mock.patch.object(datacenter, "now", return_value=at):
            self.assertEqual(self.reading(ups, "battery_charge", 5, 60, "synthetic"), "stored")  # fmt: skip
        with mock.patch.object(
            datacenter, "now", return_value=at + timedelta(hours=2)
        ):
            # An hour later than the previous reading, but still an hour out of date.
            self.assertEqual(self.reading(ups, "battery_charge", 95, 3600), "old")
            d = self.see()
            point = d["equipment"][0]["readings"]["battery_charge"]
            self.assertEqual((point["origin"], point["value"], point["fresh"], point["state"]), ("synthetic", 5, False, "unknown"))  # fmt: skip
            self.assertIsNone(d["alarms"][0]["cleared_at"])
            self.assertEqual(self.reading(ups, "battery_charge", 97, 20), "stored")
            d = self.see()
            self.assertEqual(d["kpi"]["battery"]["value"], 97)
            self.assertIsNotNone(d["alarms"][0]["cleared_at"])

    def test_pue_appears_only_when_both_sides_are_measured_now(self):
        pue = lambda: (self.see()["kpi"]["pue"]["value"], self.see()["kpi"]["pue"]["missing"])  # noqa: E731  # fmt: skip
        self.assertEqual(pue(), (None, "no_facility_meter"))
        main = self.metered("utility", "Main", ("power",), meters="facility")
        self.reading(main, "power", 60)
        self.assertEqual(pue(), (None, "no_it_meter"))
        a = self.metered("pdu", "A", ("power",), meters="it")
        b = self.metered("pdu", "B", ("power",), meters="it")
        self.reading(a, "power", 25)
        self.assertEqual(pue(), (None, "stale_power"), "one of two meters is silent")
        self.reading(b, "power", 15, 1)
        self.assertEqual(pue(), (1.5, None))
        self.reading(main, "power", 30)
        self.assertEqual(pue(), (None, "impossible_pue"))
        self.assertEqual(self.see()["energy"], [], "an hour is not a day")

    def test_racks_hold_what_fits(self):
        rack = self.add("racks", room_id=self.room, name="R1", units=10, max_kw=4)
        fw, sam = str(self.assets["bukhara-fw"]), str(self.assets["samarkand-fw"])
        put = lambda asset, position, height, expect: self.call(self.admin, "PUT", f"/datacenter/racks/{rack}/items", {"asset_id": asset, "position": position, "height": height}, expect)  # noqa: E731  # fmt: skip
        put(fw, 1, 4, 204)
        put(sam, 4, 1, 409)
        put(sam, 10, 2, 422)
        put(sam, 5, 2, 204)
        put(str(self.assets["foreign-fw"]), 8, 1, 404)
        pdu = self.metered("pdu", "PDU", ("power",), rack_id=rack)
        self.reading(pdu, "power", 1.5)
        k = self.see()["kpi"]
        self.assertEqual((k["rack_space"]["value"], k["rack_power"]["value"]), (60, 38))
        self.call(self.admin, "DELETE", f"/datacenter/racks/{rack}", expect=409)
        self.call(self.admin, "PUT", f"/datacenter/racks/{rack}", {"room_id": self.room, "name": "R1", "units": 5}, 409)  # fmt: skip

    def test_the_twin_answers_what_happens_when_power_or_cooling_fails(self):
        rack = self.add("racks", room_id=self.room, name="R1")
        fw = str(self.assets["bukhara-fw"])
        self.call(self.admin, "PUT", f"/datacenter/racks/{rack}/items", {"asset_id": fw, "position": 1}, 204)  # fmt: skip
        mains, generator = self.add("equipment", room_id=self.room, kind="utility", name="Mains"), self.add("equipment", room_id=self.room, kind="generator", name="Gen")  # fmt: skip
        ups = self.add("equipment", room_id=self.room, kind="ups", name="UPS", feeds=[mains, generator])  # fmt: skip
        self.add("equipment", room_id=self.room, kind="pdu", name="PDU", rack_id=rack, feeds=[ups])  # fmt: skip
        ac = [self.add("equipment", room_id=self.room, kind="crac", name=f"AC{i}") for i in (1, 2)]  # fmt: skip
        shop = self.call(self.admin, "POST", "/twin/nodes", {"kind": "service", "name": "Shop", "criticality": 4}, 201).json()["id"]  # fmt: skip
        self.call(self.admin, "POST", "/twin/links", {"source": shop, "target": fw}, 201)  # fmt: skip

        def fail(scenario, *nodes):
            got = self.call(self.admin, "POST", "/twin/simulate", {"scenario": scenario, "nodes": nodes, "inferred": False}, 200).json()  # fmt: skip
            return {h["name"]: h["state"] for h in got["affected"]}

        self.assertEqual(fail("power", mains), {"UPS": "degraded", "PDU": "degraded", "Hall A / R1": "degraded", "bukhara-fw": "degraded", "Shop": "degraded"})  # fmt: skip
        self.assertEqual(set(fail("ups", ups).values()), {"down"})
        self.assertIn("Shop", fail("ups", ups))
        self.assertEqual(fail("power", mains, generator)["Shop"], "down")
        self.assertEqual(fail("cooling", ac[0])["Hall A / R1"], "degraded")
        self.assertEqual(fail("cooling", *ac)["bukhara-fw"], "degraded", "without cooling a server is at risk, not switched off")  # fmt: skip
        points = self.call(self.admin, "GET", "/twin").json()["single_points"]
        self.assertIn("UPS", [p["name"] for p in points])
        self.assertNotIn("Mains", [p["name"] for p in points], "the generator is the other feed")  # fmt: skip

    # ---------- borders ----------

    def test_another_organization_and_other_workspaces_see_nothing(self):
        ups = self.metered()
        self.reading(ups, "battery_charge", 10)
        mine = self.see(self.foreign)
        self.assertEqual([mine[k] for k in ("rooms", "racks", "equipment", "alarms", "sources")], [[]] * 5)  # fmt: skip
        self.call(self.foreign, "GET", f"/datacenter/equipment/{ups}", expect=404)
        self.add(
            "equipment", self.foreign, 404, room_id=self.room, kind="ups", name="x"
        )
        self.call(self.foreign, "DELETE", f"/datacenter/rooms/{self.room}", expect=404)
        self.call(self.people["red_team"], "GET", "/datacenter", expect=403)
        self.call(
            self.people["viewer"], "POST", "/datacenter/rooms", {"name": "x"}, 403
        )
        self.call(self.people["network_admin"], "PUT", f"/datacenter/equipment/{ups}/points", [], 403)  # fmt: skip

    def test_a_stored_password_does_not_follow_a_changed_address(self):
        source = self.source("redfish", 9443, username="u", secret="synthetic")["id"]
        body = {"name": "s", "protocol": "redfish", "host": "127.0.0.9", "port": 9443, "tls": "off", "username": "u"}  # fmt: skip
        got = self.call(self.admin, "PUT", f"/datacenter/sources/{source}", body, 409)
        self.assertEqual(got.json()["detail"]["code"], "secret_needed")

    def test_wrong_descriptions_are_named(self):
        source = self.source("snmp", 161, username="u", secret="synthetic-1")["id"]
        ups = self.add("equipment", room_id=self.room, kind="ups", name="U")
        for row, code in (
            ({"metric": "load", "address": {"oid": "sysDescr"}}, "bad_address_field"),
            ({"metric": "nonsense", "address": {"oid": "1.3.6.1.2.1"}}, "unknown_metric"),
            ({"metric": "load", "address": {"oid": "1.3.6.1.2.1"}, "limits": {"high_warning": 90, "high_critical": 80}}, "limits_order"),
        ):  # fmt: skip
            self.assertEqual(self.points(ups, source, [row], 422).json()["detail"]["code"], code)  # fmt: skip
        flux = self.source("influxdb", 8086, secret="t")["id"]
        self.points(ups, flux, [{"metric": "load", "address": {"query": 'from(bucket:"a") |> to(bucket:"b")'}}], 422)  # fmt: skip


if __name__ == "__main__":
    unittest.main()
