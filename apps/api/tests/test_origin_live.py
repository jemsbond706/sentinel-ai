"""When a measurement was taken and where it came from, from the protocol to the figure, the alert, the AI and the report.

The servers are invented and answer on 127.0.0.1: Zabbix' JSON-RPC and InfluxDB's CSV as their documentation shapes
them. No device is asked and nothing leaves this machine. REAL DEVICE VERIFICATION REQUIRED.
"""

import json
import threading
import unittest
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from psycopg.rows import dict_row

    from sentinel_api import autopilot, datacenter
    from sentinel_api.storage import connect_owner as connect_postgres

from tests.test_autopilot_live import MINE
from tests.test_datacenter_live import DC
from tests.test_intelligence_live import TABLES


class Store(BaseHTTPRequestHandler):
    """Zabbix, InfluxDB and Prometheus at one address. `items` and `rows` are what they measured last."""

    items: dict = {}
    rows: list = []
    sample: tuple = (0, 0)
    down = False

    def answer(self, body: str, kind="application/json"):
        data = body.encode()
        self.send_response(503 if self.down else 200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        asked = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path.startswith("/api_jsonrpc.php"):
            wanted = json.loads(asked)["params"]["itemids"]
            self.answer(json.dumps({"jsonrpc": "2.0", "id": 1, "result": [{"itemid": i, "state": "0", **self.items[i]} for i in wanted if i in self.items]}))  # fmt: skip
        else:
            head = ",result,table,_time,_value,_field"
            self.answer("\r\n".join([head, *(f",_result,0,{t},{v},load" for t, v in self.rows), ""]), "text/csv")  # fmt: skip

    def do_GET(self):
        at, value = self.sample
        # Prometheus stamps the answer with the time of the question; only timestamp() tells that of the sample.
        shown = at if "timestamp" in self.path else value
        self.answer(json.dumps({"status": "success", "data": {"resultType": "vector", "result": [{"metric": {}, "value": [4102444800, str(shown)]}]}}))  # fmt: skip

    def log_message(self, *_):
        pass


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class Origin(unittest.TestCase):
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.enterClassContext(mock.patch.dict("os.environ", {"DATASOURCE_ALLOWED_CIDRS": "127.0.0.0/8"}))  # fmt: skip
        cls.web = HTTPServer(("127.0.0.1", 0), Store)
        threading.Thread(target=cls.web.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.web.server_close)
        cls.addClassCleanup(cls.web.shutdown)
        cls.fw, cls.sam = cls.assets["bukhara-fw"], cls.assets["samarkand-fw"]

    @classmethod
    def tearDownClass(cls):
        with connect_postgres() as c:
            for table in (*MINE, *DC, *TABLES):
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([cls.org, cls.other],))  # fmt: skip
        test_live.Live.tearDownClass.__func__(cls)

    def setUp(self):
        with connect_postgres() as c:
            for table in (*MINE, "forecasts", "investigations", "monitoring_alerts", "security_events", "incidents", "twin_links", "twin_nodes", *DC):  # fmt: skip
                c.execute(f"DELETE FROM {table} WHERE org_id = %s", (self.org,))
            c.execute("UPDATE assets SET simulated = false WHERE org_id = %s", (self.org,))  # fmt: skip
        self.room = self.post("rooms", name="Hall", unit_id=str(self.team))
        # One moment for the whole test, so 900 and 901 seconds are exactly that.
        self.t = datetime.now(UTC).replace(microsecond=0)
        for module in (datacenter, autopilot):
            clock = mock.patch.object(module, "now", lambda: self.t)
            clock.start()
            self.addCleanup(clock.stop)
        Store.items, Store.rows, Store.down = {}, [], False

    # ---------- tools ----------

    def post(self, what, **body):
        return self.call(self.admin, "POST", f"/datacenter/{what}", body, 201).json()["id"]  # fmt: skip

    def source(self, protocol="webhook", synthetic=False, name=None):
        far = protocol != "webhook"
        return self.post("sources", name=name or f"{protocol}-{synthetic}", protocol=protocol, host="127.0.0.1" if far else "", port=self.web.server_port if far else 0, tls="off", timeout_seconds=2, synthetic=synthetic)  # fmt: skip

    def unit(self, kind, name, source, metrics, room=None, **more):
        """`metrics`: names, or {name: address}."""
        new = self.post("equipment", room_id=room or self.room, kind=kind, name=name, **more)  # fmt: skip
        if not isinstance(metrics, dict):
            metrics = {m: {"key": f"{name}.{m}"} for m in metrics}
        self.call(self.admin, "PUT", f"/datacenter/equipment/{new}/points", [{"metric": m, "source_id": source, "address": a} for m, a in metrics.items()], 204)  # fmt: skip
        return new

    def row(self, sql, *args):
        with connect_postgres() as c, c.cursor(row_factory=dict_row) as cur:
            return cur.execute(sql, args).fetchall()

    def poll(self, source):
        return datacenter.poll(self.row("SELECT * FROM dc_sources WHERE id = %s", source)[0])  # fmt: skip

    def give(self, equipment, metric, value, ago=0, origin="production"):
        with connect_postgres() as c, c.cursor(row_factory=dict_row) as cur:
            point = cur.execute("SELECT p.*, s.interval_seconds FROM dc_points p JOIN dc_sources s ON s.org_id = p.org_id AND s.id = p.source_id WHERE equipment_id = %s AND metric = %s", (equipment, metric)).fetchone()  # fmt: skip
            return datacenter.store(cur, point, value, self.t - timedelta(seconds=ago), origin)  # fmt: skip

    def see(self, who=None):
        return self.call(who or self.admin, "GET", "/datacenter", expect=200).json()

    def value(self, equipment, metric="load"):
        r = next(e for e in self.see()["equipment"] if e["id"] == equipment)["readings"][metric]  # fmt: skip
        return r["value"], r["fresh"], r["state"]

    def groups(self, who=None, **query):
        tail = "&".join(f"{k}={v}" for k, v in query.items())
        return self.call(who or self.admin, "GET", f"/alert-groups?{tail}", expect=200).json()  # fmt: skip

    def ask(self, question, who=None):
        return self.call(who or self.admin, "POST", "/insight/ask", {"question": question, "language": "uz"}, 200).json()  # fmt: skip

    # ---------- the time of the measurement ----------

    def kept(self, protocol, age):
        """What Zabbix or InfluxDB measured `age` seconds ago and still answers with."""
        at = self.t - timedelta(seconds=age)
        if protocol == "zabbix":
            Store.items = {"7": {"lastvalue": "61", "lastclock": str(int(at.timestamp()))}}  # fmt: skip
        else:
            Store.rows = [(f"{at - timedelta(minutes=9):%Y-%m-%dT%H:%M:%S}Z", 99), (f"{at:%Y-%m-%dT%H:%M:%S}Z", 61)]  # fmt: skip
        return at

    ADDRESS = {"zabbix": {"item": "7"}, "influxdb": {"query": 'from(bucket:"a") |> range(start:-2d)'}}  # fmt: skip

    def test_a_stored_measurement_keeps_its_own_time(self):
        for protocol, address in self.ADDRESS.items():
            source = self.source(protocol)
            ups = self.unit("ups", f"UPS {protocol}", source, {"load": address})
            for age, fresh in ((86400, False), (901, False), (900, True), (60, True)):  # each newer than the last  # fmt: skip
                with self.subTest(protocol, age=age):
                    at = self.kept(protocol, age)
                    self.assertEqual(self.poll(source), {"points": 1, "stored": 1})
                    self.assertEqual(self.value(ups), (61, fresh, "good" if fresh else "unknown"))  # fmt: skip
                    p = self.row("SELECT at, received_at FROM dc_points WHERE equipment_id = %s", ups)[0]  # fmt: skip
                    self.assertEqual(p["at"], at)
                    self.assertGreaterEqual(p["received_at"], self.t - timedelta(seconds=5), "the time it was asked is kept apart")  # fmt: skip
                    link = next(s["link"] for s in self.see()["sources"] if s["id"] == source)  # fmt: skip
                    self.assertEqual(link, "receiving" if fresh else "stale", "an answer is not a new measurement")  # fmt: skip

    def test_asking_again_does_not_make_it_new(self):
        for protocol, address in self.ADDRESS.items():
            with self.subTest(protocol):
                source = self.source(protocol)
                ups = self.unit("ups", f"UPS {protocol}", source, {"load": address})
                self.kept(protocol, 600)
                self.assertEqual(self.poll(source)["stored"], 1)
                self.assertTrue(self.value(ups)[1])
                start = self.t
                for minutes in (4, 8, 60):  # the same answer, later and later
                    self.t = start + timedelta(minutes=minutes)
                    self.assertEqual(self.poll(source)["stored"], 0)
                self.assertEqual(self.value(ups), (61, False, "unknown"))
                self.assertEqual(len(self.row("SELECT 1 FROM dc_readings WHERE equipment_id = %s", ups)), 1)  # fmt: skip
                self.t = start

    def test_prometheus_is_asked_for_the_time_of_the_sample(self):
        source = self.source("prometheus")
        ups = self.unit("ups", "UPS", source, {"load": {"query": "ups_load"}})
        Store.sample = (int(self.t.timestamp()) - 240, 55)
        self.poll(source)
        self.assertEqual(self.row("SELECT at, value FROM dc_points WHERE equipment_id = %s", ups), [{"at": self.t - timedelta(seconds=240), "value": 55}])  # fmt: skip

    def test_a_time_that_cannot_be_is_named_and_not_stored(self):
        source = self.source("zabbix")
        ups = self.unit("ups", "UPS", source, {"load": {"item": "7"}})
        self.kept("zabbix", -5 * 3600)  # a server that sends local time as UTC
        self.poll(source)
        self.assertEqual((self.value(ups)[0], self.see()["sources"][0]["last_error"]), (None, "bad_time"))  # fmt: skip
        Store.items = {"7": {"lastvalue": "0", "lastclock": "0"}}
        self.poll(source)
        self.assertEqual(self.see()["sources"][0]["last_error"], "no_values", "never measured is not zero")  # fmt: skip
        flux = self.source("influxdb")
        self.unit("ups", "UPS 2", flux, {"load": self.ADDRESS["influxdb"]})
        Store.rows = [("", 44)]  # mean() drops _time
        self.poll(flux)
        self.assertEqual(next(s["last_error"] for s in self.see()["sources"] if s["id"] == flux), "no_time")  # fmt: skip

    def test_an_old_measurement_enters_no_figure_and_opens_no_alarm(self):
        source = self.source("zabbix")
        ups = self.unit("ups", "UPS", source, {"battery_charge": {"item": "7"}})
        Store.items = {"7": {"lastvalue": "5", "lastclock": str(int(self.t.timestamp()) - 86400)}}  # fmt: skip
        self.poll(source)
        d = self.see()
        self.assertEqual((d["kpi"]["battery"]["value"], d["alarms"]), (None, []))
        self.assertIn("ma’lumoti eskirgan yoki kelmagani: 1", self.ask("UPS holati?")["text"])  # fmt: skip
        Store.items["7"]["lastclock"] = str(int(self.t.timestamp()) - 60)
        self.poll(source)
        d = self.see()
        self.assertEqual((d["kpi"]["battery"]["value"], [a["severity"] for a in d["alarms"]]), (5, ["critical"]))  # fmt: skip
        self.assertEqual(self.value(ups, "battery_charge"), (5, True, "critical"))

    def test_a_source_that_goes_and_comes_back(self):
        source = self.source("zabbix")
        ups = self.unit("ups", "UPS", source, {"battery_charge": {"item": "7"}})
        clock = lambda ago: str(int(self.t.timestamp()) - ago)  # noqa: E731
        Store.items = {"7": {"lastvalue": "10", "lastclock": clock(30)}}
        self.poll(source)
        self.assertEqual(len([a for a in self.see()["alarms"] if not a["cleared_at"]]), 1)  # fmt: skip
        Store.down = True
        self.t += timedelta(minutes=20)
        self.assertIn("error", self.poll(source))
        d = self.see()
        self.assertEqual((d["sources"][0]["link"], d["kpi"]["battery"]["value"], self.value(ups, "battery_charge")[1]), ("error", None, False))  # fmt: skip
        self.assertEqual(len([a for a in d["alarms"] if not a["cleared_at"]]), 1, "silence is not recovery")  # fmt: skip
        Store.down = False
        self.poll(source)  # it answers again, with what it had before
        self.assertEqual((self.see()["sources"][0]["link"], self.see()["kpi"]["battery"]["value"]), ("stale", None))  # fmt: skip
        Store.items = {"7": {"lastvalue": "97", "lastclock": clock(10)}}
        self.poll(source)
        d = self.see()
        self.assertEqual((d["sources"][0]["link"], d["sources"][0]["failures"], d["kpi"]["battery"]["value"]), ("receiving", 0, 97))  # fmt: skip
        self.assertTrue(all(a["cleared_at"] for a in d["alarms"]))

    # ---------- where it came from ----------

    def test_legacy_origin_migration_keeps_untrusted_alarms_out_of_production(self):
        """Run the actual migration twice against 046-shaped, session-local synthetic tables."""
        migration = (
            Path(__file__).resolve().parents[1]
            / "sentinel_api"
            / "migrations"
            / "047_origin.sql"
        )
        with connect_postgres() as c:
            # Temporary tables shadow the real tables only in this connection. No shared data is changed.
            c.execute("""
                CREATE TEMP TABLE dc_sources (org_id int, id int, protocol text, synthetic boolean) ON COMMIT DROP;
                CREATE TEMP TABLE dc_points (org_id int, equipment_id int, metric text, source_id int, at timestamptz) ON COMMIT DROP;
                CREATE TEMP TABLE dc_readings (org_id int, equipment_id int, metric text, at timestamptz) ON COMMIT DROP;
                CREATE TEMP TABLE dc_alarms (org_id int, id int, equipment_id int, metric text, opened_at timestamptz) ON COMMIT DROP;
                CREATE TEMP TABLE forecasts (id int) ON COMMIT DROP;
                CREATE TEMP TABLE alert_members (org_id int, group_id int, source text, refs text[], asset_id int) ON COMMIT DROP;
                CREATE TEMP TABLE alert_groups (org_id int, id int) ON COMMIT DROP;
                CREATE TEMP TABLE assets (org_id int, id int, simulated boolean) ON COMMIT DROP;

                INSERT INTO dc_sources VALUES
                  (1, 1, 'zabbix', false), (1, 2, 'influxdb', false), (1, 3, 'snmp', false),
                  (1, 4, 'zabbix', true), (2, 1, 'snmp', false);
                INSERT INTO dc_points SELECT org_id, id, 'load', id, '2026-01-01T00:00:00Z' FROM dc_sources;
                INSERT INTO dc_points VALUES (1, 5, 'load', NULL, '2026-01-01T00:00:00Z');
                INSERT INTO dc_readings SELECT org_id, equipment_id, metric, at FROM dc_points;
                INSERT INTO dc_alarms SELECT org_id, equipment_id, equipment_id, metric, at FROM dc_points;
                INSERT INTO alert_groups SELECT org_id, id FROM dc_alarms;
                INSERT INTO alert_groups VALUES (1, 6), (1, 7);
                INSERT INTO alert_members SELECT org_id, id, 'datacenter', ARRAY[id::text], NULL FROM dc_alarms;
                INSERT INTO alert_members VALUES (1, 6, 'datacenter', ARRAY['1', '3'], NULL),
                    (1, 7, 'event', ARRAY['unrelated'], NULL);
            """)  # fmt: skip
            sql = migration.read_text(encoding="utf-8")
            expected = [
                (1, 1, "unknown"),
                (1, 2, "unknown"),
                (1, 3, "production"),
                (1, 4, "synthetic"),
                (1, 5, "unknown"),
                (2, 1, "production"),
            ]

            def alarm_rows():
                return c.execute("SELECT org_id, id, origin FROM dc_alarms ORDER BY org_id, id").fetchall()  # fmt: skip

            def group_rows():
                return c.execute("SELECT org_id, id, origin FROM alert_groups ORDER BY org_id, id").fetchall()  # fmt: skip

            def member_rows():
                return c.execute("SELECT org_id, group_id, origin FROM alert_members ORDER BY org_id, group_id").fetchall()  # fmt: skip

            groups = sorted([*expected, (1, 6, "unknown"), (1, 7, "production")])
            c.execute(sql)
            self.assertEqual(alarm_rows(), expected)
            self.assertEqual(group_rows(), groups)
            self.assertEqual(member_rows(), groups)
            self.assertEqual(
                c.execute("SELECT count(*) FROM dc_readings").fetchone()[0], 6
            )

            # Simulate an installation that already ran the faulty draft migration; keep its original evidence.
            c.execute("""
                UPDATE dc_alarms SET origin = 'production' WHERE org_id = 1 AND id IN (1, 2);
                UPDATE alert_members SET origin = 'production' WHERE org_id = 1 AND group_id IN (1, 2, 6);
                UPDATE alert_groups SET origin = 'production' WHERE org_id = 1 AND id IN (1, 2, 6);
                INSERT INTO dc_points (org_id, equipment_id, metric, source_id, at, origin, received_at)
                  VALUES (1, 9, 'load', 1, '2026-01-02T00:00:00Z', 'production', now());
                INSERT INTO dc_readings (org_id, equipment_id, metric, at, origin, received_at)
                  VALUES (1, 9, 'load', '2026-01-02T00:00:00Z', 'production', now());
                INSERT INTO dc_alarms (org_id, id, equipment_id, metric, opened_at, origin)
                  VALUES (1, 9, 9, 'load', '2026-01-02T00:00:00Z', 'production');
                INSERT INTO alert_groups (org_id, id, origin) VALUES (1, 9, 'production');
                INSERT INTO alert_members (org_id, group_id, source, refs, origin)
                  VALUES (1, 9, 'datacenter', ARRAY['9'], 'production');
            """)  # fmt: skip

            # Both repair and subsequent startup must preserve rows and verified production data.
            for _ in range(2):
                c.execute(sql)
                self.assertEqual(
                    alarm_rows(), sorted([*expected, (1, 9, "production")])
                )
                self.assertEqual(group_rows(), sorted([*groups, (1, 9, "production")]))
                self.assertEqual(member_rows(), sorted([*groups, (1, 9, "production")]))
                self.assertEqual(
                    c.execute("SELECT count(*) FROM dc_readings").fetchone()[0], 7
                )
                self.assertEqual(c.execute("SELECT org_id, id FROM alert_groups WHERE origin = 'production' ORDER BY org_id, id").fetchall(), [(1, 3), (1, 7), (1, 9), (2, 1)])  # fmt: skip

    def plant(self):
        self.real, self.fake = self.source(), self.source(synthetic=True)

    def test_pue_of_real_simulated_and_mixed_meters(self):
        self.plant()

        def meters(main, it):
            with connect_postgres() as c:
                c.execute("DELETE FROM dc_equipment WHERE org_id = %s", (self.org,))
            for kind, name, side, kw, what in (("utility", "Main", main, 60, "facility"), ("pdu", "A", it, 40, "it")):  # fmt: skip
                e = self.unit(kind, name, self.real if side == "production" else self.fake, ["power"], meters=what)  # fmt: skip
                self.give(e, "power", kw, origin=side)
            d = self.see()
            of = lambda k: (k["pue"]["value"], k["pue"]["missing"], k["pue"]["origin"])  # noqa: E731  # fmt: skip
            return of(d["kpi"]), of(d["trial"]["kpi"]) if d["trial"] else None

        self.assertEqual(meters("production", "production"), ((1.5, None, "production"), None))  # fmt: skip
        self.assertEqual(meters("synthetic", "synthetic"), ((None, "other_origin", "production"), (1.5, None, "synthetic")))  # fmt: skip
        for mixed in (("production", "synthetic"), ("synthetic", "production")):
            self.assertEqual(meters(*mixed), ((None, "mixed_origin", "production"), (None, "mixed_origin", "synthetic")))  # fmt: skip

    def test_simulated_readings_enter_no_real_figure(self):
        self.plant()
        rack = self.post("racks", room_id=self.room, name="R1", max_kw=4)
        for name, source, side, charge, heat, kw in (("U1", self.real, "production", 80, 24, 1), ("U2", self.fake, "synthetic", 3, 48, 2)):  # fmt: skip
            self.give(self.unit("ups", name, source, ["battery_charge"]), "battery_charge", charge, origin=side)  # fmt: skip
            self.give(self.unit("climate_sensor", f"T{name}", source, ["temperature"]), "temperature", heat, origin=side)  # fmt: skip
            self.give(self.unit("pdu", f"P{name}", source, ["power"], rack_id=rack), "power", kw, origin=side)  # fmt: skip
            mains = self.unit("utility", f"M{name}", source, ["mains_present", "power"], meters="facility")  # fmt: skip
            with connect_postgres() as c:
                c.execute("INSERT INTO dc_readings (org_id, equipment_id, metric, at, value, origin) SELECT %s, %s, 'mains_present', %s - make_interval(mins => m), %s, %s FROM generate_series(1, 120) m", (self.org, mains, self.t, int(side == "production"), side))  # fmt: skip
                c.execute("INSERT INTO dc_readings (org_id, equipment_id, metric, at, value, origin) SELECT %s, %s, 'power', date_trunc('day', %s::timestamptz AT TIME ZONE 'utc') AT TIME ZONE 'utc' - make_interval(hours => h), %s, %s FROM generate_series(1, 24) h", (self.org, mains, self.t, kw, side))  # fmt: skip
        d = self.see()
        k, trial = d["kpi"], d["trial"]["kpi"]
        self.assertEqual([k[x]["value"] for x in ("battery", "hottest", "power_availability", "rack_power")], [80, 24, 100, None])  # fmt: skip
        self.assertEqual([trial[x]["value"] for x in ("battery", "hottest", "power_availability")], [3, 48, 0])  # fmt: skip
        self.assertEqual((d["racks"][0]["origin"], d["racks"][0]["power"]), ("mixed", None))  # fmt: skip
        self.assertEqual((d["energy"], d["trial"]["energy"]), ([], []), "a day of half real meters is no day")  # fmt: skip
        self.assertEqual({a["origin"] for a in d["alarms"]}, {"synthetic"})

    def test_energy_of_one_origin(self):
        self.plant()
        mains = self.unit("utility", "M", self.real, ["power"], meters="facility")
        with connect_postgres() as c:
            for side, kw, minute in (("production", 10, 0), ("synthetic", 500, 30)):
                c.execute("INSERT INTO dc_readings (org_id, equipment_id, metric, at, value, origin) SELECT %s, %s, 'power', date_trunc('day', %s::timestamptz AT TIME ZONE 'utc') AT TIME ZONE 'utc' - make_interval(hours => h) + make_interval(mins => %s), %s, %s FROM generate_series(1, 24) h", (self.org, mains, self.t, minute, kw, side))  # fmt: skip
        self.assertEqual([x["kwh"] for x in self.see()["energy"]], [240])

    def test_a_point_that_changes_sides_leaves_nothing_behind(self):
        self.plant()
        ups = self.unit("ups", "U1", self.fake, ["battery_charge"])
        self.give(ups, "battery_charge", 5, origin="synthetic")
        self.assertEqual(self.give(ups, "battery_charge", 90, ago=30), "stored", "a real one counts even when it is a little older")  # fmt: skip
        d = self.see()
        self.assertEqual((d["kpi"]["battery"]["value"], [a["cleared_at"] is None for a in d["alarms"]]), (90, [False]))  # fmt: skip
        # A source that turns out to be a simulator takes its past with it.
        fixed = self.unit("ups", "U2", self.real, ["battery_charge"])
        self.give(fixed, "battery_charge", 12)
        body = {"name": "webhook-False", "protocol": "webhook", "synthetic": True}
        self.call(self.admin, "PUT", f"/datacenter/sources/{self.real}", body, 204)
        self.assertEqual({r["origin"] for r in self.row("SELECT origin FROM dc_readings WHERE equipment_id = %s", fixed)}, {"unknown"})  # fmt: skip
        self.assertEqual(self.see()["kpi"]["battery"]["value"], 90)

    def test_alerts_and_cases_of_a_simulator_stay_apart(self):
        self.plant()
        for name, source, side in (("U1", self.real, "production"), ("U2", self.fake, "synthetic")):  # fmt: skip
            e = self.unit("ups", name, source, ["on_battery"], asset_id=str(self.fw))
            self.give(e, "on_battery", 1, origin=side)
        autopilot.correlate(self.org)
        real, trial = self.groups(), self.groups(origin="synthetic")
        self.assertEqual((real["total"], real["kpi"]["open"], real["groups"][0]["name"], real["synthetic_open"]), (1, 1, "U1", 1))  # fmt: skip
        self.assertEqual((trial["total"], trial["kpi"]["open"], trial["groups"][0]["name"]), (1, 1, "U2"))  # fmt: skip
        cases = self.call(self.admin, "GET", "/investigations").json()["cases"]
        self.assertEqual({(x["title"], x["telemetry"]) for x in cases}, {("U1", "production"), ("U2", "synthetic")})  # fmt: skip
        case = next(x for x in cases if x["title"] == "U2")
        self.assertEqual(self.call(self.admin, "GET", f"/investigations/{case['id']}").json()["findings"]["origin"], "synthetic")  # fmt: skip
        text = self.call(self.admin, "GET", f"/investigations/{case['id']}/report?format=html&language=en", expect=200).text  # fmt: skip
        self.assertIn("synthetic test data", text)
        self.assertIn("[SYNTHETIC TEST]", self.call(self.admin, "GET", f"/investigations/{case['id']}/exchange").json()["finding_info"]["title"])  # fmt: skip
        self.assertRegex(self.ask("Alertlar nechta?")["text"], r"guruhlari: 1 ta.*alohida.*1 ta")  # fmt: skip
        autopilot.refresh(self.org)
        self.assertEqual(self.groups()["total"], 1, "a later run does not join them either")  # fmt: skip

    def test_an_outage_of_a_demonstration_device_is_not_real(self):
        with connect_postgres() as c:
            c.execute("UPDATE assets SET simulated = true WHERE id = %s", (self.sam,))
            for asset, name in ((self.fw, "bukhara-fw"), (self.sam, "samarkand-fw")):
                c.execute("INSERT INTO monitoring_alerts (org_id, id, asset_id, device_name, opened_at) VALUES (%s, gen_random_uuid(), %s, %s, now() - interval '5 minutes')", (self.org, asset, name))  # fmt: skip
        autopilot.correlate(self.org)
        self.assertEqual([g["name"] for g in self.groups()["groups"]], ["bukhara-fw"])
        got = self.ask("Qaysi filialda internet uzilgan?")
        self.assertIn("1 ta uzilish", got["text"])
        self.assertIn("hisobga kirmadi: 1", got["text"])

    def test_reports_and_answers_hold_real_figures_only(self):
        self.plant()
        for name, source, side, v in (("RealUPS", self.real, "production", 1), ("FakeUPS", self.fake, "synthetic", 1)):  # fmt: skip
            self.give(self.unit("ups", name, source, ["on_battery"]), "on_battery", v, 700, origin=side)  # fmt: skip
        autopilot.correlate(self.org)
        for kind in ("datacenter", "alerts"):
            new = self.call(self.admin, "POST", "/briefings", {"kind": kind, "language": "en"}, 201).json()["id"]  # fmt: skip
            text = json.dumps(self.call(self.admin, "GET", f"/briefings/{new}").json())
            self.assertIn("RealUPS", text)
            self.assertNotIn("FakeUPS", text)
            self.assertIn("Synthetic data is not part of this report", text)
        got = self.ask("UPS holati?")
        self.assertNotIn("FakeUPS", json.dumps(got))
        with connect_postgres() as c:
            c.execute("DELETE FROM dc_equipment WHERE org_id = %s AND name = 'RealUPS'", (self.org,))  # fmt: skip
        got = self.ask("UPS holati?")
        self.assertIn("FakeUPS", json.dumps(got))
        self.assertIn("sintetik sinov ma’lumoti", got["text"], "alone it is shown, and named")  # fmt: skip

    def test_a_forecast_never_joins_the_two(self):
        from sentinel_api import forecast

        self.plant()
        ups = self.unit("ups", "U1", self.real, ["battery_temperature"])
        with connect_postgres() as c:
            for side, base in (("synthetic", 80), ("production", 28)):
                c.execute("INSERT INTO dc_readings (org_id, equipment_id, metric, at, value, origin) SELECT %s, %s, 'battery_temperature', now() - make_interval(hours => h, mins => %s), %s - h * 0.02 + (h %% 3) * 0.05, %s FROM generate_series(0, 239) h", (self.org, ups, int(side == "synthetic"), base, side))  # fmt: skip
        self.give(ups, "battery_temperature", 28)
        forecast.compute(self.org)
        f = self.call(self.admin, "GET", "/forecasts").json()["items"]
        self.assertEqual([(x["origin"], x["current"]) for x in f], [("production", 28.0)])  # fmt: skip
        with connect_postgres() as c:
            c.execute("UPDATE dc_points SET at = now() - interval '1 day' WHERE org_id = %s", (self.org,))  # fmt: skip
        forecast.compute(self.org)
        self.assertEqual(self.call(self.admin, "GET", "/forecasts").json()["items"], [], "a silent sensor says nothing about tomorrow")  # fmt: skip

    # ---------- the AI ----------

    def test_old_telemetry_lowers_the_confidence_of_the_conclusion(self):
        self.plant()
        mains = self.unit("utility", "Mains", self.real, ["mains_present"])
        ups = self.unit("ups", "UPS", self.real, ["on_battery"], feeds=[mains])
        self.give(mains, "mains_present", 0, 60)
        self.give(ups, "on_battery", 1, 50)
        autopilot.correlate(self.org)
        g = self.groups()["groups"][0]["id"]
        read = lambda: self.call(self.admin, "GET", f"/alert-groups/{g}").json()["conclusion"]  # noqa: E731  # fmt: skip
        live = read()
        self.assertNotIn("stale_sensor", [x["code"] for x in live["missing"]])
        self.t += timedelta(minutes=16)
        self.assertEqual(self.give(mains, "mains_present", 0, 16 * 60 + 60), "duplicate", "asked again, the same measurement")  # fmt: skip
        autopilot.refresh(self.org)
        old = read()
        self.assertEqual(old["causes"][0]["confidence"], live["causes"][0]["confidence"] - 20)  # fmt: skip
        self.assertIn("stale_sensor", [x["code"] for x in old["missing"]])
        self.assertNotEqual(old["confidence"], "high")

    def case(self, n=4):
        with connect_postgres() as c:
            for i in range(n):
                c.execute("INSERT INTO security_events (org_id, syslog_id, occurred_at, family, category, severity, name, device, src_ip, action, message) VALUES (%s, %s, now() - make_interval(secs => %s), 'attack', 'login', 'critical', 'SSH brute force', 'bukhara-fw', '198.51.100.7', 'blocked', 'x')", (self.org, 8_000_000 + i, 60 + i))  # fmt: skip
        autopilot.correlate(self.org)
        path = f"/investigations/{self.groups()['groups'][0]['investigation_id']}"
        return path, self.call(self.admin, "GET", path).json()["findings"]

    def look(self, path, evidence, codes):
        from sentinel_api import assistant

        answer = {"enough": True, "causes": codes[:1], "checks": [], "evidence": evidence}  # fmt: skip
        with mock.patch.object(assistant, "consult", return_value=answer) as asked:
            got = self.call(self.admin, "POST", path + "/look", expect=200).json()
        return got, asked.call_args.args[3], asked.call_args.args[4]

    def test_the_model_may_only_name_evidence_it_was_given(self):
        path, f = self.case(4)
        ids = [e["id"] for e in f["facts"][0]["evidence"]]
        codes = [x["code"] for x in f["causes"]]
        self.assertEqual(len(ids), 4)
        got, text, schema = self.look(path, ids[:3], codes)
        self.assertEqual([i in text for i in ids], [True, True, True, False], "three of the four are sent")  # fmt: skip
        self.assertEqual(schema["properties"]["evidence"]["items"]["enum"], ids[:3])
        self.assertEqual((got["engine"], got["fallback_reason"], [e["id"] for e in got["evidence"]]), ("model", None, ids[:3]))  # fmt: skip
        for wrong in (ids[3:], [ids[0], ids[3]], ["99999999"], [ids[0], "99999999"]):
            got, _, _ = self.look(path, wrong, codes)
            self.assertEqual((got["engine"], got["fallback_reason"], got["causes"]), ("rules", "unknown_evidence", codes), wrong)  # fmt: skip
            self.assertEqual([e["id"] for e in got["evidence"]], ids, "then the rules show what they stand on")  # fmt: skip
        for e in got["evidence"]:
            self.assertEqual(set(e), {"source", "id", "at"})
        self.assertEqual((got["confidence"], got["evidence_total"], got["evidence_sent"]), (f["confidence"], 4, 3))  # fmt: skip

    def test_evidence_of_a_line_that_did_not_fit_is_not_confirmed(self):
        from sentinel_api import second_look

        path, f = self.case(4)
        first, codes = f["facts"][0], [x["code"] for x in f["causes"]]
        rest = next(e["id"] for x in f["facts"][1:] for e in x["evidence"] if e["id"] not in {y["id"] for y in first["evidence"][:3]}) if len({e["id"] for x in f["facts"] for e in x["evidence"][:3]}) > 3 else None  # fmt: skip
        many = {**f, "facts": [first, *({**first, "evidence": [{"source": "event", "id": f"cut-{i}", "at": first["evidence"][0]["at"]}]} for i in range(200))]}  # fmt: skip
        text, sent = second_look.offer(many)
        self.assertLessEqual(len(text), second_look.ROOM)
        self.assertLess(len(sent), 200)
        self.assertTrue(all(i in text for i in sent), "every known id was sent whole")
        self.assertNotIn("cut-199", sent)
        with mock.patch.object(autopilot, "visible", lambda _, __: many):
            got, _, _ = self.look(path, ["cut-199"], codes)
            self.assertEqual((got["engine"], got["fallback_reason"]), ("rules", "unknown_evidence"))  # fmt: skip
            got, _, _ = self.look(path, ["cut-0"], codes)
            self.assertEqual((got["engine"], [e["id"] for e in got["evidence"]]), ("model", ["cut-0"]))  # fmt: skip
        self.assertIsNone(rest)

    # ---------- one branch ----------

    def test_a_branch_member_sees_and_does_only_what_is_theirs(self):
        self.plant()
        far = self.post("rooms", name="FarHall", unit_id=str(self.far))
        head = self.post("rooms", name="HeadHall")
        rows = {}
        for name, room in (("NearUPS", self.room), ("FarUPS", far), ("HeadUPS", head)):
            rows[name] = self.unit("ups", name, self.real, ["on_battery", "battery_charge"], room=room)  # fmt: skip
            self.give(rows[name], "on_battery", 1)
            self.give(rows[name], "battery_charge", {"NearUPS": 90}.get(name, 4))
        autopilot.correlate(self.org)
        who = self.person("org_admin", units=[self.team])
        d = self.see(who)
        self.assertEqual(([e["name"] for e in d["equipment"]], [r["name"] for r in d["rooms"]], d["kpi"]["battery"]["value"], d["can_edit"]), (["NearUPS"], ["Hall"], 90, False))  # fmt: skip
        got = self.groups(who)
        self.assertEqual([g["name"] for g in got["groups"]], ["NearUPS"])
        everything = "".join(self.call(who, "GET", p, expect=200).text for p in ("/datacenter", "/alert-groups?state=all", "/forecasts", "/datacenter/catalog", "/dashboards/pulse?workspace=system", f"/alert-groups/{got['groups'][0]['id']}"))  # fmt: skip
        for word in ("FarUPS", "FarHall", "HeadUPS", "HeadHall"):
            self.assertNotIn(word, everything)
        self.assertNotIn("FarUPS", json.dumps(self.ask("UPS holati?", who)))
        alien = next(g["id"] for g in self.groups()["groups"] if g["name"] == "FarUPS")
        for method, path, body in (("GET", f"/datacenter/equipment/{rows['FarUPS']}", None), ("GET", f"/alert-groups/{alien}", None), ("POST", f"/alert-groups/{alien}/acknowledge", None), ("POST", f"/alert-groups/{alien}/close", {"classification": "expected", "reason": "test"})):  # fmt: skip
            self.call(who, method, path, body, 404)
        alarm = {a["name"]: a["id"] for a in self.see()["alarms"]}
        self.call(who, "POST", f"/datacenter/alarms/{alarm['FarUPS']}/acknowledge", expect=404)  # fmt: skip
        self.call(who, "POST", f"/datacenter/alarms/{alarm['NearUPS']}/acknowledge", expect=204)  # fmt: skip
        self.call(who, "POST", f"/alert-groups/{got['groups'][0]['id']}/acknowledge", expect=204)  # fmt: skip
        self.call(who, "PUT", f"/alert-groups/{got['groups'][0]['id']}/owner", {"owner_id": str(self.admin["id"])}, 422)  # fmt: skip
        # Describing the plant stays with the head office, whatever the role is.
        for path in ("/datacenter/rooms", "/datacenter/sources"):
            self.call(who, "POST", path, {"name": "x"}, 403)
        self.call(self.person("guest", units=[self.team]), "GET", "/datacenter", expect=403)  # fmt: skip

    def test_a_group_across_branches_is_read_in_part_and_not_closed_from_one(self):
        far = self.post("rooms", name="FarHall", unit_id=str(self.far))
        self.plant()
        mains = self.unit("utility", "FarMains", self.real, ["mains_present"], room=far)
        ups = self.unit("ups", "NearUPS", self.real, ["on_battery"], feeds=[mains])
        self.give(mains, "mains_present", 0, 60)
        self.give(ups, "on_battery", 1, 50)
        autopilot.correlate(self.org)
        who = self.person("org_admin", units=[self.team])
        g = self.groups(who)["groups"][0]["id"]
        text = self.call(who, "GET", f"/alert-groups/{g}", expect=200)
        self.assertNotIn("FarMains", text.text)
        self.assertEqual((text.json()["hidden"], text.json()["conclusion"]), (1, None))
        got = self.call(who, "POST", f"/alert-groups/{g}/close", {"classification": "expected", "reason": "test"}, 403)  # fmt: skip
        self.assertEqual(got.json()["detail"]["code"], "other_branch")

    # ---------- the first dashboard ----------

    def test_the_first_dashboard_says_what_it_covers_and_how_old_it_is(self):
        ask = lambda ws, who=self.admin: self.call(who, "GET", f"/dashboards/pulse?workspace={ws}", expect=200).json()  # noqa: E731  # fmt: skip
        got = ask("system")
        self.assertEqual((got["coverage"][0], got["state"], got["origin"]), ({"key": "monitored", "n": 2, "of": 2, "percent": 100}, "fresh", "production"))  # fmt: skip
        with connect_postgres() as c:
            c.execute("UPDATE assets SET simulated = true WHERE id = %s", (self.sam,))
            old = c.execute("UPDATE monitoring_samples SET observed_at = observed_at - interval '1 day' WHERE asset_id = %s RETURNING 1", (self.fw,)).rowcount  # fmt: skip
        self.assertGreater(old, 0)
        got = ask("system")
        self.assertEqual((got["coverage"][0]["of"], got["coverage"][0]["n"], got["state"]), (1, 0, "stale"))  # fmt: skip
        with connect_postgres() as c:
            c.execute("UPDATE assets SET simulated = true WHERE org_id = %s", (self.org,))  # fmt: skip
        self.assertEqual(ask("system")["origin"], "synthetic")
        with connect_postgres() as c:
            c.execute("UPDATE monitoring_samples SET observed_at = observed_at + interval '1 day' WHERE asset_id = %s", (self.fw,))  # fmt: skip
        for ws in ("blue", "red", "ai"):
            self.assertEqual(set(ask(ws)), {"coverage", "newest", "state", "origin"})
        self.assertEqual(ask("red", self.people["monitoring_operator"])["coverage"], [], "no right, no figure")  # fmt: skip

    # ---------- dashboards and scores ----------

    def test_dashboards_and_scores_leave_demonstration_devices_out(self):
        """The review of 26 December: panels, priorities and scores added demonstration devices to real ones."""
        with connect_postgres() as c:
            c.execute("UPDATE assets SET simulated = true WHERE id = %s", (self.sam,))
            for name in ("bukhara-fw", "samarkand-fw"):
                c.execute("INSERT INTO incidents (org_id, id, title, severity, asset_id, created_by) VALUES (%s, gen_random_uuid(), %s, 'critical', (SELECT id FROM assets WHERE org_id = %s AND name = %s), %s)", (self.org, name, self.org, name, self.admin["id"]))  # fmt: skip

        def panel(dataset, **more):
            body = {"panel": {"id": "p", "title": "x", "type": "query", "dataset": dataset, "viz": "table", "x": 0, "y": 0, "w": 4, "h": 4, **more}}  # fmt: skip
            got = self.call(self.admin, "POST", "/dashboards/panels/query", body, 200).json()  # fmt: skip
            return {r["device.name"] for r in got["rows"]}

        self.assertEqual(panel("assets", columns=["device.name"]), {"bukhara-fw"})
        self.assertEqual(panel("incidents", columns=["device.name"]), {"bukhara-fw"})
        self.assertEqual(panel("assets", columns=["device.name"], query="device.simulated:true"), {"samarkand-fw"}, "asked for by name")  # fmt: skip
        search = self.call(self.admin, "POST", "/discover/search", {"dataset": "assets", "columns": ["device.name"]}, 200).json()  # fmt: skip
        self.assertEqual(len(search["rows"]), 2, "a search shows everything")
        self.assertEqual(self.call(self.admin, "GET", "/coverage", expect=200).json()["assets"], 1)  # fmt: skip
        scores = {s["key"]: s for s in self.call(self.admin, "GET", "/coverage/scores", expect=200).json()["scores"]}  # fmt: skip
        self.assertEqual(scores["health"]["inputs"]["assets"], 1)
        self.assertEqual(scores["response"]["inputs"]["incidents"], 1)
        self.assertFalse(self.call(self.admin, "GET", "/iam/me").json()["simulated"])

        with (
            connect_postgres() as c
        ):  # nothing but demonstration devices: shown, and marked as such
            c.execute("UPDATE assets SET simulated = true WHERE org_id = %s", (self.org,))  # fmt: skip
        self.assertEqual(panel("assets", columns=["device.name"]), {"bukhara-fw", "samarkand-fw"})  # fmt: skip
        self.assertEqual(self.call(self.admin, "GET", "/coverage").json()["assets"], 2)
        self.assertTrue(self.call(self.admin, "GET", "/iam/me").json()["simulated"])


if __name__ == "__main__":
    unittest.main()
