"""Identity, passports, coverage, twin, detections, investigations, connectors, recovery and reports on a real database.

Same conditions as test_live.py. The connector tests talk to a small HTTP server started here on 127.0.0.1.
"""

import base64
import json
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
from uuid import uuid4

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from sentinel_api import accounts, coverage, engine, healing, mfa
    from sentinel_api.common import database
    from sentinel_api.storage import connect_owner as connect_postgres

TABLES = ("ai_events", "connector_log", "connectors", "org_plugins", "org_indicators", "recovery_runs", "recovery_policy", "advice_state", "shift_handovers", "lessons", "calendar_items",
    "briefings", "evidence_log", "evidence_items", "investigation_notes", "investigations", "detection_history", "detection_rules", "score_weights", "score_history",
    "twin_links", "twin_nodes", "passport_versions", "identity_decisions", "asset_identifiers", "asset_details", "control_audits", "syslog_messages", "ai_usage", "ai_audit")  # fmt: skip
RULE = "title: Probe\nlogsource: {category: firewall}\nlevel: high\ntags: [attack.t1595]\ndetection:\n  a: {name: Probe, severity: critical}\n  condition: a\n"


class Netbox(BaseHTTPRequestHandler):
    rows, status, asked = [], 200, []

    def do_GET(self):
        type(self).asked.append((self.path, self.headers.get("Authorization")))
        body = json.dumps({"results": self.rows}).encode()
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class Intelligence(unittest.TestCase):
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.fw = cls.assets["bukhara-fw"]
        cls.sam = cls.assets["samarkand-fw"]

    @classmethod
    def tearDownClass(cls):
        with connect_postgres() as c:
            for table in TABLES:
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([cls.org, cls.other],))  # fmt: skip
        test_live.Live.tearDownClass.__func__(cls)

    def get(self, path, who=None, expect=200):
        return self.call(who or self.admin, "GET", path, expect=expect).json()

    def asset(self, name, ip, kind="server"):
        return self.call(self.admin, "POST", "/assets", {"name": name, "address": ip, "kind": kind}, 201).json()["id"]  # fmt: skip

    # ---------- access ----------

    def test_every_new_page_answers_the_administrator_and_nobody_without_the_right(self):  # fmt: skip
        pages = {
            "/passport": "assets", f"/passport/{self.fw}": "assets", "/passport/identity/candidates": "assets", "/coverage": "monitoring", "/coverage/scores": "monitoring",
            "/twin": "topology", f"/twin/graph?kind=asset&value={self.fw}": "assets", "/detections": "siem", "/purple/red": "vulnerabilities", "/purple/blue": "siem",
            "/investigations": "incidents", f"/investigations/lookup?kind=asset&value={self.fw}": "incidents", "/evidence": "incidents", "/lessons": "incidents", "/handovers": "incidents",
            "/calendar": "overview", "/engine": "datasources", "/healing": "monitoring", "/insight/advice": "overview", "/insight/baseline": "monitoring", "/insight/changes": "monitoring", "/briefings": "reports",
        }  # fmt: skip
        from sentinel_api import permissions

        for path, module in pages.items():
            self.get(path)
            for role in ("guest", "red_team", "ai_admin", "soc_l1"):
                right = "view" in permissions.ROLES[role][2].get(module, ())
                got = self.call(self.people[role], "GET", path)
                self.assertEqual(got.status_code, 200 if right else 403, f"{role} {path} {got.text[:200]}")  # fmt: skip

    def test_a_foreign_record_looks_missing(self):
        for path in (f"/passport/{self.fw}", f"/twin/graph?kind=asset&value={self.fw}", f"/investigations/lookup?kind=asset&value={self.fw}", f"/passport/{self.fw}/export?format=json"):  # fmt: skip
            self.get(path, self.foreign, 404)
        names = {r["name"] for r in self.get("/passport", self.foreign)["rows"]}
        self.assertEqual(names, {"foreign-fw"})
        rule = self.call(self.admin, "POST", "/detections", {"body": RULE.replace("Probe", "Mine")}, 201).json()["id"]  # fmt: skip
        self.get(f"/detections/{rule}", self.foreign, 404)
        self.call(self.foreign, "PUT", f"/detections/{rule}", {"body": RULE}, 404)

    def test_the_other_workspace_does_not_leak(self):
        blue = self.person("org_admin", workspaces=None)
        with connect_postgres() as c:
            c.execute("UPDATE memberships SET workspaces = '{blue}' WHERE account_id = %s", (blue["id"],))  # fmt: skip
        self.call(self.admin, "POST", "/vulnerabilities", {"title": "Hidden finding", "severity": "high", "asset_id": str(self.fw)}, 201)  # fmt: skip
        got = self.get("/purple/blue", blue)
        self.assertEqual(got["findings"], [])
        self.assertNotIn("Hidden finding", json.dumps(got))
        self.assertNotIn("Hidden finding", json.dumps(self.get(f"/passport/{self.fw}", blue)))  # fmt: skip
        look = self.get(f"/investigations/lookup?kind=asset&value={self.fw}", blue)
        self.assertNotIn("Hidden finding", json.dumps(look))
        self.assertIn("findings", [m["what"] for m in look["analysis"]["missing"]])
        self.get("/purple/red", blue, 403)
        said = self.call(blue, "POST", "/insight/ask", {"question": "Qaysi topilmalar ochiq?"})  # fmt: skip
        # The assistant is open in every workspace; what it may say is not.
        self.assertEqual((said.status_code, said.json()["blocks"]), (200, []))
        self.assertIn("ruxsatingiz yo‘q", said.json()["text"])
        self.assertNotIn("Hidden finding", said.text)

    def test_the_worker_saves_the_scores_of_the_day(self):
        from sentinel_api import intelligence_worker

        with connect_postgres() as c:
            c.execute("DELETE FROM score_history WHERE org_id = %s", (self.org,))
        with self.assertNoLogs("sentinel_api.intelligence_worker", "ERROR"):
            intelligence_worker.snapshots()
        with connect_postgres() as c:
            saved = c.execute("SELECT value FROM score_history WHERE org_id = %s AND score = 'monitoring'", (self.org,)).fetchone()  # fmt: skip
        shown = next(s for s in self.get("/coverage/scores", self.admin)["scores"] if s["key"] == "monitoring")  # fmt: skip
        self.assertEqual(saved[0], shown["score"])

    # ---------- identity ----------

    def test_identity_never_merges_by_itself_and_loses_nothing(self):
        a, b = self.asset("twin-one", "192.0.2.101"), self.asset("twin-two", "192.0.2.102")  # fmt: skip
        for x in (a, b):
            self.call(self.admin, "PUT", f"/passport/{x}", {"serial": "abc-1"}, 204)
        pair = next(p for p in self.get("/passport/identity/candidates")["pairs"] if {p["a"], p["b"]} == {a, b})  # fmt: skip
        self.assertEqual((pair["strong"], pair["confidence"]), (True, 95))
        before = self.get("/coverage")["assets"]
        self.call(self.admin, "POST", "/passport/identity/decisions", {"a": a, "b": b, "same": True, "keep": a}, 204)  # fmt: skip
        self.assertEqual(self.get("/coverage")["assets"], before - 1)
        self.assertEqual(self.get(f"/passport/{b}")["sections"]["general"]["duplicate_of"], a)  # fmt: skip
        self.call(self.admin, "POST", "/passport/identity/decisions", {"a": a, "b": b, "same": False}, 204)  # fmt: skip
        self.assertEqual(self.get("/coverage")["assets"], before)
        self.call(self.people["soc_l1"], "POST", "/passport/identity/decisions", {"a": a, "b": b, "same": False}, 403)  # fmt: skip

    def test_passport_versions_follow_facts_not_measurements(self):
        x = self.asset("versioned", "192.0.2.110")
        first = self.get(f"/passport/{x}")
        self.assertEqual((first["version"], first["sections"]["risk"]["score"]), (1, None))  # fmt: skip
        with connect_postgres() as c:
            c.execute("INSERT INTO monitoring_samples (org_id, asset_id, reachable, latency_ms) VALUES (%s, %s, true, 3)", (self.org, x))  # fmt: skip
        self.assertEqual(self.get(f"/passport/{x}")["version"], 1)
        self.call(self.admin, "PUT", f"/passport/{x}", {"model": "R740", "criticality": 4, "owner_id": str(self.admin["id"]), "last_backup_ok": False}, 204)  # fmt: skip
        got = self.get(f"/passport/{x}")
        self.assertEqual((got["version"], got["sections"]["backup"]["state"]), (2, False))  # fmt: skip
        self.assertGreater(got["completeness"]["percent"], first["completeness"]["percent"])  # fmt: skip
        self.call(self.admin, "PUT", f"/passport/{x}", {"owner_id": str(self.foreign["id"])}, 422)  # fmt: skip
        for kind, magic in (("pdf", b"%PDF"), ("docx", b"PK")):
            file = self.call(self.admin, "GET", f"/passport/{x}/export?format={kind}&language=ru", expect=200)  # fmt: skip
            self.assertTrue(file.content.startswith(magic))
        self.call(self.people["soc_l1"], "GET", f"/passport/{x}/export", expect=403)

    # ---------- coverage and scores ----------

    def test_unknown_is_never_counted_as_good_or_bad(self):
        who = self.person("org_admin", org=self.other)
        scores = {s["key"]: s for s in self.get("/coverage/scores", who)["scores"]}
        self.assertEqual(scores["monitoring"]["score"], 100)
        for key in ("endpoint", "backup", "detection", "compliance", "ai", "overall"):
            self.assertIsNone(scores[key]["score"], key)
        spots = {s["key"]: s["count"] for s in self.get("/coverage", who)["spots"]}
        self.assertEqual((spots["unmonitored"], spots["no_owner"]), (0, 1))

    def test_previous_scores_come_from_an_earlier_day(self):
        with connect_postgres() as c:
            c.execute("INSERT INTO score_history (org_id, day, score, value) VALUES (%s, current_date - 5, 'monitoring', 12)", (self.org,))  # fmt: skip
        got = next(s for s in self.get("/coverage/scores")["scores"] if s["key"] == "monitoring")  # fmt: skip
        self.assertEqual(got["previous"], 12)
        self.call(self.admin, "PUT", "/coverage/scores/weights", {"weights": dict.fromkeys(coverage.WEIGHTS, 5)}, 422)  # fmt: skip
        self.call(self.admin, "PUT", "/coverage/scores/weights", {"weights": dict.fromkeys(coverage.WEIGHTS, 10)}, 204)  # fmt: skip

    def test_an_unregistered_sender_is_a_blind_spot(self):
        with connect_postgres() as c:
            c.execute("INSERT INTO syslog_messages (org_id, sender, transport, format, facility, severity, message) VALUES (%s, '198.51.100.77', 'udp', 'raw', 1, 5, 'x')", (self.org,))  # fmt: skip
        spot = next(s for s in self.get("/coverage")["spots"] if s["key"] == "unknown_senders")  # fmt: skip
        self.assertIn("198.51.100.77", [i["address"] for i in spot["items"]])

    # ---------- twin ----------

    def test_simulation_follows_dependencies_and_changes_nothing(self):
        make = lambda **k: self.call(self.admin, "POST", "/twin/nodes", k, 201).json()["id"]  # noqa: E731  # fmt: skip
        shop = make(kind="service", name="Shop", criticality=4)
        isp1, isp2 = make(kind="internet", name="ISP 1", recovery_minutes=60), make(kind="internet", name="ISP 2")  # fmt: skip
        link = lambda a, b, alt=None: self.call(self.admin, "POST", "/twin/links", {"source": a, "target": b, "alternative": alt}, 201).json()["id"]  # noqa: E731  # fmt: skip
        link(shop, str(self.fw))
        link(str(self.fw), isp1, "internet")
        second = link(str(self.fw), isp2, "internet")
        run = lambda *nodes: self.call(self.admin, "POST", "/twin/simulate", {"scenario": "wan", "nodes": nodes, "inferred": False}, 200).json()  # noqa: E731  # fmt: skip
        one, both = run(isp1), run(isp1, isp2)
        self.assertEqual((one["services"][0]["state"], one["minutes"], one["confidence"]), ("degraded", 60, "high"))  # fmt: skip
        self.assertEqual(one["spare"][0]["left"], ["ISP 2"])
        self.assertEqual((both["services"][0]["state"], both["impact"], both["minutes"]), ("down", 4, None))  # fmt: skip
        self.assertIn("bukhara-fw", [s["name"] for s in self.get("/twin")["single_points"]])  # fmt: skip
        moment = datetime.now(UTC).isoformat().replace("+", "%2B")
        self.call(self.admin, "DELETE", f"/twin/links/{second}", expect=204)
        self.assertIn("ISP 1", [s["name"] for s in self.get("/twin")["single_points"]])
        self.assertIn(
            second, [x["id"] for x in self.get(f"/twin?at={moment}")["links"]]
        )
        self.assertNotIn(second, [x["id"] for x in self.get("/twin")["links"]])
        graph = self.get(f"/twin/graph?kind=service&value={shop}")
        self.assertEqual(graph["edges"][0]["relation"], "depends_on")
        self.call(self.foreign, "POST", "/twin/simulate", {"scenario": "wan", "nodes": [isp1]}, 404)  # fmt: skip
        self.call(self.people["soc_l1"], "POST", "/twin/nodes", {"kind": "ups", "name": "x"}, 403)  # fmt: skip

    # ---------- detections and purple ----------

    def test_a_rule_counts_only_after_its_own_test_and_again_after_a_change(self):
        fixtures = {"positive": [{"name": "Probe", "severity": "critical"}], "negative": [{"name": "Probe", "severity": "low"}]}  # fmt: skip
        body = {"body": RULE, "state": "active", "fixtures": fixtures}
        rule = self.call(self.admin, "POST", "/detections", body, 201).json()["id"]
        find = lambda: next(r for r in self.get("/detections")["rules"] if r["id"] == rule)  # noqa: E731  # fmt: skip
        self.assertEqual(find()["status"], "untested")
        self.assertTrue(self.call(self.admin, "POST", f"/detections/{rule}/test", expect=200).json()["ok"])  # fmt: skip
        self.assertEqual(find()["status"], "passed")
        self.assertEqual(self.get(f"/detections/{rule}/hunt?hours=24")["matched"], 6)
        self.call(self.admin, "PUT", f"/detections/{rule}", {**body, "body": RULE.replace("critical", "low")}, 200)  # fmt: skip
        self.assertEqual((find()["status"], find()["version"]), ("untested", 2))
        self.assertFalse(self.call(self.admin, "POST", f"/detections/{rule}/test").json()["ok"])  # fmt: skip
        self.assertEqual(find()["status"], "failed")
        self.call(self.admin, "DELETE", f"/detections/{rule}", expect=409)
        other = self.call(self.admin, "POST", "/detections", {"body": RULE.replace("name: Probe", "Image: x"), "state": "active"}, 201).json()["id"]  # fmt: skip
        self.assertEqual(next(r for r in self.get("/detections")["rules"] if r["id"] == other)["status"], "missing_source")  # fmt: skip
        self.call(self.admin, "POST", "/detections", {"body": "a: ["}, 422)
        self.call(self.people["soc_l2"], "POST", "/detections", body, 403)

    def test_purple_tells_a_written_rule_from_a_working_one(self):
        made = self.call(self.admin, "POST", "/vulnerabilities", {"title": "Log4j", "severity": "critical", "asset_id": str(self.sam), "cve": ["CVE-2021-44228"]}, 201).json()["id"]  # fmt: skip
        body = {"body": RULE.replace("title: Probe", "title: Log4j\nreferences: [CVE-2021-44228]"), "state": "active",
            "fixtures": {"positive": [{"name": "Probe", "severity": "critical"}], "negative": [{"name": "x"}]}}  # fmt: skip
        rule = self.call(self.admin, "POST", "/detections", body, 201).json()["id"]
        find = lambda: next(f for f in self.get("/purple/red")["findings"] if f["id"] == made)  # noqa: E731  # fmt: skip
        got = find()
        self.assertEqual((got["rule"]["id"], got["detected"], got["monitored"], got["fixed"]), (rule, False, True, False))  # fmt: skip
        self.call(self.admin, "POST", f"/detections/{rule}/test", expect=200)
        self.assertTrue(find()["detected"])
        self.call(self.admin, "POST", f"/vulnerabilities/{made}/status", {"status": "fixed", "note": "patched"}, 200)  # fmt: skip
        self.assertEqual(find()["retest"], "waiting")

    # ---------- investigation, replay, casework ----------

    def test_an_investigation_separates_facts_from_guesses(self):
        got = self.get("/investigations/lookup?kind=ip&value=203.0.113.1&hours=24")
        codes = [f["code"] for f in got["analysis"]["facts"]]
        self.assertIn("attacks", codes)
        self.assertTrue(all(f["refs"] for f in got["analysis"]["facts"] if f["kind"] == "events"))  # fmt: skip
        self.assertIn("who_owns_address", got["analysis"]["questions"])
        self.assertTrue(got["timeline"])
        self.get("/investigations/lookup?kind=ip&value=nonsense", expect=422)
        case = self.call(self.admin, "POST", "/investigations", {"kind": "ip", "value": "203.0.113.1", "title": "Probe"}, 201).json()["id"]  # fmt: skip
        self.call(self.admin, "POST", f"/investigations/{case}/notes", {"text": "seen", "reference": {"kind": "event", "id": "1"}}, 201)  # fmt: skip
        self.call(self.admin, "POST", f"/investigations/{case}/close", {"conclusion": "scan"}, 204)  # fmt: skip
        self.call(self.admin, "POST", f"/investigations/{case}/notes", {"text": "late"}, 409)  # fmt: skip
        self.assertEqual(len(self.get(f"/investigations/{case}")["notes"]), 1)

    def test_replay_shows_what_was_recorded_and_marks_wrong_clocks(self):
        at = datetime.now(UTC) - timedelta(days=3)
        with connect_postgres() as c:
            for minutes, up in ((0, True), (10, False), (20, True)):
                c.execute("INSERT INTO monitoring_samples (org_id, asset_id, observed_at, reachable) VALUES (%s, %s, %s, %s)", (self.org, self.fw, at + timedelta(minutes=minutes), up))  # fmt: skip
            c.execute("INSERT INTO security_events (org_id, origin, connector_id, received_at, occurred_at, family, category, severity, name) VALUES (%s, 'x', %s, %s, %s, 'attack', 'ips', 'high', 'Late one')", (self.org, uuid4(), at + timedelta(hours=2), at + timedelta(minutes=5)))  # fmt: skip
        q = lambda a, z: f"/replay?start={a.isoformat()}&end={z.isoformat()}".replace("+", "%2B")  # noqa: E731  # fmt: skip
        got = self.get(q(at + timedelta(minutes=1), at + timedelta(minutes=30)))
        self.assertEqual([(i["kind"], i["name"]) for i in got["items"]], [("event", "Late one"), ("state", "up")][:1] + [("state", "up")])  # fmt: skip
        self.assertEqual(got["items"][0]["clock"], "late")
        self.assertTrue(next(n for n in got["nodes"] if n["name"] == "bukhara-fw")["reachable"])  # fmt: skip
        self.get(q(at, at + timedelta(days=40)), expect=422)

    def test_evidence_is_checked_and_every_look_is_written_down(self):
        content = base64.b64encode(b"MZ evidence").decode()
        made = self.call(self.admin, "POST", "/evidence", {"name": "dump", "source": "srv-1", "content": content}, 201).json()  # fmt: skip
        path = f"/evidence/{made['id']}"
        self.assertTrue(self.call(self.admin, "POST", path + "/verify", expect=200).json()["intact"])  # fmt: skip
        file = self.call(self.admin, "GET", path + "/file", expect=200)
        self.assertEqual((file.content, file.headers["content-type"]), (b"MZ evidence", "application/octet-stream"))  # fmt: skip
        with connect_postgres() as c:
            c.execute("UPDATE evidence_items SET content = 'changed' WHERE id = %s", (made["id"],))  # fmt: skip
        self.assertFalse(self.call(self.admin, "POST", path + "/verify").json()["intact"])  # fmt: skip
        self.assertEqual([x["action"] for x in self.get(path)["log"]][-4:], ["mismatch", "downloaded", "verified", "registered"])  # fmt: skip
        self.get(path, self.foreign, 404)
        self.call(self.people["soc_l1"], "GET", path + "/file", expect=403)

    def test_a_shift_is_accepted_by_someone_else(self):
        start = (datetime.now(UTC) - timedelta(hours=8)).isoformat()
        made = self.call(self.admin, "POST", "/handovers", {"starts_at": start, "note": "quiet"}, 201).json()["id"]  # fmt: skip
        self.call(self.admin, "POST", f"/handovers/{made}/accept", expect=403)
        self.call(self.people["soc_l2"], "POST", f"/handovers/{made}/accept", expect=204)  # fmt: skip
        self.assertGreaterEqual(self.get("/handovers")["handovers"][0]["facts"]["counts"]["events"], 60)  # fmt: skip

    def test_shift_monitoring_detail_flag_preserves_existing_redaction(self):
        alert = uuid4()
        made = None
        try:
            with connect_postgres() as c:
                c.execute("INSERT INTO monitoring_alerts (org_id, id, asset_id, device_name, opened_at) VALUES (%s, %s, %s, %s, now() - interval '1 minute')", (self.org, alert, self.fw, "Synthetic shift outage"))  # fmt: skip
            start = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
            made = self.call(self.admin, "POST", "/handovers", {"starts_at": start, "note": "fixture"}, 201).json()["id"]  # fmt: skip
            full = self.get("/handovers")
            self.assertTrue(full["can_view_monitoring"])
            for facts in (full["current"]["facts"], next(h["facts"] for h in full["handovers"] if h["id"] == made)):  # fmt: skip
                row = next(a for a in facts["alerts"] if a["id"] == str(alert))
                self.assertEqual(row["device_name"], "Synthetic shift outage")
                self.assertFalse(row["acknowledged"])
            restricted = self.get("/handovers", self.people["forensics"])
            self.assertFalse(restricted["can_view_monitoring"])
            self.assertEqual(restricted["current"]["facts"]["alerts"], [])
            history = next(h for h in restricted["handovers"] if h["id"] == made)
            self.assertEqual(history["facts"]["alerts"], [])
            self.assertTrue(self.get("/handovers", self.people["viewer"])["can_view_monitoring"])  # fmt: skip
            self.assertFalse(self.get("/handovers", self.people["viewer"])["can_edit"])
        finally:
            with connect_postgres() as c:
                if made:
                    c.execute("DELETE FROM shift_handovers WHERE org_id = %s AND id = %s", (self.org, made))  # fmt: skip
                c.execute("DELETE FROM monitoring_alerts WHERE org_id = %s AND id = %s", (self.org, alert))  # fmt: skip

    def test_calendar_and_lessons(self):
        item = self.call(self.admin, "POST", "/calendar", {"kind": "certificate", "title": "TLS", "due_on": datetime.now(UTC).date().isoformat()}, 201).json()["id"]  # fmt: skip
        self.assertIn("due_soon", [a["code"] for a in self.get("/insight/advice")["advice"]])  # fmt: skip
        self.assertIn("expiring", [p["key"] for p in self.get("/healing")["problems"]])
        self.call(self.admin, "POST", f"/calendar/{item}/done", expect=204)
        self.assertNotIn(f"due_soon:{item}", [a["key"] for a in self.get("/insight/advice")["advice"]])  # fmt: skip
        case = self.call(self.admin, "POST", "/incidents", {"title": "Lesson one", "severity": "low"}, 201).json()["id"]  # fmt: skip
        self.call(self.admin, "PUT", f"/lessons/{case}", {"cause": "x"}, 409)
        self.call(self.admin, "POST", f"/incidents/{case}/status", {"status": "resolved", "note": "done"}, 200)  # fmt: skip
        self.call(self.admin, "PUT", f"/lessons/{case}", {"cause": "weak password"}, 204)  # fmt: skip
        self.assertIn("weak password", [i["cause"] for i in self.get("/lessons")["incidents"]])  # fmt: skip

    # ---------- engine ----------

    def test_webhook_events_are_stored_once_and_bad_ones_are_counted(self):
        made = self.call(self.admin, "POST", "/engine/connectors", {"plugin_id": "nazar.wazuh-alerts", "name": "wazuh"}, 201).json()  # fmt: skip
        send = lambda body, token=made["token"]: self.client.post(made["path"], content=body, headers={"Authorization": f"Bearer {token}"})  # noqa: E731  # fmt: skip
        status = lambda: next(c for c in self.get("/engine")["connectors"] if c["name"] == "wazuh")  # noqa: E731  # fmt: skip
        self.assertEqual(status()["status"], "not_configured")
        event = {"id": "7", "timestamp": datetime.now(UTC).isoformat(), "rule": {"level": 12, "description": "Rootkit"}, "agent": {"name": "bukhara-fw"}, "data": {"srcip": "203.0.113.200"}}  # fmt: skip
        good = json.dumps([event, {**event, "id": "8", "data": {"srcip": "bad"}}])
        self.assertEqual(send(good).json(), {"received": 2, "stored": 1, "duplicates": 0, "rejected": 1, "reasons": {"bad_address": 1}})  # fmt: skip
        self.assertEqual(send(good).json()["duplicates"], 1)
        self.assertEqual(status()["status"], "connected")
        self.assertIn("Rootkit", {r["event.name"] for r in self.call(self.admin, "POST", "/discover/search", {"dataset": "events", "columns": ["event.name"], "limit": 200, "query": "source.ip:203.0.113.200"}, 200).json()["rows"]})  # fmt: skip
        self.assertEqual(send(good, "x" * 43).status_code, 401)
        self.assertEqual(send(b"{", made["token"]).status_code, 422)
        self.assertEqual(send(b"a" * 1_000_001).status_code, 413)
        self.assertNotIn(made["token"], json.dumps(self.get("/engine")))
        new = self.call(self.admin, "POST", f"/engine/connectors/{made['id']}/token", expect=200).json()["token"]  # fmt: skip
        self.assertEqual((send(good).status_code, send(good, new).status_code), (401, 202))  # fmt: skip
        self.call(self.admin, "PUT", f"/engine/connectors/{made['id']}/enabled", {"enabled": False}, 204)  # fmt: skip
        self.assertEqual(send(good, new).status_code, 409)
        self.call(self.foreign, "DELETE", f"/engine/connectors/{made['id']}", expect=404)  # fmt: skip

    def test_reading_devices_from_a_real_server(self):
        server = HTTPServer(("127.0.0.1", 0), Netbox)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        row = lambda name, ip, serial: {"name": name, "role": {"slug": "switch"}, "serial": serial, "primary_ip": {"address": ip + "/24"}}  # noqa: E731  # fmt: skip
        Netbox.rows = [row("nb-1", "192.0.2.150", "S150"), row("nb-2", "192.0.2.151", "")]  # fmt: skip
        settings = {"host": "127.0.0.1", "port": str(server.server_port), "tls": "off"}
        make = {"plugin_id": "nazar.netbox", "name": "netbox", "settings": settings, "secret": "s3cret-token"}  # fmt: skip
        with mock.patch.dict("os.environ", {"DATASOURCE_ALLOWED_CIDRS": "10.0.0.0/8"}):
            bad = self.call(self.admin, "POST", "/engine/connectors", {**make, "name": "blocked"}, 201).json()["id"]  # fmt: skip
            self.assertEqual(self.call(self.admin, "POST", f"/engine/connectors/{bad}/sync").json(), {"error": "address_not_allowed"})  # fmt: skip
        with mock.patch.dict("os.environ", {"DATASOURCE_ALLOWED_CIDRS": "127.0.0.0/8"}):
            made = self.call(self.admin, "POST", "/engine/connectors", make, 201).json()["id"]  # fmt: skip
            path = f"/engine/connectors/{made}"
            self.assertEqual(self.call(self.admin, "POST", path + "/test", expect=200).json()["usable"], 2)  # fmt: skip
            self.assertNotIn("nb-1", {r["name"] for r in self.get("/passport?size=100")["rows"]})  # fmt: skip
            self.assertEqual(self.call(self.admin, "POST", path + "/sync").json()["stored"], 2)  # fmt: skip
            self.assertEqual(Netbox.asked[-1][1], "Token s3cret-token")
            # The device moved to another address: same serial, so it stays one device.
            Netbox.rows = [row("nb-1", "192.0.2.199", "S150")]
            self.assertEqual(self.call(self.admin, "POST", path + "/sync").json()["duplicates"], 1)  # fmt: skip
            # Another device took over an old address: it must not be mixed up with the first.
            Netbox.rows = [row("nb-9", "192.0.2.150", "OTHER")]
            self.assertEqual(self.call(self.admin, "POST", path + "/sync").json()["reasons"], {"identity_conflict": 1})  # fmt: skip
            Netbox.status = 401
            self.assertEqual(self.call(self.admin, "POST", path + "/sync").json(), {"error": "auth_failed"})  # fmt: skip
            state = next(
                c for c in self.get("/engine")["connectors"] if c["id"] == made
            )
            self.assertEqual((state["status"], state["failures"], state["has_secret"]), ("auth_failed", 1, True))  # fmt: skip
            Netbox.status, Netbox.rows = 200, []
            with connect_postgres() as c:
                c.execute("UPDATE connectors SET next_try_at = now() - interval '1 second' WHERE id = %s", (made,))  # fmt: skip
            self.assertGreaterEqual(engine.due(), 1)
            state = next(
                c for c in self.get("/engine")["connectors"] if c["id"] == made
            )
            self.assertEqual((state["status"], state["failures"]), ("connected", 0))
        self.assertNotIn("s3cret-token", json.dumps(self.get("/engine")))

    def test_file_plugins_and_indicators(self):
        made = self.call(self.admin, "POST", "/engine/connectors", {"plugin_id": "nazar.stix", "name": "stix"}, 201).json()["id"]  # fmt: skip
        bundle = {"objects": [{"type": "indicator", "name": "evil", "pattern": "[ipv4-addr:value = '203.0.113.2']"}, {"type": "indicator", "pattern": "[a:b = 1] AND [c:d = 2]"}]}  # fmt: skip
        got = self.call(self.admin, "POST", f"/engine/connectors/{made}/file", {"content": json.dumps(bundle)}, 200).json()  # fmt: skip
        self.assertEqual((got["stored"], got["rejected"]), (1, 1))
        look = self.get("/investigations/lookup?kind=ip&value=203.0.113.2")
        self.assertIn("listed", [f["code"] for f in look["analysis"]["facts"]])
        made = self.call(self.admin, "POST", "/engine/connectors", {"plugin_id": "nazar.csv-assets", "name": "csv"}, 201).json()["id"]  # fmt: skip
        got = self.call(self.admin, "POST", f"/engine/connectors/{made}/file", {"content": "name,ip,kind\ncsv-1,192.0.2.160,server\nbad,,server\n"}, 200).json()  # fmt: skip
        self.assertEqual((got["stored"], got["reasons"]), (1, {"no_address": 1}))

    def test_an_own_plugin_is_installed_updated_and_rolled_back(self):
        m = engine.builtin()["nazar.falco"].model_dump(by_alias=True, exclude_none=True)
        put = lambda body, code: self.call(self.admin, "POST", "/engine/plugins", {"manifest": body}, code)  # noqa: E731  # fmt: skip
        put(m, 409)
        mine = {**m, "id": "acme.falco", "publisher": "Acme"}
        put(mine, 200)
        put(mine, 409)
        put({**mine, "version": "1.1.0"}, 200)
        shown = lambda: next(p for p in self.get("/engine")["plugins"] if p["id"] == "acme.falco")  # noqa: E731  # fmt: skip
        self.assertEqual((shown()["version"], shown()["previous"]), ("1.1.0", "1.0.0"))
        act = lambda name, code=204: self.call(self.admin, "POST", "/engine/plugins/acme.falco/action", {"action": name}, code)  # noqa: E731  # fmt: skip
        act("rollback")
        self.assertEqual(shown()["version"], "1.0.0")
        self.call(self.admin, "POST", "/engine/connectors", {"plugin_id": "acme.falco", "name": "mine"}, 201)  # fmt: skip
        act("uninstall", 409)
        act("disable")
        self.call(self.admin, "POST", "/engine/connectors", {"plugin_id": "acme.falco", "name": "mine 2"}, 404)  # fmt: skip
        self.call(self.people["soc_l3"], "POST", "/engine/plugins", {"manifest": mine}, 403)  # fmt: skip
        put({**mine, "id": "acme.bad", "command": "rm"}, 422)

    # ---------- healing ----------

    def test_healing_recommends_first_and_needs_a_second_person(self):
        with connect_postgres() as c:
            c.execute("INSERT INTO monitoring_schedules (org_id, enabled, interval_seconds, next_run) VALUES (%s, true, 60, now() - interval '2 hours') ON CONFLICT (org_id) DO UPDATE SET enabled = true, interval_seconds = 60, next_run = now() - interval '2 hours', last_run = NULL", (self.org,))  # fmt: skip
        got = self.get("/healing")
        self.assertEqual((got["mode"], got["stopped"]), ("recommend", False))
        ask = {"key": "monitoring_stopped", "subject": str(self.org)}
        self.call(self.admin, "POST", "/healing/requests", ask, 409)
        self.call(self.people["network_admin"], "PUT", "/healing/policy", {"mode": "low_risk"}, 403)  # fmt: skip
        self.call(self.admin, "PUT", "/healing/policy", {"mode": "approval"}, 204)
        run = self.call(self.admin, "POST", "/healing/requests", ask, 201).json()["id"]
        self.call(self.admin, "POST", "/healing/requests", ask, 409)
        self.call(self.admin, "POST", f"/healing/requests/{run}/decision", {"approve": True}, 403)  # fmt: skip
        done = self.call(self.people["ciso"], "POST", f"/healing/requests/{run}/decision", {"approve": True}, 200).json()  # fmt: skip
        self.assertEqual(done["state"], "running")
        state = lambda: next(r for r in self.get("/healing")["runs"] if r["id"] == run)  # noqa: E731  # fmt: skip
        healing.tend()
        self.assertEqual(state()["state"], "running")
        # Nothing happened within the time limit: the change is taken back.
        with connect_postgres() as c:
            c.execute("UPDATE recovery_runs SET requested_at = now() - interval '10 minutes' WHERE id = %s", (run,))  # fmt: skip
        healing.tend()
        self.assertEqual(state()["state"], "rolled_back")
        late = database(lambda c: c.execute("SELECT next_run < now() - interval '1 hour' AS old FROM monitoring_schedules WHERE org_id = %s", (self.org,)).fetchone())  # fmt: skip
        self.assertTrue(late["old"])
        self.call(self.admin, "POST", "/healing/stop", expect=204)
        self.call(self.admin, "POST", "/healing/requests", ask, 409)
        with connect_postgres() as c:
            c.execute("DELETE FROM monitoring_schedules WHERE org_id = %s", (self.org,))

    # ---------- insight and reports ----------

    def test_the_assistant_answers_from_data_and_within_rights(self):
        ask = lambda who, q: self.call(who, "POST", "/insight/ask", {"question": q}, 200).json()  # noqa: E731  # fmt: skip
        for q in ("Oxirgi 24 soatda nimalar sodir bo‘ldi?", "Qaysi filiallarda internet uzilishi kuzatildi?", "Qaysi serverlardan log kelmayapti?", "FortiGate qurilmalarining umumiy holatini ko‘rsat.",
            "Qaysi kritik incidentlar hali yopilmagan?", "Monitoring qamrovim qancha?", "Qaysi qurilmalar backup qilinmagan?", "Qaysi servislarning uzilishi tashkilotga eng katta ta’sir ko‘rsatadi?",
            "Bugungi holatni kechagi holat bilan taqqosla.", "Rahbar uchun ma’lumotnoma tayyorla.", "Grafiklarini yarat.", "Ballar qanday?", "Qaysi topilmalar ochiq?", "Hujumlar kimdan?", "Tavsiya ber"):  # fmt: skip
            got = ask(self.admin, q)
            self.assertNotIn(got["intent"], ("none",), q)
            self.assertTrue(got["text"])
        got = ask(self.admin, "Qaysi kritik incidentlar hali yopilmagan?")
        self.assertIn("Incident on bukhara-fw", json.dumps(got["blocks"]))
        self.assertNotIn("foreign", json.dumps(got))
        self.assertEqual(ask(self.people["ai_admin"], "Qaysi incidentlar ochiq?")["blocks"], [])  # fmt: skip
        self.assertEqual(ask(self.admin, "'; DROP TABLE assets; --")["intent"], "none")

    def test_advice_is_not_repeated_and_can_wait(self):
        got = self.get("/insight/advice")["advice"]
        keys = [a["key"] for a in got]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertTrue(all(a["evidence"] and a["priority"] for a in got))
        self.call(self.admin, "POST", "/insight/advice/hide", {"key": keys[0]}, 204)
        self.assertNotIn(keys[0], [a["key"] for a in self.get("/insight/advice")["advice"]])  # fmt: skip

    def test_a_briefing_agrees_with_the_database_and_is_frozen(self):
        made = self.call(self.admin, "POST", "/briefings", {"kind": "weekly", "language": "uz-cyrl"}, 201).json()["id"]  # fmt: skip
        got = self.get(f"/briefings/{made}")
        count = database(lambda c: c.execute("SELECT count(*) AS n FROM security_events WHERE org_id = %s AND family = 'attack' AND occurred_at >= %s AND occurred_at < %s", (self.org, got["starts_at"], got["ends_at"])).fetchone()["n"])  # fmt: skip
        self.assertEqual(got["body"]["figures"]["attacks"], count)
        self.assertIn("Ҳафталик", got["body"]["title"])
        self.assertIn("bukhara-fw", json.dumps(got["body"], ensure_ascii=False))
        for kind, magic in (("docx", b"PK"), ("pdf", b"%PDF"), ("xlsx", b"PK"), ("pptx", b"PK"), ("csv", b"\xef\xbb\xbf"), ("json", b"{")):  # fmt: skip
            file = self.call(self.admin, "GET", f"/briefings/{made}/file?format={kind}", expect=200)  # fmt: skip
            self.assertTrue(file.content.startswith(magic), kind)
        self.call(self.people["report_manager"], "POST", f"/briefings/{made}/decision", {"state": "approved"})  # fmt: skip
        self.call(self.admin, "POST", f"/briefings/{made}/decision", {"state": "archived"})  # fmt: skip
        self.call(self.admin, "POST", f"/briefings/{made}/decision", {"state": "approved"}, 409)  # fmt: skip
        self.get(f"/briefings/{made}", self.foreign, 404)
        # A reader without the right to findings cannot open a report that contains them.
        self.get(f"/briefings/{made}", self.people["shift_supervisor"], 403)
        self.assertNotIn(made, [b["id"] for b in self.get("/briefings", self.people["shift_supervisor"])["briefings"]])  # fmt: skip
        for kind in ("daily", "incident", "units", "infrastructure", "audit", "remediation", "soc", "shift", "annual"):  # fmt: skip
            for language in ("uz", "ru", "en"):
                self.call(self.admin, "POST", "/briefings", {"kind": kind, "language": language}, 201)  # fmt: skip

    # ---------- second factor ----------

    def test_sign_in_with_a_second_factor(self):
        name = f"mfa-{self.tag}"
        accounts.create_user(name, "A-long-password-1")
        self.addCleanup(lambda: database(lambda c: c.execute("DELETE FROM local_accounts WHERE username = %s", (name,))))  # fmt: skip
        login = lambda **k: self.client.post("/auth/login", json={"username": name, "password": "A-long-password-1", **k})  # noqa: E731  # fmt: skip
        me = {"h": {"Authorization": f"Bearer {login().json()['access_token']}"}}
        self.call(me, "POST", "/auth/mfa/setup", {"password": "wrong"}, 403)
        secret = self.call(me, "POST", "/auth/mfa/setup", {"password": "A-long-password-1"}, 200).json()["secret"]  # fmt: skip
        key = base64.b32decode(secret)
        self.assertEqual(login().status_code, 200)  # not confirmed yet
        code = lambda shift=0: mfa.code_at(key, int(time.time() // 30) + shift)  # noqa: E731  # fmt: skip
        self.call(me, "POST", "/auth/mfa/confirm", {"code": "000000"}, 403)
        spare = self.call(me, "POST", "/auth/mfa/confirm", {"code": code(-1)}, 200).json()["recovery_codes"]  # fmt: skip
        with connect_postgres() as c:
            used = [mfa.verify(c, c.execute("SELECT id FROM local_accounts WHERE username = %s", (name,)).fetchone()[0], spare[0]) for _ in range(2)]  # fmt: skip
        self.assertEqual((len(spare), used), (8, [True, False]))
        self.assertEqual(login().json()["detail"]["code"], "mfa_required")
        self.assertEqual(login(code="123456").json()["detail"]["code"], "mfa_wrong")
        now = code()
        self.assertEqual(login(code=now).status_code, 200)
        self.assertEqual(login(code=now).status_code, 401, "a code works once")


if __name__ == "__main__":
    unittest.main()
