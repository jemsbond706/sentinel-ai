"""Isolation, checked on every route instead of a chosen few.

One organization is filled with records that carry secret markers. Then every route is called as someone who must not
see them: an administrator of another organization, a person limited to another workspace, a member of one branch.
A new route is covered the moment it exists. Conditions as in test_live.py; all data is synthetic.
"""

import secrets
import unittest
from unittest import mock
from uuid import uuid4

from tests import test_live
from tests.test_live import LIVE

if LIVE:
    from fastapi.routing import APIRoute

    from sentinel_api import autopilot, cache, permissions
    from sentinel_api.main import app
    from sentinel_api.storage import connect_owner as connect_postgres

from tests.test_intelligence_live import RULE, TABLES

MARK = "zqleak"
# Called by collectors and connectors with their own secrets.
NOT_PEOPLE = ("/collector-agent", "/ingest")
# Routes that end a session, stream forever or act on the caller only.
NOT_CALLED = {"/auth/logout", "/auth/login", "/auth/password"}


def routes(*methods):
    for r in app.routes:
        if (
            isinstance(r, APIRoute)
            and r.path not in NOT_CALLED
            and not r.path.startswith(NOT_PEOPLE)
        ):
            for m in sorted(r.methods - {"HEAD"}):
                if m in methods:
                    yield m, r.path


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class Isolation(unittest.TestCase):
    SESSION = 3600  # the sweep over every route takes longer than ten minutes on a small computer
    person = classmethod(test_live.Live.person.__func__)
    call = test_live.Live.call

    @classmethod
    def setUpClass(cls):
        test_live.Live.setUpClass.__func__(cls)
        cls.fw, cls.sam = cls.assets["bukhara-fw"], cls.assets["samarkand-fw"]
        cls.fill(cls())

    @classmethod
    def tearDownClass(cls):
        with connect_postgres() as c:
            for table in TABLES:
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([cls.org, cls.other],))  # fmt: skip
            # Whatever the filled records created on the way, children first.
            for _ in range(4):
                for table in cls.tables(c):
                    try:
                        with c.transaction():
                            c.execute(f'DELETE FROM "{table}" WHERE org_id = ANY(%s) AND NOT %s', ([cls.org, cls.other], table in ("memberships",)))  # fmt: skip
                    except Exception:  # noqa: BLE001, S112 - still referenced: the next round gets it
                        continue
        test_live.Live.tearDownClass.__func__(cls)

    @staticmethod
    def tables(c) -> list[str]:
        return [r[0] for r in c.execute("SELECT table_name FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'org_id' ORDER BY 1")]  # fmt: skip

    def fill(self):
        """One marked record of every kind people can create, made through the API itself."""
        a, fw = self.admin, str(self.fw)

        def make(path, body, code=201, method="POST"):
            got = self.call(a, method, path, body)
            self.assertLess(got.status_code, 300, f"{method} {path}: {got.text[:300]}")
            return got.json() if got.content else {}

        def n(kind):
            return f"{MARK}-{kind}"

        incident = make("/incidents", {"title": n("incident"), "severity": "critical", "asset_id": fw})["id"]  # fmt: skip
        make(f"/incidents/{incident}/notes", {"text": n("incident")})
        make("/vulnerabilities", {"title": n("finding"), "severity": "critical", "asset_id": fw})  # fmt: skip
        node = make("/twin/nodes", {"kind": "service", "name": n("asset")})["id"]
        make("/twin/links", {"source": node, "target": fw})
        make("/detections", {"body": RULE.replace("title: Probe", f"title: {n('siem')}"), "state": "active"})  # fmt: skip
        case = make("/investigations", {"kind": "ip", "value": "203.0.113.1", "title": n("incident")})["id"]  # fmt: skip
        make(f"/investigations/{case}/notes", {"text": n("incident")})
        make("/evidence", {"name": n("incident"), "source": n("incident"), "content": "enE="})  # fmt: skip
        make("/handovers", {"starts_at": "%s" % (self.hours_ago(5)), "note": n("incident")})  # fmt: skip
        make("/calendar", {"kind": "audit", "title": n("asset"), "due_on": "2030-01-01"})  # fmt: skip
        make("/engine/connectors", {"plugin_id": "nazar.falco", "name": n("datasource")})  # fmt: skip
        make("/datasources", {"name": n("datasource"), "kind": "postgresql", "host": "192.0.2.50", "port": 5432, "database": "x", "username": "u", "secret": "never-shown", "tls": "off"})  # fmt: skip
        make("/briefings", {"kind": "weekly", "language": "en"})
        make("/dashboards", {"name": n("dashboard"), "visibility": "org", "layout": []})  # fmt: skip
        make("/iam/units", {"name": n("iam"), "kind": "team"})
        make("/systems", {"name": n("asset"), "kind": "application", "location": "x"})
        make(f"/passport/{fw}", {"model": n("asset"), "serial": n("asset")}, method="PUT")  # fmt: skip
        room = make("/datacenter/rooms", {"name": n("datacenter")})["id"]
        rack = make("/datacenter/racks", {"room_id": room, "name": n("datacenter")})["id"]  # fmt: skip
        ups = make("/datacenter/equipment", {"room_id": room, "rack_id": rack, "kind": "ups", "name": n("datacenter")})["id"]  # fmt: skip
        source = make("/datacenter/sources", {"name": n("datacenter"), "protocol": "snmp", "host": "192.0.2.51", "port": 161, "username": "u", "secret": "never-shown", "second_secret": "never-shown"})["id"]  # fmt: skip
        make(f"/datacenter/equipment/{ups}/points", [{"metric": "load", "source_id": source, "address": {"oid": "1.3.6.1.2.1.33.1.4.4.1.5.1"}}], method="PUT")  # fmt: skip
        make(f"/datacenter/racks/{rack}/items", {"asset_id": fw, "position": 1}, method="PUT")  # fmt: skip
        make("/maintenance", {"title": n("datacenter"), "starts_at": self.hours_ago(1), "ends_at": self.hours_ago(-1), "assets": [fw], "room_id": room})  # fmt: skip
        with connect_postgres() as c:
            for table, columns, values in (
                ("security_events", "origin, connector_id, occurred_at, family, category, severity, name, device, src_ip, message", f"'iso', '{uuid4()}', now(), 'attack', 'ips', 'critical', '{n('siem')}', 'bukhara-fw', '203.0.113.77', '{n('siem')}'"),
                ("syslog_messages", "sender, transport, format, facility, severity, hostname, message", f"'192.0.2.1', 'udp', 'raw', 1, 3, 'bukhara-fw', '{n('logs')}'"),
                ("ai_assets", "id, name, kind, provider, owner, endpoint, data_access, approved, notes", f"'{uuid4()}', '{n('ai')}', 'local_model', 'x', 'x', '', 'none', true, ''"),
                ("ai_events", "id, category, severity, source, title, action, confidence, evidence, excerpt", f"'{uuid4()}', 'prompt_injection', 'critical', 'manual', '{n('ai')}', 'none', 1, '[]', '{n('ai')}'"),
                ("org_indicators", "kind, value, label", f"'domain', '{MARK}.example', '{n('siem')}'"),
                ("monitoring_alerts", "id, asset_id, device_name, opened_at", f"'{uuid4()}', '{fw}', '{n('monitoring')}', now()"),
                ("control_records", "id, standard, edition, control_id, asset_id, status, risk, subject, impact", f"'{uuid4()}', 'owasp-top10', '2025', 'A01', '{fw}', 'not_met', 'high', '{n('redteam')}', '{n('redteam')}'"),
                ("control_audits", "id, name, control_kind, format, asset_id, verdict, score, report", f"'{uuid4()}', '{n('redteam')}', 'firewall', 'x', '{fw}', 'weak', 40, '{{}}'"),
            ):  # fmt: skip
                c.execute(f"INSERT INTO {table} (org_id, {columns}) VALUES (%s, {values})", (self.org,))  # fmt: skip
            c.execute("INSERT INTO dc_alarms (org_id, id, equipment_id, metric, severity, value, opened_at, origin) VALUES (%s, %s, %s, 'load', 'critical', 99, now(), 'production')", (self.org, uuid4(), ups))  # fmt: skip
        # The marked signals above become alert groups with an automatic investigation, as the timetable would do it.
        autopilot.correlate(self.org)

    def leaks(self, who, urls, words, allowed=()):
        """Calls every address and names each that answered with one of the words, with a little of the text around it."""
        found, calls = [], 0
        for url in urls:
            got = self.call(who, "GET", url)
            calls += 1
            text = got.text
            for word in allowed:
                text = text.replace(word, "")
            if got.status_code == 500:
                found.append(f"{url} -> {got.status_code} {got.text[:150]}")
            for word in words:
                if word in text:
                    at = text.index(word)
                    found.append(f"{url}: ...{text[max(at - 60, 0) : at + 40]}...")
        self.assertEqual(found, [], "\n" + "\n".join(found[:25]))
        return calls

    @staticmethod
    def addresses(ids):
        """Every GET route; one with a single id is tried with every id."""
        for _, path in routes("GET"):
            if "{" not in path:
                yield path
            elif path.count("{") == 1:
                for one in ids:
                    yield path[: path.index("{")] + one + path[path.index("}") + 1 :]

    @staticmethod
    def hours_ago(n):
        from datetime import UTC, datetime, timedelta

        return (datetime.now(UTC) - timedelta(hours=n)).isoformat()

    def ids(self) -> dict[str, list[str]]:
        """Ids of the filled organization, by table: what a stranger could try to guess."""
        out = {"organizations": [str(self.org)]}
        with connect_postgres() as c:
            for table in self.tables(c):
                kind = c.execute("SELECT data_type FROM information_schema.columns WHERE table_name = %s AND column_name = 'id'", (table,)).fetchone()  # fmt: skip
                if kind and kind[0] in ("uuid", "bigint"):
                    rows = c.execute(f'SELECT id::text FROM "{table}" WHERE org_id = %s ORDER BY id DESC LIMIT 1', (self.org,)).fetchall()  # fmt: skip
                    if rows:
                        out[table] = [r[0] for r in rows]
        return out

    def digest(self) -> dict[str, str]:
        """A fingerprint of every table of the filled organization."""
        with connect_postgres() as c:
            return {
                t: c.execute(f'SELECT md5(coalesce(string_agg(x::text, \'|\' ORDER BY x::text), \'\')) FROM "{t}" x WHERE org_id = %s', (self.org,)).fetchone()[0]
                for t in self.tables(c)
                if t not in ("score_history", "passport_versions", "evidence_log")
            }  # fmt: skip

    # ---------- another organization ----------

    def test_the_records_are_really_there(self):
        """Without this the other tests could pass on an empty organization."""
        seen = "".join(self.call(self.admin, m, p).text for m, p in routes("GET") if "{" not in p)  # fmt: skip
        for kind in ("incident", "finding", "asset", "siem", "logs", "datasource", "dashboard", "iam", "ai", "monitoring", "redteam", "datacenter"):  # fmt: skip
            self.assertIn(f"{MARK}-{kind}", seen, kind)
        self.assertNotIn("never-shown", seen)

    def test_nothing_of_another_organization_can_be_read(self):
        """Every list, and every address with the real ids of the other organization in it."""
        every = [i for values in self.ids().values() for i in values]
        self.assertGreater(len(every), 20)
        calls = self.leaks(self.foreign, self.addresses(every), (MARK, "bukhara-fw", "samarkand-fw"))  # fmt: skip
        self.assertGreater(calls, 500)

    def test_no_id_of_another_organization_can_be_changed(self):
        ids = [v[0] for v in self.ids().values()]
        before, calls, reached = self.digest(), 0, 0
        body = {"name": "x", "title": "x", "status": "resolved", "state": "archived", "note": "x", "text": "x", "approve": True, "enabled": False, "action": "disable", "conclusion": "x"}  # fmt: skip
        shapes = [None, {}, *({k: v} for k, v in body.items())]

        def send(m, path, one, payload):
            url = path[: path.index("{")] + one + path[path.index("}") + 1 :]
            url = url.replace("{playbook}", "account").replace("{", "").replace("}", "")
            got = self.client.request(m, url, json=payload, headers=self.foreign["h"])
            self.assertNotEqual(got.status_code, 500, f"{m} {url} {payload} {got.text[:200]}")  # fmt: skip
            self.assertNotIn(MARK, got.text, f"{m} {url}")
            return got.status_code

        for m, path in routes("POST", "PUT", "PATCH", "DELETE"):
            if "{" not in path:
                continue
            # A body the route accepts, so that its own check of the id is what answers.
            fit = next((p for p in shapes if send(m, path, str(uuid4()), p) != 422), None)  # fmt: skip
            for one in ids:
                reached += send(m, path, one, fit) != 422
                calls += 1
        after = self.digest()
        self.assertEqual([t for t in before if before[t] != after.get(t)], [])
        self.assertGreater(calls, 1000)
        self.assertGreater(reached, 500)

    # ---------- another workspace ----------

    def limited(self, *workspaces):
        who = self.person("org_admin")
        with connect_postgres() as c:
            c.execute("UPDATE memberships SET workspaces = %s WHERE account_id = %s", (list(workspaces), who["id"]))  # fmt: skip
        return who

    def test_a_closed_workspace_is_closed_on_every_route(self):
        for ws in permissions.WORKSPACES:
            who = self.limited(ws)
            for m, path in routes("GET"):
                need = permissions.required(m, path)
                if not need or "{" in path:
                    continue
                own = permissions.WORKSPACE_OF.get(need[0])
                got = self.call(who, m, path)
                if own and ws not in own:
                    self.assertEqual(got.status_code, 403, f"{ws}: {path}")
                else:
                    self.assertNotEqual(got.json().get("detail") if got.status_code == 403 and isinstance(got.json(), dict) else None, {"code": "permission_denied", "module": need[0], "action": need[1]}, f"{ws}: {path}")  # fmt: skip

    def test_open_routes_do_not_carry_records_of_a_closed_workspace(self):
        # kind of record -> workspaces that may see it
        owners = {"incident": {"blue"}, "finding": {"red"}, "siem": {"blue"}, "logs": {"system", "blue"}, "ai": {"ai"}, "monitoring": {"system"}, "redteam": {"red"}, "datacenter": {"system"}}  # fmt: skip
        ids = self.ids()
        every = [ids[t][0] for t in ("assets", "incidents", "vulnerabilities", "investigations", "custom_dashboards", "control_audits", "ai_assets", "briefings", "alert_groups", "dc_equipment", "dc_sources", "control_records", "maintenance_windows") if t in ids]  # fmt: skip
        for ws in permissions.WORKSPACES:
            with self.subTest(ws):
                # An assessment of the audit team covers AI systems too, so it names them.
                may_know = [f"{MARK}-ai"] if ws == "red" else []
                hidden = [f"{MARK}-{k}" for k, may in owners.items() if ws not in may]
                self.leaks(self.limited(ws), self.addresses(every), hidden, may_know)

    # ---------- roles ----------

    def test_every_role_gets_exactly_its_matrix_on_every_list(self):
        for role, who in self.people.items():
            matrix = permissions.ROLES[role][2]
            for m, path in routes("GET"):
                need = permissions.required(m, path)
                if not need or need[0] == "self" or "{" in path:
                    continue
                allowed = need[1] in matrix.get(need[0], ())
                got = self.call(who, m, path)
                refused = got.status_code == 403 and got.json()["detail"] == {"code": "permission_denied", "module": need[0], "action": need[1]}  # fmt: skip
                self.assertEqual(refused, not allowed, f"{role} {path} {got.status_code} {got.text[:120]}")  # fmt: skip

    # ---------- one branch ----------

    def test_a_branch_member_never_sees_another_branch(self):
        """bukhara-fw is in Bukhara, samarkand-fw and all marked records of it are not visible from Samarkand."""
        who = self.person("org_admin", units=[self.far])
        every = [i for values in self.ids().values() for i in values]
        # A dashboard shared with the organization is meant for every branch; its panels are drawn from the reader's own.
        self.leaks(who, self.addresses([*every, str(self.sam)]), ("bukhara-fw", MARK), [f"{MARK}-dashboard"])  # fmt: skip
        for path in ("/assets", "/passport", f"/passport/{self.sam}", "/coverage", "/purple/red", "/purple/blue", "/insight/advice", "/insight/changes", f"/insight/device/{self.sam}"):  # fmt: skip
            self.assertEqual(self.call(who, "GET", path).status_code, 200, path)
        for path in ("/passport", f"/passport/{self.sam}", "/coverage"):
            self.assertIn("samarkand-fw", self.call(who, "GET", path).text, path)
        for path in (f"/passport/{self.fw}", f"/insight/device/{self.fw}", f"/passport/{self.fw}/export"):  # fmt: skip
            self.assertEqual(self.call(who, "GET", path).status_code, 404, path)
        self.assertEqual(self.call(who, "PUT", f"/passport/{self.fw}", {"model": "x"}).status_code, 404)  # fmt: skip

    def test_shared_answers_follow_changes_and_never_reach_a_wider_or_narrower_reader(self):  # fmt: skip
        branch, whole, name = self.person("org_admin", units=[self.far]), self.admin, f"new-{secrets.token_hex(3)}"  # fmt: skip
        paths = ("/passport", "/coverage", "/coverage/scores", "/insight/advice", "/purple/blue", "/dashboards")  # fmt: skip
        with mock.patch.object(cache, "SECONDS", 60):
            try:
                for path in paths:  # the wider reader fills the cache first
                    self.assertEqual(self.call(whole, "GET", path).status_code, 200)
                    for who in (branch, self.foreign):
                        text = self.call(who, "GET", path).text.replace(f"{MARK}-dashboard", "")  # fmt: skip
                        self.assertNotIn(MARK, text, path)
                        self.assertNotIn("bukhara-fw", text, path)
                self.assertNotIn(name, self.call(whole, "GET", "/passport").text)
                self.call(whole, "PUT", f"/passport/{self.sam}", {"location": "x", "model": name}, 204)  # fmt: skip
                self.call(whole, "PUT", f"/assets/{self.sam}", {"name": name, "address": "192.0.2.2", "kind": "firewall"}, 200)  # fmt: skip
                # The change is seen at once, not after the cache runs out.
                for who in (whole, branch):
                    self.assertIn(name, self.call(who, "GET", "/passport").text)
                self.assertNotIn(name, self.call(self.foreign, "GET", "/passport").text)
                # A record written past the API (a collector, a worker) waits for the time limit and no longer.
                with connect_postgres() as c:
                    c.execute("UPDATE assets SET name = 'samarkand-fw' WHERE id = %s", (self.sam,))  # fmt: skip
                self.assertIn(name, self.call(whole, "GET", "/passport").text)
                cache._kept.clear()
                self.assertIn("samarkand-fw", self.call(whole, "GET", "/passport").text)
            finally:
                cache._kept.clear()


if __name__ == "__main__":
    unittest.main()
