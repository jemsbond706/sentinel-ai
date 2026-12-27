"""Access, search, dashboards and data sources against a real PostgreSQL and Redis.

Runs only with NAZAR_LIVE_TESTS=1 and a database named *_test (it creates and removes its own organizations):
    NAZAR_LIVE_TESTS=1 POSTGRES_DB=nazar_test ... python -m unittest tests.test_live
"""

import csv
import io
import json
import os
import secrets
import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock
from uuid import uuid4

LIVE = os.getenv("NAZAR_LIVE_TESTS") == "1" and os.getenv("POSTGRES_DB", "").endswith(
    "_test"
)
# These tests write to the database directly and read at once; test_cache.py checks the cache itself.
os.environ.setdefault("NAZAR_CACHE_SECONDS", "0")
# Most tests are about other things than the second factor; test_hardening_live.py turns the policy on.
os.environ.setdefault("MFA_REQUIRED", "off")
os.environ.setdefault("NAZAR_SECRET_KEY", "unit-test-key-0123456789-0123456789")

if LIVE:
    from fastapi.testclient import TestClient

    from sentinel_api import accounts, permissions
    from sentinel_api.credentials import digest
    from sentinel_api.main import app
    from sentinel_api.storage import connect_owner as connect_postgres, connect_redis


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class Live(unittest.TestCase):
    SESSION = 3600

    @classmethod
    def setUpClass(cls):
        accounts.migrate()
        cls.client = TestClient(app)
        cls.org, cls.other = uuid4(), uuid4()
        cls.tag = secrets.token_hex(3)
        now = datetime.now(UTC)
        with connect_postgres() as c:
            for org, slug in ((cls.org, "a"), (cls.other, "b")):
                c.execute(
                    "INSERT INTO organizations (id, slug) VALUES (%s, %s)",
                    (org, f"live-{slug}-{cls.tag}"),
                )
            cls.branch, cls.team, cls.far = uuid4(), uuid4(), uuid4()
            for unit, parent, kind, name in (
                (cls.branch, None, "branch", "Bukhara"),
                (cls.team, cls.branch, "team", "Bukhara NOC"),
                (cls.far, None, "branch", "Samarkand"),
            ):
                c.execute(
                    "INSERT INTO org_units (org_id, id, parent_id, kind, name) VALUES (%s, %s, %s, %s, %s)",
                    (cls.org, unit, parent, kind, name),
                )
            cls.assets = {}
            for name, ip, unit, org in (
                ("bukhara-fw", "192.0.2.1", cls.team, cls.org),
                ("samarkand-fw", "192.0.2.2", cls.far, cls.org),
                ("foreign-fw", "192.0.2.3", None, cls.other),
            ):
                cls.assets[name] = uuid4()
                c.execute(
                    "INSERT INTO assets (org_id, id, name, address, kind, unit_id) VALUES (%s, %s, %s, %s, 'firewall', %s)",
                    (org, cls.assets[name], name, ip, unit),
                )
                c.execute(
                    "INSERT INTO monitoring_samples (org_id, asset_id, reachable, latency_ms) VALUES (%s, %s, %s, 5)",
                    (org, cls.assets[name], name != "samarkand-fw"),
                )
                for i in range(30):
                    c.execute(
                        """INSERT INTO security_events (org_id, syslog_id, occurred_at, family, category, severity, name, device, src_ip, dst_ip, src_country, message)
                           VALUES (%s, %s, %s, 'attack', 'ips', %s, %s, %s, %s, %s, 'Testland', '=HYPERLINK(1)')""",
                        (
                            org,
                            secrets.randbelow(2**40),
                            now - timedelta(minutes=i * 7),
                            "critical" if i % 10 == 0 else "low",
                            "Probe",
                            name,
                            f"203.0.113.{i + 1}",
                            ip,
                        ),
                    )
                c.execute(
                    "INSERT INTO incidents (org_id, id, title, severity, asset_id) VALUES (%s, %s, %s, 'critical', %s)",
                    (org, uuid4(), f"Incident on {name}", cls.assets[name]),
                )
        cls.people = {role: cls.person(role) for role in permissions.ROLES}
        cls.admin = cls.people["org_admin"]
        cls.foreign = cls.person("org_admin", org=cls.other)

    @classmethod
    def person(cls, role, org=None, units=None, **columns):
        account, token = uuid4(), secrets.token_urlsafe(32)
        name = f"{role[:20].replace('_', '-')}-{secrets.token_hex(4)}"
        with connect_postgres() as c:
            c.execute(
                "INSERT INTO local_accounts (id, username, password_salt, password_hash) VALUES (%s, %s, '\\x00', '\\x00')",
                (account, name),
            )
            c.execute("INSERT INTO memberships (account_id, org_id, role, role_key, scope) VALUES (%s, %s, %s, %s, %s)",
                      (account, org or cls.org, "admin" if role == "org_admin" else "viewer", role, "units" if units is not None else "organization"))  # fmt: skip
            for unit in units or []:
                c.execute(
                    "INSERT INTO member_units VALUES (%s, %s, %s)",
                    (account, org or cls.org, unit),
                )
        with connect_redis() as r:
            key = "sentinel:session:" + digest(token)
            r.set(key, str(account), ex=getattr(cls, "SESSION", 600))
            r.sadd(f"sentinel:account-sessions:{account}", key)
        return {"id": account, "name": name, "h": {"Authorization": "Bearer " + token}}

    @classmethod
    def tearDownClass(cls):
        with connect_postgres() as c:
            ids = [str(cls.org), str(cls.other)]
            people = [
                r[0]
                for r in c.execute(
                    "SELECT account_id FROM memberships WHERE org_id = ANY(%s::uuid[])",
                    (ids,),
                ).fetchall()
            ]
            for table in ("approvals", "approval_policy", "iam_audit", "data_sources", "saved_searches", "dashboard_marks", "dashboard_priority", "custom_dashboards",
                          "incidents",
                "vulnerability_events", "vulnerabilities", "security_events", "monitoring_samples",
                "monitoring_schedules", "monitoring_alerts", "asset_events", "org_features", "assets", "member_units", "memberships", "org_roles", "org_units"):  # fmt: skip
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s::uuid[])", (ids,))  # type: ignore[arg-type]
            c.execute("DELETE FROM local_accounts WHERE id = ANY(%s)", (people,))
            c.execute("DELETE FROM organizations WHERE id = ANY(%s::uuid[])", (ids,))

    def call(self, who, method, path, json=None, expect=None):
        response = self.client.request(method, path, json=json, headers=who["h"])
        if expect is not None:
            self.assertEqual(
                response.status_code, expect, f"{method} {path}: {response.text[:300]}"
            )
        return response

    # ---------- roles ----------

    # operation -> roles that may do it. Written by hand from the specification, not derived from the matrix.
    ADMIN_ONLY = {"org_admin"}
    EXPECTED = {
        ("POST", "/iam/units", '{"name": "X", "kind": "team"}'): ADMIN_ONLY,
        ("PUT", "/features/lab", '{"enabled": true}'): ADMIN_ONLY,
        ("GET", "/iam/users", None): {"org_admin", "auditor"},
        ("GET", "/iam/audit", None): {"org_admin", "auditor", "ciso", "soc_manager"},
        ("PUT", "/monitoring/schedule", '{"enabled": false, "interval_seconds": 60}'): {"org_admin", "network_admin", "system_admin"},
        ("GET", "/incidents", None): set(permissions.ROLES if LIVE else ()) - {"guest", "red_team", "vuln_manager", "database_admin", "ai_admin"},
        ("GET", "/siem/summary", None): {"org_admin", "ciso", "soc_manager", "shift_supervisor", "monitoring_operator", "soc_l1", "soc_l2", "soc_l3", "blue_team", "network_admin", "incident_responder", "forensics", "threat_intel", "auditor", "viewer"},
        ("GET", "/scope/authorizations", None): {"org_admin", "ciso", "red_team", "vuln_manager", "auditor", "viewer"},
        ("GET", "/datasources", None): {"org_admin", "ciso", "network_admin", "system_admin", "database_admin", "auditor", "viewer"},
        ("GET", "/dashboards", None): set(permissions.ROLES if LIVE else ()),
        ("GET", "/approvals", None): {"org_admin", "director", "deputy_director", "ciso", "soc_manager", "auditor"},
    }  # fmt: skip

    def test_each_role_is_allowed_and_refused_exactly_as_specified(self):
        import json

        for (method, path, body), allowed in self.EXPECTED.items():
            for role, who in self.people.items():
                got = self.call(who, method, path, json.loads(body) if body else None)
                if role in allowed:
                    self.assertLess(
                        got.status_code,
                        300,
                        f"{role} {method} {path}: {got.text[:200]}",
                    )
                else:
                    self.assertEqual(got.status_code, 403, f"{role} {method} {path}")
                    self.assertEqual(got.json()["detail"]["code"], "permission_denied")

    def test_monitoring_operator_works_an_incident_but_does_not_close_it(self):
        who = self.people["monitoring_operator"]
        made = self.call(
            who, "POST", "/incidents", {"title": "Link down", "severity": "high"}, 201
        ).json()
        self.call(
            who, "POST", f"/incidents/{made['id']}/notes", {"text": "Called the branch"}
        )
        self.assertEqual(
            self.call(
                who, "POST", f"/incidents/{made['id']}/status", {"status": "resolved"}
            ).status_code,
            403,
        )
        self.assertEqual(self.call(who, "DELETE", "/activity").status_code, 403)

    # ---------- isolation ----------

    def names(self, who, dataset="assets", column="device.name", **extra):
        got = self.call(
            who,
            "POST",
            "/discover/search",
            {"dataset": dataset, "columns": [column], "limit": 200, **extra},
            200,
        ).json()
        return {r[column] for r in got["rows"]}

    def test_organizations_never_see_each_other(self):
        for dataset in ("assets", "events", "incidents", "availability"):
            self.assertNotIn("foreign-fw", self.names(self.admin, dataset), dataset)
            self.assertEqual(self.names(self.foreign, dataset), {"foreign-fw"}, dataset)
        self.call(
            self.foreign, "GET", f"/assets/{self.assets['bukhara-fw']}", expect=404
        )
        self.call(
            self.foreign,
            "PUT",
            f"/iam/users/{self.people['guest']['id']}",
            {"role_key": "viewer"},
            404,
        )

    def test_a_branch_member_sees_the_branch_and_what_is_below_it(self):
        who = self.person("soc_manager", units=[self.branch])
        for dataset in ("assets", "events", "incidents", "availability"):
            self.assertEqual(self.names(who, dataset), {"bukhara-fw"}, dataset)
        self.assertEqual(
            [a["name"] for a in self.call(who, "GET", "/assets", expect=200).json()],
            ["bukhara-fw"],
        )
        self.call(who, "GET", f"/assets/{self.assets['samarkand-fw']}", expect=404)
        found = self.call(
            who, "GET", "/discover/universal?q=samarkand", expect=200
        ).json()
        self.assertEqual(sum(g["total"] or 0 for g in found["groups"]), 0)
        total = self.call(
            who, "POST", "/discover/aggregate", {"dataset": "events"}, 200
        ).json()["total"]
        self.assertEqual(total, 30)
        # Modules that cannot filter by branch refuse instead of showing the whole organization.
        for path in ("/monitoring", "/topology", "/siem/summary", "/incidents"):
            self.assertEqual(self.call(who, "GET", path).status_code, 403, path)
        self.assertEqual(self.names(self.person("soc_manager", units=[])), set())

    def test_search_leaves_out_what_the_role_may_not_read(self):
        got = self.call(
            self.people["red_team"], "GET", "/discover/universal?q=fw", expect=200
        ).json()
        self.assertNotIn("incidents", [g["dataset"] for g in got["groups"]])
        self.call(
            self.people["red_team"],
            "POST",
            "/discover/search",
            {"dataset": "incidents"},
            403,
        )

    # ---------- people ----------

    def test_nobody_raises_their_own_rights(self):
        me = self.admin
        self.assertEqual(
            self.call(
                me, "PUT", f"/iam/users/{me['id']}", {"role_key": "viewer"}
            ).json()["detail"]["code"],
            "own_access",
        )
        helper = {"iam": ["view", "manage"], "assets": ["view"]}
        role = self.call(
            me,
            "POST",
            "/iam/roles",
            {"name": f"Helper {self.tag}", "permissions": helper},
            201,
        ).json()["id"]
        made = self.call(
            me,
            "POST",
            "/iam/users",
            {
                "username": f"helper-{self.tag}",
                "role_key": None,
                "custom_role_id": role,
            },
            201,
        ).json()
        self.assertEqual(len(made["one_time_password"]), 20)
        token = secrets.token_urlsafe(32)
        with connect_postgres() as c:
            c.execute(
                "UPDATE local_accounts SET must_change_password = false WHERE id = %s",
                (made["id"],),
            )
        with connect_redis() as r:
            r.set(
                "sentinel:session:" + digest(token),
                made["id"],
                ex=self.SESSION,
            )
        him = {"h": {"Authorization": "Bearer " + token}}
        target = self.people["guest"]["id"]
        for body in ({"role_key": "org_admin"}, {"role_key": "soc_l3"}):
            self.assertEqual(
                self.call(him, "PUT", f"/iam/users/{target}", body).json()["detail"][
                    "code"
                ],
                "more_than_mine",
            )
        self.assertEqual(
            self.call(him, "POST", f"/iam/users/{me['id']}/reset-password").json()[
                "detail"
            ]["code"],
            "more_than_mine",
        )
        self.assertEqual(
            self.call(
                him,
                "PUT",
                f"/iam/roles/{role}",
                {"name": "Mine", "permissions": helper},
            ).json()["detail"]["code"],
            "own_role",
        )
        self.assertEqual(
            self.call(
                him,
                "POST",
                "/iam/roles",
                {"name": "More", "permissions": {"ai": ["manage"]}},
            ).json()["detail"]["code"],
            "more_than_mine",
        )

    def test_changes_apply_at_once_and_end_sessions(self):
        who = self.person("soc_l1")
        self.call(who, "GET", "/incidents", expect=200)
        got = self.call(
            self.admin, "PUT", f"/iam/users/{who['id']}", {"role_key": "guest"}, 200
        ).json()
        self.assertTrue(got["sessions_ended"])
        self.call(who, "GET", "/incidents", expect=401)

    def test_disabled_and_expired_accounts_are_out(self):
        for change in ("disabled = true", "expires_at = now() - interval '1 minute'"):
            who = self.person("viewer")
            self.call(who, "GET", "/inventory/access", expect=200)
            with connect_postgres() as c:
                c.execute(
                    f"UPDATE local_accounts SET {change} WHERE id = %s", (who["id"],)
                )  # type: ignore[arg-type]
            self.call(who, "GET", "/inventory/access", expect=401)

    def test_the_last_administrator_stays(self):
        second = self.person("org_admin", org=self.other)
        first = self.foreign["id"]
        with connect_postgres() as c:
            c.execute(
                "UPDATE local_accounts SET disabled = false WHERE id = %s", (first,)
            )
        self.call(
            second,
            "PUT",
            f"/iam/users/{first}",
            {"role_key": "org_admin", "disabled": False},
            200,
        )
        with connect_postgres() as c:
            c.execute("DELETE FROM memberships WHERE account_id = %s", (second["id"],))

    def test_personal_limits(self):
        who = self.person("soc_l3")
        self.call(who, "POST", "/discover/export", {"dataset": "events"}, 200)
        with connect_postgres() as c:
            c.execute(
                "UPDATE memberships SET allow_export = false, modules = '{discover,siem}' WHERE account_id = %s",
                (who["id"],),
            )
        self.call(who, "POST", "/discover/export", {"dataset": "events"}, 403)
        self.call(who, "GET", "/incidents", expect=403)
        self.call(who, "POST", "/discover/search", {"dataset": "events"}, 200)

    def test_the_mode_cannot_be_chosen_by_the_person(self):
        got = self.call(
            self.people["viewer"], "PUT", "/preferences", {"mode": "expert"}, 403
        )
        self.assertEqual(got.json()["detail"]["code"], "mode_assigned")

    def test_units_do_not_loop(self):
        body = {"name": "Bukhara", "kind": "branch", "parent_id": str(self.team)}
        self.assertEqual(
            self.call(self.admin, "PUT", f"/iam/units/{self.branch}", body).json()[
                "detail"
            ]["code"],
            "loop",
        )

    # ---------- discover ----------

    def test_nql_filters_histogram_and_export(self):
        body = {
            "dataset": "events",
            "query": "event.severity:critical AND source.ip:203.0.113.0/24 AND host.name:bukhara-*",
            "limit": 5,
        }
        got = self.call(self.admin, "POST", "/discover/search", body, 200).json()
        self.assertEqual((got["total"], sum(h["v"] for h in got["histogram"])), (3, 3))
        bad = self.call(
            self.admin,
            "POST",
            "/discover/validate",
            {"dataset": "events", "query": "nope:1"},
            422,
        ).json()["detail"]
        self.assertEqual((bad["code"], bad["position"]), ("unknown_field", 0))
        text = self.call(
            self.admin,
            "POST",
            "/discover/export",
            {"dataset": "events", "columns": ["message"]},
            200,
        ).text
        rows = list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))
        self.assertEqual(rows[1][0], "'=HYPERLINK(1)", "formula cells are neutralised")

    def test_every_dataset_field_can_be_read_grouped_and_counted(self):
        for data in self.call(
            self.admin, "GET", "/discover/datasets", expect=200
        ).json()["datasets"]:
            names = [f["name"] for f in data["fields"]]
            for start in range(0, len(names), 20):
                self.call(
                    self.admin,
                    "POST",
                    "/discover/search",
                    {"dataset": data["key"], "columns": names[start : start + 20]},
                    200,
                )
            for f in data["fields"]:
                self.call(
                    self.admin,
                    "POST",
                    "/discover/field",
                    {"dataset": data["key"], "field": f["name"]},
                    200,
                )
                self.call(
                    self.admin,
                    "POST",
                    "/discover/search",
                    {
                        "dataset": data["key"],
                        "query": f"{f['name']}:*",
                        "sort": f["name"],
                    },
                    200,
                )
                if f["group"]:
                    self.call(
                        self.admin,
                        "POST",
                        "/discover/aggregate",
                        {
                            "dataset": data["key"],
                            "by": [f["name"]],
                            "over_time": data["time"],
                        },
                        200,
                    )
                if f["type"] == "number":
                    for op in ("sum", "avg", "min", "max", "median", "p95"):
                        self.call(
                            self.admin,
                            "POST",
                            "/discover/aggregate",
                            {
                                "dataset": data["key"],
                                "metric": {"op": op, "field": f["name"]},
                                "compare": True,
                            },
                            200,
                        )

    def test_folded_groups_keep_the_total(self):
        body = {"dataset": "events", "by": ["source.ip"], "over_time": True, "limit": 3}
        got = self.call(self.admin, "POST", "/discover/aggregate", body, 200).json()
        self.assertEqual(sum(r["v"] for r in got["rows"]), got["total"])
        self.assertEqual(len({r["k"] for r in got["rows"]}), 4)

    # ---------- dashboards ----------

    def test_every_template_draws_without_errors(self):
        got = self.call(
            self.admin, "GET", "/dashboards?section=templates", expect=200
        ).json()
        self.assertGreaterEqual(got["total"], 12)
        for board in got["dashboards"]:
            data = self.call(
                self.admin, "POST", f"/dashboards/{board['id']}/panels/data", {}, 200
            ).json()
            self.assertEqual(
                # The test server has no Prometheus: those panels must say exactly that.
                {
                    k: v["error"]
                    for k, v in data["panels"].items()
                    if v.get("error", {}).get("code")
                    not in (None, "metrics_not_configured")
                },
                {},
                board["id"],
            )

    def test_workspaces_open_only_what_was_given(self):
        person = self.person("soc_manager")
        everything = self.call(person, "GET", "/iam/me", expect=200).json()[
            "workspaces"
        ]
        self.assertIn("blue", everything)
        with connect_postgres() as c:
            c.execute(
                "UPDATE memberships SET workspaces = '{red}' WHERE account_id = %s",
                (person["id"],),
            )
        me = self.call(person, "GET", "/iam/me", expect=200).json()
        self.assertNotIn("blue", me["workspaces"])
        # The menu is a courtesy; the refusal is here.
        self.call(person, "GET", "/incidents", expect=403)
        self.call(person, "POST", "/discover/search", {"dataset": "events"}, expect=403)
        self.call(person, "GET", "/dashboards/tpl:attack-analytics", expect=404)

    def test_each_workspace_has_its_own_library_search_and_advice(self):
        for workspace in permissions.WORKSPACES:
            got = self.call(
                self.admin,
                "GET",
                f"/dashboards?section=templates&workspace={workspace}",
                expect=200,
            ).json()
            self.assertIn(f"tpl:{workspace}-main", {d["id"] for d in got["dashboards"]})
            for other in set(permissions.WORKSPACES) - {workspace}:
                self.assertNotIn(
                    f"tpl:{other}-main", {d["id"] for d in got["dashboards"]}
                )
        blue = self.call(
            self.admin, "GET", "/dashboards/attention?workspace=blue", expect=200
        ).json()["items"]
        self.assertEqual(blue[0]["id"], "tpl:incidents")
        red = self.call(
            self.admin, "GET", "/dashboards/attention?workspace=red", expect=200
        ).json()["items"]
        self.assertNotIn("tpl:incidents", {i["id"] for i in red})
        made = self.call(
            self.admin,
            "POST",
            "/dashboards",
            {"name": "Only red", "workspace": "red"},
            expect=201,
        ).json()["id"]
        # Saving without naming a workspace leaves the dashboard where it is.
        self.call(
            self.admin,
            "PUT",
            f"/dashboards/{made}",
            {"name": "Only red", "version": 1},
            expect=200,
        )
        for workspace, seen in (("red", True), ("ai", False)):
            ids = {
                d["id"]
                for d in self.call(
                    self.admin, "GET", f"/dashboards?workspace={workspace}"
                ).json()["dashboards"]
            }
            self.assertEqual(made in ids, seen)
            groups = {
                g["dataset"]: g
                for g in self.call(
                    self.admin,
                    "GET",
                    f"/discover/universal?q=Only&workspace={workspace}",
                ).json()["groups"]
            }
            self.assertNotIn("events", groups)
            self.assertEqual(groups["dashboards"]["total"], int(seen))

    def test_every_ready_panel_can_be_placed_saved_and_drawn(self):
        """The catalogue covers the ten widgets of the first dashboard studio as well as the new panels."""
        titles = set()
        for workspace in permissions.WORKSPACES:
            panels = self.call(
                self.admin,
                "GET",
                f"/dashboards/catalog?workspace={workspace}",
                expect=200,
            ).json()["panels"]
            titles |= {p["title"]["en"] for p in panels}
            layout = [
                {**p, "id": f"c{i}", "x": 0, "y": i * 10} for i, p in enumerate(panels)
            ][:30]
            made = self.call(
                self.admin,
                "POST",
                "/dashboards",
                {"name": "All", "workspace": workspace, "layout": layout},
                expect=201,
            ).json()["id"]
            drawn = self.call(
                self.admin, "POST", f"/dashboards/{made}/panels/data", {}, expect=200
            ).json()["panels"]
            bad = {
                k: v["error"]
                for k, v in drawn.items()
                if v.get("error", {}).get("code")
                not in (None, "metrics_not_configured")
            }
            self.assertEqual((len(drawn), bad), (len(layout), {}), workspace)
        self.assertLessEqual(
            {
                "Security posture",
                "Active SOAR rules",
                "Playbooks started",
                "Attacks by severity",
            },
            titles,
        )

    def test_a_dashboard_of_the_first_studio_keeps_all_its_widgets(self):
        from sentinel_api import custom_dashboards

        layout = [
            {"id": f"w{i}", "widget": k, "viz": v["default"], "size": "md"}
            for i, (k, v) in enumerate(custom_dashboards.WIDGETS.items())
        ]
        board = uuid4()
        with connect_postgres() as c:
            c.execute("INSERT INTO custom_dashboards (org_id, id, name, visibility, created_by, layout) VALUES (%s, %s, 'Old', 'org', %s, %s)",
                      (self.org, board, self.admin["id"], json.dumps(layout)))  # fmt: skip
        got = self.call(
            self.admin, "POST", f"/dashboards/{board}/panels/data", {}, expect=200
        ).json()["panels"]
        self.assertEqual(len(got), len(custom_dashboards.WIDGETS))
        self.assertFalse([p for p in got.values() if "error" in p])

    def test_a_finding_gets_an_owner_from_the_same_organization_only(self):
        found = uuid4()
        with connect_postgres() as c:
            c.execute(
                "INSERT INTO vulnerabilities (org_id, id, fingerprint, title, severity, due_at) VALUES (%s, %s, %s, 'Owner test', 'low', now())",
                (self.org, found, "f" * 64),
            )
        path = f"/vulnerabilities/{found}/assignee"
        self.call(
            self.admin, "PUT", path, {"username": self.foreign["name"]}, expect=422
        )
        self.call(
            self.people["viewer"],
            "PUT",
            path,
            {"username": self.admin["name"]},
            expect=403,
        )
        self.call(
            self.foreign, "PUT", path, {"username": self.foreign["name"]}, expect=404
        )
        self.call(self.admin, "PUT", path, {"username": self.admin["name"]}, expect=204)
        got = self.call(self.admin, "POST", "/discover/search", {"dataset": "vulnerabilities", "query": 'finding.title:"Owner test"', "columns": ["finding.assignee"], "time": {"last": "90d"}}, expect=200).json()  # fmt: skip
        self.assertEqual(got["rows"][0]["finding.assignee"], self.admin["name"])

    def test_table_pages_do_not_repeat_or_skip(self):
        view = {"time": {"last": "30d"}, "panels": ["p9"], "size": 7}
        seen = []
        for page in range(3):
            got = self.call(
                self.admin,
                "POST",
                "/dashboards/tpl:blue-main/panels/data",
                {**view, "page": page},
                expect=200,
            ).json()["panels"]["p9"]
            seen += [r["_id"] for r in got["rows"]]
        self.assertEqual((len(seen), len(set(seen))), (21, 21))

    def test_server_figures_are_shared_only_with_the_named_organization(self):
        body = {"time": {"last": "1h"}}
        with mock.patch.dict(
            os.environ,
            {
                "PROMETHEUS_URL": "http://127.0.0.1:1",
                "PROMETHEUS_ORGS": "somebody-else",
            },
        ):
            got = self.call(
                self.admin,
                "POST",
                "/dashboards/tpl:servers/panels/data",
                body,
                expect=200,
            ).json()["panels"]
        self.assertEqual(
            {p["error"]["code"] for p in got.values()}, {"metrics_not_shared"}
        )

    def test_old_open_findings_are_never_hidden_by_the_time_filter(self):
        with connect_postgres() as c:
            c.execute(
                """INSERT INTO vulnerabilities (org_id, id, fingerprint, title, severity, due_at, first_seen)
                   VALUES (%s, %s, %s, 'Old but open', 'critical', now(), now() - interval '40 days')""",
                (self.org, uuid4(), secrets.token_hex(32)),
            )
        for board in ("executive", "risk-findings"):
            got = self.call(
                self.admin, "GET", f"/dashboards/tpl:{board}", expect=200
            ).json()
            tile = next(
                p
                for p in got["layout"]
                if p["title"]["en"] == "Critical vulnerabilities"
            )
            data = self.call(
                self.admin,
                "POST",
                f"/dashboards/tpl:{board}/panels/data",
                {"time": {"last": "1h"}},
                200,
            ).json()
            self.assertEqual(data["panels"][tile["id"]]["total"], 1, board)

    def test_a_dashboard_does_not_hand_out_data_rights(self):
        panel = {"id": "a", "title": "Incidents", "viz": "stat", "dataset": "incidents"}
        other = {"id": "b", "title": "Assets", "viz": "stat", "dataset": "assets"}
        made = self.call(
            self.admin,
            "POST",
            "/dashboards",
            {"name": "Mixed", "visibility": "org", "layout": [panel, other]},
            201,
        ).json()
        got = self.call(
            self.people["red_team"],
            "POST",
            f"/dashboards/{made['id']}/panels/data",
            {},
            200,
        ).json()["panels"]
        self.assertEqual(got["a"]["error"]["code"], "permission_denied")
        self.assertEqual(got["b"]["total"], 2)

    def test_versions_conflicts_and_private_boards(self):
        who = self.people["soc_l3"]
        panel = {"id": "a", "title": "Events", "viz": "stat", "dataset": "events"}
        made = self.call(
            who, "POST", "/dashboards", {"name": "First", "layout": [panel]}, 201
        ).json()
        url = f"/dashboards/{made['id']}"
        self.call(self.people["soc_manager"], "GET", url, expect=404)
        self.call(who, "PUT", url, {"name": "Second", "layout": [], "version": 1}, 200)
        self.assertEqual(
            self.call(
                who, "PUT", url, {"name": "Lost", "layout": [], "version": 1}, 409
            ).json()["detail"]["code"],
            "changed_elsewhere",
        )
        self.call(who, "POST", f"{url}/versions/1/restore", expect=200)
        now = self.call(who, "GET", url, expect=200).json()
        self.assertEqual(
            (now["name"], len(now["layout"]), now["version"]), ("First", 1, 3)
        )
        self.call(who, "DELETE", url, expect=409)
        self.call(who, "PUT", f"{url}/state", {"state": "trash"}, 204)
        self.call(who, "DELETE", url, expect=204)

    def test_shared_boards_are_edited_by_their_owner(self):
        made = self.call(
            self.people["soc_l3"],
            "POST",
            "/dashboards",
            {"name": "Shared", "visibility": "org"},
            201,
        ).json()
        self.assertEqual(
            self.call(
                self.people["blue_team"],
                "PUT",
                f"/dashboards/{made['id']}",
                {"name": "Mine", "version": 1},
            ).status_code,
            403,
        )

    def test_bad_panels_are_refused(self):
        base = {"id": "a", "title": "T", "viz": "stat", "dataset": "events"}
        for change in (
            {"query": "nope:1"},
            {"dataset": "secrets"},
            {"viz": "sankey", "by": ["severity"]},
            {"x": 20, "w": 8},
            {"by": ["nope"]},
            {"metric": {"op": "avg", "field": "nope"}},
        ):
            got = self.call(
                self.admin,
                "POST",
                "/dashboards",
                {"name": "Bad", "layout": [{**base, **change}]},
            )
            self.assertIn(got.status_code, (404, 422), change)

    def test_a_critical_incident_leads_and_a_thousand_boards_stay_fast(self):
        got = self.call(self.admin, "GET", "/dashboards/attention", expect=200).json()
        self.assertGreaterEqual(got["items"][0]["score"], 90)
        self.assertEqual(got["items"][0]["reasons"][0]["code"], "incidents")
        with connect_postgres() as c:
            c.execute(
                """INSERT INTO custom_dashboards (org_id, name, created_by, category, layout)
                   SELECT %s, 'Bulk ' || g, %s, 'custom', '[{"id":"a","title":"x","viz":"stat","dataset":"logs","x":0,"y":0,"w":8,"h":8}]' FROM generate_series(1, 1000) g""",
                (self.org, self.admin["id"]),
            )
        started = datetime.now(UTC)
        got = self.call(
            self.admin, "GET", "/dashboards?q=bulk 77&limit=20", expect=200
        ).json()
        took = (datetime.now(UTC) - started).total_seconds()
        self.assertEqual(got["total"], 11)
        self.assertLess(took, 3)
        print(f"\n1000 dashboards: ranked search in {took * 1000:.0f} ms")

    # ---------- data sources ----------

    def source(self, **change):
        env = os.environ
        return {"name": f"pg-{secrets.token_hex(3)}", "kind": "postgresql", "host": env["POSTGRES_HOST"], "port": 5432, "database": env["POSTGRES_DB"], "username": env["POSTGRES_USER"], "secret": env["POSTGRES_PASSWORD"], "tls": "off", **change}  # fmt: skip

    def test_a_real_postgres_connection(self):
        with mock.patch.dict(os.environ, {"DATASOURCE_ALLOWED_CIDRS": ""}):
            self.assertEqual(
                self.call(
                    self.admin, "POST", "/datasources/test", self.source()
                ).json()["error"],
                "no_allowed_networks",
            )
        with mock.patch.dict(os.environ, {"DATASOURCE_ALLOWED_CIDRS": "127.0.0.0/8"}):
            made = self.call(
                self.admin, "POST", "/datasources", self.source(), 201
            ).json()["id"]
            listed = next(
                s
                for s in self.call(self.admin, "GET", "/datasources").json()["sources"]
                if s["id"] == made
            )
            self.assertEqual(
                (listed["status"], listed["has_secret"]), ("untested", True)
            )
            self.assertNotIn("secret", listed)
            with connect_postgres() as c:
                blob = c.execute(
                    "SELECT secret FROM data_sources WHERE id = %s", (made,)
                ).fetchone()[0]
            self.assertGreater(len(blob), 28)
            self.assertNotEqual(
                bytes(blob)[13:], os.environ["POSTGRES_PASSWORD"].encode()
            )
            self.assertEqual(
                self.call(
                    self.admin, "POST", f"/datasources/{made}/check", expect=200
                ).json()["status"],
                "connected",
            )
            tables = [
                t["name"]
                for t in self.call(
                    self.admin, "GET", f"/datasources/{made}/schema", expect=200
                ).json()["tables"]
            ]
            self.assertIn("public.assets", tables)
            got = self.call(
                self.admin,
                "POST",
                f"/datasources/{made}/query",
                {"statement": "SELECT 1 AS one, 'a;b' AS two"},
                200,
            ).json()
            self.assertEqual(
                (got["columns"], got["rows"]), (["one", "two"], [[1, "a;b"]])
            )
            for statement, code in (
                ("DELETE FROM assets", "read_only"),
                ("SELECT 1; DROP TABLE assets", "one_statement_only"),
                (
                    "WITH x AS (DELETE FROM assets RETURNING 1) SELECT * FROM x",
                    "read_only",
                ),
                ("SELECT * FROM nope", "bad_statement"),
            ):
                self.assertEqual(
                    self.call(
                        self.admin,
                        "POST",
                        f"/datasources/{made}/query",
                        {"statement": statement},
                        502,
                    ).json()["detail"]["code"],
                    code,
                )
            # Pointing a stored password at another host needs the password again.
            moved = {**self.source(host="127.0.0.2")}
            del moved["secret"]
            self.assertEqual(
                self.call(self.admin, "PUT", f"/datasources/{made}", moved, 422).json()[
                    "detail"
                ]["code"],
                "secret_required",
            )
            self.call(self.foreign, "POST", f"/datasources/{made}/check", expect=404)
            self.call(
                self.people["viewer"],
                "POST",
                f"/datasources/{made}/query",
                {"statement": "SELECT 1"},
                403,
            )
            down = self.call(
                self.admin, "POST", "/datasources/test", self.source(port=1), 200
            ).json()
            self.assertEqual(
                (down["status"], down["error"]), ("disconnected", "connect_failed")
            )

    def test_deleting_a_source_waits_for_a_second_person(self):
        self.call(
            self.admin,
            "PUT",
            "/approvals/policy",
            {"kinds": ["datasource.delete"]},
            200,
        )
        made = self.call(self.admin, "POST", "/datasources", self.source(), 201).json()[
            "id"
        ]
        asked = self.call(
            self.admin, "DELETE", f"/datasources/{made}", expect=200
        ).json()
        self.assertEqual(asked["state"], "pending")
        url = f"/approvals/{asked['approval']}/decision"
        self.assertEqual(
            self.call(self.admin, "POST", url, {"approve": True}, 403).json()["detail"][
                "code"
            ],
            "own_request",
        )
        self.call(self.people["director"], "POST", url, {"approve": True}, 200)
        self.assertNotIn(
            made,
            [
                s["id"]
                for s in self.call(self.admin, "GET", "/datasources").json()["sources"]
            ],
        )
        self.call(self.people["ciso"], "POST", url, {"approve": True}, 409)
        self.call(self.admin, "PUT", "/approvals/policy", {"kinds": []}, 200)

    def test_becoming_administrator_can_need_approval(self):
        self.call(
            self.admin, "PUT", "/approvals/policy", {"kinds": ["role.elevate"]}, 200
        )
        who = self.person("soc_l1")
        asked = self.call(
            self.admin, "PUT", f"/iam/users/{who['id']}", {"role_key": "org_admin"}, 200
        ).json()

        def role():
            users = self.call(self.admin, "GET", "/iam/users").json()["users"]
            return next(u for u in users if u["id"] == str(who["id"]))["role_key"]

        self.assertEqual(role(), "soc_l1")
        # A leader may approve, but cannot give rights the leader does not have.
        self.call(
            self.people["director"],
            "POST",
            f"/approvals/{asked['approval']}/decision",
            {"approve": True},
            403,
        )
        second = self.person("org_admin")
        self.call(
            second,
            "POST",
            f"/approvals/{asked['approval']}/decision",
            {"approve": True},
            200,
        )
        self.assertEqual(role(), "org_admin")
        self.call(self.admin, "PUT", "/approvals/policy", {"kinds": []}, 200)


@unittest.skipUnless(LIVE, "needs NAZAR_LIVE_TESTS=1 and a *_test database")
class SyntheticBackupRestoreLive(unittest.TestCase):
    def test_dump_restore_in_disposable_postgres(self):
        from tests.synthetic_backup_drill import run_drill

        self.assertEqual(
            run_drill(),
            {
                "organizations": 2,
                "assets": 2,
                "readings": 2,
                "constraints": 6,
                "sequence": 2,
            },
        )


if __name__ == "__main__":
    unittest.main()
