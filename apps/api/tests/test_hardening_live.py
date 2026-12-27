"""What the critical review of 26 December 2026 found, one test per finding. Synthetic data on this machine only."""

import base64
import os
import smtplib
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from shutil import which
from unittest import mock
from uuid import uuid4

from tests import test_live
from tests.test_live import LIVE

KEYS = {name: f"test-only-{name.lower()}-0123456789" for name in ("NAZAR_API_PASSWORD", "NAZAR_WORKER_PASSWORD", "NAZAR_SYSLOG_PASSWORD", "NAZAR_INTEL_PASSWORD", "NAZAR_TELEGRAM_PASSWORD", "NAZAR_WEBSCAN_PASSWORD", "NAZAR_MAIL_PASSWORD")}  # fmt: skip

if LIVE:
    import psycopg

    from sentinel_api import (
        accounts,
        analyzer,
        auth,
        directory,
        intel_worker,
        intelligence_worker,
        mailer,
        mfa,
        monitoring_worker,
        roles,
        security_kb,
        storage,
        syslog_receiver,
        telegram,
        telegram_bot,
        threat_intel,
        webscan_worker,
    )
    from sentinel_api.common import database
    from sentinel_api.main import app
    from sentinel_api.storage import connect_owner, connect_postgres, connect_redis


def as_role(role: str):
    """Services sign in with their own account, exactly as in Compose."""
    return mock.patch.dict(os.environ, {"POSTGRES_USER": role, "POSTGRES_PASSWORD": os.environ[f"{role.upper()}_PASSWORD"]})  # fmt: skip


class Base(test_live.Live):
    """The organization and the people of test_live, without repeating its tests."""

    @classmethod
    def setUpClass(cls):
        cls.env = mock.patch.dict(os.environ, {k: os.getenv(k) or v for k, v in KEYS.items()})  # fmt: skip
        cls.env.start()
        cls.addClassCleanup(cls.env.stop)
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        # The background jobs of this test write to many tables.
        with connect_owner() as c:
            c.execute("SET LOCAL session_replication_role = replica")
            for (table,) in c.execute("SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id' WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace AND c.relname <> 'memberships'").fetchall():  # fmt: skip
                c.execute(f"DELETE FROM {table} WHERE org_id = ANY(%s)", ([cls.org, cls.other],))  # fmt: skip
        super().tearDownClass()

    def setUp(self):
        with connect_redis() as r:
            for key in r.scan_iter("sentinel:login*"):
                r.delete(key)


for _name in [n for n in dir(test_live.Live) if n.startswith("test_")]:
    setattr(Base, _name, None)
del _name


class Accounts(Base):
    """One database account for everything, no wall between organizations."""

    def test_no_service_is_a_superuser_or_owns_anything(self):
        with connect_owner() as c:
            for role in roles.ROLES:
                flags = c.execute("SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication FROM pg_roles WHERE rolname = %s", (role,)).fetchone()  # fmt: skip
                self.assertEqual(flags, (False,) * 5, role)
                self.assertFalse(c.execute("SELECT count(*) FROM pg_class WHERE relowner = %s::regrole", (role,)).fetchone()[0], role)  # fmt: skip

    def test_every_table_of_an_organization_is_behind_the_wall(self):
        with connect_owner() as c:
            open_ = c.execute(
                """SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                   JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id' AND NOT a.attisdropped
                   WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT (c.relrowsecurity
                     AND (SELECT count(*) = 2 FROM pg_policy p WHERE p.polrelid = c.oid))"""
            ).fetchall()
        self.assertEqual(open_, [])

    def test_a_query_that_forgets_the_organization_shows_nothing_foreign(self):
        with as_role("nazar_api"):

            def seen(org):
                token = storage.tenant.set({"org": str(org)} if org else {"org": ""})
                try:
                    with connect_postgres() as c:
                        return {r[0] for r in c.execute("SELECT name FROM assets WHERE org_id = ANY(%s)", ([self.org, self.other],)).fetchall()}  # fmt: skip
                finally:
                    storage.tenant.reset(token)

            self.assertEqual(seen(self.org), {"bukhara-fw", "samarkand-fw"})
            self.assertEqual(seen(self.other), {"foreign-fw"})
            self.assertEqual(seen(None), set())
            token = storage.tenant.set({"org": str(self.org)})
            try:
                with connect_postgres() as c:
                    gone = c.execute("DELETE FROM assets WHERE id = %s", (self.assets["foreign-fw"],)).rowcount  # fmt: skip
                    self.assertEqual(gone, 0)
                with self.assertRaises(psycopg.errors.InsufficientPrivilege), connect_postgres() as c:  # fmt: skip
                    c.execute("INSERT INTO assets (org_id, id, name, address, kind) VALUES (%s, %s, 'x', '192.0.2.99', 'server')", (self.other, uuid4()))  # fmt: skip
            finally:
                storage.tenant.reset(token)

    def test_a_connection_without_a_word_about_the_organization_sees_nothing(self):
        with as_role("nazar_api"), psycopg.connect(host=os.environ["POSTGRES_HOST"], dbname=os.environ["POSTGRES_DB"], user="nazar_api", password=os.environ["POSTGRES_PASSWORD"]) as c:  # fmt: skip
            self.assertEqual(c.execute("SELECT count(*) FROM assets").fetchone()[0], 0)

    def test_every_page_of_a_member_is_answered_inside_the_wall(self):
        """Also what runs in helper threads. Before the member is known the request may look up who asks."""
        # Asked where both ways meet: a kept connection and a new one.
        real, told = storage._connect, []

        def connect(org):
            told.append(org)
            return real(org)

        identity = ("/auth", "/platform", "/health", "/preferences")
        checked = 0
        for route in app.routes:
            path = getattr(route, "path", "")
            if "GET" not in getattr(route, "methods", ()) or "{" in path or path.startswith(identity):  # fmt: skip
                continue
            told.clear()
            with mock.patch.object(storage, "_connect", connect):
                status = self.client.get(path, headers=self.admin["h"], params={"q": "bukhara"}).status_code  # fmt: skip
            if status == 200 and "*" in told and len(told) > 2:
                first = next((i for i, t in enumerate(told) if t != "*"), None)
                self.assertIsNotNone(first, path)
                self.assertEqual(set(told[first:]), {str(self.org)}, path)
                self.assertLessEqual(first, 2, path)
                checked += 1
        self.assertGreater(checked, 50)

    def test_the_api_cannot_rewrite_history_or_make_an_operator(self):
        with as_role("nazar_api"):
            for statement in (
                "UPDATE platform_audit SET actor = 'x'",
                "DELETE FROM platform_audit",
                "DELETE FROM iam_audit",
                "DELETE FROM activity_log_resets",
                "UPDATE evidence_log SET actor_id = NULL",
                "UPDATE local_accounts SET platform_operator = true",
                "INSERT INTO local_accounts (id, username, password_salt, password_hash, platform_operator) VALUES (gen_random_uuid(), 'x-x', '', '', true)",
                "ALTER TABLE assets DISABLE ROW LEVEL SECURITY",
                "DROP TABLE assets",
                "CREATE TABLE mine (x int)",
                "COPY assets TO PROGRAM 'true'",
            ):
                with self.subTest(statement), self.assertRaises(psycopg.errors.InsufficientPrivilege), connect_postgres() as c:  # fmt: skip
                    c.execute(statement)

    def test_no_other_service_reads_passwords_or_second_factors(self):
        for role in roles.ROLES:
            if role == "nazar_api":
                continue
            for statement in ("SELECT password_hash FROM local_accounts", "SELECT * FROM local_accounts", "SELECT secret FROM account_mfa"):  # fmt: skip
                with self.subTest(role + ": " + statement), as_role(role), self.assertRaises(psycopg.errors.InsufficientPrivilege), connect_postgres() as c:  # fmt: skip
                    c.execute(statement)

    def test_what_faces_the_network_reaches_only_its_own_tables(self):
        for role in ("nazar_syslog", "nazar_intel", "nazar_mail"):
            for table in ("assets", "incidents", "memberships", "data_sources", "connectors", "knowledge_documents"):  # fmt: skip
                with self.subTest(role + ": " + table), as_role(role), self.assertRaises(psycopg.errors.InsufficientPrivilege), connect_postgres() as c:  # fmt: skip
                    c.execute(f"SELECT * FROM {table}")

    # ---------- each worker does its whole job with its own account ----------

    def test_the_syslog_receiver_works_with_its_account(self):
        source = self.call(self.admin, "POST", "/syslog/sources", {"name": "edge", "network": "192.0.2.77/32"}, 201).json()["id"]  # fmt: skip
        with as_role("nazar_syslog"):
            r = syslog_receiver.Receiver()
            r.load_sources()
            r.heartbeat()
            self.assertTrue(r.accept(b"<34>Oct 11 22:14:15 host app: one", "192.0.2.77", "udp"))  # fmt: skip
            r.flush()
            r.retention()
        rows = self.call(self.admin, "GET", f"/syslog/messages?source_id={source}", expect=200).json()["messages"]  # fmt: skip
        self.assertEqual([m["message"] for m in rows], ["one"])

    def test_the_other_workers_work_with_their_accounts(self):
        with as_role("nazar_worker"):
            analyzer.run_once()
            analyzer.heartbeat(0, True)
            monitoring_worker.process_due_organization()
            for job in (intelligence_worker.engine.due, intelligence_worker.datacenter.due, intelligence_worker.healing.tend, intelligence_worker.snapshots, intelligence_worker.schedule.tick, intelligence_worker.datacenter.tidy, intelligence_worker.schedule.tidy, intelligence_worker.autopilot.tidy):  # fmt: skip
                job()
            # The jobs above report their own errors to the log and to `job_runs`; none may be about rights.
            errors = database(lambda c: c.execute("SELECT key, detail FROM job_runs WHERE org_id = %s AND state IN ('failed', 'retry')", (self.org,)).fetchall())  # fmt: skip
            self.assertEqual(errors, [])
        with as_role("nazar_intel"), connect_postgres() as c:
            intel_worker.heartbeat(c)
            c.execute("SELECT 1 FROM vulnerabilities")
            intel_worker.busiest_unknown(c, 5)
            threat_intel.remember(c, "203.0.113.9", {"abuseipdb": {"score": 1}})
            with mock.patch.object(security_kb, "nvd_enabled", return_value=False):
                security_kb.refresh_nvd(c)
            for table in roles.FEEDS:
                c.execute(f"SELECT * FROM {table} LIMIT 1")
            c.rollback()
        with as_role("nazar_telegram"), connect_postgres() as c:
            telegram.bind_chat(c, self.admin["id"], 991, "uz", "easy")
            telegram.chats_to_notify(c)
            telegram.snapshot(c, self.org)
            telegram.news_since(c, self.org, datetime.now(UTC) - timedelta(days=1))
            link = telegram.linked_chat(c, 991)
            c.execute("UPDATE telegram_links SET syslog_cursor = 0 WHERE chat_id = 991")
            telegram_bot.syslog_notices(c, {**link, "syslog_cursor": 0})
            c.execute("DELETE FROM telegram_links WHERE chat_id = 991")
        with as_role("nazar_webscan"):
            webscan_worker.heartbeat(None)
        with as_role("nazar_mail"):
            mailer.tick()

    def test_a_web_check_runs_from_queue_to_findings_with_its_account(self):
        system, authorization = uuid4(), uuid4()

        def check():
            scan = uuid4()
            with connect_owner() as c:
                c.execute("INSERT INTO web_scans (org_id, id, system_id, target_url, requested_by, requester_id) VALUES (%s, %s, %s, 'https://192.0.2.80/', 'x', %s)", (self.org, scan, system, self.admin["id"]))  # fmt: skip
            alert = {"pluginId": "10020", "name": "Missing header", "risk": "Medium"}
            with as_role("nazar_webscan"), mock.patch.object(webscan_worker, "run", return_value=([alert], 1)) as run:  # fmt: skip
                self.assertTrue(webscan_worker.process(mock.Mock()))
            with connect_owner() as c:
                return run.called, *c.execute("SELECT state, (SELECT count(*) FROM web_findings f WHERE f.scan_id = w.id) FROM web_scans w WHERE id = %s", (scan,)).fetchone()  # fmt: skip

        with connect_owner() as c:
            c.execute("INSERT INTO systems (id, org_id, name, kind, location, created_by) VALUES (%s, %s, 'shop', 'web_app', 'https://192.0.2.80/', 'x')", (system, self.org))  # fmt: skip
        self.assertEqual(check(), (False, "refused", 0), "nothing authorizes it")
        with connect_owner() as c:
            c.execute(
                """INSERT INTO scope_authorizations (org_id, id, title, target_owner, legal_basis, valid_from, valid_to, max_rps, state, approved_at, created_by, approved_by)
                   VALUES (%s, %s, 'Own site', 'Us', 'own_assets', now() - interval '1 day', now() + interval '1 day', 2, 'approved', now(), %s, %s)""",
                (
                    self.org,
                    authorization,
                    self.admin["id"],
                    self.people["viewer"]["id"],
                ),
            )
            c.execute("INSERT INTO scope_targets (org_id, authorization_id, kind, value) VALUES (%s, %s, 'network', '192.0.2.80/32')", (self.org, authorization))  # fmt: skip
        self.assertEqual(check(), (True, "done", 1))


class SignIn(Base):
    PASSWORD = "A-long-password-1"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.boss, cls.staff = f"boss-{cls.tag}", f"staff-{cls.tag}"
        for name, role in ((cls.boss, "admin"), (cls.staff, "viewer")):
            accounts.create_user(name, cls.PASSWORD)
            accounts.assign_membership(f"live-a-{cls.tag}", name, role)

    def login(self, name, password=PASSWORD, address=None, **more):
        headers = {"X-Nazar-Proxy-Key": "k" * 32, "X-Nazar-Client": address} if address else {}  # fmt: skip
        with mock.patch.dict(os.environ, {"WEB_PROXY_KEY": "k" * 32}):
            return self.client.post("/auth/login", json={"username": name, "password": password, **more}, headers=headers)  # fmt: skip

    def test_a_stranger_cannot_keep_a_person_or_everybody_out(self):
        device = self.login(self.staff).json()["device"]
        for i in range(12):  # against this account
            self.login(self.staff, "wrong", f"203.0.113.{i}")
        self.assertEqual(self.login(self.staff).status_code, 429, "a new browser waits")
        self.assertEqual(self.login(self.staff, device=device).status_code, 200)
        for i in range(40):  # against the whole instance, from many addresses
            self.login(f"nobody-{i}", "wrong", f"198.51.100.{i}")
        self.assertEqual(self.login(self.boss).status_code, 429)
        self.assertEqual(self.login(self.staff, device=device).status_code, 200)

    def test_the_limits_for_strangers_are_not_looser_than_before(self):
        # "no more than 10 per account and 30 per instance reach the password check"
        reached = [self.login(self.staff, "wrong", f"203.0.113.{i}").status_code for i in range(30)]  # fmt: skip
        self.assertEqual(reached.count(401), auth.ACCOUNT_LOGIN_LIMIT)
        self.setUp()
        reached = [self.login(f"nobody-{i}", "wrong", f"198.51.100.{i}").status_code for i in range(60)]  # fmt: skip
        self.assertEqual(reached.count(401), auth.INSTANCE_LOGIN_LIMIT)
        self.assertEqual((auth.ACCOUNT_LOGIN_LIMIT, auth.INSTANCE_LOGIN_LIMIT), (10, 30))  # fmt: skip

    def test_one_address_cannot_use_up_the_instance(self):
        for i in range(60):
            self.login(f"nobody-{i}", "wrong", "203.0.113.5")
        self.assertEqual(self.login(self.staff, address="203.0.113.6").status_code, 200)

    def test_a_known_browser_is_known_for_one_account_and_is_no_way_to_guess(self):
        device = self.login(self.staff).json()["device"]
        for _ in range(12):
            self.login(self.boss, "wrong")
        self.assertEqual(self.login(self.boss, device=device).status_code, 429, "not this account's")  # fmt: skip
        tries = [self.login(self.staff, "wrong", device=device).status_code for _ in range(30)]  # fmt: skip
        self.assertLessEqual(tries.count(401), auth.DEVICE_LOGIN_LIMIT + auth.ACCOUNT_LOGIN_LIMIT)  # fmt: skip

    def test_the_address_is_believed_only_from_the_web_server(self):
        request = lambda **h: mock.Mock(headers=h, client=mock.Mock(host="192.0.2.50"))  # noqa: E731  # fmt: skip
        with mock.patch.dict(os.environ, {"WEB_PROXY_KEY": "k" * 32}):
            good = {"x-nazar-proxy-key": "k" * 32, "x-nazar-client": "203.0.113.7"}
            self.assertEqual(auth.client_address(request(**good)), "203.0.113.7")
            self.assertEqual(auth.client_address(request(**{**good, "x-nazar-proxy-key": "x"})), "192.0.2.50")  # fmt: skip
            self.assertIsNone(auth.client_address(request(**{**good, "x-nazar-client": "<script>"})))  # fmt: skip
        with mock.patch.dict(os.environ, {"WEB_PROXY_KEY": ""}):
            self.assertEqual(auth.client_address(request(**{**good, "x-nazar-proxy-key": ""})), "192.0.2.50")  # fmt: skip

    def test_the_log_says_from_where_and_clearing_it_loses_nothing(self):
        self.login(self.staff, "wrong", "203.0.113.44")
        events = lambda **q: self.client.get("/activity", params={"category": "auth", "q": self.staff, **q}, headers=self.admin["h"]).json()["events"]  # noqa: E731  # fmt: skip
        self.assertEqual(events()[0]["details"]["address"], "203.0.113.44")
        self.call(self.admin, "DELETE", "/activity", expect=204)
        self.assertEqual(events(), [])
        self.assertEqual(events(archived=True)[0]["details"]["address"], "203.0.113.44")
        first = self.client.get("/activity", headers=self.admin["h"]).json()["events"]
        self.assertEqual([e["action"] for e in first], ["sign_in.log_cleared"])

    def test_an_administrator_without_a_second_factor_can_only_set_it_up(self):
        with mock.patch.dict(os.environ, {"MFA_REQUIRED": "admins"}):
            answer = self.login(self.boss).json()
            self.assertTrue(answer["mfa_setup_required"])
            me = {"h": {"Authorization": f"Bearer {answer['access_token']}"}}
            for method, path, body in (("GET", "/assets", None), ("GET", "/iam/users", None), ("GET", "/preferences", None), ("POST", "/assets", {"name": "x", "address": "192.0.2.9", "kind": "server"})):  # fmt: skip
                self.assertEqual(self.call(me, method, path, body, 403).json()["detail"]["code"], "mfa_setup_required", path)  # fmt: skip
            self.assertTrue(self.call(me, "GET", "/auth/mfa", expect=200).json()["required"])  # fmt: skip
            given = accounts.enrollment_code(self.boss)
            secret = self.call(me, "POST", "/auth/mfa/setup", {"password": self.PASSWORD, "enrollment_code": given}, 200).json()["secret"]  # fmt: skip
            code = lambda shift=0: mfa.code_at(base64.b32decode(secret), int(time.time() // 30) + shift)  # noqa: E731  # fmt: skip
            self.call(me, "GET", "/assets", expect=403)  # started is not finished
            self.call(me, "POST", "/auth/mfa/confirm", {"code": code(-1)}, 200)
            self.call(me, "GET", "/assets", expect=200)
            refused = self.call(me, "POST", "/auth/mfa/disable", {"password": self.PASSWORD, "code": code()}, 409)  # fmt: skip
            self.assertEqual(refused.json()["detail"]["code"], "mfa_policy")
            staff = self.login(self.staff).json()
            self.assertFalse(staff["mfa_setup_required"])
        with mock.patch.dict(os.environ, {"MFA_REQUIRED": "everyone"}):
            self.assertTrue(self.login(self.staff).json()["mfa_setup_required"])

    def test_an_operator_of_the_platform_needs_it_too_and_a_typo_does_not_switch_it_off(
        self,
    ):
        name = f"op-{self.tag}"
        accounts.create_user(name, self.PASSWORD)
        accounts.set_operator(name, True)
        self.addCleanup(lambda: connect_owner().execute("DELETE FROM local_accounts WHERE username = %s", (name,)).connection.commit())  # fmt: skip
        for policy in ("admins", "offf", ""):
            with mock.patch.dict(os.environ, {"MFA_REQUIRED": policy}):
                self.setUp()
                answer = self.login(name).json()
                self.assertTrue(answer["mfa_setup_required"], policy)
                self.call({"h": {"Authorization": f"Bearer {answer['access_token']}"}}, "GET", "/platform/overview", expect=403)  # fmt: skip

    def test_the_list_of_all_routes_is_not_public(self):
        for path in ("/openapi.json", "/docs", "/redoc"):
            self.assertEqual(self.client.get(path).status_code, 404, path)


class Post(threading.Thread):
    """A mail server of a few lines. It keeps what it gets and sends nothing anywhere."""

    def __init__(self):
        super().__init__(daemon=True)
        self.door = socket.create_server(("127.0.0.1", 0))
        self.port, self.got, self.refuse = self.door.getsockname()[1], [], False
        self.start()

    def run(self):
        while True:
            try:
                line, _ = self.door.accept()
            except OSError:
                return
            with line, line.makefile("rb") as f:
                say = lambda text: line.sendall(text.encode() + b"\r\n")  # noqa: E731
                say("220 test")
                to = []
                while command := f.readline().decode().strip():
                    word = command.upper()
                    if word.startswith("EHLO"):
                        say("250 test")
                    elif word.startswith("RCPT"):
                        to.append(command.split("<")[1].split(">")[0])
                        say("550 no" if self.refuse else "250 ok")
                    elif word == "DATA":
                        say("354 go")
                        body = b""
                        while not body.endswith(b"\r\n.\r\n"):
                            body += f.readline()
                        self.got.append((to, body.decode()))
                        say("250 ok")
                    elif word == "QUIT":
                        say("221 bye")
                        break
                    else:
                        say("250 ok")


class Notices(Base):
    def setUp(self):
        super().setUp()
        self.post = Post()
        self.addCleanup(self.post.door.close)
        env = mock.patch.dict(os.environ, {"SMTP_HOST": "127.0.0.1", "SMTP_PORT": str(self.post.port), "SMTP_TLS": "none", "SMTP_USER": "", "SMTP_FROM": "nazar@example.test", "NAZAR_PUBLIC_URL": "https://nazar.example.test"})  # fmt: skip
        env.start()
        self.addCleanup(env.stop)
        with connect_owner() as c:
            for table in ("mail_log", "mail_settings", "alert_groups"):
                c.execute(f"DELETE FROM {table} WHERE org_id = %s", (self.org,))

    def group(self, severity="critical", origin="production", name="Power supply lost", state="new"):  # fmt: skip
        new = uuid4()
        with connect_owner() as c:
            c.execute("INSERT INTO alert_groups (org_id, id, state, severity, first_at, last_at, origin) VALUES (%s, %s, %s, %s, now(), now(), %s)", (self.org, new, state, severity, origin))  # fmt: skip
            c.execute("INSERT INTO alert_members (org_id, group_id, source, key, name, severity, device, first_at, last_at, origin) VALUES (%s, %s, 'datacenter', 'k', %s, %s, 'UPS-1', now(), now(), %s)", (self.org, new, name, severity, origin))  # fmt: skip
        return new

    def on(self, **more):
        self.call(self.admin, "PUT", "/mail", {"enabled": True, "recipients": ["duty@example.test", "boss@example.test"], "level": "high", **more}, 204)  # fmt: skip

    def tick(self):
        with as_role("nazar_mail"):
            mailer.tick()

    def test_new_alerts_go_out_once_in_one_letter_and_so_does_their_end(self):
        self.group(name="before it was switched on")
        with connect_owner() as c:
            c.execute("UPDATE alert_groups SET created_at = now() - interval '1 hour' WHERE org_id = %s", (self.org,))  # fmt: skip
        self.on()
        first = self.group()
        self.group("high", name="Link down\nBcc: x@example.test")
        self.group("low")
        self.group(origin="synthetic", name="simulator")
        self.tick()
        self.tick()
        self.assertEqual(len(self.post.got), 1)
        to, letter = self.post.got[0]
        self.assertEqual(to, ["duty@example.test", "boss@example.test"])
        import email
        from email import policy

        read = email.message_from_string(letter, policy=policy.default)
        self.assertIn("Yangi ogohlantirishlar: 2", read["Subject"])
        self.assertNotIn("duty@example.test", letter, "recipients do not see each other")  # fmt: skip
        self.assertIsNone(read["Bcc"])
        text = read.get_content()
        self.assertIn(f"https://nazar.example.test/uz/alert-groups?open={first}", text)
        for absent in ("simulator", "before it was"):
            self.assertNotIn(absent, text)
        with connect_owner() as c:
            c.execute("UPDATE alert_groups SET state = 'closed', closed_at = now() WHERE id = %s", (first,))  # fmt: skip
        self.tick()
        self.tick()
        self.assertEqual(len(self.post.got), 2)

    def test_a_group_that_becomes_worse_later_is_still_reported(self):
        self.on()
        g = self.group("low")
        self.tick()
        self.assertEqual(self.post.got, [])
        with connect_owner() as c:
            c.execute("UPDATE alert_groups SET severity = 'critical' WHERE id = %s", (g,))  # fmt: skip
        self.tick()
        self.assertEqual(len(self.post.got), 1)

    def test_a_letter_that_failed_is_sent_later_and_the_page_says_so(self):
        self.on()
        self.group()
        self.post.refuse = True
        self.tick()
        state = self.call(self.admin, "GET", "/mail", expect=200).json()
        self.assertEqual((state["last_error"], state["server"]), ("recipient_refused", "ready"))  # fmt: skip
        self.post.refuse = False
        self.tick()
        self.assertEqual(len(self.post.got), 1)
        self.assertIsNone(self.call(self.admin, "GET", "/mail").json()["last_error"])

    def test_a_password_never_travels_in_the_clear(self):
        with mock.patch.dict(os.environ, {"SMTP_USER": "nazar", "SMTP_PASSWORD": "x"}), self.assertRaises(mailer.MailError), mock.patch.object(smtplib, "SMTP") as line:  # fmt: skip
            mailer.send(["a@example.test"], "s", "t")
        line.assert_not_called()

    def test_who_may_set_it(self):
        self.call(self.people["viewer"], "PUT", "/mail", {"enabled": False, "recipients": []}, 403)  # fmt: skip
        for bad in ("a@b", "a b@example.test", "a@example.test\nBcc: b@example.test"):
            self.call(self.admin, "PUT", "/mail", {"enabled": True, "recipients": [bad]}, 422)  # fmt: skip
        self.on()
        self.assertEqual(self.call(self.foreign, "GET", "/mail", expect=200).json()["recipients"], [])  # fmt: skip
        self.call(self.admin, "POST", "/mail/test", expect=202)
        self.tick()
        self.assertEqual(len(self.post.got), 1)

    def test_the_bot_tells_about_power_and_cooling_of_real_equipment(self):
        room, eq = uuid4(), uuid4()
        with connect_owner() as c:
            c.execute("INSERT INTO dc_rooms (org_id, id, name) VALUES (%s, %s, 'Hall')", (self.org, room))  # fmt: skip
            c.execute("INSERT INTO dc_equipment (org_id, id, room_id, kind, name) VALUES (%s, %s, %s, 'ups', 'UPS-1')", (self.org, eq, room))  # fmt: skip
            for origin, metric in (("production", "battery_charge"), ("synthetic", "load")):  # fmt: skip
                c.execute("INSERT INTO dc_alarms (org_id, id, equipment_id, metric, severity, value, opened_at, origin) VALUES (%s, %s, %s, %s, 'critical', 1, now(), %s)", (self.org, uuid4(), eq, metric, origin))  # fmt: skip
        since = datetime.now(UTC) - timedelta(minutes=5)
        with as_role("nazar_telegram"), connect_postgres() as c:
            news = telegram.news_since(c, self.org, since)
        text = "\n".join(telegram_bot.render_news(news, "uz"))
        self.assertIn("Data-markaz: UPS-1", text)
        self.assertIn("battery charge", text)
        self.assertNotIn("load", text)
        with connect_owner() as c:
            c.execute("UPDATE dc_alarms SET opened_at = now() - interval '1 hour', cleared_at = now() WHERE org_id = %s", (self.org,))  # fmt: skip
        with connect_postgres() as c:
            self.assertIn("qaytdi", "\n".join(telegram_bot.render_news(telegram.news_since(c, self.org, since), "uz")))  # fmt: skip


class Channel(Base):
    """A forged sender of syslog."""

    def test_a_source_takes_nothing_weaker_than_it_must_use(self):
        source = self.call(self.admin, "POST", "/syslog/sources", {"name": "core", "network": "192.0.2.90/32", "transport": "tls"}, 201).json()["id"]  # fmt: skip
        r = syslog_receiver.Receiver()
        r.load_sources()
        for transport in ("udp", "tcp", "tls"):
            r.accept(b"<34>Oct 11 22:14:15 host app: " + transport.encode(), "192.0.2.90", transport)  # fmt: skip
        with as_role("nazar_syslog"):
            r.flush()
        got = self.call(self.admin, "GET", f"/syslog/messages?source_id={source}").json()["messages"]  # fmt: skip
        self.assertEqual([(m["message"], m["transport"]) for m in got], [("tls", "tls")])  # fmt: skip
        row = next(s for s in self.call(self.admin, "GET", "/syslog/sources").json()["sources"] if s["id"] == source)  # fmt: skip
        self.assertEqual((row["refused"], row["transport"]), (2, "tls"))
        self.call(self.admin, "PATCH", f"/syslog/sources/{source}", {"transport": "tcp"}, 200)  # fmt: skip
        self.assertTrue(next(s for s in self.call(self.admin, "GET", "/syslog/sources").json()["sources"] if s["id"] == source)["enabled"])  # fmt: skip

    def test_the_limit_of_rows_is_never_reached_in_silence(self):
        source = self.call(self.admin, "POST", "/syslog/sources", {"name": "loud", "network": "192.0.2.91/32"}, 201).json()["id"]  # fmt: skip
        r = syslog_receiver.Receiver()
        r.load_sources()
        for i in range(8):
            r.accept(f"<34>Oct 11 22:14:15 h a: {i}".encode(), "192.0.2.91", "udp")
        with as_role("nazar_syslog"), mock.patch.object(syslog_receiver, "MAX_PER_ORG", 5):  # fmt: skip
            r.flush()
            r.retention()
        self.assertTrue(next(s for s in self.call(self.admin, "GET", "/syslog/sources").json()["sources"] if s["id"] == source)["trimmed_at"])  # fmt: skip

    @unittest.skipUnless(which("openssl"), "needs openssl")
    def test_tls_needs_a_certificate_of_the_company(self):
        import asyncio

        with tempfile.TemporaryDirectory() as tmp:
            at = Path(tmp)
            run = lambda *a: subprocess.run(["openssl", *a], cwd=tmp, check=True, capture_output=True)  # noqa: E731  # fmt: skip
            for ca in ("ca", "stranger"):
                run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{ca}.key", "-out", f"{ca}.crt", "-subj", f"/CN={ca}", "-days", "2")  # fmt: skip
            for name, ca in (("server", "ca"), ("device", "ca"), ("thief", "stranger")):
                run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")  # fmt: skip
                run("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key", "-CAcreateserial", "-out", f"{name}.crt", "-days", "2")  # fmt: skip
            env = {"SYSLOG_TLS_CERT": str(at / "server.crt"), "SYSLOG_TLS_KEY": str(at / "server.key"), "SYSLOG_TLS_CA": str(at / "ca.crt")}  # fmt: skip
            receiver = mock.Mock(tcp_connections=0, refused_tcp=0)
            receiver.accept.return_value = True

            async def talk(name):
                server = await asyncio.start_server(lambda r, w: syslog_receiver.handle_tcp(receiver, r, w, "tls"), "127.0.0.1", 0, ssl=syslog_receiver.tls_context())  # fmt: skip
                context = ssl.create_default_context(cafile=str(at / "ca.crt"))
                context.check_hostname = False
                if name:
                    context.load_cert_chain(at / f"{name}.crt", at / f"{name}.key")
                try:
                    reader, writer = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1], ssl=context)  # fmt: skip
                    writer.write(b"<34>1 - - - - - - hello\n")
                    await writer.drain()
                    await asyncio.wait_for(reader.read(1), 0.5)
                except (OSError, ssl.SSLError, TimeoutError):
                    pass
                finally:
                    server.close()

            with mock.patch.dict(os.environ, env):
                for name in (None, "thief"):
                    asyncio.run(talk(name))
                    receiver.accept.assert_not_called()
                asyncio.run(talk("device"))
            receiver.accept.assert_called_once()
            self.assertEqual(receiver.accept.call_args[0][2], "tls")


@unittest.skipUnless(LIVE and which("slapd") and which("openssl"), "needs slapd (apt install slapd)")  # fmt: skip
class Directory(Base):
    """A real OpenLDAP server with one invented person."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        at = Path(cls.tmp.name)
        (at / "db").mkdir()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "2"], cwd=at, check=True, capture_output=True)  # fmt: skip
        (at / "slapd.conf").write_text(
            f"include /etc/ldap/schema/core.schema\ninclude /etc/ldap/schema/cosine.schema\ninclude /etc/ldap/schema/inetorgperson.schema\n"
            f"moduleload back_mdb\nTLSCertificateFile {at}/c.pem\nTLSCertificateKeyFile {at}/k.pem\n"
            f'database mdb\nsuffix "dc=example,dc=test"\ndirectory {at}/db\nmaxsize 10485760\n'
        )
        (at / "seed.ldif").write_text("dn: dc=example,dc=test\nobjectClass: dcObject\nobjectClass: organization\no: x\ndc: example\n\ndn: uid=dir.person,dc=example,dc=test\nobjectClass: inetOrgPerson\nuid: dir.person\ncn: x\nsn: x\nuserPassword: Directory-pass-1\n")  # fmt: skip
        slapd = which("slapd")
        # -T add is slapadd; a copy outside /usr/sbin is not under the distribution's AppArmor profile.
        (at / "slapd").write_bytes(Path(slapd).read_bytes())
        (at / "slapd").chmod(0o755)
        subprocess.run([str(at / "slapd"), "-T", "add", "-f", "slapd.conf", "-l", "seed.ldif"], cwd=at, check=True, capture_output=True)  # fmt: skip
        ports = []
        for _ in range(2):
            with socket.create_server(("127.0.0.1", 0)) as s:
                ports.append(s.getsockname()[1])
        cls.plain, cls.tls = ports
        cls.slapd = subprocess.Popen([str(at / "slapd"), "-d", "0", "-f", "slapd.conf", "-h", f"ldap://127.0.0.1:{ports[0]} ldaps://127.0.0.1:{ports[1]}"], cwd=at, stderr=subprocess.DEVNULL)  # fmt: skip
        cls.addClassCleanup(lambda: (cls.slapd.kill(), cls.slapd.wait()))
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", ports[1]), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        cls.env2 = mock.patch.dict(os.environ, {"LDAP_URL": f"ldaps://localhost:{ports[1]}", "LDAP_USER": "uid={username},dc=example,dc=test", "LDAP_CA_FILE": f"{at}/c.pem"})  # fmt: skip
        cls.env2.start()
        cls.addClassCleanup(cls.env2.stop)

    def test_the_directory_answers_about_the_password_only(self):
        self.assertTrue(directory.accepts("dir.person", "Directory-pass-1"))
        with mock.patch.dict(os.environ, {"LDAP_URL": f"ldap://localhost:{self.plain}"}):  # fmt: skip
            self.assertTrue(directory.accepts("dir.person", "Directory-pass-1"), "STARTTLS")  # fmt: skip
        for name, password in (("dir.person", "wrong"), ("nobody", "Directory-pass-1"), ("dir.person", ""), ("dir.person", "\x00")):  # fmt: skip
            self.assertFalse(directory.accepts(name, password), (name, password))

    def test_an_unknown_certificate_or_a_silent_server_is_not_a_wrong_password(self):
        for change in ({"LDAP_CA_FILE": ""}, {"LDAP_URL": "ldaps://localhost:1"}, {"LDAP_URL": "http://localhost"}):  # fmt: skip
            with self.subTest(change), mock.patch.dict(os.environ, change), self.assertRaises(directory.DirectoryError):  # fmt: skip
                directory.accepts("dir.person", "Directory-pass-1")

    def test_a_directory_account_signs_in_with_the_rights_given_here(self):
        made = self.call(self.admin, "POST", "/iam/users", {"username": "dir.person", "role_key": "viewer", "auth_source": "ldap"}, 201).json()  # fmt: skip
        self.assertIsNone(made["one_time_password"])
        login = lambda p: self.client.post("/auth/login", json={"username": "dir.person", "password": p})  # noqa: E731  # fmt: skip
        self.assertEqual(login("wrong").status_code, 401)
        answer = login("Directory-pass-1").json()
        self.assertFalse(answer["password_change_required"])
        me = {"h": {"Authorization": f"Bearer {answer['access_token']}"}}
        self.call(me, "GET", "/assets", expect=200)
        self.call(me, "GET", "/iam/users", expect=403)
        self.assertEqual(self.call(me, "POST", "/auth/password", {"current_password": "Directory-pass-1", "new_password": "Another-password-1"}, 409).json()["detail"]["code"], "directory_account")  # fmt: skip
        self.assertEqual(self.call(self.admin, "POST", f"/iam/users/{made['id']}/reset-password", expect=409).json()["detail"]["code"], "directory_account")  # fmt: skip
        with mock.patch.dict(os.environ, {"LDAP_URL": "ldaps://localhost:1"}):
            self.assertEqual(login("Directory-pass-1").status_code, 503)


del Base, test_live


if __name__ == "__main__":
    unittest.main()
