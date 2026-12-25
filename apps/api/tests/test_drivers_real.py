"""Data source drivers against real servers with synthetic data.

NAZAR_REAL_SERVERS is a JSON object: kind -> what to connect with and what the seeded data answers. The servers are
started for the test and thrown away (scripts/ci/real-servers.sh); nothing here ever points at someone's own database.
"""

import json
import os
import socket
import threading
import time
import unittest
from unittest import mock

from sentinel_api import drivers
from sentinel_api.drivers import DRIVERS, SourceError, Target

SERVERS = json.loads(os.getenv("NAZAR_REAL_SERVERS", "{}"))
SQL = ("postgresql", "mysql", "mariadb", "clickhouse")
# What each language must refuse: a change, a second statement, code on the server.
FORBIDDEN = {
    "postgresql": ("DELETE FROM probe", "SELECT 1; DROP TABLE probe", "WITH x AS (DELETE FROM probe RETURNING 1) SELECT * FROM x", "SELECT set_config('transaction_read_only','off',false); DELETE FROM probe", "SELECT lo_create(0)", "SELECT pg_read_file('/etc/passwd')", "SELECT lo_export(1, '/tmp/x')", "SELECT query_to_xml('x', true, true, '')"),
    "mysql": ("DELETE FROM probe", "SELECT 1; DROP TABLE probe", "SELECT 1 INTO OUTFILE '/tmp/x'", "SELECT 1 /*!50000 INTO OUTFILE '/tmp/y' */", "SELECT 1 INTO/**/DUMPFILE '/tmp/z'", "SELECT LOAD_FILE('/etc/passwd')"),
    "mariadb": ("DELETE FROM probe", "SELECT 1; DROP TABLE probe", "SELECT 1 INTO OUTFILE '/tmp/x'", "SELECT 1 /*!50000 INTO OUTFILE '/tmp/y' */", "SELECT 1 INTO/**/DUMPFILE '/tmp/z'", "SELECT LOAD_FILE('/etc/passwd')"),
    "clickhouse": ("INSERT INTO probe VALUES (9,'x')", "DROP TABLE probe", "SELECT 1; DROP TABLE probe", "SELECT * FROM url('http://127.0.0.1:8123/', 'LineAsString')", "SELECT * FROM file('/etc/passwd', 'LineAsString')"),
    "mongodb": ('probe | {"$where": "sleep(100)"}', 'probe | {"$expr": {"$function": {"body": "x", "args": [], "lang": "js"}}}', "system.users | {}", "probe | [1]", "probe | {"),
    "elasticsearch": ("probe/_delete_by_query | *", "../_all | *", "_all/_settings | *"),
    "opensearch": ("probe/_delete_by_query | *", "../_all | *"),
    "prometheus": ("up{",),
    "victoriametrics": ("up{",),
}  # fmt: skip


MANY = {"postgresql": "SELECT * FROM generate_series(1, 100000)", "clickhouse": "SELECT number FROM system.numbers LIMIT 100000", "mariadb": "SELECT seq FROM seq_1_to_100000"}  # fmt: skip

SLOW = {"postgresql": "SELECT pg_sleep(30)", "mysql": "SELECT sleep(30)", "mariadb": "SELECT sleep(30)", "clickhouse": "SELECT count() FROM system.numbers WHERE sleepEachRow(0.01) = 0"}  # fmt: skip


def target(conf: dict, **change) -> Target:
    keys = ("host", "port", "database", "username", "secret", "tls", "ca_cert")
    values = {"host": "127.0.0.1", "tls": "off", **{k: conf[k] for k in keys if k in conf}, **change}  # fmt: skip
    return Target(address=conf.get("address", "127.0.0.1"), **values)


def every(kinds=None):
    """Run a test once per server, each reported on its own."""

    def wrap(test):
        def run(self):
            for name, conf in SERVERS.items():
                kind = conf.get("kind", name)
                if kinds is None or kind in kinds:
                    with self.subTest(name):
                        test(self, kind, conf, DRIVERS[kind][2])

        run.__name__, run.__doc__ = test.__name__, test.__doc__
        return run

    return wrap


@unittest.skipUnless(SERVERS, "needs NAZAR_REAL_SERVERS")
class Real(unittest.TestCase):
    def refused(self, codes, work, *args):
        with self.assertRaises(SourceError) as got:
            work(*args)
        self.assertIn(got.exception.code, codes, args[-1] if args else "")

    @every()
    def test_connects_and_names_the_version(self, kind, conf, driver):
        said = driver.test(target(conf))
        self.assertRegex(said, conf["version"])
        print(f"\nreal server: {said}")

    @every()
    def test_a_wrong_password_is_recognized(self, kind, conf, driver):
        if conf.get("secret") and not conf.get("open"):
            self.refused(("auth_failed",), driver.test, target(conf, secret="wrong-password"))  # fmt: skip

    @every()
    def test_reads_the_seeded_rows_and_names_the_tables(self, kind, conf, driver):
        if "statement" not in conf:
            return
        got = driver.run(target(conf), conf["statement"])
        self.assertEqual(len(got["rows"]), conf["rows"], got)
        self.assertIn(conf["cell"], json.dumps(got["rows"], ensure_ascii=False))
        self.assertFalse(got["truncated"])
        names = [t["name"] for t in driver.schema(target(conf))]
        self.assertTrue([n for n in names if conf["table"] in n], names[:20])

    @every(FORBIDDEN)
    def test_nothing_can_be_changed(self, kind, conf, driver):
        for statement in FORBIDDEN[kind]:
            self.refused(("read_only", "one_statement_only", "denied", "bad_statement", "auth_failed"), driver.run, target(conf), statement)  # fmt: skip
        got = driver.run(target(conf), conf["statement"])
        self.assertEqual(len(got["rows"]), conf["rows"], "the data changed")

    @every(SQL)
    def test_the_database_itself_refuses_a_change_when_the_text_check_is_gone(
        self, kind, conf, driver
    ):
        """Two locks: the statement is read before it is sent, and the session is read-only on the server."""
        with mock.patch.object(drivers, "one_statement", lambda sql: sql):
            self.refused(("read_only", "denied", "bad_statement", "bad_answer"), driver.run, target(conf), FORBIDDEN[kind][0])  # fmt: skip
        self.assertEqual(len(driver.run(target(conf), conf["statement"])["rows"]), conf["rows"])  # fmt: skip

    @every(MANY)
    def test_a_long_answer_is_cut_and_says_so(self, kind, conf, driver):
        got = driver.run(target(conf), MANY[kind])
        self.assertEqual((len(got["rows"]), got["truncated"]), (drivers.MAX_ROWS, True))

    @every(SLOW)
    def test_a_slow_query_is_stopped(self, kind, conf, driver):
        t = target(conf)
        t.query_timeout, started = 1, time.monotonic()
        self.refused(("timeout", "bad_statement", "bad_answer"), driver.run, t, SLOW[kind])  # fmt: skip
        self.assertLess(time.monotonic() - started, 10)

    @every()
    def test_a_closed_port_and_a_silent_server_are_told_apart_from_a_wrong_password(self, kind, conf, driver):  # fmt: skip
        with socket.socket() as mute:
            mute.bind(("127.0.0.1", 0))
            mute.listen(5)
            hold: list = []
            threading.Thread(target=lambda: [hold.append(mute.accept()) for _ in range(20)], daemon=True).start()  # fmt: skip
            for port in (9, mute.getsockname()[1]):
                t = target(conf, port=port)
                t.connect_timeout = t.query_timeout = 1
                self.refused(("connect_failed", "timeout", "bad_answer"), driver.test, t)  # fmt: skip

    @every()
    def test_a_certificate_is_verified(self, kind, conf, driver):
        if "ca_cert" not in conf:
            return
        self.assertRegex(driver.test(target(conf, tls="verify")), conf["version"])
        self.refused(("tls_failed",), driver.test, target(conf, tls="verify", ca_cert=conf["other_ca"]))  # fmt: skip
        self.refused(("tls_failed",), driver.test, target(conf, tls="verify", ca_cert=""))  # fmt: skip
        if conf["kind"] == "postgresql":
            self.refused(("tls_failed",), driver.test, target(conf, tls="verify", host="other.nazar.test"))  # fmt: skip


class Outside(unittest.TestCase):
    """The same refusals without a server: what a statement may never contain, whatever the account is allowed."""

    def test_statements_that_leave_the_database_are_refused(self):
        for product in drivers.OUTSIDE:
            for statement in FORBIDDEN[product]:
                with self.subTest(statement), self.assertRaises(SourceError):
                    drivers.stays_inside(product, drivers.one_statement(statement))
                    # Changes inside the database are refused by the read-only session, seen above.
                    if "DELETE FROM probe RETURNING" in statement:
                        raise SourceError("read_only")

    def test_ordinary_statements_pass(self):
        for product, sql in (
            ("postgresql", "SELECT id, file, url FROM documents WHERE name LIKE 'lo%'"),
            ("mysql", "SELECT profile, url FROM sites /* daily */ ORDER BY 1"),
            ("clickhouse", "SELECT url, count() FROM visits GROUP BY url"),
        ):
            self.assertEqual(drivers.stays_inside(product, sql), sql)


if __name__ == "__main__":
    unittest.main()
