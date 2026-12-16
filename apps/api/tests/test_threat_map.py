import os
import unittest
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock
from uuid import uuid4

from sentinel_api import geoip, threat_map
from sentinel_api.inventory import Membership

FIXTURE = str(Path(__file__).with_name("fixtures") / "test-geoip.mmdb")


class FakeCursor:
    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def execute(self, sql, params=None):
        self.calls.append(params)
        self.rows = self.answers.pop(0)
        return self

    def fetchall(self):
        return self.rows

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def fake_postgres(cursor):
    class Connection:
        def cursor(self, row_factory=None):
            return cursor

    @contextmanager
    def connect():
        yield Connection()

    return connect


class GeoIpTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"GEOIP_DB_PATH": FIXTURE})
        self.env.start()
        geoip._reader = None
        geoip.lookup.cache_clear()

    def tearDown(self):
        self.env.stop()
        geoip._reader = None
        geoip.lookup.cache_clear()

    def test_public_addresses_only(self):
        place = geoip.lookup("185.220.1.9")
        self.assertEqual((place.country, place.city), ("DE", "Frankfurt"))
        for private in ("10.0.0.1", "192.168.1.1", "127.0.0.1", "not-an-ip"):
            self.assertIsNone(geoip.lookup(private))
        self.assertEqual(geoip.database_info()["type"], "GeoIP2-City")

    def test_missing_database_is_not_an_error(self):
        with mock.patch.dict(os.environ, {"GEOIP_DB_PATH": "/nonexistent.mmdb"}):
            geoip._reader = None
            geoip.lookup.cache_clear()
            self.assertIsNone(geoip.lookup("185.220.1.9"))
            self.assertIsNone(geoip.database_info())

    def test_home_place(self):
        with mock.patch.dict(os.environ, {"NAZAR_MAP_HOME": "Samarqand, 39.65, 66.96"}):
            self.assertEqual(
                threat_map.home(), {"name": "Samarqand", "lat": 39.65, "lon": 66.96}
            )
        for bad in ("", "x", "a,100,1", "a,b,c"):
            with mock.patch.dict(os.environ, {"NAZAR_MAP_HOME": bad}):
                self.assertEqual(threat_map.home()["name"], "Tashkent")

    def test_feed_counts_places_and_keeps_tenant(self):
        org = uuid4()
        member = Membership(actor_id=uuid4(), username="u", org_id=org, role="viewer")
        now = datetime.now(UTC)
        threat_map._aggregates.clear()
        cursor = FakeCursor(
            [
                [{"id": 7}],  # the newest event id
                # Totals over the whole window: more than the listed sources (a capped, sampled list).
                [{"total": 10, "critical": 5, "high": 3, "medium": 1, "low": 1}],
                [
                    {
                        "ip": "185.220.1.9",
                        "severity": "critical",
                        "country": "Germany",
                        "events": 5,
                    },
                    {
                        "ip": "10.1.1.1",
                        "severity": "high",
                        "country": None,
                        "events": 2,
                    },
                    {
                        "ip": "203.0.113.9",
                        "severity": "medium",
                        "country": "Narnia",
                        "events": 1,
                    },
                ],
                [
                    {
                        "ip": "10.0.0.5",
                        "name": "core-fw",
                        "events": 8,
                        "serious": 7,
                        "blocked": 6,
                    }
                ],
                [
                    {
                        "id": 7,
                        "occurred_at": now,
                        "severity": "critical",
                        "name": "SSH brute force",
                        "action": "blocked",
                        "ip": "185.220.1.9",
                        "dst_port": 22,
                        "src_country": "Germany",
                    },
                    {
                        "id": 6,
                        "occurred_at": now,
                        "severity": "high",
                        "name": "Scan",
                        "action": None,
                        "ip": "10.1.1.1",
                        "dst_port": None,
                        "src_country": None,
                    },
                ],
            ]
        )
        with mock.patch.object(threat_map, "connect_postgres", fake_postgres(cursor)):
            feed = threat_map.geo(member, hours=24, since=0)
        self.assertTrue(all(call["o"] == org for call in cursor.calls))
        self.assertEqual(
            feed["totals"],
            {
                "total": 10,
                "unlocated": 5,
                "critical": 5,
                "high": 3,
                "medium": 1,
                "low": 1,
            },
        )
        self.assertTrue(feed["sampled"])
        # With a database, a source it cannot place is unknown: "Narnia" never sits next to a country code.
        self.assertEqual([c["country"] for c in feed["countries"]], ["DE", "—"])
        self.assertEqual(
            [e["id"] for e in feed["events"]], [7]
        )  # the private source is never placed
        self.assertEqual((feed["events"][0]["country"], feed["last_id"]), ("DE", 7))
        self.assertEqual(feed["targets"][0]["name"], "core-fw")

        # Nothing new: the next poll reuses the aggregates and asks only for new events.
        cursor.answers = [[{"id": 7}], []]
        with mock.patch.object(threat_map, "connect_postgres", fake_postgres(cursor)):
            again = threat_map.geo(member, hours=24, since=7)
        self.assertEqual(len(cursor.calls), 7)
        self.assertEqual((again["totals"]["total"], again["last_id"]), (10, 7))

        # A new event once the shortest reuse time has passed: the aggregates are made again.
        key = (str(org), 24)
        made, newest, summary = threat_map._aggregates[key]
        threat_map._aggregates[key] = (
            made - threat_map.AGGREGATE_MIN_SECONDS,
            newest,
            summary,
        )
        cursor.answers = [
            [{"id": 8}],
            [{"total": 11, "critical": 6, "high": 3, "medium": 1, "low": 1}],
            [],
            [],
            [],
        ]
        with mock.patch.object(threat_map, "connect_postgres", fake_postgres(cursor)):
            fresh = threat_map.geo(member, hours=24, since=7)
        self.assertEqual(fresh["totals"]["total"], 11)
        self.assertTrue(all(call["o"] == org for call in cursor.calls))

    def test_without_a_database_the_firewall_country_is_used(self):
        with mock.patch.dict(os.environ, {"GEOIP_DB_PATH": "/nonexistent.mmdb"}):
            geoip._reader = None
            geoip.lookup.cache_clear()
            summary = threat_map.summarize(
                {"total": 3, "critical": 0, "high": 0, "medium": 3, "low": 0},
                [
                    {
                        "ip": "185.220.1.9",
                        "severity": "medium",
                        "country": "Germany",
                        "events": 3,
                    }
                ],
            )
        self.assertEqual(summary["countries"][0]["country"], "Germany")
        self.assertEqual(
            (summary["totals"]["unlocated"], summary["sampled"]), (3, False)
        )


if __name__ == "__main__":
    unittest.main()
