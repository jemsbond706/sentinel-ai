import ipaddress
import unittest
from datetime import UTC, datetime
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import syslog_parse as sp
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app

ZERO = "00000000-0000-0000-0000-000000000000"
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


class ParseTests(unittest.TestCase):
    def test_rfc5424_with_structured_data(self):
        raw = (
            b"<165>1 2026-12-06T10:14:15.003Z fw01.example.net sshd 8710 ID47 "
            b'[exampleSDID@32473 iut="3" eventSource="App\\]x"] Failed password for root'
        )
        p = sp.parse(raw, NOW)
        self.assertEqual((p.format, p.facility, p.severity), ("rfc5424", 20, 5))
        self.assertEqual(p.hostname, "fw01.example.net")
        self.assertEqual((p.app, p.procid, p.msgid), ("sshd", "8710", "ID47"))
        self.assertEqual(
            p.event_time, datetime(2026, 12, 6, 10, 14, 15, 3000, tzinfo=UTC)
        )
        self.assertTrue(p.message.startswith("[exampleSDID@32473"))
        self.assertTrue(p.message.endswith("Failed password for root"))

    def test_rfc5424_nil_values_and_bom(self):
        p = sp.parse(b"<14>1 - - - - - - \xef\xbb\xbfhello", NOW)
        self.assertEqual(p.format, "rfc5424")
        self.assertIsNone(p.event_time)
        self.assertEqual(
            (p.hostname, p.app, p.procid, p.msgid), (None, None, None, None)
        )
        self.assertEqual(p.message, "hello")

    def test_rfc3164_with_hostname_and_tag(self):
        p = sp.parse(b"<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed", NOW)
        self.assertEqual((p.format, p.facility, p.severity), ("rfc3164", 4, 2))
        self.assertEqual((p.hostname, p.app, p.procid), ("mymachine", "su", "123"))
        self.assertEqual(p.message, "'su root' failed")
        self.assertEqual(p.event_time, datetime(2026, 10, 11, 22, 14, 15, tzinfo=UTC))

    def test_rfc3164_without_hostname(self):
        p = sp.parse(b"<13>Feb  5 17:32:18 sshd: Accepted publickey", NOW)
        self.assertIsNone(p.hostname)
        self.assertEqual(p.app, "sshd")
        self.assertEqual(p.message, "Accepted publickey")

    def test_rfc3164_year_rolls_back_for_future_dates(self):
        p = sp.parse(
            b"<13>Dec 31 23:59:59 host app: x", datetime(2027, 1, 1, 0, 5, tzinfo=UTC)
        )
        self.assertEqual(p.event_time.year, 2026)

    def test_raw_and_missing_or_invalid_pri(self):
        p = sp.parse(b"just text", NOW)
        self.assertEqual(
            (p.format, p.facility, p.severity, p.message), ("raw", 1, 5, "just text")
        )
        for raw in (b"<192>x", b"<013>x", b"<abc>x"):
            p = sp.parse(raw, NOW)
            self.assertEqual((p.format, p.facility, p.severity), ("raw", 1, 5), raw)
        cisco = sp.parse(
            b"<189>123: *Mar  1 00:00:00.123: %SYS-5-CONFIG_I: Configured", NOW
        )
        self.assertEqual((cisco.format, cisco.facility, cisco.severity), ("raw", 23, 5))
        self.assertIn("%SYS-5-CONFIG_I", cisco.message)

    def test_control_characters_and_bidi_are_neutralized(self):
        p = sp.parse(b"<13>evil\x1b[31mred\x00\nnext\xe2\x80\xaeline\x07", NOW)
        self.assertNotRegex(p.message, r"[\x00-\x08\x0a-\x1f\x7f‮]")
        self.assertIn("red", p.message)

    def test_invalid_utf8_and_markup_are_kept_as_text(self):
        p = sp.parse(b"<13>\xff\xfe<script>alert(1)</script>", NOW)
        self.assertIn("<script>", p.message)  # stored as data; React renders it as text
        self.assertIn("�", p.message)

    def test_size_is_bounded(self):
        p = sp.parse(b"<13>" + "é".encode() * 10000, NOW)
        self.assertLessEqual(len(p.message.encode()), sp.MAX_MESSAGE_BYTES)

    def test_implausible_device_time_is_ignored(self):
        self.assertIsNone(
            sp.parse(b"<13>1 2099-01-01T00:00:00Z h a - - - x", NOW).event_time
        )
        self.assertIsNone(
            sp.parse(b"<13>1 1999-01-01T00:00:00Z h a - - - x", NOW).event_time
        )
        self.assertIsNone(sp.parse(b"<13>1 not-a-time h a - - - x", NOW).event_time)
        self.assertIsNone(sp.parse(b"<13>Feb 30 10:00:00 h a: x", NOW).event_time)


class FramerTests(unittest.TestCase):
    def test_octet_counting(self):
        framer = sp.Framer()
        self.assertEqual(framer.feed(b"9 <13>hello"), [b"<13>hello"])
        self.assertEqual(framer.feed(b"5 <13>"), [])
        self.assertEqual(framer.feed(b"x3 <1>"), [b"<13>x", b"<1>"])

    def test_newline_framing_and_blank_lines(self):
        framer = sp.Framer()
        self.assertEqual(
            framer.feed(b"<13>a\n\n<13>b\r\n<13>c"), [b"<13>a", b"<13>b\r"]
        )
        self.assertEqual(framer.feed(b"\n"), [b"<13>c"])

    def test_oversized_newline_frame_is_cut_and_rest_skipped(self):
        framer = sp.Framer(limit=10)
        self.assertEqual(framer.feed(b"<13>" + b"a" * 20), [b"<13>aaaaaa"])
        self.assertEqual(framer.feed(b"bbb\n<13>ok\n"), [b"<13>ok"])

    def test_bad_octet_count_closes_connection(self):
        for data in (b"0 x", b"99999 x", b"12345678"):
            with self.assertRaises(sp.FrameError, msg=data):
                sp.Framer(limit=8192).feed(data)


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.a = sp.Source(uuid4(), uuid4(), ipaddress.ip_network("192.0.2.0/24"))
        self.b = sp.Source(uuid4(), uuid4(), ipaddress.ip_network("198.51.100.7/32"))
        self.c = sp.Source(uuid4(), uuid4(), ipaddress.ip_network("2001:db8:1::/48"))
        self.map = sp.SourceMap([self.a, self.b, self.c])

    def test_match(self):
        self.assertIs(self.map.match("192.0.2.200"), self.a)
        self.assertIs(self.map.match("198.51.100.7"), self.b)
        self.assertIs(self.map.match("2001:db8:1::5"), self.c)
        self.assertIs(self.map.match("::ffff:192.0.2.9"), self.a)
        self.assertIsNone(self.map.match("198.51.100.8"))
        self.assertIsNone(self.map.match("203.0.113.1"))
        self.assertIsNone(self.map.match("not-an-ip"))

    def test_validate_network(self):
        self.assertEqual(str(sp.validate_network(" 10.1.0.0/16 ")), "10.1.0.0/16")
        self.assertEqual(str(sp.validate_network("192.0.2.10")), "192.0.2.10/32")
        for value, code in (
            ("10.0.0.0/8", "network_too_large"),
            ("0.0.0.0/0", "network_too_large"),
            ("2001:db8::/32", "network_too_large"),
            ("0.0.0.0/32", "network_not_allowed"),
            ("224.0.0.0/24", "network_not_allowed"),
            ("255.255.255.255/32", "network_not_allowed"),
        ):
            with self.assertRaisesRegex(ValueError, code, msg=value):
                sp.validate_network(value)
        for value in ("192.0.2.1/24", "example.com", "1.2.3.4/33", ""):
            with self.assertRaises(ValueError, msg=value):
                sp.validate_network(value)

    def test_token_bucket(self):
        bucket = sp.TokenBucket(rate=2, burst=3, now=0.0)
        self.assertEqual(
            [bucket.allow(0.0) for _ in range(4)], [True, True, True, False]
        )
        self.assertTrue(bucket.allow(0.5))
        self.assertFalse(bucket.allow(0.5))
        self.assertEqual(sum(bucket.allow(100.0) for _ in range(10)), 3)


class SyslogApiTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def as_role(self, role):
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=uuid4(), role=role, username="t"
        )

    def test_requires_session(self):
        with TestClient(app) as client:
            for path in ("/syslog/sources", "/syslog/messages"):
                self.assertEqual(client.get(path).status_code, 401, path)

    def test_viewer_cannot_manage_sources(self):
        self.as_role("viewer")
        with TestClient(app) as client:
            calls = [
                client.post(
                    "/syslog/sources", json={"name": "fw", "network": "192.0.2.0/24"}
                ),
                client.patch(f"/syslog/sources/{ZERO}", json={"enabled": False}),
                client.delete(f"/syslog/sources/{ZERO}"),
            ]
            self.assertEqual([r.status_code for r in calls], [403, 403, 403])

    def test_network_rules_are_enforced_before_storage(self):
        self.as_role("admin")
        with TestClient(app) as client:
            for network, code in (
                ("10.0.0.0/8", "network_too_large"),
                ("192.0.2.1/24", "invalid_network"),
                ("224.0.0.1/32", "network_not_allowed"),
            ):
                r = client.post(
                    "/syslog/sources", json={"name": "fw", "network": network}
                )
                self.assertEqual(
                    (r.status_code, r.json()["detail"]["code"]), (422, code), network
                )
            r = client.post(
                "/syslog/sources",
                json={"name": "f", "network": "192.0.2.0/24", "note": "secret-x"},
            )
            self.assertEqual(r.status_code, 422)
            self.assertNotIn("secret-x", r.text)

    def test_message_query_bounds(self):
        self.as_role("viewer")
        with TestClient(app) as client:
            for query in (
                "severity=8",
                "severity=-1",
                "limit=501",
                "before=0",
                "q=" + "x" * 101,
            ):
                self.assertEqual(
                    client.get(f"/syslog/messages?{query}").status_code, 422, query
                )

    def test_like_pattern_escapes_wildcards(self):
        from sentinel_api.syslog_api import like_pattern

        self.assertEqual(like_pattern("50%_a\\b"), "%50\\%\\_a\\\\b%")


if __name__ == "__main__":
    unittest.main()
