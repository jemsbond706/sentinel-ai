"""Sigma evaluator, plugin manifests, normalization, one-time codes, documents, dependencies: no database."""

import io
import json
import time
import unittest
import zipfile
from uuid import uuid4

from sentinel_api import briefing, detections, documents, engine, insight, mfa, passport, sigma, twin  # fmt: skip

RULE = """title: Many blocked logins
logsource: {category: firewall}
level: high
tags: [attack.t1110, attack.credential_access]
detection:
  sel:
    category: login
    src_ip|cidr: 203.0.113.0/24
    message|contains|all: [admin, failed]
  ok:
    action: accept
  condition: sel and not ok
"""


def rule(detection: str) -> sigma.Rule:
    return sigma.Rule(f"title: t\nlogsource: {{category: firewall}}\ndetection:\n{detection}")  # fmt: skip


class Sigma(unittest.TestCase):
    def test_a_rule_matches_what_it_describes_and_nothing_else(self):
        r = sigma.Rule(RULE)
        event = {"category": "login", "src_ip": "203.0.113.7", "message": "Admin login FAILED", "action": "deny"}  # fmt: skip
        self.assertTrue(r.matches(event))
        for change in ({"src_ip": "198.51.100.1"}, {"src_ip": None}, {"src_ip": "x"}, {"message": "admin"}, {"action": "accept"}, {"category": "web"}):  # fmt: skip
            self.assertFalse(r.matches({**event, **change}), change)
        self.assertEqual(r.techniques, ["T1110"])
        self.assertEqual(r.fields, ["action", "category", "message", "src_ip"])

    def test_conditions(self):
        r = rule("  sel_a: {x: 1}\n  sel_b: {y: 2}\n  other: {z: 3}\n  condition: 1 of sel_* and not (other or sel_b)")  # fmt: skip
        self.assertTrue(r.matches({"x": 1}))
        self.assertFalse(r.matches({"x": 1, "y": 2}))
        self.assertFalse(r.matches({"x": 1, "z": 3}))
        every = rule("  a: {x: 1}\n  b: {y: 2}\n  condition: all of them")
        self.assertFalse(every.matches({"x": 1}))
        self.assertTrue(every.matches({"x": "1", "y": 2}))

    def test_values(self):
        self.assertTrue(rule("  a: {n: 'web*0?'}\n  condition: a").matches({"n": "WEB-srv-01"}))  # fmt: skip
        self.assertFalse(rule("  a: {n: 'web*0?'}\n  condition: a").matches({"n": "xweb-01"}))  # fmt: skip
        self.assertTrue(rule("  a: {n|gte: 5}\n  condition: a").matches({"n": "7"}))
        self.assertFalse(rule("  a: {n|gte: 5}\n  condition: a").matches({"n": None}))
        self.assertTrue(rule("  a: {n: null}\n  condition: a").matches({}))
        self.assertTrue(rule("  a: ['mimikatz']\n  condition: a").matches({"q": "run MimiKatz.exe"}))  # fmt: skip
        self.assertTrue(rule("  a:\n    - {x: 1}\n    - {y: 1}\n  condition: a").matches({"y": 1}))  # fmt: skip

    def test_what_is_not_understood_is_refused(self):
        for text, code in (
            ("  a: {x|base64: q}\n  condition: a", "unsupported"),
            ("  a: {x: 1}\n  condition: a and", "condition"),
            ("  a: {x: 1}\n  condition: a | count() > 5", "condition"),
            ("  a: {x: 1}\n  timeframe: 5m\n  condition: a", "unsupported"),
            ("  a: {x|re: '(a+)+$'}\n  condition: a", "regex"),
            ("  a: {x|re: '['}\n  condition: a", "regex"),
        ):
            with self.assertRaises(sigma.RuleError) as got:
                rule(text)
            self.assertEqual(got.exception.code, code, text)
        with self.assertRaises(sigma.RuleError):
            sigma.Rule("a: &a [1]\nb: [*a, *a]")

    def test_hostile_text_stays_fast(self):
        r = rule("  a: {m|contains: 'a*b*c*d'}\n  condition: a")
        begin = time.perf_counter()
        r.matches({"m": "abc" * 5000})
        self.assertLess(time.perf_counter() - begin, 1.0)

    def test_a_rule_is_proven_only_with_both_kinds_of_samples(self):
        r = sigma.Rule(RULE)
        hit = {"category": "login", "src_ip": "203.0.113.7", "message": "admin failed"}
        self.assertFalse(detections.run(r, {"positive": [hit], "negative": []})["ok"])
        self.assertTrue(detections.run(r, {"positive": [hit], "negative": [{"category": "web"}]})["ok"])  # fmt: skip
        self.assertFalse(detections.run(r, {"positive": [hit], "negative": [hit]})["ok"])  # fmt: skip


class Plugins(unittest.TestCase):
    def test_every_builtin_plugin_passes_its_own_test(self):
        self.assertGreaterEqual(len(engine.builtin()), 19)

    def test_a_wrong_manifest_is_refused(self):
        good = engine.builtin()["nazar.falco"].model_dump(by_alias=True, exclude_none=True)  # fmt: skip
        for change in ({"permissions": ["assets.write"]}, {"code": "import os"}, {"nazar": 99}, {"mode": "pull"}, {"test": {"sample": {"rule": "x"}, "expect": {"name": "y"}}}):  # fmt: skip
            with self.assertRaises(engine.HTTPException if hasattr(engine, "HTTPException") else Exception):  # fmt: skip
                engine.check_manifest({**good, **change})

    def read(self, key, body):
        m = engine.builtin()["nazar." + key]
        return [engine.normalize(m, x) for x in engine.read(m, body)]

    def test_bad_values_are_named(self):
        line = "CEF:0|A|B|1|1|n|5|src={} dpt={}"
        for src, port, code in (("999.1.1.1", 1, "bad_address"), ("192.0.2.1", 70000, "bad_port")):  # fmt: skip
            with self.assertRaises(engine.Rejected) as got:
                self.read("cef", line.format(src, port))
            self.assertEqual(got.exception.code, code)
        for body in ("<!DOCTYPE a [<!ENTITY b 'c'>]><events/>", "<a"):
            with self.assertRaises(engine.Rejected):
                self.read("xml-events", body)

    def test_times_in_every_unit(self):
        want = engine.moment("2026-01-02T03:04:05Z")
        for value in (want.timestamp(), want.timestamp() * 1000, want.timestamp() * 1e9, "2026-01-02T07:04:05+0400", "2026-01-02T03:04:05"):  # fmt: skip
            self.assertEqual(engine.moment(f"{value:.0f}" if isinstance(value, float) else value), want)  # fmt: skip

    def test_leef_2_with_its_own_separator(self):
        got = self.read("leef", "LEEF:2.0|V|P|1|Name|^|src=192.0.2.1^sev=10")
        self.assertEqual((got[0]["src_ip"], got[0]["severity"]), ("192.0.2.1", "critical"))  # fmt: skip


class Codes(unittest.TestCase):
    def test_rfc_6238_values(self):
        secret = b"12345678901234567890"
        for at, code in ((59, "287082"), (1111111109, "081804"), (2000000000, "279037")):  # fmt: skip
            self.assertEqual(mfa.code_at(secret, at // 30), code)

    def test_a_code_works_once_and_not_after_its_time(self):
        secret, at = b"12345678901234567890", 1111111109
        step = mfa.matching_step(secret, "081804", 0, at)
        self.assertEqual(step, at // 30)
        self.assertIsNone(mfa.matching_step(secret, "081804", step, at))
        self.assertIsNone(mfa.matching_step(secret, "081804", 0, at + 90))


class Papers(unittest.TestCase):
    DOC = {"title": "Ҳисобот =1+1", "subtitle": "s", "sections": [{"heading": "h", "text": ["t <b>"], "columns": ["a", "b"], "rows": [["=HYPERLINK(1)", 5], [None, "x\x00y"]]}]}  # fmt: skip

    def test_every_format_opens(self):
        from docx import Document
        from openpyxl import load_workbook
        from pptx import Presentation
        from pypdf import PdfReader

        got = {k: documents.render(self.DOC, k) for k in documents.MEDIA}
        self.assertIn("Ҳисобот", PdfReader(io.BytesIO(got["pdf"])).pages[0].extract_text())  # fmt: skip
        self.assertEqual(Document(io.BytesIO(got["docx"])).tables[0].cell(1, 0).text, "=HYPERLINK(1)")  # fmt: skip
        self.assertEqual(len(Presentation(io.BytesIO(got["pptx"])).slides), 2)
        cells = [c for r in load_workbook(io.BytesIO(got["xlsx"])).active for c in r]
        self.assertFalse([c for c in cells if c.data_type == "f"])
        self.assertIn(5, [c.value for c in cells])
        self.assertIn("'=HYPERLINK(1)", got["csv"].decode("utf-8-sig"))
        json.loads(got["json"])
        self.assertTrue(zipfile.is_zipfile(io.BytesIO(got["docx"])))

    def test_uzbek_cyrillic(self):
        for latin, want in (("Tashkilot", "Ташкилот"), ("Yo‘q", "Йўқ"), ("O‘zgarish", "Ўзгариш"), ("Ma’lumot manbalari", "Маълумот манбалари"), ("Eslatma", "Эслатма"), ("Choraklik", "Чораклик"), ("SOC", "SOC"), ("Yangi", "Янги"), ("Kecha", "Кеча"), ("Yechim", "Ечим")):  # fmt: skip
            self.assertEqual(briefing.cyrillic(latin), want)


class Twin(unittest.TestCase):
    def test_a_spare_keeps_the_service_and_its_loss_stops_it(self):
        shop, db, wan1, wan2, fw = (uuid4() for _ in range(5))
        links = [
            {"source": shop, "target": db, "alternative": None}, {"source": shop, "target": fw, "alternative": None},
            {"source": fw, "target": wan1, "alternative": "internet"}, {"source": fw, "target": wan2, "alternative": "internet"},
        ]  # fmt: skip
        need, users = twin.needs(links), twin.reverse(links)
        one = twin.spread(need, users, {wan1: "down"})
        self.assertEqual((one[fw]["state"], one[shop]["state"]), ("degraded", "degraded"))  # fmt: skip
        both = twin.spread(need, users, {wan1: "down", wan2: "down"})
        self.assertEqual((both[fw]["state"], both[shop]["state"]), ("down", "down"))
        self.assertEqual(twin.spread(need, users, {db: "degraded"})[shop]["state"], "degraded")  # fmt: skip

    def test_circles_end(self):
        a, b = uuid4(), uuid4()
        links = [{"source": a, "target": b, "alternative": None}, {"source": b, "target": a, "alternative": None}]  # fmt: skip
        self.assertEqual(len(twin.spread(twin.needs(links), twin.reverse(links), {a: "down"})), 2)  # fmt: skip


class Facts(unittest.TestCase):
    ASSET = {"open_findings": [], "findings": [], "incidents": 0, "severe_events": 0, "logging": "fresh", "monitoring": "fresh", "reachable": True, "backup": None}  # fmt: skip

    def test_too_little_is_known_so_there_is_no_score(self):
        got = passport.risk({**self.ASSET, "logging": "none"}, False)
        self.assertIsNone(got["score"])
        self.assertEqual(got["confidence"], "low")
        self.assertEqual(passport.risk(self.ASSET, True)["score"], 0)

    def test_a_critical_finding_raises_the_risk(self):
        bad = {**self.ASSET, "open_findings": [{"severity": "critical"}], "findings": [1]}  # fmt: skip
        self.assertGreater(passport.risk(bad, True)["score"], 35)

    def test_mac_addresses_are_one_whatever_the_spelling(self):
        for text in ("00-1A-2B-3C-4D-5E", "001a.2b3c.4d5e", "00:1a:2b:3c:4d:5e"):
            self.assertEqual(passport.clean_identifier("mac", text), "00:1a:2b:3c:4d:5e")  # fmt: skip


class Questions(unittest.TestCase):
    def test_the_questions_of_the_specification(self):
        for text, want in {
            "Oxirgi 24 soatda nimalar sodir bo‘ldi?": "summary",
            "Qaysi filiallarda internet uzilishi kuzatildi?": "outages",
            "Qaysi serverlardan log kelmayapti?": "silent",
            "FortiGate qurilmalarining umumiy holatini ko‘rsat.": "devices",
            "Qaysi kritik incidentlar hali yopilmagan?": "incidents",
            "Monitoring qamrovim qancha?": "coverage",
            "Qaysi qurilmalar backup qilinmagan?": "backup",
            "Qaysi servislarning uzilishi tashkilotga eng katta ta’sir ko‘rsatadi?": "impact",
            "Bugungi holatni kechagi holat bilan taqqosla.": "compare",
            "Rahbar uchun qisqacha ma’lumotnoma tayyorla.": "briefing",
            "Menga ushbu ma’lumotlarning grafiklarini yarat.": "charts",
            "Какие критические инциденты ещё не закрыты?": "incidents",
            "Which branches had an internet outage?": "outages",
            "203.0.113.7 haqida nima bor?": "address",
            "Ob-havo qanday?": "none",
            "DROP TABLE assets; --": "none",
        }.items():
            self.assertEqual(insight.intent(text), want, text)


class StandsOut(unittest.TestCase):
    def test_each_subject_names_what_matters_and_stays_silent_otherwise(self):
        from datetime import UTC, datetime, timedelta

        from sentinel_api import insight

        ago = datetime.now(UTC) - timedelta(days=9, hours=1)
        table = lambda *rows: [{"kind": "table", "rows": list(rows)}]  # noqa: E731
        codes = lambda name, blocks: [x["code"] for x in insight.stands_out(name, blocks)]  # noqa: E731  # fmt: skip
        figure = lambda now, before: {"figure": "attacks", "now": now, "before": before}  # noqa: E731  # fmt: skip
        self.assertEqual(codes("summary", table(figure(60, 10))), ["so_more"])
        self.assertEqual(codes("summary", table(figure(1, 40))), ["so_less"])
        # From zero to two is not news, and neither is a tenth more of a large number.
        self.assertEqual(codes("summary", table(figure(2, 0), figure(110, 100))), ["so_same"])  # fmt: skip
        case = {"id": "#1", "title": "x", "severity": "critical", "since": ago}
        got = insight.stands_out("incidents", table(case))
        self.assertEqual([(x["code"], x.get("days")) for x in got], [("so_critical", None), ("so_oldest", 9)])  # fmt: skip
        self.assertEqual(codes("findings", table({"title": "x", "due": ago})), ["so_late"])  # fmt: skip
        self.assertEqual(codes("devices", table({"name": "a", "status": "online"})), [])
        self.assertEqual(codes("score", table({"score": "backup", "value": None}, {"score": "health", "value": 0})), ["so_lowest", "so_unmeasured"])  # fmt: skip
        flat = [{"kind": "chart", "figure": "down", "points": [{"day": "2026-01-01", "value": 0}]}]  # fmt: skip
        self.assertEqual(codes("charts", flat), [])
        for name in insight.INTENTS:
            self.assertEqual(insight.stands_out(name, []), [], name)


if __name__ == "__main__":
    unittest.main()
