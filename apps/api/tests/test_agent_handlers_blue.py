"""What the Blue Team agents of agent_handlers_blue.py conclude from given records.

Fixtures, not a live system: every judge is shown an ordinary day, nothing at all, a bad day and old data. The SQL is
not run here (there is no database in these tests); what is proved about a `read` is that it only asks, names the
organization in every question and hands over as many values as it has placeholders.
"""

import copy
import inspect
import re
import string
import unittest
from datetime import timedelta
from uuid import uuid4

# agent_handlers first: the blue module takes it in at its own end, as grc_agents does.
from sentinel_api import agent_handlers, agent_words, agent_words_blue, grc_words
from sentinel_api import agent_handlers_blue as b
from sentinel_api.agent_registry import OUTPUT_SCHEMA
from sentinel_api.agent_words import LANGS, output

try:  # `discover -s tests` puts this directory on the path; `-m unittest tests.test_agent_handlers_blue` does not.
    from test_agent_handlers import END, START, Case
except ImportError:  # pragma: no cover
    from tests.test_agent_handlers import END, START, Case

MIN, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
W = agent_words_blue.W
KEYS = ("B04", "B05", "B07", "B16", "B17", "B18", "B19", "B21", "B24", "B26", "B27", "B28")  # fmt: skip
WRITES = re.compile(r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|COPY|CALL)\b")  # fmt: skip
# Catalogues shared by every organization: the only tables a question may name without naming the organization.
SHARED = ("attack_tactics",)


def fields(text: str) -> set[str]:
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


# ---------- records ----------


def group(**changes) -> dict:
    return {"id": uuid4(), "seq": 7, "state": "new", "severity": "medium", "origin": "live", "last_at": END - HOUR, "signals": 1, "records": 4, "sources": 1, "joined": 0, **changes}  # fmt: skip


def sensor(plugin="suricata-eve", **changes) -> dict:
    return {"id": uuid4(), "name": plugin, "plugin_id": plugin, "last_ok_at": END - 5 * MIN, "failures": 0, **changes}  # fmt: skip


def event(plugin="suricata-eve", **changes) -> dict:
    return {"plugin_id": plugin, "name": "ET SCAN", "severity": "low", "device": "sensor-1", "subject": None, "src": "203.0.113.9", "dst": "10.0.0.5", "n": 3, "id": 41, "last": END - HOUR, **changes}  # fmt: skip


def case(**changes) -> dict:
    return {"id": uuid4(), "seq": 3, "title": "203.0.113.9", "stage": "investigating", "origin": "auto", "owner_id": uuid4(), "due_at": END + DAY, "paused_at": None, "reopened_at": None,
            "touched": END - HOUR, "root": None, "telemetry": "live", "notes": 2, "evidence": 1, **changes}  # fmt: skip


def incident(**changes) -> dict:
    return {"id": uuid4(), "seq": 5, "title": "Phishing", "severity": "medium", "status": "investigating", "techniques": ["T1566"], "updated_at": END - HOUR, **changes}  # fmt: skip


CATALOGUE = {
    "tactics": [{"id": "TA0001", "name": "Initial Access", "ord": 2}, {"id": "TA0002", "name": "Execution", "ord": 3}, {"id": "TA0008", "name": "Lateral Movement", "ord": 9}],
    "techniques": [{"id": "T1566", "name": "Phishing", "tactics": ["TA0001"]}, {"id": "T1204", "name": "User Execution", "tactics": ["TA0002"]}, {"id": "T1021", "name": "Remote Services", "tactics": ["TA0008"]}],
    "catalogue": "attack",
}  # fmt: skip


def chain(found: list[dict], untagged=0, **more) -> dict:
    return {"incidents": found, "untagged": untagged, **CATALOGUE, **more}


def origin(ip="203.0.113.9", n=9, country="NL", data=None, **changes) -> dict:
    return {"ip": ip, "n": n, "country": country, "data": data, "fetched_at": END - DAY if data else None, **changes}  # fmt: skip


def origins(top: list[dict], nameless=0, newest=END - HOUR) -> dict:
    by: dict = {}
    for s in top:
        by.setdefault(s["country"] or "", []).append(s)
    return {
        "totals": {"n": sum(s["n"] for s in top) + nameless, "nameless": nameless, "newest": newest},
        "countries": [{"country": k, "n": sum(s["n"] for s in v), "addresses": len(v)} for k, v in by.items()],
        "top": top,
    }  # fmt: skip


def analysed(**changes) -> dict:
    return {"id": uuid4(), "seq": 2, "file_name": "invoice.pdf", "file_type": "pdf", "sha256": "a" * 64, "verdict": "clean", "score": 4, "created_at": END - HOUR, "iocs": 0, **changes}  # fmt: skip


def planned(playbook="phishing", done=2, **changes) -> dict:
    return {"id": uuid4(), "seq": 9, "title": "Phishing", "severity": "medium", "status": "open", "updated_at": END - HOUR, "playbook": playbook, "done": done if playbook else None,
            "started_at": END - 2 * HOUR if playbook else None, **changes}  # fmt: skip


def closed(lesson=True, improve=True, **changes) -> dict:
    return {"id": uuid4(), "seq": 4, "title": "Malware on a workstation", "severity": "medium", "at": END - 3 * DAY, "lesson_at": END - 2 * DAY if lesson else None, "improve": improve if lesson else None, **changes}  # fmt: skip


def backup(age=DAY, ok=True, **changes) -> dict:
    return {"id": uuid4(), "name": "db-1", "simulated": False, "last_backup_at": None if age is None else END - age, "last_backup_ok": ok, **changes}  # fmt: skip


def rule(**changes) -> dict:
    return {"id": uuid4(), "title": "Brute force", "state": "active", "version": 3, "tested_version": 3, "tested_at": END - DAY, "test_ok": True, "owner_id": uuid4(), "updated_at": END - DAY, "positive": 2, "negative": 2, **changes}  # fmt: skip


def device(**changes) -> dict:
    return {"id": uuid4(), "name": "srv-1", "address": "10.0.0.5", "kind": "server", "simulated": False, "unit_id": uuid4(), "owner_id": uuid4(), "criticality": 2, "duplicate_of": None, "updated_at": END - DAY, **changes}  # fmt: skip


def service(**changes) -> dict:
    return {"id": uuid4(), "name": "Billing", "kind": "service", "criticality": 3, "owner_id": uuid4(), **changes}  # fmt: skip


def audit(age=DAY, verdict="solid", **changes) -> dict:
    return {"id": uuid4(), "seq": 6, "name": "fw-1 policy", "control_kind": "firewall", "asset_id": uuid4(), "rule_count": 40, "verdict": verdict, "score": 90, "created_at": END - age, "findings": 0, **changes}  # fmt: skip


NO_SENSOR = {"sensors": [], "events": []}
MASKED = {"proxycheck": {"vpn": True, "proxy": False, "tor": False, "hosting": True}, "abuseipdb": {"error": "quota"}}  # fmt: skip

# key -> the four days every judge is shown. (data, start) where the period is not the usual 24 hours.
DAYS: dict[str, dict] = {
    "B04": {
        "ordinary": {"groups": [group(signals=3, sources=2, joined=2), group()], "reasons": [{"reason": "same_target", "n": 2}], "incidents": [{"id": uuid4(), "seq": 8, "title": "Attack from 203.0.113.9"}], "newest": END - HOUR},
        "empty": {"groups": [], "reasons": [], "incidents": [], "newest": None},
        "bad": {"groups": [group(signals=5, sources=3, joined=4, severity="high"), group(severity="critical")], "reasons": [{"reason": "common_cause", "n": 4}], "incidents": [], "newest": END - MIN},
        "stale": {"groups": [], "reasons": [], "incidents": [], "newest": END - 3 * DAY},
    },
    "B05": {
        "ordinary": {"sensors": [sensor(), sensor("zeek-notice")], "events": [event(), event("zeek-notice", name="Scan::Port_Scan", id=42)]},
        "empty": NO_SENSOR,
        "bad": {"sensors": [sensor(failures=3)], "events": [event(src="10.0.0.7", dst="10.0.0.5", severity="high", name="ET LATERAL SMB"), event(severity="critical", id=43)]},
        "stale": {"sensors": [sensor(last_ok_at=END - 3 * DAY)], "events": []},
    },
    "B07": {
        "ordinary": {"sensors": [sensor("wazuh-alerts")], "events": [event("wazuh-alerts", name="sshd: login", device="srv-1"), event("osquery-results", name="processes", device=None, id=44)]},
        "empty": NO_SENSOR,
        "bad": {"sensors": [sensor("wazuh-alerts", failures=1)], "events": [event("wazuh-alerts", name="Rootkit", severity="critical", device="srv-1", subject="root", id=45), event("wazuh-alerts", name="New user", device="srv-1", id=46),
                                                                            event("wazuh-alerts", name="sudo", device="srv-1", id=47)]},
        "stale": {"sensors": [sensor("osquery-results", last_ok_at=None)], "events": []},
    },
    "B16": {
        "ordinary": {"open": [case(), case(root="asset:fw-1", stage="triaged")], "opened": 2, "closed": 1},
        "empty": {"open": [], "opened": 0, "closed": 0},
        "bad": {"open": [case(due_at=END - DAY, owner_id=None), case(notes=0, evidence=0, stage="waiting_evidence", reopened_at=END - HOUR)], "opened": 2, "closed": 0},
        "stale": {"open": [case(touched=END - 10 * DAY)], "opened": 0, "closed": 0},
    },
    "B17": {
        "ordinary": chain([incident(), incident(techniques=["T1566", "T1204"], status="resolved")]),
        "empty": chain([], untagged=3),
        "bad": chain([incident(techniques=["T1566", "T1204.002", "T1021", "T9999"], severity="critical")], untagged=2, catalogue="builtin"),
        "stale": chain([incident(updated_at=END - 10 * DAY)]),
    },
    "B18": {
        "ordinary": origins([origin(data={"proxycheck": {"vpn": False}}), origin("198.51.100.4", 3, "DE", {"ipapi": {"country": "DE"}})]),
        "empty": origins([], newest=None),
        "bad": origins([origin(data=MASKED), origin("10.0.0.9", 5, None), origin("192.0.2.77", 2, None)], nameless=4),
        "stale": (origins([origin(data={"proxycheck": {"vpn": False}})], newest=END - 2 * DAY), END - 3 * DAY),
    },
    "B19": {
        "ordinary": {"files": [analysed(), analysed(file_name="setup.exe", sha256="b" * 64)], "repeats": [], "newest": END - HOUR},
        "empty": {"files": [], "repeats": [], "newest": None},
        "bad": {"files": [analysed(verdict="malicious", score=92, iocs=2, sha256="c" * 64), analysed(verdict="suspicious", score=55, sha256="d" * 64)], "repeats": [{"sha256": "c" * 64, "n": 3}], "newest": END - HOUR},
        "stale": {"files": [], "repeats": [], "newest": END - 60 * DAY},
    },
    "B21": {
        "ordinary": {"rows": [planned(), planned(playbook=None, severity="low")]},
        "empty": {"rows": []},
        "bad": {"rows": [planned(playbook=None, severity="critical"), planned(done=0, started_at=END - 3 * DAY), planned(playbook="house_rules", done=1)]},
        "stale": {"rows": [planned(updated_at=END - 10 * DAY)]},
    },
    "B24": {
        "ordinary": {"closed": [closed(), closed(improve=False)], "backups": [backup()], "repairs": [{"state": "recovered", "n": 2}]},
        "empty": {"closed": [], "backups": [], "repairs": []},
        "bad": {"closed": [closed(lesson=False, severity="critical"), closed(lesson=False)], "backups": [backup(ok=False), backup(age=None, ok=None), backup()], "repairs": [{"state": "failed", "n": 1}]},
        "stale": {"closed": [closed()], "backups": [backup(age=10 * DAY)], "repairs": []},
    },
    "B26": {
        "ordinary": {"rules": [rule(), rule(state="draft"), rule(state="draft", tested_version=None, test_ok=None), rule(state="disabled")]},
        "empty": {"rules": []},
        "bad": {"rules": [rule(test_ok=False), rule(tested_version=2), rule(negative=0, owner_id=None)]},
        "stale": {"rules": [rule(tested_at=END - 60 * DAY)]},
    },
    "B27": {
        "ordinary": {"assets": [device(), device(name="sw-1", kind="switch")], "services": [service()]},
        "empty": {"assets": [], "services": []},
        "bad": {"assets": [device(owner_id=None, criticality=4), device(unit_id=None, owner_id=None, criticality=None), device(duplicate_of=uuid4())], "services": [service(owner_id=None)]},
        "stale": {"assets": [device(updated_at=END - 200 * DAY)], "services": []},
    },
    "B28": {
        "ordinary": {"audits": [audit(), audit(control_kind="waf", name="waf-1")], "unaudited": []},
        "empty": {"audits": [], "unaudited": []},
        "bad": {"audits": [audit(verdict="critical", score=20, findings=7), audit(verdict="weak", score=60, findings=2), audit(age=120 * DAY)], "unaudited": [{"id": uuid4(), "name": "fw-2"}]},
        "stale": {"audits": [audit(age=120 * DAY)], "unaudited": []},
    },
}  # fmt: skip
BAD = {"B04": "high", "B05": "high", "B07": "critical", "B16": "high", "B17": "high", "B18": "medium", "B19": "high", "B21": "critical", "B24": "high", "B26": "high", "B27": "high", "B28": "critical"}  # fmt: skip


class Sound(Case):
    def judged(self, key: str, day) -> dict:
        data, start = day if isinstance(day, tuple) else (day, START)
        found = b.HANDLERS[key][1](data, start, END)
        self.sound(found)
        return found

    def sound(self, found: dict) -> None:
        """The contract Case.sound() holds every answer to, read against the words of this module."""
        self.assertEqual(set(found), set(OUTPUT_SCHEMA["required"]))
        self.assertIn(found["status"], ("ok", "evidence_insufficient"))
        self.assertIn(found["severity"], agent_handlers.ORDER)
        self.assertTrue(0 <= found["confidence"] <= 1)
        self.assertEqual(found["proposed_actions"], [])
        self.assertFalse(found["approval_needed"])
        for line in (found["summary"], *found["facts"], *found["hypotheses"]):
            self.assertIn(line["code"], W, line["code"])
            for at, lang in enumerate(LANGS):
                # Every placeholder of the sentence was handed over: a missing one would raise here.
                text = W[line["code"]][at].format(**line["params"])
                self.assertNotIn("{", text, (line["code"], lang))
            for ref in line["refs"]:
                self.assertEqual(set(ref), {"kind", "id", "label"})
                self.assertTrue(ref["id"] and ref["label"], line["code"])
            if "tag" in line:
                self.assertIn(line["tag"], ("open", "blind"))
        for code in (*found["missing_data"], *found["recommendations"]):
            self.assertIn(code, W, code)
        if found["status"] == "evidence_insufficient":
            self.assertTrue(found["missing_data"])
            self.assertLessEqual(found["confidence"], 0.5)
        self.assertEqual(set(output(found, "uz")), set(found))

    def said(self, found: dict) -> set[str]:
        return {line["code"] for line in (found["summary"], *found["facts"], *found["hypotheses"])} | set(found["missing_data"]) | set(found["recommendations"])  # fmt: skip

    def fact(self, found: dict, code: str) -> dict:
        return next(line for line in (*found["facts"], *found["hypotheses"]) if line["code"] == code)  # fmt: skip


class Blue(Sound):
    # ---------- every agent, the same four days ----------

    def test_every_agent_is_shown_the_four_days(self):
        self.assertEqual(set(b.HANDLERS), set(KEYS))
        self.assertEqual(set(DAYS), set(KEYS))
        for key in KEYS:
            self.assertEqual(set(DAYS[key]), {"ordinary", "empty", "bad", "stale"}, key)

    def test_an_ordinary_day_is_an_answer_with_facts(self):
        for key in KEYS:
            found = self.judged(key, DAYS[key]["ordinary"])
            self.assertEqual(found["status"], "ok", key)
            self.assertTrue(found["facts"], key)
            self.assertFalse(found["freshness"]["stale"], key)
            self.assertNotIn(found["severity"], ("high", "critical"), key)
            self.assertFalse(found["demo"], key)

    def test_nothing_at_all_is_never_a_calm_answer(self):
        for key in KEYS:
            found = self.judged(key, DAYS[key]["empty"])
            self.assertEqual(found["status"], "evidence_insufficient", key)
            self.assertTrue(found["missing_data"], key)
            self.assertLessEqual(found["confidence"], 0.5, key)
            self.assertEqual(found["hypotheses"], [], key)

    def test_a_bad_day_is_serious_and_names_its_records(self):
        for key in KEYS:
            found = self.judged(key, DAYS[key]["bad"])
            self.assertEqual(
                (found["status"], found["severity"]), ("ok", BAD[key]), key
            )
            self.assertTrue(any(line["refs"] for line in (*found["facts"], *found["hypotheses"])), key)  # fmt: skip

    def test_old_data_is_shown_as_old(self):
        for key in KEYS:
            found = self.judged(key, DAYS[key]["stale"])
            self.assertTrue(found["freshness"]["stale"], key)

    def test_no_judge_changes_what_it_was_given_and_the_same_records_give_the_same_answer(
        self,
    ):
        for key in KEYS:
            for name, day in DAYS[key].items():
                before = copy.deepcopy(day)
                first, second = self.judged(key, day), self.judged(key, day)
                self.assertEqual(day, before, (key, name))
                self.assertEqual(first, second, (key, name))

    # ---------- each agent's own question ----------

    def test_b04_counts_what_was_joined_and_keeps_single_signals_apart(self):
        found = self.judged("B04", DAYS["B04"]["ordinary"])
        self.assertEqual(
            found["summary"]["params"], {"groups": 2, "joined": 1, "mixed": 1}
        )
        self.assertEqual(self.fact(found, "b04.totals")["params"], {"groups": 2, "signals": 4, "records": 8})  # fmt: skip
        self.assertEqual(self.fact(found, "b04.alone")["params"]["n"], 1)
        self.assertEqual(
            self.fact(found, "b04.incidents")["refs"][0]["kind"], "incident"
        )
        # The critical group of the bad day is a single signal: nothing was correlated in it, so it does not set the level.
        self.assertEqual(self.judged("B04", DAYS["B04"]["bad"])["severity"], "high")

    def test_b04_synthetic_groups_are_marked_as_a_drill(self):
        day = {**DAYS["B04"]["ordinary"], "groups": [group(origin="synthetic", signals=2)]}  # fmt: skip
        self.assertTrue(self.judged("B04", day)["demo"])

    def test_b05_inner_sessions_are_a_guess_and_netflow_is_always_missing(self):
        found = self.judged("B05", DAYS["B05"]["bad"])
        self.assertEqual([line["code"] for line in found["hypotheses"]], ["b05.inside"])
        self.assertNotIn("b05.inside", [line["code"] for line in found["facts"]])
        self.assertEqual(found["missing_data"], ["netflow_not_collected", "network_sensor_failing"])  # fmt: skip
        self.assertEqual(found["recommendations"], ["review_inner_sessions"])
        for name in ("ordinary", "empty", "stale"):
            self.assertIn("netflow_not_collected", self.judged("B05", DAYS["B05"][name])["missing_data"], name)  # fmt: skip

    def test_b05_a_live_sensor_that_raised_nothing_is_an_answer(self):
        found = self.judged("B05", {"sensors": [sensor()], "events": []})
        self.assertEqual((found["status"], found["summary"]["code"], found["severity"]), ("ok", "b05.quiet", "information"))  # fmt: skip

    def test_b07_builds_the_timeline_latest_first_and_points_at_the_host(self):
        day = copy.deepcopy(DAYS["B07"]["bad"])
        day["events"].append(event("wazuh-alerts", name="Malware", severity="high", device="pc-9", id=48, last=END - 5 * MIN))  # fmt: skip
        found = self.judged("B07", day)
        self.assertEqual([r["id"] for r in self.fact(found, "b07.timeline")["refs"]], ["48", "45"])  # fmt: skip
        # srv-1 has a critical alert and three kinds of activity; pc-9 has one alert only.
        self.assertEqual(self.fact(found, "b07.hot")["params"]["n"], 1)
        self.assertEqual(self.fact(found, "b07.accounts")["params"]["n"], 1)
        self.assertIn("windows_events_not_collected", found["missing_data"])

    def test_b07_events_without_a_host_are_said(self):
        found = self.judged("B07", DAYS["B07"]["ordinary"])
        self.assertEqual(self.fact(found, "b07.nameless")["params"]["n"], 3)
        self.assertEqual(self.fact(found, "b07.totals")["params"]["hosts"], 1)

    def test_b16_the_root_cause_stays_a_guess(self):
        found = self.judged("B16", DAYS["B16"]["ordinary"])
        self.assertEqual([line["code"] for line in found["hypotheses"]], ["b16.root"])
        self.assertEqual(found["severity"], "information")

    def test_b16_names_overdue_bare_and_waiting_cases(self):
        found = self.judged("B16", DAYS["B16"]["bad"])
        self.assertEqual(found["summary"]["params"], {"n": 2, "overdue": 1, "bare": 1})
        self.assertLessEqual({"b16.overdue", "b16.unowned", "b16.bare", "b16.waiting_evidence", "b16.reopened"}, self.said(found))  # fmt: skip
        self.assertEqual(found["missing_data"], ["cases_without_evidence"])

    def test_b16_a_paused_case_is_not_overdue_and_closed_work_is_an_answer(self):
        found = self.judged("B16", {"open": [case(due_at=END - DAY, paused_at=END - 2 * DAY)], "opened": 0, "closed": 0})  # fmt: skip
        self.assertNotIn("b16.overdue", self.said(found))
        found = self.judged("B16", {"open": [], "opened": 1, "closed": 1})
        self.assertEqual((found["status"], found["summary"]["code"]), ("ok", "b16.all_closed"))  # fmt: skip

    def test_b17_orders_tactics_by_the_catalogue_and_calls_the_chain_assumed(self):
        found = self.judged("B17", DAYS["B17"]["bad"])
        self.assertEqual(self.fact(found, "b17.tactics")["params"]["tactics"], "Initial Access → Execution → Lateral Movement")  # fmt: skip
        self.assertEqual(self.fact(found, "b17.chain")["params"]["steps"], 3)
        self.assertNotIn("b17.chain", [line["code"] for line in found["facts"]])
        # The sub-technique is read through its parent; the id nobody knows is named, not placed.
        self.assertEqual(self.fact(found, "b17.unknown")["params"], {"n": 1, "ids": "T9999"})  # fmt: skip
        self.assertEqual(found["missing_data"], ["events_carry_no_technique", "attack_catalogue_not_loaded", "incidents_without_techniques"])  # fmt: skip

    def test_b17_a_chain_of_a_resolved_incident_does_not_raise_the_level(self):
        found = self.judged("B17", DAYS["B17"]["ordinary"])
        self.assertEqual((found["severity"], found["summary"]["params"]["chains"]), ("low", 1))  # fmt: skip

    def test_b18_never_names_a_person_and_keeps_masks_as_a_guess(self):
        found = self.judged("B18", DAYS["B18"]["bad"])
        self.assertIn("b18.address_is_not_person", [line["code"] for line in found["facts"]])  # fmt: skip
        masked = self.fact(found, "b18.masked")
        self.assertEqual((masked["params"]["n"], masked["refs"][0]["label"]), (1, "203.0.113.9 · NL · 9 · hosting/vpn"))  # fmt: skip
        self.assertEqual(self.fact(found, "b18.inner")["params"]["n"], 1)
        self.assertEqual(self.fact(found, "b18.looked_up")["params"], {"n": 1, "of": 2})
        self.assertEqual(found["missing_data"], ["source_address_missing", "sources_not_looked_up", "country_unknown"])  # fmt: skip
        self.assertLessEqual(found["confidence"], 0.6)

    def test_b18_a_lookup_that_failed_proves_no_mask(self):
        self.assertEqual(b.masks({"a": {"error": "quota", "vpn": True}, "b": "text", "c": {"vpn": 1}}), [])  # fmt: skip
        self.assertEqual(b.masks(None), [])
        self.assertEqual(b.masks({"a": {"tor": True}, "b": {"proxy": True}}), ["proxy", "tor"])  # fmt: skip

    def test_b19_a_clean_day_is_not_called_safe(self):
        found = self.judged("B19", DAYS["B19"]["ordinary"])
        self.assertEqual((found["severity"], found["missing_data"]), ("information", ["dynamic_analysis_not_available"]))  # fmt: skip
        self.assertIn("b19.static_only", self.said(found))

    def test_b19_names_malicious_files_matches_and_repeats(self):
        found = self.judged("B19", DAYS["B19"]["bad"])
        self.assertEqual(found["summary"]["params"], {"n": 2, "malicious": 1, "suspicious": 1})  # fmt: skip
        self.assertEqual(self.fact(found, "b19.malicious")["refs"][0]["kind"], "malware_analysis")  # fmt: skip
        self.assertEqual(self.fact(found, "b19.known_indicators")["params"]["n"], 1)
        self.assertEqual(self.fact(found, "b19.repeated")["params"]["n"], 1)
        self.assertEqual(found["recommendations"], ["contain_malicious_file"])

    def test_b21_one_incident_with_two_playbooks_is_one_incident(self):
        one = uuid4()
        found = self.judged("B21", {"rows": [planned(id=one), planned(id=one, playbook="malware", done=0)]})  # fmt: skip
        self.assertEqual(
            found["summary"]["params"], {"n": 1, "without": 0, "urgent": 0}
        )
        self.assertEqual(found["severity"], "information")

    def test_b21_counts_steps_from_the_playbooks_nazar_knows(self):
        from sentinel_api.playbooks import PLAYBOOKS

        found = self.judged("B21", DAYS["B21"]["bad"])
        self.assertEqual(self.fact(found, "b21.progress")["params"]["total"], len(PLAYBOOKS["phishing"]["steps"]))  # fmt: skip
        self.assertEqual(self.fact(found, "b21.unknown_playbook")["params"]["names"], "house_rules")  # fmt: skip
        self.assertEqual((self.fact(found, "b21.urgent")["params"]["n"], self.fact(found, "b21.idle")["params"]["n"]), (1, 1))  # fmt: skip
        self.assertIn("b21.people_act", self.said(found))

    def test_b24_a_backup_is_never_called_a_restore(self):
        for name in ("ordinary", "empty", "bad", "stale"):
            self.assertIn("restore_test_not_recorded", self.judged("B24", DAYS["B24"][name])["missing_data"], name)  # fmt: skip

    def test_b24_counts_lessons_and_backups_apart(self):
        found = self.judged("B24", DAYS["B24"]["bad"])
        self.assertEqual(
            found["summary"]["params"], {"unwritten": 2, "failed": 1, "old": 1}
        )
        self.assertEqual(self.fact(found, "b24.unwritten")["params"], {"n": 2, "serious": 1})  # fmt: skip
        self.assertEqual(self.fact(found, "b24.backups")["params"], {"n": 3, "good": 1})
        self.assertEqual(found["recommendations"], ["write_lessons", "check_failed_backups"])  # fmt: skip
        found = self.judged("B24", DAYS["B24"]["ordinary"])
        self.assertEqual((found["severity"], self.fact(found, "b24.no_improvement")["params"]["n"]), ("low", 1))  # fmt: skip

    def test_b24_only_drill_devices_is_a_drill(self):
        self.assertTrue(self.judged("B24", {"closed": [], "backups": [backup(simulated=True)], "repairs": []})["demo"])  # fmt: skip

    def test_b26_a_rule_changed_after_its_test_is_untested(self):
        found = self.judged("B26", DAYS["B26"]["bad"])
        self.assertEqual(found["summary"]["params"], {"active": 3, "proven": 1, "failing": 1, "untested": 1})  # fmt: skip
        self.assertLessEqual({"b26.failing", "b26.untested", "b26.one_sided", "b26.unowned"}, self.said(found))  # fmt: skip

    def test_b26_drafts_alone_prove_nothing_and_a_ready_draft_is_only_named(self):
        found = self.judged("B26", {"rules": [rule(state="draft")]})
        self.assertEqual((found["status"], found["missing_data"]), ("evidence_insufficient", ["no_active_detection_rule"]))  # fmt: skip
        found = self.judged("B26", DAYS["B26"]["ordinary"])
        self.assertEqual(self.fact(found, "b26.drafts")["params"], {"n": 2, "ready": 1})
        self.assertEqual(found["proposed_actions"], [])

    def test_b27_says_every_time_that_nothing_was_scanned(self):
        for name in ("ordinary", "empty", "bad", "stale"):
            self.assertIn("network_services_not_scanned", self.judged("B27", DAYS["B27"][name])["missing_data"], name)  # fmt: skip

    def test_b27_names_ownerless_devices_and_services(self):
        found = self.judged("B27", DAYS["B27"]["bad"])
        self.assertEqual(found["summary"]["params"], {"n": 3, "ownerless": 2, "critical": 1})  # fmt: skip
        self.assertLessEqual({"b27.critical_ownerless", "b27.no_unit", "b27.unrated", "b27.duplicates", "b27.services_ownerless"}, self.said(found))  # fmt: skip
        self.assertTrue(self.judged("B27", {"assets": [device(simulated=True)], "services": []})["demo"])  # fmt: skip

    def test_b28_an_old_audit_counts_for_nothing(self):
        found = self.judged("B28", DAYS["B28"]["stale"])
        self.assertEqual((found["status"], found["summary"]["params"]["n"]), ("evidence_insufficient", 0))  # fmt: skip
        self.assertIn("configuration_audit_old", found["missing_data"])

    def test_b28_is_not_a_cis_run_and_names_what_was_never_audited(self):
        found = self.judged("B28", DAYS["B28"]["bad"])
        self.assertEqual(found["summary"]["params"], {"n": 2, "critical": 1, "weak": 1, "old": 1})  # fmt: skip
        self.assertIn("b28.uploaded_file", self.said(found))
        self.assertEqual(self.fact(found, "b28.unaudited")["refs"][0]["kind"], "asset")
        self.assertEqual(self.fact(found, "b28.audits")["params"]["findings"], 9)
        found = self.judged("B28", {"audits": [], "unaudited": [{"id": uuid4(), "name": "fw-2"}]})  # fmt: skip
        self.assertEqual((found["status"], [line["code"] for line in found["facts"]]), ("evidence_insufficient", ["b28.unaudited"]))  # fmt: skip


class Words(Sound):
    def test_every_word_has_three_languages_with_the_same_placeholders(self):
        for code, texts in W.items():
            self.assertEqual(len(texts), 3, code)
            self.assertTrue(all(isinstance(t, str) and t.strip() for t in texts), code)
            self.assertEqual(fields(texts[0]), fields(texts[1]), code)
            self.assertEqual(fields(texts[0]), fields(texts[2]), code)

    def test_no_code_takes_the_place_of_an_existing_one(self):
        # Holds before and after the integrator merges these words into agent_words.W.
        written = inspect.getsource(agent_words) + inspect.getsource(grc_words)
        for code, texts in W.items():
            self.assertNotIn(f'"{code}":', written, code)
            self.assertNotIn(code, grc_words.GRC, code)
            self.assertEqual(agent_words.W.get(code, texts), texts, code)
        for kind, page in agent_words_blue.PAGES.items():
            self.assertEqual(agent_words.PAGES.get(kind, page), page, kind)

    def test_the_fixtures_reach_every_word_and_every_word_is_used(self):
        said = set()
        for key in KEYS:
            for day in DAYS[key].values():
                said |= self.said(self.judged(key, day))
        extra = (
            ("B05", {"sensors": [sensor()], "events": []}),
            ("B07", {"sensors": [sensor("wazuh-alerts")], "events": []}),
            ("B16", {"open": [], "opened": 1, "closed": 1}),
            ("B24", {"closed": [closed()], "backups": [], "repairs": []}),
            ("B26", {"rules": [rule(state="draft")]}),
            ("B27", {"assets": [device()], "services": []}),
        )  # fmt: skip
        for key, day in extra:
            said |= self.said(self.judged(key, day))
        self.assertEqual(set(W) - said, set())

    def test_every_code_in_the_source_has_words(self):
        source = inspect.getsource(b)
        for code in re.findall(r'"(b\d\d\.[a-z_]+)"', source):
            self.assertIn(code, W, code)
        for name in ("b05", "b07"):
            for tail in re.findall(r'f"\{name\}\.([a-z_]+)"', source):
                self.assertIn(f"{name}.{tail}", W)

    def test_every_reference_kind_is_one_the_interface_knows_or_a_plain_label(self):
        known = set(agent_words.PAGES) | set(agent_words_blue.PAGES)
        kinds = set()
        for key in KEYS:
            for day in DAYS[key].values():
                found = self.judged(key, day)
                kinds |= {r["kind"] for line in (*found["facts"], *found["hypotheses"]) for r in line["refs"]}  # fmt: skip
        # "event" and "address" have no page of their own in agent_words either: they are shown as labels.
        self.assertLessEqual(kinds - {"event", "address"}, known)


class Row(dict):
    """A row of the fake connection: any column asked for is there and is 0."""

    def __missing__(self, key):
        return 0


class Fake:
    """Answers every question with one empty row and remembers what was asked."""

    def __init__(self):
        self.asked: list[tuple[str, tuple]] = []

    def execute(self, sql, args=()):
        self.asked.append((sql, args))
        return self

    def fetchall(self):
        return [Row()]

    def fetchone(self):
        return Row()


class Reads(unittest.TestCase):
    def test_every_read_only_asks_and_names_the_organization(self):
        org = uuid4()
        for key in KEYS:
            fake = Fake()
            found = b.HANDLERS[key][0](fake, org, START, END)
            self.assertIsInstance(found, dict, key)
            self.assertTrue(fake.asked, key)
            for sql, args in fake.asked:
                self.assertTrue(sql.lstrip().startswith("SELECT"), key)
                self.assertIsNone(WRITES.search(sql), key)
                self.assertNotIn(";", sql, key)
                self.assertNotIn("%(", sql, key)
                self.assertEqual(sql.count("%s"), len(args), (key, sql))
                if not re.match(r"SELECT (count|max)\(", sql.lstrip()):
                    self.assertIn(
                        "LIMIT", sql, (key, sql)
                    )  # a list is always bounded; one aggregate row needs no bound
                if args:
                    self.assertIs(args[0], org, (key, sql))
                    self.assertIn("org_id = %s", sql, (key, sql))
                else:
                    self.assertTrue(any(f"FROM {table} " in sql for table in SHARED), (key, sql))  # fmt: skip

    def test_every_table_of_the_organization_is_narrowed_to_it(self):
        # A table joined in without its org_id would let another organization's row answer.
        owned = ("alert_groups", "alert_members", "incidents", "connectors", "security_events", "investigations", "investigation_notes", "evidence_items", "malware_analyses", "incident_playbooks",
                 "lessons", "asset_details", "assets", "recovery_runs", "detection_rules", "twin_nodes", "control_audits")  # fmt: skip
        org = uuid4()
        for key in KEYS:
            fake = Fake()
            b.HANDLERS[key][0](fake, org, START, END)
            for sql, _ in fake.asked:
                for table in owned:
                    for alias in re.findall(rf"(?:FROM|JOIN) {table} (\w+)\b", sql):
                        if alias.isupper():
                            self.assertIn("org_id = %s", sql, (key, table))
                        else:
                            self.assertRegex(
                                sql, rf"\b{alias}\.org_id = ", (key, table)
                            )

    def test_the_period_is_handed_over_where_the_question_is_about_a_period(self):
        org = uuid4()
        for key in ("B04", "B05", "B07", "B17", "B18", "B19"):
            fake = Fake()
            b.HANDLERS[key][0](fake, org, START, END)
            self.assertTrue(any(START in args and END in args for _, args in fake.asked), key)  # fmt: skip

    def test_the_source_holds_no_statement_that_writes_and_reaches_nothing_outside(
        self,
    ):
        source = inspect.getsource(b)
        self.assertIsNone(WRITES.search(source))
        for word in ("urlopen", "requests", "httpx", "socket", "subprocess", "open(", "commit"):  # fmt: skip
            self.assertNotIn(word, source, word)

    def test_the_handlers_do_not_shadow_an_agent_that_is_already_built(self):
        # Holds before and after the integrator adds these handlers to agent_handlers.HANDLERS.
        for key, pair in b.HANDLERS.items():
            self.assertIs(agent_handlers.HANDLERS.get(key, pair), pair, key)


if __name__ == "__main__":
    unittest.main()
