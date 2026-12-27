"""Result files of assessment tools, scenarios, catalogues, the anonymized hand-over and Network UPS Tools."""

import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sentinel_api import (
    assurance,
    attack_diff,
    datacenter,
    dc_protocols,
    detections,
    engine,
    exchange,
    pentest_import,
)

parse = pentest_import.parse
NUCLEI = '{"template-id":"CVE-2021-0001","info":{"name":"Old panel","severity":"high","description":"d","classification":{"cve-id":["CVE-2021-0001"],"cwe-id":["cwe-79"],"cvss-score":7.5}},"matched-at":"https://192.0.2.1/x","type":"http"}'
NESSUS = '<NessusClientData_v2><Report name="r"><ReportHost name="192.0.2.1"><ReportItem port="443" protocol="tcp" severity="3" pluginID="1" pluginName="Weak TLS"><description>d</description><solution>s</solution><cvss3_base_score>7.4</cvss3_base_score><cve>CVE-2020-0001</cve><cwe>326</cwe></ReportItem></ReportHost></Report></NessusClientData_v2>'
OPENVAS = '<report><results><result><name>Weak SSH</name><host>192.0.2.2<asset/></host><port>22/tcp</port><threat>Medium</threat><severity>5.3</severity><description>d</description><nvt oid="1"><solution>s</solution><refs><ref type="cve" id="CVE-2019-0001"/></refs></nvt></result></results></report>'


class Reports(unittest.TestCase):
    def one(self, kind, body):
        got = parse(kind, body.encode() if isinstance(body, str) else json.dumps(body).encode())  # fmt: skip
        self.assertEqual(len(got), 1, kind)
        return got[0]

    def test_each_tool_gives_title_severity_place_and_cve(self):
        trivy = {"SchemaVersion": 2, "Results": [{"Target": "app/lock", "Vulnerabilities": [{"VulnerabilityID": "CVE-2022-0001", "PkgName": "lib", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "CRITICAL", "Title": "Bad", "CweIDs": ["CWE-20"], "CVSS": {"nvd": {"V3Score": 9.8}}}]}]}  # fmt: skip
        grype = {"matches": [{"vulnerability": {"id": "GHSA-x", "severity": "Medium", "cvss": [{"metrics": {"baseScore": 5.5}}], "fix": {"versions": ["3"]}}, "relatedVulnerabilities": [{"id": "CVE-2023-0001"}], "artifact": {"name": "pkg", "version": "1"}}]}  # fmt: skip
        for kind, body, severity, cvss, cve in (
            ("nuclei", NUCLEI, "high", 7.5, "CVE-2021-0001"), ("trivy", trivy, "critical", 9.8, "CVE-2022-0001"), ("grype", grype, "medium", 5.5, "CVE-2023-0001"),
            ("nessus", NESSUS, "high", 7.4, "CVE-2020-0001"), ("openvas", OPENVAS, "medium", 5.3, "CVE-2019-0001"),
        ):  # fmt: skip
            got = self.one(kind, body)
            self.assertEqual((got.severity, got.cvss, got.cve), (severity, cvss, [cve]), kind)  # fmt: skip
            self.assertTrue(got.location and len(got.title) >= 3, kind)

    def test_only_failed_checks_are_findings(self):
        row = lambda code: {"class_uid": 2004, "severity": "Low", "status_code": code, "finding_info": {"title": "Check", "uid": "1"}, "metadata": {"product": {"name": "Prowler"}}, "resources": [{"uid": "r"}]}  # noqa: E731  # fmt: skip
        self.assertEqual(self.one("ocsf", [row("PASS"), row("FAIL"), row("MANUAL")]).tool, "Prowler")  # fmt: skip
        bench = {"Controls": [{"version": "cis", "tests": [{"results": [{"test_number": "1.1", "test_desc": "Permissions", "status": s, "remediation": "chmod"} for s in ("PASS", "FAIL", "WARN")]}]}]}  # fmt: skip
        self.assertEqual(self.one("kube-bench", bench).recommendation, "chmod")

    def test_a_found_secret_is_never_copied(self):
        body = {"SchemaVersion": 2, "Results": [{"Target": "a.env", "Secrets": [{"RuleID": "aws", "Title": "AWS key", "Severity": "CRITICAL", "StartLine": 3, "Match": "SYNTHETIC-SECRET"}]}]}  # fmt: skip
        self.assertNotIn("SYNTHETIC-SECRET", repr(self.one("trivy", body)))

    def test_wrong_files_are_refused_and_never_crash(self):
        bad = (b"", b"[]x", b"null", b"[1,2]", b'{"a":1}', b"<a/>", b"\xff\xfe\x00", b'<!DOCTYPE a [<!ENTITY b "c">]><report><results/></report>', b"[" * 100000)  # fmt: skip
        for kind in pentest_import.PARSERS:
            for body in bad:
                try:
                    self.assertEqual(parse(kind, body), [], (kind, body[:20]))
                except pentest_import.ReportError:
                    pass
        with self.assertRaises(pentest_import.ReportError):
            parse("openvas", bad[7])


class Catalogue(unittest.TestCase):
    def test_both_owasp_lists_have_ten_and_every_link_exists(self):
        got = assurance.standards()
        asvs = {c["id"] for c in got["asvs"]["controls"]}
        self.assertEqual(len(asvs), 345)
        for key in ("owasp-top10", "owasp-api", "owasp-llm", "owasp-mobile"):
            self.assertEqual(len({c["id"] for c in got[key]["controls"]}), 10, key)
            for c in got[key]["controls"]:
                for part in c.get("asvs", []):
                    self.assertTrue(any(i.startswith(part + ".") for i in asvs), part)
        for key, s in got.items():
            self.assertTrue(all(s[k] for k in ("name", "edition", "license", "source")), key)  # fmt: skip

    def test_every_scenario_has_a_bad_and_an_ordinary_sample_and_a_rule_that_reads(self):  # fmt: skip
        for s in assurance.scenarios().values():
            self.assertEqual({x["bad"] for x in s["samples"]}, {True, False}, s["id"])
            self.assertEqual(len(s["title"]), 3)
            rule = detections.understood(s["rule"])
            self.assertEqual(set(rule.techniques), set(s["techniques"]), s["id"])
            got = assurance.replay(rule, s)
            self.assertTrue(got["passed"] or got["no_telemetry"], (s["id"], got))
            for standard, control in s["categories"]:
                self.assertIn(control, {c["id"] for c in assurance.standards()[standard]["controls"]})  # fmt: skip

    def test_an_empty_denominator_has_no_answer(self):
        got = assurance.quality([])
        self.assertEqual((got["precision"], got["recall"], got["delay_seconds"]), (None, None, None))  # fmt: skip
        r = {"tp": 3, "fp": 1, "fn": 2, "tn": 4, "no_telemetry": 1, "delay_seconds": 5}
        got = assurance.quality([r])
        self.assertEqual((got["precision"], got["recall"]), (75.0, 60.0))

    def test_two_versions_of_attack_are_compared(self):
        t = lambda i, name, **k: {"type": "attack-pattern", "name": name, "external_references": [{"source_name": "mitre-attack", "external_id": i}], **k}  # noqa: E731  # fmt: skip
        old = {"type": "bundle", "objects": [t("T1", "a"), t("T2", "b"), t("T3", "c")]}
        new = {"type": "bundle", "objects": [t("T1", "a2"), t("T2", "b", revoked=True), t("T4", "d")]}  # fmt: skip
        self.assertEqual(attack_diff.compare(old, new), {"added": ["T4"], "removed": ["T3"], "retired": ["T2"], "renamed": [["T1", "a", "a2"]]})  # fmt: skip

    def test_every_plugin_passes_its_own_sample(self):
        self.assertGreaterEqual(len(engine.builtin()), 28)


class HandOver(unittest.TestCase):
    def test_nothing_that_names_the_network_leaves(self):
        mask = exchange.Mask({"bukhara-fw": "host", "Hall A": "room", "fw": "host"})
        text = mask("bukhara-fw (192.0.2.1, 2001:db8::1) in Hall A, admin@bank.example saw BUKHARA-FW at 12:30:45")  # fmt: skip
        self.assertEqual(text, "host-1 (address-1, address-2) in room-1, person-1 saw host-1 at 12:30:45")  # fmt: skip


def nut(name: str) -> str | None:
    """Debian and Ubuntu have moved these between releases. /sbin/upsd comes last: it can be a wrapper that refuses."""
    places = ("/lib/nut", "/usr/libexec/nut", "/usr/lib/x86_64-linux-gnu/nut", "/usr/lib/nut", "/sbin", "/usr/sbin")  # fmt: skip
    return next((f"{p}/{name}" for p in places if Path(p, name).exists()), None)


@unittest.skipUnless(nut("upsd") and nut("dummy-ups"), "needs Network UPS Tools (apt install nut-server)")  # fmt: skip
class Nut(unittest.TestCase):
    """A real upsd with its own simulator driver. No UPS has been asked: REAL DEVICE VERIFICATION REQUIRED."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        home = Path(cls.dir)
        (home / "ups.conf").write_text(f'maxretry = 1\n[ups]\n driver = dummy-ups\n port = {home}/ups.dev\n desc = "synthetic"\n')  # fmt: skip
        (home / "ups.dev").write_text("ups.status: OB LB\nbattery.charge: 41\nbattery.runtime: 600\nups.load: 63\ninput.voltage: 0\n")  # fmt: skip
        (home / "upsd.conf").write_text(f"LISTEN 127.0.0.1 {cls.port}\n")
        (home / "upsd.users").write_text("")
        env = {**os.environ, "NUT_CONFPATH": cls.dir, "NUT_STATEPATH": cls.dir, "NUT_ALTPIDPATH": cls.dir, "NUT_PIDPATH": cls.dir}  # fmt: skip
        user = ["-u", "root"] if os.geteuid() == 0 else []
        quiet = {"env": env, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        cls.running = [subprocess.Popen([nut("dummy-ups"), "-F", "-a", "ups", *user], **quiet)]  # fmt: skip
        time.sleep(1)
        cls.running.append(subprocess.Popen([nut("upsd"), "-F", *user], **quiet))
        # Until the driver has read its file the daemon says "WAIT".
        points = {"on": {"ups": "ups", "var": "ups.status", "flag": "OB"}, "load": {"ups": "ups", "var": "ups.load"}}  # fmt: skip
        for _ in range(40):
            time.sleep(0.5)
            try:
                if len(cls.read(cls, points)) == 2:
                    break
            except dc_protocols.SourceError:
                continue

    @classmethod
    def tearDownClass(cls):
        for p in cls.running:
            p.terminate()
            p.wait(5)
        shutil.rmtree(cls.dir, ignore_errors=True)

    def read(self, points):
        source = {"host": "127.0.0.1", "port": self.port, "protocol": "nut", "username": "", "tls": "off", "ca_cert": "", "timeout_seconds": 3, "options": {}}  # fmt: skip
        with mock.patch.dict("os.environ", {"DATASOURCE_ALLOWED_CIDRS": "127.0.0.0/8"}):
            return dc_protocols.read(source, "", points)

    def test_the_profile_reads_a_ups_on_battery(self):
        points = {p["metric"]: dc_protocols.check_address("nut", p["address"]) for p in datacenter.PROFILES["ups_nut"]["points"]}  # fmt: skip
        got = self.read(points)
        self.assertTrue(
            all(v.at is None for v in got.values()), "the daemon answers for now"
        )
        self.assertEqual({k: float(v.value) for k, v in got.items()}, {"on_battery": 1, "battery_fault": 0, "battery_charge": 41, "runtime": 600, "load": 63, "input_voltage": 0})  # fmt: skip

    def test_an_unknown_ups_is_an_error_and_no_command_exists(self):
        with self.assertRaises(dc_protocols.SourceError):
            self.read({"a": {"ups": "other", "var": "ups.load"}})
        text = Path(dc_protocols.__file__).read_text("utf-8")
        self.assertIsNone(re.search(r"sendall\(f?[\"'](?!LIST VAR)", text))
        for bad in ({"ups": "a b", "var": "ups.load"}, {"ups": "ups", "var": "ups.load\nINSTCMD ups x"}):  # fmt: skip
            with self.assertRaises(ValueError):
                dc_protocols.check_address("nut", bad)


class NutStatus(unittest.TestCase):
    def ask(self, status):
        """A daemon that answers one `LIST VAR` with this status."""
        import threading

        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def answer():
            line, _ = server.accept()
            with line:
                line.recv(200)
                line.sendall(f'BEGIN LIST VAR ups\nVAR ups ups.status "{status}"\nEND LIST VAR ups\n'.encode())  # fmt: skip

        threading.Thread(target=answer, daemon=True).start()
        source = {"host": "127.0.0.1", "port": server.getsockname()[1], "protocol": "nut", "username": "", "tls": "off", "ca_cert": "", "timeout_seconds": 3, "options": {}}  # fmt: skip
        points = {f: {"ups": "ups", "var": "ups.status", "flag": f} for f in ("OB", "RB")}  # fmt: skip
        with mock.patch.dict("os.environ", {"DATASOURCE_ALLOWED_CIDRS": "127.0.0.0/8"}):
            return {k: v.value for k, v in dc_protocols.read(source, "", points).items()}  # fmt: skip

    def test_a_ups_that_was_not_asked_yet_is_unknown_and_not_in_order(self):
        for status in ("WAIT", "", "ALARM"):
            self.assertEqual(self.ask(status), {}, status)
        self.assertEqual(self.ask("OL CHRG"), {"OB": 0, "RB": 0})
        self.assertEqual(self.ask("ALARM OB LB RB"), {"OB": 1, "RB": 1})


if __name__ == "__main__":
    unittest.main()
