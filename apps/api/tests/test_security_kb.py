import io
import json
import os
import unittest
import zipfile
from unittest import mock
from urllib.error import HTTPError
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import mitre
from sentinel_api import security_kb as kb
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app


def ref(external_id, source="mitre-attack"):
    return {"source_name": source, "external_id": external_id}


TACTICS = [
    {
        "type": "x-mitre-tactic",
        "id": f"x-mitre-tactic--{i}",
        "name": name,
        "x_mitre_shortname": short,
        "external_references": [ref(tid)],
    }
    for i, (tid, short, name) in enumerate(
        [
            ("TA0006", "credential-access", "Credential Access"),
            ("TA0112", "defense-impairment", "Defense Impairment"),
        ]
    )
]
BUNDLE = {
    "objects": [
        {"type": "x-mitre-collection", "x_mitre_version": "20.1"},
        {"type": "x-mitre-matrix", "tactic_refs": [t["id"] for t in TACTICS]},
        *TACTICS,
        {
            "type": "attack-pattern",
            "id": "attack-pattern--bf",
            "name": "Brute Force",
            "description": "Guess passwords.(Citation: Somebody 2020) See [Valid Accounts](https://attack.mitre.org/techniques/T1078).",
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
            ],
            "x_mitre_platforms": ["Linux", "Windows"],
            "external_references": [ref("T1110")],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--pg",
            "name": "Password Guessing",
            "x_mitre_is_subtechnique": True,
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
            ],
            "external_references": [ref("T1110.001")],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--dt",
            "name": "Disable or Modify Tools",
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "defense-impairment"}
            ],
            "external_references": [ref("T1685")],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--old",
            "name": "Impair Defenses",
            "revoked": True,
            "external_references": [ref("T1562")],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--dep",
            "name": "Deprecated",
            "x_mitre_deprecated": True,
            "external_references": [ref("T1999")],
        },
        {
            "type": "course-of-action",
            "id": "course-of-action--mfa",
            "name": "Multi-factor Authentication",
            "external_references": [ref("M1032")],
        },
        {
            "type": "intrusion-set",
            "id": "intrusion-set--apt",
            "name": "APT29",
            "aliases": ["APT29", "Cozy Bear"],
            "external_references": [ref("G0016")],
        },
        {
            "type": "relationship",
            "relationship_type": "mitigates",
            "source_ref": "course-of-action--mfa",
            "target_ref": "attack-pattern--bf",
            "description": "Use MFA.(Citation: X)",
        },
        {
            "type": "relationship",
            "relationship_type": "uses",
            "source_ref": "intrusion-set--apt",
            "target_ref": "attack-pattern--bf",
        },
        {
            "type": "relationship",
            "relationship_type": "uses",
            "source_ref": "intrusion-set--apt",
            "target_ref": "attack-pattern--dep",
        },
        {
            "type": "relationship",
            "relationship_type": "revoked-by",
            "source_ref": "attack-pattern--old",
            "target_ref": "attack-pattern--dt",
        },
    ]
}


def zipped(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


SIGMA_RULE = """title: Suspicious OpenSSH Daemon Error
id: e76b413a-83d0-4b94-8e4c-85db4a5b8bdc
status: test
description: Detects suspicious SSH / SSHD error messages
author: Florian Roth (Nextron Systems)
date: 2017-06-30
modified: 2021-11-27
tags:
    - attack.initial-access
    - attack.t1190
    - attack.T1110.001
logsource:
    product: linux
    service: sshd
detection:
    keywords:
        - 'unexpected internal error'
    condition: keywords
falsepositives:
    - Unknown
level: medium
"""


class AttackTests(unittest.TestCase):
    def test_parses_live_objects_and_relationships(self):
        data = kb.parse_attack(json.dumps(BUNDLE).encode())
        self.assertEqual(data["version"], "20.1")
        self.assertEqual(
            [t[:2] for t in data["tactics"]],
            [("TA0006", "credential-access"), ("TA0112", "defense-impairment")],
        )
        techniques = {t[0]: t for t in data["techniques"]}
        self.assertEqual(set(techniques), {"T1110", "T1110.001", "T1685"})
        self.assertEqual(techniques["T1110"][3], ["TA0006"])
        self.assertEqual(techniques["T1110.001"][5], "T1110")
        self.assertEqual(techniques["T1110"][2], "Guess passwords. See Valid Accounts.")
        self.assertEqual(
            data["technique_mitigations"], [("T1110", "M1032", "Use MFA.")]
        )
        self.assertEqual(data["groups"][0][:3], ("G0016", "APT29", ["Cozy Bear"]))
        self.assertEqual(data["group_techniques"], [("G0016", "T1110")])
        self.assertEqual(data["revoked"], [("T1562", "T1685")])

    def test_incomplete_download_is_refused(self):
        data = kb.parse_attack(json.dumps(BUNDLE).encode())
        with self.assertRaises(ValueError):
            kb.store_attack(mock.MagicMock(), data)


class FakeConnection:
    def __init__(self, ids, revoked):
        self.ids, self.revoked = ids, revoked

    def execute(self, sql, params=None):
        result = mock.MagicMock()
        if "count(*)" in sql:
            result.fetchone.return_value = (len(self.ids),)
        elif "attack_revoked" in sql:
            result.fetchall.return_value = list(self.revoked.items())
        else:
            result.__iter__.return_value = iter([(i,) for i in self.ids])
        return result


class MitreTests(unittest.TestCase):
    def test_downloaded_catalogue_accepts_sub_techniques_and_maps_revoked(self):
        connection = FakeConnection({"T1110", "T1110.001", "T1685"}, {"T1562": "T1685"})
        self.assertEqual(
            mitre.normalize(["t1562", "T1110.001", "T1685"], connection),
            ["T1685", "T1110.001"],
        )
        with self.assertRaises(ValueError):
            mitre.normalize(["T1110.001; DROP"], connection)

    def test_offline_subset_without_database(self):
        self.assertEqual(mitre.validate(["T1110"]), ["T1110"])
        with mock.patch.object(
            mitre, "connect_postgres", side_effect=mitre.psycopg.OperationalError
        ):
            with self.assertRaises(ValueError):
                mitre.validate(["T1110.001"])

    def test_offline_tactics_follow_attack_v20(self):
        tactics = dict(mitre.TACTICS)
        self.assertEqual(tactics["TA0005"], "Stealth")
        self.assertEqual(tactics["TA0112"], "Defense Impairment")
        self.assertNotIn("T1562", mitre.TECHNIQUES)


class CatalogueTests(unittest.TestCase):
    def test_capec_links_cwe_and_attack(self):
        body = json.dumps(
            {
                "objects": [
                    {
                        "type": "attack-pattern",
                        "name": "Brute Force",
                        "description": "Guessing.",
                        "x_capec_severity": "High",
                        "external_references": [
                            {"source_name": "capec", "external_id": "CAPEC-112"},
                            {"source_name": "cwe", "external_id": "CWE-330"},
                            {"source_name": "ATTACK", "external_id": "1110"},
                            {"source_name": "ATTACK", "external_id": "T1110.001"},
                        ],
                    },
                    {
                        "type": "attack-pattern",
                        "name": "Old",
                        "x_capec_status": "Deprecated",
                        "external_references": [
                            {"source_name": "capec", "external_id": "CAPEC-9"}
                        ],
                    },
                ]
            }
        ).encode()
        self.assertEqual(
            kb.parse_capec(body),
            [
                (
                    112,
                    "Brute Force",
                    "Guessing.",
                    "High",
                    None,
                    [330],
                    ["T1110", "T1110.001"],
                )
            ],
        )

    def test_cwe_csv(self):
        body = zipped(
            {
                "1000.csv": "CWE-ID,Name,Weakness Abstraction,Status,Description,Extended Description,\n"
                "79,\"Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')\","
                'Base,Stable,"The product does not neutralize input.",,\n'
                'x,"bad row",,,,,\n'
            }
        )
        rows = kb.parse_cwe(body)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 79)
        self.assertIn("Cross-site Scripting", rows[0][1])

    def test_d3fend_bindings(self):
        def binding(technique, countermeasure, label):
            return {
                "off_tech_id": {"value": technique},
                "def_tech": {
                    "value": f"http://d3fend.mitre.org/ontologies/d3fend.owl#{countermeasure}"
                },
                "def_tech_label": {"value": label},
                "def_tactic_label": {"value": "Harden"},
                "def_artifact_label": {"value": "User Account"},
            }

        body = json.dumps(
            {
                "results": {
                    "bindings": [
                        binding("T1110", "AccountLocking", "Account Locking"),
                        binding("T1110", "AccountLocking", "Account Locking"),
                        binding(
                            "T1110.001",
                            "MultifactorAuthentication",
                            "Multi-factor Authentication",
                        ),
                        binding("not-an-id", "X", "x"),
                        binding("T1110", "bad id!", "x"),
                    ]
                }
            }
        ).encode()
        self.assertEqual(
            kb.parse_d3fend(body),
            [
                (
                    "T1110",
                    "AccountLocking",
                    "Account Locking",
                    "Harden",
                    "User Account",
                ),
                (
                    "T1110.001",
                    "MultifactorAuthentication",
                    "Multi-factor Authentication",
                    "Harden",
                    "User Account",
                ),
            ],
        )


class SigmaTests(unittest.TestCase):
    def test_rule_fields_and_techniques(self):
        rows = kb.parse_sigma(zipped({"rules/linux/sshd.yml": SIGMA_RULE}))
        self.assertEqual(len(rows), 1)
        row = dict(zip(kb.SIGMA_COLUMNS, rows[0], strict=True))
        self.assertEqual(row["id"], "e76b413a-83d0-4b94-8e4c-85db4a5b8bdc")
        self.assertEqual(row["techniques"], ["T1110.001", "T1190"])
        self.assertEqual(
            (row["product"], row["service"], row["level"]), ("linux", "sshd", "medium")
        )
        self.assertEqual(str(row["modified"]), "2021-11-27")

    def test_unsafe_or_unusable_rules_are_skipped(self):
        files = {
            "a.yml": "title: x\nid: not-a-uuid\n",
            "b.yml": SIGMA_RULE.replace("status: test", "status: deprecated"),
            "c.yml": "!!python/object/apply:os.system ['echo pwned']",
            "d.yml": ":\n  - [unclosed",
            "e.txt": SIGMA_RULE,
        }
        self.assertEqual(kb.parse_sigma(zipped(files)), [])

    def test_package_choice(self):
        self.assertTrue(kb.sigma_url("core+").endswith("/sigma_core%2B.zip"))
        self.assertTrue(kb.sigma_url("../../evil").endswith("/sigma_core%2B.zip"))
        with mock.patch.dict(os.environ, {"SIGMA_PACKAGE": "all_rules"}):
            self.assertTrue(kb.sigma_url().endswith("/sigma_all_rules.zip"))


NVD_ANSWER = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-44228",
                "vulnStatus": "Analyzed",
                "published": "2021-12-10T10:15:09.143",
                "lastModified": "2025-10-27T17:40:33.143",
                "descriptions": [
                    {"lang": "es", "value": "x"},
                    {
                        "lang": "en",
                        "value": "Apache Log4j2 JNDI features do not protect against LDAP.",
                    },
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Secondary",
                            "cvssData": {"baseScore": 9.0, "baseSeverity": "CRITICAL"},
                        },
                        {
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            },
                        },
                    ]
                },
                "weaknesses": [
                    {"description": [{"value": "CWE-917"}, {"value": "NVD-CWE-Other"}]}
                ],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                                    },
                                    {
                                        "vulnerable": False,
                                        "criteria": "cpe:2.3:o:linux:kernel:*:*:*:*:*:*:*:*",
                                    },
                                ]
                            }
                        ]
                    }
                ],
            }
        }
    ]
}


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class NvdTests(unittest.TestCase):
    def test_parse(self):
        row = kb.parse_nvd("CVE-2021-44228", json.dumps(NVD_ANSWER).encode())
        self.assertEqual(
            row[2:6],
            (10.0, "CRITICAL", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "3.1"),
        )
        self.assertEqual(row[6], [917])
        self.assertEqual(row[7], ["apache:log4j"])
        self.assertFalse(row[-1])
        self.assertTrue(kb.parse_nvd("CVE-2099-0001", b'{"vulnerabilities": []}')[-1])

    def test_off_by_default(self):
        with mock.patch.dict(os.environ, {"NVD_API_KEY": "", "NVD_ENABLED": ""}):
            self.assertFalse(kb.nvd_enabled())
            connection = mock.MagicMock()
            self.assertEqual(kb.refresh_nvd(connection), 0)
            connection.execute.assert_not_called()
        with mock.patch.dict(os.environ, {"NVD_ENABLED": "true"}):
            self.assertTrue(kb.nvd_enabled())

    def test_sends_only_the_cve_id_and_stops_when_rate_limited(self):
        calls = []

        def opener(request, timeout=None):
            calls.append(request)
            if len(calls) == 2:
                raise HTTPError(request.full_url, 429, "x", {}, None)
            return Reply(json.dumps(NVD_ANSWER).encode())

        with (
            mock.patch.dict(os.environ, {"NVD_API_KEY": "k"}),
            mock.patch.object(
                kb,
                "nvd_due",
                return_value=["CVE-2021-44228", "CVE-2021-45046", "CVE-2022-0001"],
            ),
            mock.patch.object(kb, "store_nvd") as store,
            mock.patch.object(kb, "feed_failed") as failed,
            mock.patch.object(kb, "mark_fetched"),
        ):
            done = kb.refresh_nvd(mock.MagicMock(), opener, sleep=lambda _: None)
        self.assertEqual(done, 1)
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0].full_url.endswith("?cveId=CVE-2021-44228"))
        self.assertEqual(calls[0].get_header("Apikey"), "k")
        store.assert_called_once()
        self.assertIn("rate limited", failed.call_args.args[2])


class DownloadTests(unittest.TestCase):
    def test_size_limit(self):
        with self.assertRaises(ValueError):
            kb.download(
                "https://example.org/x",
                lambda r, timeout=None: Reply(b"x" * 11),
                limit=10,
            )

    def test_failed_feed_is_recorded(self):
        def opener(request, timeout=None):
            raise HTTPError(request.full_url, 500, "x", {}, None)

        with mock.patch.object(kb, "feed_failed") as failed:
            self.assertEqual(kb.refresh_d3fend(mock.MagicMock(), opener), -1)
        self.assertEqual(failed.call_args.args[1], "d3fend")

    def test_markdown_standard_is_cleaned(self):
        page = b'# A01 ![icon](x.png){: style="height:80px"}\n<img src=x onerror=alert(1)>Text'
        with mock.patch.dict(
            kb.STANDARDS,
            {
                "t": {
                    **kb.STANDARDS["owasp_top10_2025"],
                    "parts": ["https://raw.githubusercontent.com/x.md"],
                }
            },
        ):
            media_type, body = kb.fetch_standard(
                "t", lambda r, timeout=None: Reply(page)
            )
        self.assertEqual(media_type, "text/plain")
        self.assertIn(b"# A01 \nText", body)
        self.assertNotIn(b"onerror", body)

    def test_pdf_standard_must_be_a_pdf(self):
        with self.assertRaises(ValueError):
            kb.fetch_standard("nist_csf_2", lambda r, timeout=None: Reply(b"<html>"))

    def test_every_feed_has_a_schedule(self):
        for name, spec in kb.FEEDS.items():
            self.assertRegex(name, r"^[a-z0-9_]{2,40}$")
            self.assertTrue(callable(spec["refresh"]))


class ApiTests(unittest.TestCase):
    def tearDown(self):
        app.dependency_overrides.clear()

    def as_role(self, role):
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=uuid4(), role=role, username="t"
        )

    def test_requires_session(self):
        with TestClient(app) as client:
            for path in (
                "/kb/techniques/T1110",
                "/kb/cve/CVE-2021-44228",
                "/kb/cwe/79",
                "/kb/search?q=brute",
                "/kb/standards",
                "/kb/sigma/e76b413a-83d0-4b94-8e4c-85db4a5b8bdc",
            ):
                self.assertEqual(client.get(path).status_code, 401, path)

    def test_input_is_validated_before_the_database(self):
        self.as_role("viewer")
        with TestClient(app) as client:
            for path in (
                "/kb/techniques/T1110;DROP",
                "/kb/cve/CVE-21-1",
                "/kb/cwe/abc",
                "/kb/sigma/../../etc",
                "/kb/search?q=%25%25",
            ):
                self.assertIn(client.get(path).status_code, (404, 422), path)

    def test_only_admins_import_standards(self):
        self.as_role("viewer")
        with TestClient(app) as client:
            self.assertEqual(
                client.post("/kb/standards/owasp_asvs_5/import").status_code, 403
            )
        self.as_role("admin")
        with TestClient(app) as client:
            self.assertEqual(client.post("/kb/standards/nope/import").status_code, 404)


if __name__ == "__main__":
    unittest.main()
