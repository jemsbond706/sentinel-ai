import gzip
import io
import json
import os
import unittest
from unittest import mock
from urllib.error import HTTPError
from uuid import uuid4

from fastapi.testclient import TestClient

from sentinel_api import telegram_bot, threat_intel as intel
from sentinel_api.inventory import Membership, membership
from sentinel_api.main import app


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def opener_for(routes):
    """A fake urlopen: the first route whose key is in the URL answers (bytes, dict or an HTTP code)."""
    calls = []

    def opener(request, timeout=None):
        calls.append(request)
        for part, answer in routes.items():
            if part in request.full_url:
                if isinstance(answer, int):
                    raise HTTPError(request.full_url, answer, "x", {}, None)
                return Reply(
                    answer if isinstance(answer, bytes) else json.dumps(answer).encode()
                )
        raise AssertionError(request.full_url)

    opener.calls = calls
    return opener


class FeedTests(unittest.TestCase):
    def test_parsers_keep_only_public_networks(self):
        spamhaus = b'{"cidr":"1.10.16.0/20","sblid":"SBL256894"}\n{"cidr":"10.0.0.0/8"}\n{"type":"metadata"}\n'
        self.assertEqual(
            list(intel.parse_spamhaus(spamhaus)), [("1.10.16.0/20", "SBL256894")]
        )
        feodo = json.dumps(
            [
                {"ip_address": "162.243.103.246", "malware": "QakBot"},
                {"ip_address": "192.168.1.1"},
            ]
        ).encode()
        self.assertEqual(
            list(intel.parse_feodo(feodo)), [("162.243.103.246/32", "QakBot C2")]
        )
        plain = (
            b"# comment\n45.9.20.1\n127.0.0.1\nnot-an-ip\n0.0.0.0/0\n203.0.113.5 ; x\n"
        )
        self.assertEqual([n for n, _ in intel.parse_plain(plain)], ["45.9.20.1/32"])

    def test_kev_and_epss(self):
        kev = json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2021-44228",
                        "vendorProject": "Apache",
                        "product": "Log4j",
                        "vulnerabilityName": "Log4Shell",
                        "dateAdded": "2021-12-10",
                        "dueDate": "2021-12-24",
                        "knownRansomwareCampaignUse": "Known",
                    },
                    {"cveID": "bogus"},
                ]
            }
        ).encode()
        rows = intel.parse_kev(kev)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0][0], rows[0][-1]), ("CVE-2021-44228", True))
        epss = gzip.compress(
            b"#model_version:v1\ncve,epss,percentile\nCVE-2021-44228,0.97,0.999\nbad,row\n"
        )
        self.assertEqual(
            list(intel.parse_epss(epss)), [("CVE-2021-44228", 0.97, 0.999)]
        )

    def test_failed_download_is_recorded_not_raised(self):
        connection = mock.MagicMock()
        count = intel.refresh_feed(connection, "cins", opener_for({"cinsscore": 503}))
        self.assertEqual(count, -1)
        self.assertIn("intel_feeds", connection.execute.call_args.args[0])


KEYS = {
    "ABUSEIPDB_API_KEY": "a" * 20,
    "GREYNOISE_API_KEY": "g" * 20,
    "OTX_API_KEY": "o" * 20,
    "VIRUSTOTAL_API_KEY": "v" * 20,
    "ABUSECH_AUTH_KEY": "t" * 20,
}
ANSWERS = {
    "abuseipdb.com": {
        "data": {
            "abuseConfidenceScore": 100,
            "totalReports": 523,
            "isp": "Bad ISP",
            "countryCode": "NL",
        }
    },
    "greynoise.io": {
        "noise": True,
        "riot": False,
        "classification": "malicious",
        "name": "unknown",
    },
    "alienvault.com": {"pulse_info": {"count": 7}},
    "virustotal.com": {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 12,
                    "suspicious": 1,
                    "harmless": 60,
                    "undetected": 21,
                }
            }
        }
    },
    "threatfox-api": {
        "query_status": "ok",
        "data": [{"malware_printable": "Cobalt Strike", "threat_type": "botnet_cc"}],
    },
}


class ProviderTests(unittest.TestCase):
    def test_all_services_parsed_and_only_configured_ones_asked(self):
        with mock.patch.dict(os.environ, KEYS):
            found = intel.ask_providers(
                "45.155.205.233", opener_for(ANSWERS), budget=lambda n: True
            )
        self.assertEqual(found["abuseipdb"]["score"], 100)
        self.assertEqual(found["greynoise"]["classification"], "malicious")
        self.assertEqual(found["otx"]["pulses"], 7)
        self.assertEqual(
            (found["virustotal"]["malicious"], found["virustotal"]["engines"]), (12, 94)
        )
        self.assertEqual(found["threatfox"]["malware"], "Cobalt Strike")
        with mock.patch.dict(os.environ, {k: "" for k in KEYS}):
            self.assertEqual(
                intel.ask_providers(
                    "45.155.205.233", opener_for({}), budget=lambda n: True
                ),
                {},
            )

    def test_budget_and_errors(self):
        with mock.patch.dict(
            os.environ,
            {
                **{k: "" for k in KEYS},
                "ABUSEIPDB_API_KEY": "a" * 20,
                "OTX_API_KEY": "o" * 20,
            },
        ):
            found = intel.ask_providers(
                "45.155.205.233",
                opener_for({"abuseipdb": 500, "alienvault": ANSWERS["alienvault.com"]}),
                budget=lambda n: n != "otx",
            )
        self.assertEqual(found, {"abuseipdb": {"error": True}})

    def test_greynoise_not_seen(self):
        with mock.patch.dict(
            os.environ, {**{k: "" for k in KEYS}, "GREYNOISE_API_KEY": "g" * 20}
        ):
            found = intel.ask_providers(
                "8.8.4.4", opener_for({"greynoise": 404}), budget=lambda n: True
            )
        self.assertFalse(found["greynoise"]["seen"])

    def test_verdict(self):
        strong = [
            {
                "feed": "spamhaus_drop",
                "label": "Spamhaus DROP",
                "strong": True,
                "note": None,
            }
        ]
        weak = [{"feed": "cins", "label": "CINS Army", "strong": False, "note": None}]
        self.assertEqual(intel.verdict(strong, {}), "malicious")
        self.assertEqual(intel.verdict(weak, {}), "suspicious")
        self.assertEqual(intel.verdict([], {"abuseipdb": {"score": 90}}), "malicious")
        self.assertEqual(intel.verdict(weak, {"greynoise": {"riot": True}}), "benign")
        self.assertEqual(intel.verdict([], {}), "unknown")

    def test_private_addresses_never_leave(self):
        opener = opener_for({})
        with mock.patch.dict(os.environ, KEYS):
            self.assertIsNone(intel.lookup(mock.MagicMock(), "10.1.2.3", opener=opener))
            self.assertIsNone(
                intel.lookup(mock.MagicMock(), "192.168.1.1", opener=opener)
            )
        self.assertEqual(opener.calls, [])

    def test_offline_lookup_sends_nothing(self):
        connection = mock.MagicMock()
        connection.execute.return_value.fetchall.return_value = [("cins", None)]
        connection.execute.return_value.fetchone.return_value = None
        opener = opener_for({})
        with mock.patch.dict(os.environ, KEYS):
            found = intel.lookup(connection, "45.9.20.1", online=False, opener=opener)
        self.assertEqual(found["verdict"], "suspicious")
        self.assertEqual(opener.calls, [])
        self.assertEqual(intel.short(found), "CINS Army")


class RenderTests(unittest.TestCase):
    def test_intel_block_in_three_languages(self):
        known = {
            "ip": "45.155.205.233",
            "verdict": "malicious",
            "feeds": [
                {
                    "feed": "spamhaus_drop",
                    "label": "Spamhaus DROP",
                    "strong": True,
                    "note": None,
                }
            ],
            "providers": {
                "abuseipdb": {
                    "score": 100,
                    "reports": 523,
                    "link": "https://www.abuseipdb.com/check/45.155.205.233",
                },
                "threatfox": {
                    "hits": 1,
                    "malware": "Cobalt Strike",
                    "threat": "botnet_cc",
                    "link": "https://x/",
                },
            },
        }
        for locale, words in (
            ("uz", "Xavfli manzil"),
            ("ru", "Вредоносный"),
            ("en", "Malicious address"),
        ):
            lines = "\n".join(telegram_bot.render_intel(known, telegram_bot.T[locale]))
            self.assertIn("Spamhaus DROP", lines)
            self.assertIn("523", lines)
            self.assertIn("Cobalt Strike", lines)
            self.assertIn(words, telegram_bot.T[locale]["ti_verdict"]["malicious"])


class RouteTests(unittest.TestCase):
    def test_anonymous_and_private(self):
        client = TestClient(app)
        self.assertEqual(client.get("/intel/status").status_code, 401)
        self.assertEqual(
            client.post("/intel/lookup", json={"ip": "1.2.3.4"}).status_code, 401
        )
        app.dependency_overrides[membership] = lambda: Membership(
            actor_id=uuid4(), org_id=uuid4(), role="viewer", username="u"
        )
        self.addCleanup(app.dependency_overrides.clear)
        client = TestClient(app)
        self.assertEqual(
            client.post("/intel/lookup", json={"ip": "10.0.0.5"}).status_code, 422
        )
        self.assertEqual(client.get("/intel/ip/192.168.0.1").status_code, 422)


PROXYCHECK_VPN = {
    "status": "ok",
    "89.187.180.1": {
        "network": {
            "asn": "AS60068",
            "range": "89.187.180.0/22",
            "hostname": "unn-89-187-180-1.cdn77.com",
            "provider": "Datacamp Limited",
            "organisation": "Cdn77 CHI",
            "type": "Hosting",
        },
        "location": {
            "country_name": "United States",
            "country_code": "US",
            "region_name": "Illinois",
            "city_name": "Chicago",
            "timezone": "America/Chicago",
        },
        "detections": {
            "proxy": False,
            "vpn": True,
            "tor": False,
            "hosting": True,
            "anonymous": True,
            "risk": 50,
        },
        "operator": {
            "name": "ProtonVPN",
            "url": "https://protonvpn.com/",
            "anonymity": "high",
            "protocols": ["WireGuard", "OpenVPN"],
        },
    },
}
PROXYCHECK_TOR = {
    "status": "ok",
    "185.220.101.4": {
        "network": {
            "asn": "AS60729",
            "provider": "Stiftung Erneuerbare Freiheit",
            "type": "Business",
        },
        "location": {
            "country_name": "Germany",
            "country_code": "DE",
            "city_name": "Berlin",
        },
        "detections": {"proxy": True, "vpn": False, "tor": True, "risk": 100},
        "operator": {"name": "TOR", "url": "javascript:alert(1)"},
    },
}


class PrivacyTests(unittest.TestCase):
    def only(self, **env):
        names = [
            "PROXYCHECK_API_KEY",
            "PROXYCHECK_ENABLED",
            "IPHUB_API_KEY",
            "IPQS_API_KEY",
            "VPNAPI_API_KEY",
            *KEYS,
        ]
        return mock.patch.dict(os.environ, {**{k: "" for k in names}, **env})

    def test_proxycheck_names_the_vpn_operator(self):
        with self.only(PROXYCHECK_ENABLED="true"):
            self.assertEqual(intel.configured(), ["proxycheck"])
            self.assertEqual(intel.daily_budget("proxycheck"), 90)
            opener = opener_for({"proxycheck.io/v3/89.187.180.1": PROXYCHECK_VPN})
            found = intel.ask_providers("89.187.180.1", opener, budget=lambda n: True)
        self.assertNotIn("key=", opener.calls[0].full_url)
        p = intel.profile(found)
        self.assertEqual((p["kind"], p["operator"]), ("vpn", "ProtonVPN"))
        self.assertEqual(p["protocols"], ["WireGuard", "OpenVPN"])
        self.assertEqual(
            (p["asn"], p["city"], p["country_code"]), ("AS60068", "Chicago", "US")
        )
        self.assertEqual(p["detected_by"], ["proxycheck.io"])
        with self.only(PROXYCHECK_API_KEY="k" * 20):
            self.assertEqual(intel.daily_budget("proxycheck"), 900)

    def test_tor_and_unsafe_operator_link(self):
        with self.only(PROXYCHECK_ENABLED="1"):
            found = intel.ask_providers(
                "185.220.101.4",
                opener_for({"proxycheck": PROXYCHECK_TOR}),
                budget=lambda n: True,
            )
        p = intel.profile(found)
        self.assertEqual(p["kind"], "tor")
        self.assertIsNone(p["operator_url"])  # only https links are kept

    def test_iphub_ipqs_vpnapi_merge(self):
        answers = {
            "iphub.info": {
                "block": 0,
                "isp": "UZTELECOM",
                "asn": 8193,
                "countryCode": "UZ",
                "hostname": "1.2.3.4",
            },
            "ipqualityscore.com": {
                "success": True,
                "fraud_score": 85,
                "vpn": False,
                "proxy": False,
                "tor": False,
                "recent_abuse": True,
                "connection_type": "Residential",
                "ISP": "Uztelecom",
                "city": "Tashkent",
                "country_code": "UZ",
            },
            "vpnapi.io": {
                "security": {
                    "vpn": False,
                    "proxy": False,
                    "tor": False,
                    "relay": False,
                },
                "network": {"autonomous_system_organization": "Uzbek Telecom"},
                "location": {},
            },
        }
        with self.only(
            IPHUB_API_KEY="h" * 20, IPQS_API_KEY="q" * 20, VPNAPI_API_KEY="v" * 20
        ):
            found = intel.ask_providers(
                "84.54.64.10", opener_for(answers), budget=lambda n: True
            )
        p = intel.profile(found)
        self.assertEqual(p["kind"], "residential")
        self.assertEqual(
            (p["isp"], p["asn"], p["city"]), ("UZTELECOM", "AS8193", "Tashkent")
        )
        self.assertIsNone(
            p["hostname"]
        )  # IPHub echoes the address when there is no hostname
        self.assertEqual(p["risks"], {"ipqs": 85})
        self.assertTrue(p["recent_abuse"])
        self.assertEqual(intel.profile({}), None)

    def test_vpn_block_in_three_languages(self):
        with self.only(PROXYCHECK_ENABLED="true"):
            found = intel.ask_providers(
                "89.187.180.1",
                opener_for({"proxycheck": PROXYCHECK_VPN}),
                budget=lambda n: True,
            )
        p = intel.profile(found)
        for locale, word in (
            ("uz", "Provayder"),
            ("ru", "Провайдер"),
            ("en", "Provider"),
        ):
            text = "\n".join(telegram_bot.render_privacy(p, telegram_bot.T[locale]))
            self.assertIn("<b>ProtonVPN</b>", text)
            self.assertIn(word, text)
            self.assertIn("WireGuard, OpenVPN", text)
            self.assertIn("Chicago, Illinois, United States (US)", text)
        known = {
            "ip": "89.187.180.1",
            "feeds": [],
            "providers": found,
            "verdict": "unknown",
            "profile": p,
        }
        self.assertEqual(intel.short(known), "VPN ProtonVPN")


if __name__ == "__main__":
    unittest.main()
