import unittest
from datetime import UTC, date, datetime, timedelta

from sentinel_api import assessment

TODAY = date(2026, 12, 16)
NOW = datetime.now(UTC)


def codes(found):
    return {code for code, _, _ in found}


def asset(**extra):
    return {
        "id": "a",
        "name": "cam-1",
        "address": "192.168.10.20",
        "kind": "other",
        **extra,
    }


class AssetChecks(unittest.TestCase):
    def test_unprofiled_unmonitored_device_is_a_blind_spot(self):
        found = assessment.check_asset(asset(), None, {}, TODAY)
        self.assertEqual(codes(found), {"not_profiled", "not_monitored"})

    def test_iot_camera_with_default_password_and_risky_ports(self):
        profile = {
            "device_class": "camera",
            "os": "",
            "os_version": "",
            "firmware": "V5.4.0",
            "last_update": date(2024, 1, 2),
            "open_ports": [23, 80, 554, 1900],
            "facts": {"default_password": True, "segmented": False, "p2p_cloud": True},
        }
        found = assessment.check_asset(asset(), profile, {"last_sample": NOW}, TODAY)
        self.assertEqual(
            codes(found),
            {
                "telnet_open",
                "rtsp_open",
                "upnp_open",
                "admin_http",
                "default_password",
                "not_segmented",
                "p2p_cloud",
                "stale_updates",
            },
        )
        self.assertEqual(assessment.risk_of(found), 77)  # 40 + 15 + 4 × 5 + 2 × 1
        self.assertEqual(assessment.category_of_asset("camera"), "iot")

    def test_expected_ports_are_not_flagged(self):
        profile = {"device_class": "server", "open_ports": [445, 161, 443], "facts": {}}
        found = assessment.check_asset(
            asset(kind="server"), profile, {"last_sample": NOW}, TODAY
        )
        self.assertEqual(codes(found), set())

    def test_end_of_life_from_snmp_and_vulnerabilities_and_attacks(self):
        ctx = {
            "last_sample": NOW,
            "snmp": {
                "version": "v2c",
                "error": None,
                "sys_descr": "Hardware: Intel64 - Software: Windows Version 6.1 (Build 7601) Windows 7",
            },
            "vulns": {"severe": 2, "overdue": 1},
            "attacks": 14,
        }
        found = dict(
            (c, (s, e))
            for c, s, e in assessment.check_asset(
                asset(kind="server"),
                {"device_class": "workstation", "facts": {"edr": False}},
                ctx,
                TODAY,
            )
        )
        self.assertEqual(found["end_of_life"][0], "high")
        self.assertIn("Windows 7", found["end_of_life"][1])
        self.assertEqual(found["vulns_overdue"][0], "critical")
        self.assertNotIn("vulns_open", found)
        self.assertIn("snmp_v2c", found)
        self.assertIn("under_attack", found)
        self.assertIn("no_edr", found)

    def test_future_end_of_life_is_not_reported(self):
        self.assertIsNone(assessment.end_of_life("Ubuntu 24.04 LTS"))
        self.assertEqual(
            assessment.end_of_life("CentOS Linux release 7.9.2009")[0], "CentOS 6/7/8"
        )


class MobileChecks(unittest.TestCase):
    def test_risky_android_phone(self):
        phone = {
            "platform": "android",
            "os_version": "11",
            "patch_level": TODAY - timedelta(days=400),
            "facts": {
                "rooted": True,
                "screen_lock": False,
                "unknown_sources": True,
                "usb_debugging": True,
                "mdm": False,
            },
        }
        found = dict((c, s) for c, s, _ in assessment.check_mobile(phone, TODAY))
        self.assertEqual(
            found,
            {
                "mobile_os_unsupported": "high",
                "mobile_patch_old": "high",
                "mobile_rooted": "critical",
                "mobile_no_lock": "high",
                "mobile_unknown_sources": "medium",
                "mobile_usb_debugging": "medium",
                "mobile_no_mdm": "low",
            },
        )

    def test_current_iphone_is_clean(self):
        phone = {
            "platform": "ios",
            "os_version": "26.2",
            "patch_level": TODAY - timedelta(days=20),
            "facts": {"screen_lock": True, "encryption": True, "mdm": True},
        }
        self.assertEqual(assessment.check_mobile(phone, TODAY), [])


class AiChecks(unittest.TestCase):
    def test_shadow_cloud_ai_with_personal_data(self):
        x = {
            "kind": "cloud_service",
            "provider": "Some AI",
            "owner": "",
            "endpoint": "http://ai.example.com/v1",
            "data_access": "personal",
            "approved": False,
        }
        found = dict((c, s) for c, s, _ in assessment.check_ai_asset(x, {"threats": 3}))
        self.assertEqual(
            found,
            {
                "ai_shadow": "high",
                "ai_sensitive_cloud": "high",
                "ai_plain_http": "medium",
                "ai_no_owner": "low",
                "ai_open_threats": "high",
            },
        )

    def test_local_model_on_localhost_is_fine(self):
        x = {
            "kind": "local_model",
            "provider": "Ollama",
            "owner": "IT",
            "endpoint": "http://localhost:11434",
            "data_access": "internal",
            "approved": True,
        }
        self.assertEqual(assessment.check_ai_asset(x, {}), [])

    def test_passive_ai_firewall_only_matters_when_ai_is_in_use(self):
        self.assertEqual(
            assessment.check_org({"ai_assets": 0, "firewall_mode": "monitor"}), []
        )
        self.assertEqual(
            codes(assessment.check_org({"ai_assets": 2, "firewall_mode": "monitor"})),
            {"ai_firewall_passive"},
        )
        self.assertEqual(
            assessment.check_org({"ai_assets": 2, "firewall_mode": "block"}), []
        )


class Inputs(unittest.TestCase):
    def test_unknown_facts_and_bad_ports_are_refused(self):
        with self.assertRaises(ValueError):
            assessment.ProfileInput(device_class="iot", facts={"root_password": True})
        with self.assertRaises(ValueError):
            assessment.ProfileInput(device_class="iot", open_ports=[0])
        profile = assessment.ProfileInput(
            device_class="iot",
            open_ports=[80, 23, 80],
            facts={"segmented": None, "backup": False},
        )
        self.assertEqual(profile.open_ports, [23, 80])
        self.assertEqual(profile.facts, {"backup": False})
        with self.assertRaises(ValueError):
            assessment.MobileInput(
                name="Phone", platform="android", facts={"segmented": True}
            )


if __name__ == "__main__":
    unittest.main()
