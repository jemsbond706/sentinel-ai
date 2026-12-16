import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock
from uuid import uuid4

from sentinel_api import live_maps, scope_policy
from sentinel_api.inventory import Membership

NOW = datetime.now(UTC)


def scope(include, exclude=()):
    auth = scope_policy.Authorization(
        "a", "approved", NOW - timedelta(days=1), NOW + timedelta(days=1)
    )
    auth.include = [scope_policy.parse_target(x) for x in include]
    auth.exclude = [scope_policy.parse_target(x) for x in exclude]
    return auth


def target(name, **over):
    base = {
        "id": str(uuid4()),
        "name": name,
        "kind": "server",
        "ip": "10.0.0.5",
        "in_scope": True,
        "last_tested": NOW - timedelta(days=3),
        "days_since_test": 3,
        "active": False,
        "findings": dict.fromkeys(live_maps.SEVERITY_ORDER, 0),
        "worst": None,
        "device": "up",
    }
    return {**base, **over}


class LiveMapTests(unittest.TestCase):
    def test_scope_honours_exclusions(self):
        scopes = [scope(["10.0.0.0/22", "10.0.10.0/24"], ["10.0.10.30/32"])]
        self.assertTrue(live_maps.in_scope(scopes, "10.0.1.11"))
        self.assertTrue(live_maps.in_scope(scopes, "10.0.10.10"))
        self.assertFalse(live_maps.in_scope(scopes, "10.0.10.30"))
        self.assertFalse(live_maps.in_scope(scopes, "10.0.20.5"))
        self.assertFalse(live_maps.in_scope([], "10.0.1.11"))

    def test_vendor_from_snmp_or_logs(self):
        vendor = live_maps.vendor_of
        self.assertEqual(
            vendor({"snmp_vendor": "mikrotik", "log_vendor": "FortiGate"}), "mikrotik"
        )
        self.assertEqual(
            vendor({"snmp_vendor": None, "log_vendor": "FortiGate"}), "fortinet"
        )
        self.assertEqual(
            vendor({"snmp_vendor": None, "log_vendor": "Palo Alto"}), "paloalto"
        )
        self.assertEqual(
            vendor({"snmp_vendor": None, "log_vendor": "Check Point"}), "checkpoint"
        )
        self.assertEqual(
            vendor({"snmp_vendor": None, "log_vendor": "Cisco ASA"}), "cisco"
        )
        self.assertEqual(
            vendor({"snmp_vendor": None, "log_vendor": "Sophos"}), "sophos"
        )
        self.assertIsNone(vendor({"snmp_vendor": None, "log_vendor": None}))
        self.assertIsNone(
            vendor({"snmp_vendor": "<script>", "log_vendor": "unknown box"})
        )

    def test_device_state(self):
        state = live_maps.device_state
        self.assertEqual(
            state({"observed_at": None, "reachable": None}, NOW), "unknown"
        )
        self.assertEqual(
            state({"observed_at": NOW - timedelta(hours=1), "reachable": True}, NOW),
            "stale",
        )
        self.assertEqual(state({"observed_at": NOW, "reachable": False}, NOW), "down")
        self.assertEqual(state({"observed_at": NOW, "reachable": True}, NOW), "up")

    def test_coverage_counts_layers_and_gaps(self):
        full = target("full")
        silent = target(
            "silent",
            device="unknown",
            in_scope=False,
            last_tested=None,
            days_since_test=None,
        )
        old = target("old", days_since_test=200)
        ai = {
            "firewall_mode": "block",
            "ai_assets": 2,
            "unapproved": 1,
            "open_threats": 0,
            "checked_24h": 4,
            "assistant_configured": True,
            "pending_proposals": 0,
        }
        member = Membership(
            actor_id=uuid4(), username="u", org_id=uuid4(), role="viewer"
        )
        rows = {"logs": [{"id": full["id"]}, {"id": old["id"]}], "ai": [ai]}
        with (
            mock.patch.object(
                live_maps, "red_rows", return_value=([full, silent, old], [], {}, [])
            ),
            mock.patch.object(live_maps, "query", return_value=rows),
        ):
            cover = live_maps.coverage(member)
        self.assertEqual(
            cover["layers"], {"monitoring": 2, "logs": 2, "testing": 1, "in_scope": 2}
        )
        self.assertEqual(cover["full"], 1)
        self.assertEqual(cover["score"], round(100 * (3 + 0 + 2) / 9))
        self.assertEqual(
            [(g["name"], g["missing"]) for g in cover["gaps"]],
            [("silent", ["monitoring", "logs", "testing"]), ("old", ["testing"])],
        )
        self.assertEqual(cover["ai"]["firewall_mode"], "block")

    def test_counts_use_every_asset_but_only_some_are_drawn(self):
        member = Membership(
            actor_id=uuid4(), username="u", org_id=uuid4(), role="viewer"
        )
        assets = [
            {
                "id": uuid4(),
                "name": f"d{i:03}",
                "kind": "server",
                "ip": f"10.0.{i // 250}.{i % 250 + 1}",
                "simulated": False,
                "reachable": i % 2 == 0,
                "latency_ms": 1,
                "observed_at": NOW,
                "collector_id": None,
                "snmp_vendor": None,
                "sys_name": None,
            }
            for i in range(live_maps.MAX_ASSETS + 30)
        ]
        rows = {
            "assets": assets,
            "collectors": [],
            "server": [{"recent": 0}],
            "sources": [],
            "edge": [{"events": 0, "attacks": 0}],
        }
        with mock.patch.object(live_maps, "query", return_value=rows):
            view = live_maps.system(member)
        self.assertEqual(len(view["devices"]), live_maps.MAX_ASSETS)
        self.assertTrue(view["truncated"])
        self.assertEqual(view["totals"]["devices"], live_maps.MAX_ASSETS + 30)
        self.assertEqual(
            view["totals"]["up"] + view["totals"]["down"], live_maps.MAX_ASSETS + 30
        )

    def test_log_vendors_are_looked_up_only_for_drawn_devices(self):
        rows = [{"ip": f"10.0.0.{i}"} for i in range(1, live_maps.MAX_ASSETS + 6)]

        class Cursor:
            def execute(self, sql, params):
                self.params = params
                return self

            def fetchall(self):
                return [{"ip": "10.0.0.1", "vendor": "Fortinet"}]

        cursor = Cursor()
        live_maps.attach_log_vendors(cursor, "org", rows)
        self.assertEqual(len(cursor.params["ips"]), live_maps.MAX_ASSETS)
        self.assertEqual(rows[0]["log_vendor"], "Fortinet")
        self.assertNotIn("log_vendor", rows[-1])

    def test_red_lists_every_target_only_when_asked(self):
        member = Membership(
            actor_id=uuid4(), username="u", org_id=uuid4(), role="viewer"
        )
        many = [
            target(f"t{i:03}", ip=f"10.0.{i // 250}.{i % 250 + 1}")
            for i in range(live_maps.MAX_ASSETS + 5)
        ]
        stats = {"active_engagements": 0, "web_scans_30d": 0, "web_scans_running": 0}
        with mock.patch.object(
            live_maps, "red_rows", return_value=(many, [], stats, [])
        ):
            drawn = live_maps.red(member)
            every = live_maps.red(member, full=True)
        self.assertEqual(
            (len(drawn["targets"]), drawn["truncated"]), (live_maps.MAX_ASSETS, True)
        )
        self.assertEqual(
            (len(every["targets"]), every["truncated"]), (len(many), False)
        )
        self.assertEqual(drawn["totals"]["assets"], every["totals"]["assets"])


if __name__ == "__main__":
    unittest.main()
