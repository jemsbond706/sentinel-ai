import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock

from sentinel_api import system_events, telegram_bot
from sentinel_api.system_events import classify


class ClassifyTests(unittest.TestCase):
    def check(
        self, line, category, state, subject=None, severity=None, vendor=None, sev=None
    ):
        e = classify(line, sev)
        self.assertIsNotNone(e, line)
        self.assertEqual((e["category"], e["state"]), (category, state), line)
        if subject is not None:
            self.assertEqual(e["subject"], subject, line)
        if severity is not None:
            self.assertEqual(e["severity"], severity, line)
        if vendor is not None:
            self.assertEqual(e["vendor"], vendor, line)
        return e

    def test_links_across_vendors(self):
        self.check(
            "%LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down",
            "link",
            "problem",
            "GigabitEthernet0/1",
            "high",
            "Cisco",
        )
        self.check(
            "%LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up",
            "link",
            "recovered",
            "GigabitEthernet0/1",
        )
        self.check(
            "interface,info ether1 link down",
            "link",
            "problem",
            "ether1",
            vendor="MikroTik",
        )
        self.check(
            "interface,info ether1 link up (speed 1G, full duplex)",
            "link",
            "recovered",
            "ether1",
        )
        self.check(
            'date=2026-10-05 time=18:00:00 devname="FGT-HQ" logid="0100020004" type="event" subtype="system" '
            'logdesc="Interface status changed" status="DOWN" msg="Link monitor: Interface port1 was turned down"',
            "link",
            "problem",
            "port1",
            vendor="FortiGate",
        )

    def test_vpn_ha_routing(self):
        self.check(
            'devname="FGT" type="event" subtype="vpn" logdesc="IPsec tunnel down" action="tunnel-down" '
            'vpntunnel="HQ-BR1"',
            "vpn",
            "problem",
            "HQ-BR1",
            "high",
        )
        self.check(
            'devname="FGT" type="event" subtype="vpn" logdesc="IPsec tunnel up" action="tunnel-up" '
            'vpntunnel="HQ-BR1"',
            "vpn",
            "recovered",
            "HQ-BR1",
        )
        self.check(
            "%ASA-1-104001: (Primary) Switching to ACTIVE - HELLO not heard from mate.",
            "ha",
            "problem",
            severity="critical",
            vendor="Cisco ASA",
        )
        self.check(
            "%BGP-5-ADJCHANGE: neighbor 10.1.1.2 Down BGP Notification sent",
            "routing",
            "problem",
            "10.1.1.2",
        )
        self.check(
            "%BGP-5-ADJCHANGE: neighbor 10.1.1.2 Up", "routing", "recovered", "10.1.1.2"
        )

    def test_hardware_and_resources(self):
        self.check(
            "%PLATFORM_ENV-1-PSU: Power supply 2 failed",
            "power",
            "problem",
            severity="critical",
        )
        self.check("Fan 2 failure detected", "fan", "problem", "Fan 2")
        self.check(
            "Temperature exceeded critical threshold, shutting down",
            "temperature",
            "problem",
            severity="critical",
        )
        self.check("RAID array degraded: disk 3 missing", "disk", "problem")
        self.check(
            'devname="FGT" type="event" subtype="system" logdesc="Conserve mode" '
            'msg="Kernel enters memory conserve mode"',
            "memory",
            "problem",
            severity="high",
        )
        self.check(
            'devname="FGT" type="event" subtype="system" logdesc="Conserve mode" '
            'msg="Kernel leaves memory conserve mode"',
            "memory",
            "recovered",
        )
        self.check("CPU usage high: 97%", "cpu", "problem", severity="medium")

    def test_operations(self):
        self.check(
            "%SYS-5-RESTART: System restarted --", "reboot", "info", severity="high"
        )
        self.check(
            "%SYS-5-CONFIG_I: Configured from console by admin on vty0",
            "config",
            "info",
            severity="low",
        )
        self.check(
            'devname="FGT" type="event" subtype="system" logdesc="Admin login failed" user="admin" '
            'status="failed"',
            "auth",
            "problem",
            "admin",
            "medium",
        )
        self.check(
            'devname="FGT" type="event" subtype="system" logdesc="Admin login successful" user="admin" '
            'status="success"',
            "auth",
            "info",
            "admin",
            "low",
        )
        self.check("FortiGuard license will expire in 7 days", "license", "problem")
        self.check(
            "kernel: something unexpected happened",
            "other",
            "problem",
            severity="critical",
            sev=2,
        )

    def test_not_health_events(self):
        for line, sev in (
            (
                'devname="FGT" type="traffic" subtype="forward" srcip=10.0.0.5 dstport=443 action="timeout"',
                6,
            ),
            ("src=10.0.0.5 dst=8.8.8.8 dport=53 interface=port1 action=deny", 6),
            ("sshd[1]: Accepted publickey for backup from 10.0.0.9 port 51515", 6),
            ("license is valid", 6),
            ("interface port1 statistics collected", 6),
            ("nothing to see here", 3),
        ):
            e = classify(line, sev)
            self.assertTrue(
                e is None or e["category"] == "auth" and e["state"] == "info", line
            )

    def test_prefilter_catches_rules(self):
        import fnmatch

        patterns = [p.replace("%", "*") for p in system_events.LIKE]
        for line in (
            "ether1 link down",
            "Power supply 2 failed",
            "Kernel enters memory conserve mode",
            "%BGP-5-ADJCHANGE: neighbor 10.1.1.2 Down",
            "System restarted",
        ):
            self.assertTrue(
                any(fnmatch.fnmatch(line.lower(), p.lower()) for p in patterns), line
            )


class FakeRedis:
    def __init__(self):
        self.data = {}

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.data:
            return False
        self.data[key] = value
        return True

    def getdel(self, key):
        return self.data.pop(key, None)


class NoticeTests(unittest.TestCase):
    link = {"chat_id": 5, "locale": "uz"}

    def test_problem_then_recovery_with_duration(self):
        r = FakeRedis()
        t0 = datetime(2026, 10, 5, 18, 0, tzinfo=UTC)
        down = classify("%LINK-3-UPDOWN: Interface Gi0/1, changed state to down")
        up = classify("%LINK-3-UPDOWN: Interface Gi0/1, changed state to up")
        first = telegram_bot.system_notice(r, self.link, "Bosh ofis", down, t0, None)
        self.assertIn("⚙️ CISCO TIZIM HOLATI", first)
        self.assertIn("🧱 Qurilma: Bosh ofis", first)
        self.assertIn("Interfeys / aloqa — Gi0/1", first)
        self.assertIn("🟠 Holat: Muammo · HIGH", first)
        self.assertIn("💡 Tavsiya: Kabel", first)
        self.assertIsNone(
            telegram_bot.system_notice(
                r, self.link, "Bosh ofis", down, t0 + timedelta(minutes=1), None
            )
        )
        back = telegram_bot.system_notice(
            r, self.link, "Bosh ofis", up, t0 + timedelta(minutes=4), None
        )
        self.assertIn("✅ Holat: Tiklandi (4 daqiqa davom etdi)", back)
        self.assertNotIn("HIGH", back)
        self.assertNotIn("Tavsiya", back)
        self.assertIsNone(
            telegram_bot.system_notice(r, self.link, "Bosh ofis", up, t0, None)
        )

    def test_other_device_is_separate(self):
        r = FakeRedis()
        down = classify("%LINK-3-UPDOWN: Interface Gi0/1, changed state to down")
        self.assertIsNotNone(
            telegram_bot.system_notice(r, self.link, "Filial-1", down, None, None)
        )
        self.assertIsNotNone(
            telegram_bot.system_notice(r, self.link, "Filial-2", down, None, None)
        )

    def test_levels(self):
        config = classify("%SYS-5-CONFIG_I: Configured from console by admin")
        reboot = classify("%SYS-5-RESTART: System restarted")
        cpu = classify("CPU usage high: 97%")
        self.assertFalse(telegram_bot.system_wanted("important", config))
        self.assertFalse(telegram_bot.system_wanted("important", cpu))
        self.assertTrue(telegram_bot.system_wanted("important", reboot))
        self.assertTrue(telegram_bot.system_wanted("all", config))
        self.assertFalse(telegram_bot.system_wanted("off", reboot))

    def test_titles_and_escaping(self):
        e = classify("Fan <b>2</b> failure detected")
        for locale in ("uz", "ru", "en"):
            text = telegram_bot.render_system(e, locale, "<x>", None)
            self.assertNotIn("<b>2</b>", text)
            self.assertNotIn("<x>", text)
        self.assertIn("⚙️ TIZIM HOLATI", telegram_bot.render_system(e, "uz", None, None))
        cisco = classify("%SYS-5-RESTART: System restarted")
        self.assertIn(
            "СОСТОЯНИЕ СИСТЕМЫ: CISCO",
            telegram_bot.render_system(cisco, "ru", None, None),
        )

    def test_settings_button(self):
        rows = telegram_bot.settings_keyboard(
            {
                "locale": "uz",
                "mode": "easy",
                "notify": True,
                "attacks": "high",
                "system_events": "important",
            }
        )["inline_keyboard"]
        self.assertEqual(rows[4][0]["callback_data"], "y:all")
        self.assertIn("muhimlari", rows[4][0]["text"])

    def test_one_read_serves_both(self):
        rows = [
            (
                11,
                "HQ",
                "%LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
                3,
                datetime.now(UTC),
            ),
            (
                12,
                "HQ",
                "%SYS-5-CONFIG_I: Configured from console by admin",
                5,
                datetime.now(UTC),
            ),
        ]
        c = mock.MagicMock()

        def execute(sql, params=None):
            result = mock.MagicMock()
            if "max(id)" in sql:
                result.fetchone.return_value = (20,)
            elif "FROM syslog_messages" in sql:
                self.assertIn("severity <= 2", sql)
                result.fetchall.return_value = rows
            return result

        c.execute.side_effect = execute
        redis = mock.MagicMock()
        redis.__enter__.return_value = FakeRedis()
        link = {
            "org_id": "o",
            "account_id": "a",
            "chat_id": 1,
            "locale": "en",
            "attacks": "off",
            "system_events": "important",
            "syslog_cursor": 10,
        }
        with mock.patch.object(telegram_bot, "connect_redis", return_value=redis):
            out = telegram_bot.syslog_notices(c, link)
        self.assertEqual(len(out), 1)
        self.assertIn("CISCO SYSTEM STATUS", out[0])


if __name__ == "__main__":
    unittest.main()
