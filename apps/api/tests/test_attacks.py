import io
import json
import unittest
from unittest import mock

from sentinel_api import attacks, telegram_bot

SAMPLE = (
    'date=2026-10-05 time=18:26:38 devname="FGT-HQ" devid="FG100F" logid="0720018432" type="anomaly" '
    'subtype="anomaly" level="alert" severity="critical" srcip=178.64.174.46 srccountry="Russian Federation" '
    'srcport=6881 dstip=203.0.113.10 dstport=54305 proto=17 service="udp/54305" count=21 action="clear_session" '
    'attack="udp_flood" msg="anomaly: udp_flood, 301 > threshold 300, repeats 21 times since last log, pps 283 of prior second"'
)


class ParseTests(unittest.TestCase):
    def test_anomaly(self):
        e = attacks.attack(SAMPLE)
        self.assertEqual(e["time"], "2026-10-05 18:26:38")
        self.assertEqual(
            (e["kind"], e["severity"], e["attack"]),
            ("anomaly", "critical", "udp_flood"),
        )
        self.assertEqual(
            (e["src_ip"], e["src_port"], e["dst_port"], e["proto"]),
            ("178.64.174.46", 6881, 54305, 17),
        )
        self.assertEqual(
            (e["repeats"], e["action"], e["service"]),
            (21, "clear_session", "udp/54305"),
        )
        self.assertEqual(e["src_country"], "Russian Federation")
        self.assertIn("fortiguard.com", e["link"])

    def test_repeats_from_message_and_ips(self):
        e = attacks.attack(
            'devname="FGT" type="utm" subtype="ips" severity="high" srcip=10.1.1.5 attack="SQL.Injection" '
            'ref="https://www.fortiguard.com/encyclopedia/ips/15621" msg="repeats 4 times"'
        )
        self.assertEqual((e["kind"], e["severity"], e["repeats"]), ("ips", "high", 4))
        self.assertEqual(e["link"], "https://www.fortiguard.com/encyclopedia/ips/15621")

    def test_not_attacks(self):
        for line in (
            'type="traffic" subtype="forward" srcip=1.2.3.4',
            'subtype="anomaly" attack="x"',
            "plain text log",
            'subtype="ips" srcip=1.2.3.4 ref="javascript:alert(1)"',
        ):
            e = attacks.attack(line)
            self.assertTrue(
                e is None or not (e["link"] or "").startswith("javascript"),
                line,
            )

    def test_public_ip(self):
        self.assertEqual(attacks.public_ip("178.64.174.46"), "178.64.174.46")
        for value in (
            "10.0.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "nonsense",
            None,
            "100.64.0.1",
        ):
            self.assertIsNone(attacks.public_ip(value))


class ReputationTests(unittest.TestCase):
    def test_off_without_key_and_never_private(self):
        opener = mock.Mock()
        with mock.patch.dict("os.environ", {"IPHUB_API_KEY": ""}):
            self.assertIsNone(attacks.reputation("178.64.174.46", opener))
        with mock.patch.dict("os.environ", {"IPHUB_API_KEY": "k"}):
            self.assertIsNone(attacks.reputation("10.0.0.1", opener))
        opener.assert_not_called()

    def test_lookup(self):
        body = io.BytesIO(
            json.dumps(
                {"block": 0, "isp": "ROSTELECOM-AS", "countryCode": "RU"}
            ).encode()
        )
        opener = mock.MagicMock()
        opener.return_value.__enter__.return_value = body
        redis = mock.MagicMock()
        redis.__enter__.return_value.get.return_value = None
        with (
            mock.patch.dict("os.environ", {"IPHUB_API_KEY": "k"}),
            mock.patch.object(attacks, "connect_redis", return_value=redis),
        ):
            rep = attacks.reputation("178.64.174.46", opener)
        self.assertEqual(
            rep, {"kind": "residential", "isp": "ROSTELECOM-AS", "country": "RU"}
        )
        request = opener.call_args.args[0]
        self.assertEqual(request.full_url, "https://v2.api.iphub.info/ip/178.64.174.46")


class RenderTests(unittest.TestCase):
    def test_owner_layout(self):
        e = attacks.attack(SAMPLE)
        text = telegram_bot.render_attack(
            e,
            "uz",
            "Firewall",
            {"kind": "residential", "isp": "ROSTELECOM-AS", "country": "RU"},
            "ok",
        )
        for part in (
            "FORTIGATE HUJUM OGOHLANTIRISHI",
            "📅 Vaqt: 2026-10-05 18:26:38",
            "🔖 Tur: ANOMALY",
            "🔴 Daraja: CRITICAL",
            "💀 Hujumchi IP: <code>178.64.174.46</code>",
            "🌍 Mamlakat: Russian Federation",
            "🔌 Src port: 6881",
            "🔥 Maqsad: Firewall",
            "🔌 Dst port: 54305",
            "🏷 Nomi: udp_flood",
            "🛠 Servis: udp/54305",
            "📡 Proto: 17",
            "🔢 Takror: 21 marta",
            "🎬 Harakat: clear_session",
            "pps 283 of prior second",
            ">FortiGuard</a>",
            "✅ Oddiy IP (VPN/Proxy emas)",
            "🏢 ISP: ROSTELECOM-AS",
            "🌍 Mamlakat: RU",
            ">IPHub</a>",
        ):
            self.assertIn(part, text)
        self.assertNotIn("203.0.113.10", text)

    def test_escaped_and_states(self):
        e = attacks.attack(SAMPLE.replace('attack="udp_flood"', 'attack="<b>x</b>"'))
        for locale in ("uz", "ru", "en"):
            for state in ("off", "private", "fail"):
                text = telegram_bot.render_attack(e, locale, "Firewall", None, state)
                self.assertNotIn("<b>x</b>", text)
                self.assertIn(telegram_bot.T[locale]["rep_" + state], text)

    def test_levels_and_target(self):
        self.assertTrue(telegram_bot.wanted("high", "critical"))
        self.assertFalse(telegram_bot.wanted("critical", "high"))
        self.assertFalse(telegram_bot.wanted("off", "critical"))
        self.assertTrue(telegram_bot.wanted("all", "low"))
        e = attacks.attack(SAMPLE)
        self.assertEqual(
            telegram_bot.target_name(e, {"203.0.113.10": "Web edge"}, "uz"),
            "Web edge",
        )
        self.assertEqual(telegram_bot.target_name(e, {}, "uz"), "FGT-HQ")

    def test_settings_button_cycles(self):
        link = {"locale": "uz", "mode": "easy", "notify": True, "attacks": "high"}
        rows = telegram_bot.settings_keyboard(link)["inline_keyboard"]
        button = rows[3][0]
        self.assertEqual(button["callback_data"], "a:all")
        self.assertIn("kritik + yuqori", button["text"])


class NoticeTests(unittest.TestCase):
    def connection(self, rows, newest=50):
        c = mock.MagicMock()

        def execute(sql, params=None):
            result = mock.MagicMock()
            if "max(id)" in sql:
                result.fetchone.return_value = (newest,)
            elif "FROM syslog_messages" in sql:
                result.fetchall.return_value = rows
            elif "FROM assets" in sql:
                result.fetchall.return_value = []
            return result

        c.execute.side_effect = execute
        return c

    def link(self, **extra):
        return {
            "org_id": "o",
            "account_id": "a",
            "chat_id": 7,
            "locale": "uz",
            "attacks": "high",
            "syslog_cursor": 10,
            **extra,
        }

    def test_first_run_starts_from_now(self):
        c = self.connection([(11, "src", SAMPLE, 1, None)])
        self.assertEqual(
            telegram_bot.syslog_notices(c, self.link(syslog_cursor=None)), []
        )

    def test_sends_once_per_attacker(self):
        redis = mock.MagicMock()
        seen = set()
        redis.__enter__.return_value.set.side_effect = lambda key, *a, **k: (
            not (key in seen or seen.add(key))
        )
        rows = [
            (11, "src", SAMPLE, 1, None),
            (12, "src", SAMPLE, 1, None),
            (13, "src", "type=traffic srcip=1.1.1.1", 6, None),
        ]
        with (
            mock.patch.object(telegram_bot, "connect_redis", return_value=redis),
            mock.patch.dict("os.environ", {"IPHUB_API_KEY": ""}),
        ):
            out = telegram_bot.syslog_notices(self.connection(rows), self.link())
        self.assertEqual(len(out), 1)
        self.assertIn("VPN aniqlash xizmati ulanmagan", out[0])

    def test_level_filters(self):
        redis = mock.MagicMock()
        redis.__enter__.return_value.set.return_value = True
        medium = SAMPLE.replace('severity="critical"', 'severity="medium"')
        with mock.patch.object(telegram_bot, "connect_redis", return_value=redis):
            out = telegram_bot.syslog_notices(
                self.connection([(11, "x", medium, 4, None)]), self.link()
            )
        self.assertEqual(out, [])


class VendorTests(unittest.TestCase):
    """Every organization may run a different firewall: the vendor is recognised per line."""

    def test_palo_alto_threat(self):
        cols = [""] * 40
        cols[1:9] = [
            "2026/10/05 18:26:38",
            "013201001234",
            "THREAT",
            "vulnerability",
            "",
            "2026/10/05 18:26:37",
            "178.64.174.46",
            "10.0.0.20",
        ]
        cols[14], cols[23], cols[24], cols[25] = "web-browsing", "3", "51515", "80"
        cols[29], cols[30], cols[31] = "tcp", "reset-both", "/cgi-bin/x"
        cols[32], cols[33], cols[34], cols[37] = (
            "Apache Struts RCE(33607)",
            "code-execution",
            "critical",
            "Russian Federation",
        )
        line = "<14>Oct  5 18:26:38 PA-HQ 1," + ",".join(cols[1:])
        e = attacks.attack(line)
        self.assertEqual(
            (e["vendor"], e["severity"], e["attack"]),
            ("Palo Alto", "critical", "Apache Struts RCE"),
        )
        self.assertEqual(
            (e["src_ip"], e["dst_port"], e["proto"], e["repeats"]),
            ("178.64.174.46", 80, 6, 3),
        )
        self.assertEqual(
            e["link"], "https://threatvault.paloaltonetworks.com/?query=33607"
        )
        self.assertEqual(e["src_country"], "Russian Federation")

    def test_cisco_asa_ids(self):
        e = attacks.attack(
            "<164>%ASA-4-400013: IDS:2003 ICMP redirect from 45.9.20.1 to 10.2.1.1 on interface outside"
        )
        self.assertEqual(
            (e["vendor"], e["kind"], e["src_ip"], e["dst_ip"]),
            ("Cisco ASA", "ids", "45.9.20.1", "10.2.1.1"),
        )
        self.assertIn("ICMP redirect", e["attack"])

    def test_sophos_idp(self):
        e = attacks.attack(
            'device="SFW" date=2026-10-05 time=18:26:38 device_name="XGS2100" log_type="IDP" log_component="Signatures" '
            'log_subtype="Drop" priority=Critical src_ip=91.240.118.5 src_country_code=RUS dst_ip=10.0.0.5 protocol="TCP" '
            'src_port=4444 dst_port=445 signature_msg="SMB EternalBlue" classification="Attempted Admin"'
        )
        self.assertEqual(
            (e["vendor"], e["severity"], e["attack"], e["proto"]),
            ("Sophos", "critical", "SMB EternalBlue", 6),
        )
        self.assertEqual(
            (e["src_country"], e["dst_port"], e["action"]), ("RUS", 445, "Drop")
        )

    def test_suricata_fast_and_eve(self):
        e = attacks.attack(
            "<33>suricata[123]: [1:2010935:3] ET SCAN Suspicious inbound to MSSQL port 1433 "
            "[Classification: Potentially Bad Traffic] [Priority: 2] {TCP} 185.220.101.4:55123 -> 10.0.0.9:1433"
        )
        self.assertEqual(
            (e["vendor"], e["severity"], e["src_port"], e["dst_port"]),
            ("Suricata/Snort", "medium", 55123, 1433),
        )
        eve = attacks.attack(
            'suricata: {"timestamp":"2026-10-05T18:26:38.1+0500","event_type":"alert","src_ip":"185.220.101.4",'
            '"src_port":4000,"dest_ip":"10.0.0.9","dest_port":22,"proto":"TCP","alert":{"action":"blocked",'
            '"signature_id":2001219,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":1}}'
        )
        self.assertEqual(
            (eve["vendor"], eve["severity"], eve["action"], eve["time"]),
            ("Suricata", "high", "blocked", "2026-10-05 18:26:38"),
        )
        self.assertIsNone(
            attacks.attack('suricata: {"event_type":"flow","src_ip":"1.2.3.4"}')
        )

    def test_cef_check_point(self):
        e = attacks.attack(
            "CEF:0|Check Point|SmartDefense|R81|Network Quota|Network Quota|9|act=Drop cat=SmartDefense "
            "src=178.64.174.46 dst=10.0.0.1 dpt=443 proto=TCP msg=Connection rate exceeded dvchost=cp-gw1"
        )
        self.assertEqual(
            (e["vendor"], e["severity"], e["action"], e["device"]),
            ("Check Point SmartDefense", "critical", "Drop", "cp-gw1"),
        )
        self.assertEqual(e["message"], "Connection rate exceeded")
        self.assertIsNone(
            attacks.attack(
                "CEF:0|Acme|FW|1|100|Allowed traffic|2|act=Allow src=1.2.3.4 dst=10.0.0.1"
            )
        )

    def test_title_and_device_follow_the_vendor(self):
        e = attacks.attack(
            "<164>%ASA-4-400013: IDS:2003 ICMP redirect from 45.9.20.1 to 10.2.1.1 on interface outside"
        )
        text = telegram_bot.render_attack(
            e, "uz", "Firewall", None, "off", source="Filial-2 ASA"
        )
        self.assertIn("🚨 CISCO ASA HUJUM OGOHLANTIRISHI", text)
        self.assertIn("🧱 Qurilma: Filial-2 ASA", text)
        self.assertNotIn("FORTI", text.upper())
        self.assertIn(
            "ОПОВЕЩЕНИЕ ОБ АТАКЕ: CISCO ASA",
            telegram_bot.render_attack(e, "ru", "Firewall", None, "off"),
        )
        flood = attacks.attack(SAMPLE)
        self.assertIn(
            "🌊 FORTIGATE ATTACK ALERT",
            telegram_bot.render_attack(flood, "en", "x", None, "off", "HQ"),
        )


class GenericTests(unittest.TestCase):
    """Devices without a dedicated parser still produce a plain 'FIREWALL' alert when the line is an attack."""

    def test_mikrotik_prefix(self):
        e = attacks.attack(
            "<134>firewall,info PORTSCAN input: in:ether1 out:(unknown 0), src-mac 00:11:22:33:44:55, "
            "proto TCP (SYN), 45.9.20.1:51234->10.0.0.1:22, len 60"
        )
        self.assertEqual(
            (e["vendor"], e["src_ip"], e["src_port"], e["dst_port"]),
            ("Firewall", "45.9.20.1", 51234, 22),
        )
        self.assertEqual(e["attack"], "PORTSCAN")

    def test_huawei_style_pairs(self):
        e = attacks.attack(
            "%%01IPS/4/DETECT(l):An intrusion was detected. (SrcIp=91.240.118.5, DstIp=10.0.0.5, SrcPort=4444, "
            "DstPort=445, Protocol=TCP, ThreatName=SMB Remote Code Execution, Severity=high, Action=Block)"
        )
        self.assertEqual(
            (e["vendor"], e["severity"], e["proto"], e["action"]),
            ("Firewall", "high", 6, "Block"),
        )
        self.assertEqual(
            (e["src_ip"], e["dst_ip"], e["dst_port"]), ("91.240.118.5", "10.0.0.5", 445)
        )

    def test_ddos_words_default_high(self):
        e = attacks.attack(
            'UserGate: event="DDoS attack detected" src_ip="5.188.10.1" dst_ip="10.0.0.2" dst_port=80'
        )
        self.assertEqual((e["severity"], e["attack"]), ("high", "DDoS attack detected"))

    def test_not_attacks(self):
        for line in (
            "sshd[1]: Accepted password for admin from 192.168.1.5 port 5000",
            "src=1.2.3.4 dst=10.0.0.1 action=allow",
            'devname="FGT" type="traffic" subtype="forward" srcip=1.2.3.4 threattype="none"',
            "CEF:0|Acme|FW|1|100|Allowed traffic|2|act=Allow src=1.2.3.4 dst=10.0.0.1",
            "attack detected but no address",
        ):
            self.assertIsNone(attacks.attack(line), line)

    def test_generic_title(self):
        e = attacks.attack(
            'UserGate: event="DDoS attack detected" src_ip="5.188.10.1" dst_ip="10.0.0.2"'
        )
        text = telegram_bot.render_attack(
            e, "uz", "Firewall", None, "off", source="Bosh ofis"
        )
        self.assertIn("🌊 FIREWALL HUJUM OGOHLANTIRISHI", text)
        self.assertIn("🧱 Qurilma: Bosh ofis", text)


if __name__ == "__main__":
    unittest.main()
