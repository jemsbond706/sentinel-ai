import unittest

from sentinel_api import control_audit as ca


def codes(findings):
    return {f["code"] for f in findings}


class Detection(unittest.TestCase):
    def test_formats_are_detected(self):
        self.assertEqual(
            ca.detect("config firewall policy\n edit 1\n set action accept\n"),
            "fortigate",
        )
        self.assertEqual(
            ca.detect("access-list OUT extended permit tcp any any eq 23"), "cisco"
        )
        self.assertEqual(ca.detect("-A INPUT -p tcp --dport 22 -j ACCEPT"), "iptables")
        self.assertEqual(ca.detect("ufw allow 22/tcp"), "ufw")
        self.assertEqual(
            ca.detect("action,proto,src,dst,port\nallow,tcp,any,any,22"), "table"
        )


class Iptables(unittest.TestCase):
    def test_default_accept_and_exposed_services(self):
        config = """
        :INPUT ACCEPT [0:0]
        -A INPUT -p tcp --dport 22 -j ACCEPT
        -A INPUT -s 10.0.0.0/8 -p tcp --dport 3389 -j ACCEPT
        -A INPUT -p tcp --dport 23 -j ACCEPT
        """
        result = ca.analyse(config, "fw", "iptables")
        self.assertEqual(result["format"], "iptables")
        self.assertEqual(result["rule_count"], 3)
        c = codes(result["findings"])
        self.assertIn("no_default_deny", c)  # INPUT default ACCEPT, no terminal drop
        self.assertIn("insecure_service_critical", c)  # telnet 23 from any
        self.assertIn("cleartext_service", c)
        self.assertIn("mgmt_from_any", c)  # ssh 22 from any
        # RDP is only from 10.0.0.0/8, so it is NOT flagged as exposed to the internet.
        self.assertFalse(any("RDP" in f["evidence"] for f in result["findings"]))
        self.assertEqual(result["verdict"], "critical")

    def test_a_tight_ruleset_is_solid(self):
        config = """
        :INPUT DROP [0:0]
        -A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT
        -A INPUT -p tcp --dport 443 -j ACCEPT
        -A INPUT -j DROP
        """
        result = ca.analyse(config, "fw", "iptables")
        self.assertNotIn("no_default_deny", codes(result["findings"]))
        self.assertEqual(result["verdict"], "solid")


class Cisco(unittest.TestCase):
    def test_permit_any_any_and_wildcard_and_names(self):
        config = """
        access-list OUT extended permit ip any any
        access-list OUT extended permit tcp 192.168.1.0 0.0.0.255 any eq telnet
        access-list OUT extended deny ip any any log
        """
        result = ca.analyse(config, "acl", "cisco")
        c = codes(result["findings"])
        self.assertIn("any_any_allow", c)
        # Second rule allows telnet but only from 192.168.1.0/24, so not "from any": no insecure_service.
        self.assertNotIn("insecure_service_critical", c)
        self.assertNotIn("no_default_deny", c)  # ends in deny ip any any
        self.assertEqual(result["verdict"], "critical")

    def test_host_keyword_and_shadowing(self):
        config = """
        access-list IN extended permit tcp any host 10.0.0.5 eq 443
        access-list IN extended permit tcp any host 10.0.0.5 eq 443
        access-list IN extended deny ip any any
        """
        result = ca.analyse(config, "acl", "cisco")
        self.assertIn("duplicate_rule", codes(result["findings"]))


class Fortigate(unittest.TestCase):
    def test_all_all_accept_is_any_any(self):
        config = """
        config firewall policy
            edit 1
                set srcintf "wan"
                set dstintf "lan"
                set srcaddr "all"
                set dstaddr "all"
                set action accept
                set service "ALL"
                set logtraffic disable
            next
            edit 2
                set srcaddr "all"
                set dstaddr "all"
                set action accept
                set service "RDP"
                set logtraffic disable
            next
        end
        """
        result = ca.analyse(config, "forti", "fortigate")
        self.assertEqual(result["rule_count"], 2)
        c = codes(result["findings"])
        self.assertIn("any_any_allow", c)
        self.assertTrue(any("RDP" in f["evidence"] for f in result["findings"]))

    def test_disabled_rule_is_noted_not_audited(self):
        config = """
        config firewall policy
            edit 1
                set srcaddr "all"
                set dstaddr "all"
                set action accept
                set service "ALL"
                set status disable
            next
        end
        """
        result = ca.analyse(config, "forti", "fortigate")
        c = codes(result["findings"])
        self.assertIn("disabled_rule", c)
        self.assertNotIn("any_any_allow", c)


class Ufw(unittest.TestCase):
    def test_default_deny_and_from(self):
        config = """
        ufw default deny incoming
        ufw allow 443/tcp
        ufw allow from 10.0.0.0/8 to any port 22 proto tcp
        """
        result = ca.analyse(config, "ufw", "ufw")
        self.assertNotIn("no_default_deny", codes(result["findings"]))
        self.assertEqual(result["verdict"], "solid")

    def test_telnet_exposed(self):
        result = ca.analyse(
            "ufw default allow incoming\nufw allow 23/tcp\n", "ufw", "ufw"
        )
        self.assertIn("insecure_service_critical", codes(result["findings"]))
        self.assertIn("no_default_deny", codes(result["findings"]))


class Containment(unittest.TestCase):
    def test_covers_and_ports(self):
        self.assertTrue(ca.net_covers([], [ca.ipaddress.ip_network("10.0.0.0/8")]))
        self.assertTrue(
            ca.net_covers(
                [ca.ipaddress.ip_network("10.0.0.0/8")],
                [ca.ipaddress.ip_network("10.1.0.0/16")],
            )
        )
        self.assertFalse(ca.net_covers([ca.ipaddress.ip_network("10.0.0.0/8")], []))
        self.assertTrue(ca.port_covers([], [(22, 22)]))
        self.assertTrue(ca.port_covers([(1, 1024)], [(22, 22)]))
        self.assertFalse(ca.port_covers([(1, 100)], [(443, 443)]))

    def test_garbage_never_raises(self):
        for blob in ("", "###", "random text with no rules", "access-list", "-A INPUT"):
            ca.analyse(blob, "x")


if __name__ == "__main__":
    unittest.main()
