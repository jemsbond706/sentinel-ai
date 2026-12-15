"""Best-effort vendor identification from SNMP sysObjectID and sysDescr.

The result is a hint for operators, never proof. Unknown devices stay "unknown".
"""

import re

ENTERPRISES = {
    2: "ibm",
    9: "cisco",
    11: "hp",
    171: "dlink",
    311: "microsoft",
    674: "dell",
    1916: "extreme",
    1991: "brocade",
    2011: "huawei",
    2021: "linux",
    2620: "checkpoint",
    2636: "juniper",
    3375: "f5",
    4526: "netgear",
    5951: "citrix",
    6527: "nokia",
    6876: "vmware",
    8072: "linux",
    8741: "sonicwall",
    10002: "ubiquiti",
    11863: "tplink",
    12356: "fortinet",
    14823: "aruba",
    14988: "mikrotik",
    25461: "paloalto",
    25506: "h3c",
    30065: "arista",
    41112: "ubiquiti",
}

DESCRIPTION_HINTS = (
    (r"routeros|mikrotik", "mikrotik"),
    (r"fortigate|fortios|fortinet", "fortinet"),
    (r"palo alto|pan-os", "paloalto"),
    (r"check ?point|gaia|splat", "checkpoint"),
    (r"cisco|ios[- ]xe|nx-os|adaptive security appliance", "cisco"),
    (r"juniper|junos", "juniper"),
    (r"huawei|vrp", "huawei"),
    (r"sophos", "sophos"),
    (r"pfsense", "pfsense"),
    (r"opnsense", "opnsense"),
    (r"hikvision", "hikvision"),
    (r"dahua", "dahua"),
    (r"ubiquiti|edgeos|unifi", "ubiquiti"),
    (r"vmware|esxi", "vmware"),
    (r"windows", "microsoft"),
    (r"synology", "synology"),
    (r"qnap", "qnap"),
    (r"linux", "linux"),
    (r"freebsd", "freebsd"),
)

LABELS = {
    "arista": "Arista",
    "aruba": "Aruba",
    "brocade": "Brocade",
    "checkpoint": "Check Point",
    "cisco": "Cisco",
    "citrix": "Citrix",
    "dahua": "Dahua",
    "dell": "Dell",
    "dlink": "D-Link",
    "extreme": "Extreme Networks",
    "f5": "F5",
    "fortinet": "Fortinet",
    "freebsd": "FreeBSD",
    "h3c": "H3C",
    "hikvision": "Hikvision",
    "hp": "HP / HPE",
    "huawei": "Huawei",
    "ibm": "IBM",
    "juniper": "Juniper",
    "linux": "Linux",
    "microsoft": "Microsoft Windows",
    "mikrotik": "MikroTik",
    "netgear": "Netgear",
    "nokia": "Nokia",
    "opnsense": "OPNsense",
    "paloalto": "Palo Alto Networks",
    "pfsense": "pfSense",
    "qnap": "QNAP",
    "sonicwall": "SonicWall",
    "sophos": "Sophos",
    "synology": "Synology",
    "tplink": "TP-Link",
    "ubiquiti": "Ubiquiti",
    "vmware": "VMware",
}

# Suggested inventory kind when a device is imported from discovery.
KINDS = {
    "checkpoint": "firewall",
    "fortinet": "firewall",
    "paloalto": "firewall",
    "sonicwall": "firewall",
    "sophos": "firewall",
    "pfsense": "firewall",
    "opnsense": "firewall",
    "mikrotik": "router",
    "juniper": "router",
    "huawei": "router",
    "cisco": "switch",
    "arista": "switch",
    "aruba": "switch",
    "h3c": "switch",
    "extreme": "switch",
    "tplink": "switch",
    "dlink": "switch",
    "netgear": "switch",
    "linux": "server",
    "microsoft": "server",
    "freebsd": "server",
    "vmware": "server",
    "dell": "server",
    "hp": "server",
    "ibm": "server",
}

ENTERPRISE_PREFIX = "1.3.6.1.4.1."


def identify(sys_object_id: str | None, sys_descr: str | None) -> str | None:
    descr = (sys_descr or "").lower()
    # A firewall OS often reports a generic Net-SNMP OID, so strong text hints win.
    for pattern, vendor in DESCRIPTION_HINTS[:4]:
        if re.search(pattern, descr):
            return vendor
    oid = (sys_object_id or "").lstrip(".")
    if oid.startswith(ENTERPRISE_PREFIX):
        number = oid[len(ENTERPRISE_PREFIX) :].split(".", 1)[0]
        if number.isdigit() and int(number) in ENTERPRISES:
            vendor = ENTERPRISES[int(number)]
            if vendor != "linux":
                return vendor
    for pattern, vendor in DESCRIPTION_HINTS:
        if re.search(pattern, descr):
            return vendor
    return "linux" if oid.startswith(ENTERPRISE_PREFIX + "8072") else None


def suggested_kind(vendor: str | None, open_ports: list[int] | None = None) -> str:
    if vendor in KINDS:
        return KINDS[vendor]
    ports = set(open_ports or ())
    if ports & {3389, 445, 22, 5985}:
        return "server"
    return "other"
