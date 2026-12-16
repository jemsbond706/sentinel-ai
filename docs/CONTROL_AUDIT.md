# Firewall & security-control audit ("expertise")

`/<locale>/control-audit` (Red Team → Test). An analyst pastes or uploads a security-control configuration and
gets an **evidence report**: whether the rules are set correctly, and for each problem the exact rule, what is
wrong (with its OSI layer), how to fix it, and proof. This answers "are my firewall rules right?" for firewalls,
router ACLs, host firewalls, cloud security groups, WAFs and proxies.

**Reading a configuration is not an attack**, so no scope authorization is needed. Nazar never connects to a device
and never applies a rule. The raw text is parsed in memory and dropped; only the parsed rules and the findings are
stored (migration 032). Up to 2 MB / 20 000 lines, 200 audits per organization per day. Admins only.

## Formats parsed

Auto-detected (or chosen): `iptables`/`iptables-save`, Cisco ASA / IOS ACL (`access-list`, host/wildcard,
named ports), FortiGate (`config firewall policy`), UFW, and a generic CSV table (`action,proto,src,dst,port`).
Each is normalised into one shape — direction, action, protocol, source/destination networks, ports, service,
logging, disabled — so the same checks run across every format.

## Checks (OSI-aware)

| Finding | What it catches |
|---|---|
| `any_any_allow` | permit any → any, all services (L3-L4) |
| `insecure_service_*` | Telnet, Docker API, RDP, SMB, VNC, databases, SNMP, etc. open to the whole internet (L4-L7) |
| `cleartext_service` | protocols that send data/passwords in clear text (L7) |
| `mgmt_from_any` | SSH/RDP/WinRM/admin reachable from any source (L4) |
| `no_default_deny` | default policy ACCEPT / no final deny-all (L3) |
| `egress_unrestricted` | outbound allowed to anywhere (L3-L4) |
| `broad_source`, `any_service_allow`, `broad_port_range` | overly broad allow rules (L3-L4) |
| `shadowed_rule`, `never_matches` | dead rules an earlier rule already covers (containment analysis) |
| `duplicate_rule`, `no_logging`, `disabled_rule` | hygiene |

Score = weighted sum of findings, capped at 100 (any critical finding lands at least at 60). Verdict: solid /
weak / critical. The report shows a risk gauge, a summary (rules read, allow/deny, severity counts), every finding
with its evidence and fix, and the full parsed rule table. It is printable / exportable as PDF — the evidence to
prove the work.

API: `POST /control-audit/analyze?name=&control_kind=&fmt=&asset_id=` (raw text), `GET /control-audit`,
`GET /control-audit/{id}`. Code: `apps/api/sentinel_api/control_audit.py`; tests
`apps/api/tests/test_control_audit.py` and `apps/web/scripts/secops-browser.mjs`.
