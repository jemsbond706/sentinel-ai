import type { Locale } from "./messages";

type Guide = { vendor: string; syslog: string; snmp?: string; note: { uz: string; en: string } };

const guides = (ip: string, port: number): Guide[] => [
  {
    vendor: "MikroTik RouterOS",
    syslog: `/system logging action add name=sentinel target=remote remote=${ip} remote-port=${port}
/system logging add topics=info action=sentinel
/system logging add topics=warning action=sentinel
/system logging add topics=error action=sentinel
/system logging add topics=critical action=sentinel`,
    snmp: `/snmp community add name=sentinel addresses=${ip}/32 security=private \\
    authentication-protocol=SHA1 authentication-password=<AUTH> \\
    encryption-protocol=AES encryption-password=<PRIV>
/snmp set enabled=yes`,
    note: {
      uz: "Sentinel’da SNMPv3 profili: foydalanuvchi = sentinel, Auth = SHA, Shifrlash = AES-128. Winbox (TCP 8291) ni ham port ro‘yxatiga qo‘shing.",
      en: "Sentinel SNMPv3 profile: user = sentinel, Auth = SHA, Privacy = AES-128. Add Winbox (TCP 8291) to the port list.",
    },
  },
  {
    vendor: "Cisco IOS / IOS-XE",
    syslog: `configure terminal
 service timestamps log datetime msec
 logging host ${ip} transport udp port ${port}
 logging trap informational
end
write memory`,
    snmp: `configure terminal
 snmp-server group SENTINEL v3 priv
 snmp-server user sentinel SENTINEL v3 auth sha <AUTH> priv aes 128 <PRIV>
end`,
    note: {
      uz: "Profil: Auth = SHA, Shifrlash = AES-128. ACL bilan SNMP’ni faqat Sentinel IP manzili uchun cheklang.",
      en: "Profile: Auth = SHA, Privacy = AES-128. Restrict SNMP to the Sentinel IP with an ACL.",
    },
  },
  {
    vendor: "Fortinet FortiGate",
    syslog: `config log syslogd setting
    set status enable
    set server "${ip}"
    set port ${port}
    set mode udp
end`,
    snmp: `config system snmp sysinfo
    set status enable
end
config system snmp user
    edit "sentinel"
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd <AUTH>
        set priv-proto aes
        set priv-pwd <PRIV>
    next
end
config system interface
    edit "port1"
        append allowaccess ping snmp
    next
end`,
    note: {
      uz: "Profil: Auth = SHA-256, Shifrlash = AES-128. “port1” o‘rniga Sentinel turgan LAN interfeysini yozing.",
      en: "Profile: Auth = SHA-256, Privacy = AES-128. Replace “port1” with the LAN interface facing Sentinel.",
    },
  },
  {
    vendor: "Palo Alto Networks (PAN-OS)",
    syslog: `Device → Server Profiles → Syslog → Add
  Name: sentinel · Server: ${ip} · Transport: UDP · Port: ${port} · Format: BSD
Objects → Log Forwarding → Add → Traffic/Threat → Syslog: sentinel
Policies → Security → (rule) → Actions → Log Forwarding: sentinel
Device → Log Settings → System / Configuration → Syslog: sentinel
Commit`,
    snmp: `Device → Setup → Operations → SNMP Setup → Version: V3
  Views: all (OID 1) · User: sentinel · Auth: SHA-256 · Priv: AES-128
Network → Network Profiles → Interface Mgmt → SNMP + Ping
Commit`,
    note: {
      uz: "Sentinel trafik va tahdid loglarini CSV ko‘rinishida avtomatik ajratadi (TRAFFIC/THREAT/SYSTEM).",
      en: "Sentinel parses TRAFFIC/THREAT/SYSTEM CSV logs automatically.",
    },
  },
  {
    vendor: "Check Point (Gaia)",
    syslog: `# Gaia OS logs (clish):
add syslog log-remote-address ${ip} level info
save config

# Firewall/Threat logs (Management server, expert mode):
cp_log_export add name sentinel target-server ${ip} target-port ${port} protocol udp format syslog
cp_log_export restart name sentinel`,
    snmp: `set snmp agent on
set snmp agent-version v3-Only
add snmp usm user sentinel security-level authPriv auth-pass-type SHA256 auth-pass-phrase <AUTH> privacy-pass-type AES128 privacy-pass-phrase <PRIV>
save config`,
    note: {
      uz: "Log Exporter “syslog” yoki “cef” formatida yuborishi mumkin — ikkalasi ham tanib olinadi.",
      en: "Log Exporter can send “syslog” or “cef” format; both are recognised.",
    },
  },
  {
    vendor: "Linux (rsyslog + net-snmp)",
    syslog: `echo '*.info @${ip}:${port}' | sudo tee /etc/rsyslog.d/90-sentinel.conf
sudo systemctl restart rsyslog
logger "Sentinel test"`,
    snmp: `sudo apt install snmpd
sudo systemctl stop snmpd
sudo net-snmp-create-v3-user -ro -a SHA-256 -A <AUTH> -x AES -X <PRIV> sentinel
sudo sed -i 's/^agentaddress.*/agentaddress udp:161/' /etc/snmp/snmpd.conf
sudo systemctl start snmpd`,
    note: {
      uz: "TCP uchun @@ ishlating (@@IP:514). Profil: Auth = SHA-256, Shifrlash = AES-128.",
      en: "Use @@ for TCP (@@IP:514). Profile: Auth = SHA-256, Privacy = AES-128.",
    },
  },
  {
    vendor: "Windows Server",
    syslog: `# NXLog Community Edition — C:\\Program Files\\nxlog\\conf\\nxlog.conf
<Input eventlog>
    Module im_msvistalog
</Input>
<Output sentinel>
    Module  om_udp
    Host    ${ip}
    Port    ${port}
    Exec    to_syslog_bsd();
</Output>
<Route r>
    Path eventlog => sentinel
</Route>`,
    note: {
      uz: "Windows o‘zi syslog yubormaydi — NXLog kabi agent kerak. Monitoring uchun Ping va TCP 3389/445 portlaridan foydalaning.",
      en: "Windows does not send syslog natively; use an agent such as NXLog. Monitor with Ping and TCP 3389/445.",
    },
  },
  {
    vendor: "Huawei / Juniper",
    syslog: `# Huawei VRP
info-center enable
info-center loghost ${ip}

# Juniper Junos
set system syslog host ${ip} any info
set system syslog host ${ip} port ${port}
commit`,
    note: {
      uz: "SNMPv3 sozlamasi uchun qurilma qo‘llanmasidan foydalaning; profil parametrlarini Sentinel bilan bir xil qiling.",
      en: "Configure SNMPv3 per the vendor guide and match the profile settings in Sentinel.",
    },
  },
];

export function SyslogGuide({ locale, port, ip = "<SENTINEL-IP>" }: { locale: Locale; port: number; ip?: string }) {
  return (
    <div className="guides">
      {guides(ip, port).map((guide) => (
        <details key={guide.vendor} className="guide">
          <summary>{guide.vendor}</summary>
          <p className="muted">{guide.note[locale]}</p>
          <h4>Syslog</h4>
          <pre><code>{guide.syslog}</code></pre>
          {guide.snmp && <><h4>SNMP</h4><pre><code>{guide.snmp}</code></pre></>}
        </details>
      ))}
      <details className="guide">
        <summary>{locale === "uz" ? "Sinov xabarini yuborish" : "Send a test message"}</summary>
        <pre><code>{`# Linux / WSL
logger -n ${ip} -P ${port} -d "Sentinel test"
# PowerShell
$u = New-Object System.Net.Sockets.UdpClient; $b = [Text.Encoding]::UTF8.GetBytes("<14>sentinel-test: hello")
$u.Send($b, $b.Length, "${ip}", ${port}) | Out-Null`}</code></pre>
      </details>
    </div>
  );
}
