# Nazar Telegram bot

Read-only Telegram bot: status, alerts, incidents and vulnerabilities of **your own organization**, in
Easy / Professional / Expert detail and in Uzbek, Russian or English, plus push notifications for new
alerts and high or critical incidents. It never changes anything in Nazar (AI tier 1: inform only).

## Start it

1. Create a bot with @BotFather and put its token in `.env` (never in Git):
   `TELEGRAM_BOT_TOKEN=123456:ABC…` (optional `TELEGRAM_TIMEZONE=Asia/Tashkent`).
2. `docker compose --env-file .env -f infra/docker/compose.yaml --profile telegram up -d telegram`
3. `docker logs sentinel-telegram-1` should say `started as @your_bot`.

The bot uses long polling: it needs outbound HTTPS to `api.telegram.org`, opens no port and needs no
public address, so it works from a laptop on WSL2.

## Link a chat

1. In Nazar open **Profil → Telegram** and press **Ulash kodini olish**.
2. Tap **Telegramda ochish** (a `t.me/<bot>?start=<code>` link) or send `/link <code>` to the bot.
3. The code is 8 characters, single use, valid 10 minutes, stored only in Redis (hashed key). At most
   5 codes per account per 10 minutes and 5 link attempts per chat per 10 minutes.

Unlink from the web page or from the bot's Settings. Linking and unlinking are written to the activity log.

## What the bot shows

| Button / command | Easy | Professional | Expert |
|---|---|---|---|
| 📊 Holat `/status` | plain sentences: what is wrong, or "Hammasi joyida" | counts: devices, down, alerts, incidents, vulnerabilities, syslog errors; servers with problems (Prometheus) | counts + every server with CPU/RAM/disk + incident and alert lists with times |
| 🔔 `/alerts` | up to 3 | up to 10 with times | + reviewed state |
| 🛡 `/incidents` | titles | INC refs and severity | + status and time |
| 🐞 `/vulns` | titles | + severity and due date | same |
| ⚙️ `/settings` | mode, language, notifications on/off, disconnect | | |

Monitoring data is labelled demo while the collector is simulated, and the bot says plainly that no
SIEM/EDR is connected.

## Security

- Only private chats; group and channel messages are refused without reading any data.
- A chat sees data only while its account is enabled, has replaced any one-time password and belongs to an
  organization; disabling the account silences the chat at once.
- Messages contain device names, counts and times; **IP addresses and secrets are never sent**.
  Telegram is an external service: the owner opted in on 2026-12-06.
- The token lives only in the bot container's environment and is never logged (errors drop the URL).
- The container is read-only, drops all capabilities and joins only the internal data network and its own
  egress network.
- 30 messages per minute per chat; Redis outages fail closed.

## Servers (with Prometheus)

When real metrics are connected for the organization (docs/METRICS.md), the status answer includes the
servers, and the bot sends a message when a server becomes critical or stops answering, and again when
it is healthy. Each change is sent once (state kept in Redis per chat).

## Firewall / IDS attack alerts (any vendor)

Every organization may run a different firewall, so Nazar recognises the vendor **per log line** and the
alert is titled with it, e.g. "🌊 FORTIGATE HUJUM OGOHLANTIRISHI" or "🚨 PALO ALTO HUJUM OGOHLANTIRISHI". The
**🧱 Qurilma** line shows the syslog source name the organization chose in Nazar (e.g. "Filial-2 ASA") plus the
device's own name.

| Vendor | What is recognised | Reference link |
|---|---|---|
| FortiGate | `subtype=anomaly` (DoS: udp_flood, tcp_syn_flood …) and `subtype=ips` | FortiGuard |
| Palo Alto PAN-OS | CSV `THREAT` logs (vulnerability, spyware, virus, flood, scan …) | Threat Vault |
| Cisco ASA / FTD | `%ASA-x-4000nn` / `%FTD-x-4000nn` IDS messages | — |
| Sophos Firewall | `log_type="IDP"` and Advanced Threat Protection | — |
| Suricata / Snort (pfSense, OPNsense, Security Onion …) | fast.log alerts and EVE JSON `event_type=alert` | — |
| Any CEF sender (Check Point, Trend Micro, Barracuda, Fortinet/Sophos in CEF mode …) | events whose category or name says IPS/IDS/attack/threat/flood/scan/malware, or severity ≥ 7 | — |
| **Any other device** (MikroTik, Huawei, Kerio, UserGate, …) | best effort: key=value or "Key: value" pairs in any spelling (SrcIp, src_ip, source_ip …) or `ip:port->ip:port` text, **only** when the line contains attack words (attack, intrusion, flood, DDoS, scan, threat, exploit, malware, virus, botnet, brute, IPS/IDS, anomaly). The title is the generic "🚨 FIREWALL HUJUM OGOHLANTIRISHI". | — |

Ordinary traffic logs ("accept", "allow", "deny" by policy) never become alerts. A line from one of the known
vendors that its own parser did not call an attack is never second-guessed by the generic fallback. MikroTik
has no IPS of its own: add a log prefix such as `PORTSCAN`, `DDOS` or `BRUTEFORCE` to the firewall rules that
catch attacks, and those lines become alerts. A new vendor is one parser
function in `sentinel_api/attacks.py` plus a test.

Each alert has the same blocks for every vendor: time, type, level, attacker IP / country / ports, target,
attack name, service, protocol, repeats, action, message, the vendor's reference link when one exists, and
VPN/Proxy. A field the vendor does not send is shown as "—"; it is never guessed.

- **Level** is set per chat in the bot: *Sozlamalar → ⚔️ Hujum xabarlari*. The button cycles through
  critical only, critical + high (the default), all, and off.
- **No flood:** the same vendor + attacker + attack is announced at most once per 10 minutes, with at most 10
  messages per round. Anything beyond that becomes one "… and N more" line.
- **Target** is the asset's name when the destination address is a registered asset. Otherwise it is the
  device name. Internal addresses are never written into the message.
- **VPN/Proxy (IPHub):** set `IPHUB_API_KEY` (the free plan at iphub.info allows 1000 lookups a day) to fill in
  "Regular IP / VPN-Proxy-hosting", ISP and country. Only the attacker's **public** IP is sent to iphub.info.
  With proxycheck.io (`PROXYCHECK_ENABLED=true`, or a free `PROXYCHECK_API_KEY`), IPQualityScore or vpnapi.io
  connected, the block names the kind (Tor / VPN / proxy / hosting / mobile / home) and the **VPN operator**
  (e.g. ProtonVPN) with protocols, network, location and risk; see docs/THREAT_INTEL.md.
  Answers are cached for a day. Without a key the message says "not checked".
- **Setup:** send the device's syslog to Nazar (UDP/TCP 5514), then add it under **Syslog → add source** with
  its address and a name the team recognises. Example for FortiGate: `config log syslogd setting` →
  `set status enable`, `set server <nazar-host>`, `set port 5514`. For other devices, use the vendor's syslog
  settings (Palo Alto: Device → Server Profiles → Syslog, with a log forwarding profile for Threat logs;
  Suricata: syslog output for fast or EVE alerts).

## Device status alerts (everything that is not an attack)

The same syslog lines are also read for device health and operations. These alerts carry the title
"⚙️ {VENDOR} TIZIM HOLATI", or just "⚙️ TIZIM HOLATI" when the vendor is unknown.

| Event | Examples recognised | Default level |
|---|---|---|
| Interface / link | Cisco `%LINK-3-UPDOWN`, FortiGate "Interface status changed", MikroTik `ether1 link down`, Juniper `SNMP_TRAP_LINK_DOWN`, generic "interface … down" | important |
| VPN tunnel | FortiGate `tunnel-down/up`, IPsec/IKE/SSL-VPN/WireGuard down/up | important |
| HA / cluster failover | FortiGate HA, Cisco ASA "Switching to ACTIVE", VRRP/HSRP/CARP | important (critical) |
| Routing neighbour | `%BGP-5-ADJCHANGE`, OSPF neighbour down/up | important |
| Power supply / UPS, fan, temperature | PSU failed, UPS on battery, fan failure, temperature exceeded | important |
| Disk / storage, memory, CPU | RAID degraded, disk full or failed, FortiGate conserve mode, CPU high | important (CPU: all) |
| Restart | `%SYS-5-RESTART`, "system rebooted" | important |
| Licence / certificate | "license will expire", certificate expiring | all |
| Administrator login | failed logins (problem) and successful logins (info) | all |
| Configuration change | `%SYS-5-CONFIG_I`, FortiGate "Attribute configured", commits | all |
| Anything else the device marks emergency/alert/critical (syslog severity 0–2) | — | important |

How the alerts behave:
- **Problem → recovery is paired**, per device, event kind and subject (port1, Gi0/1, the tunnel, the
  neighbour). The first "down" is sent with a 💡 piece of advice. Repeats while the problem is still open are not
  sent, so a flapping link does not flood the chat. The matching "up" is sent as "✅ Tiklandi" with how long the
  outage lasted. A recovery nobody was warned about is not sent.
- Traffic/flow logs (source address + destination port, FortiGate `type=traffic`) are never read as
  health events. Lines that are attacks go to the attack alerts instead.
- **Level** per chat: *Sozlamalar → ⚙️ Tizim xabarlari*. The choices are *muhimlari* (critical/high problems,
  their recoveries and restarts; the default), *hammasi* (also CPU, licences, logins and configuration changes)
  and *o‘chiq*.
- Server metrics from Prometheus (CPU, RAM, disk, unreachable) are still reported separately, as before.

## Languages

The bot speaks Uzbek, Russian and English, and anyone can switch the language at any time:
- **Before linking:** `/start` greets the user in their Telegram app's language and shows
  🇺🇿 O‘zbekcha / 🇷🇺 Русский / 🇬🇧 English buttons. The choice is remembered for 30 days (Redis, chat id only).
- **After linking:** use `/til` (also `/language`, `/lang`), the 🌐 button in the menu, or *Sozlamalar*. The
  language is stored on the link, and every message and alert uses it.
- The command menu (`/` in Telegram) is registered per language (`setMyCommands` with `language_code`), so
  each user sees it in their own app language. Other app languages see the three-language default.
