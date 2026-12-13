# Threat intelligence

Nazar enriches attacker addresses and vulnerabilities with public threat intelligence. Run it with
`docker compose --profile intel up -d`. The `intel` worker is the only process that downloads anything; it
reaches the internet over its own `intel` network. The API never calls outside services.

## Downloaded sources (no key, nothing is sent)

| Source | What it adds | Refresh |
|---|---|---|
| Spamhaus DROP | Hijacked or criminal networks. **Strong signal.** | 12 h |
| abuse.ch Feodo Tracker | Botnet command-and-control servers. **Strong signal.** | 6 h |
| blocklist.de | Addresses reported for brute force and attacks. | 6 h |
| CINS Army | Addresses with poor reputation. | 12 h |
| CISA KEV | Vulnerabilities exploited in real attacks, and whether ransomware uses them. | 24 h |
| FIRST EPSS | Probability that a CVE is exploited in the next 30 days. | 24 h |

A failed download is recorded, shown on `/integrations` and retried after an hour. The previous data stays in place
until then.

The same worker also downloads the security knowledge bases: MITRE ATT&CK, D3FEND, CAPEC, CWE, SigmaHQ rules,
OWASP and NIST standards, and (opt-in) NVD CVE details. See [SECURITY_KNOWLEDGE.md](SECURITY_KNOWLEDGE.md).

## Reputation services (opt-in, one address at a time)

Each service is used only when its key is in `.env`. Only **public attacker addresses** are sent: never internal
addresses, device names, logs or configurations. Answers are cached in PostgreSQL for 24 h. Each service has a
daily budget below its free plan, counted in Redis.

| Service | Variable | Adds | Daily budget |
|---|---|---|---|
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Confidence score, number of reports, ISP, usage type, Tor | 900 |
| GreyNoise Community | `GREYNOISE_API_KEY` | Internet-wide scanner or known benign service (RIOT); classification | 45 |
| AlienVault OTX | `OTX_API_KEY` | Number of threat reports (pulses) | 2000 |
| VirusTotal | `VIRUSTOTAL_API_KEY` | Engines flagging the address (also limited to 4 per minute) | 450 |
| abuse.ch ThreatFox | `ABUSECH_AUTH_KEY` | Malware family and IOC type. The same key is sent with the Feodo download | 1000 |

The Telegram bot asks the services when it sends an attack alert. The intel worker checks the busiest
attackers of the last 24 h, plus addresses a person asks about on `/integrations`; an organization can ask
about at most 30 addresses an hour.

## Where it shows

- **Telegram attack alert:** a "🧠 Threat intelligence" block. It gives a verdict (malicious, suspicious, known benign service
  or no known threat), the lists that contain the address and each service's answer, with links.
- **SIEM:** the verdict and its sources next to each top attacker, plus a link to check the address.
- **AI agent:**
  - A single high or critical attack from an address on a strong list (Spamhaus DROP, Feodo) opens an incident
    with a block proposal. Without such a listing it takes 3 events or 100 repeats.
  - Addresses that GreyNoise marks benign (RIOT) never get a block proposal.
  - The intelligence is written into the incident and the proposal.
- **Vulnerabilities:**
  - A KEV badge, marked when ransomware uses the vulnerability, and the EPSS probability.
  - Actively exploited vulnerabilities sort first, and the API returns their count as `stats.exploited`.

## Verified on the QA stack (2026-12-06)

- **Live downloads:**

  | Source | Entries |
  |---|---|
  | Spamhaus DROP | 1758 |
  | Feodo | 5 |
  | blocklist.de | 22 605 |
  | CINS | 15 000 |
  | KEV | 1814 |
  | EPSS | 419 895 |

- **Agent:** one FortiGate `tcp_port_scan` line from an address in a Spamhaus DROP network opened a critical
  incident. The incident has the line "Threat intelligence: Spamhaus DROP (verdict: malicious)" and a block proposal.
- **SIEM:** a lab address from earlier tests (91.240.118.5) turned out to be on Spamhaus DROP and is shown
  as malicious.
- **Vulnerabilities:** CVE-2021-44228 was marked KEV, with ransomware use, and EPSS 0.99999.
- **Not verified live:** the reputation services were tested only with recorded answers (unit tests), because no
  keys were configured. Before relying on them, set a key and check one address on `/integrations`.
