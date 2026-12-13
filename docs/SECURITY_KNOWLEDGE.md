# Security knowledge bases

Nazar links the public security knowledge bases to each other and to what it sees, so that every alert,
incident and vulnerability can be explained and acted on from both sides:

- **Blue Team:** for an ATT&CK technique, the ATT&CK mitigations, the D3FEND countermeasures and the SigmaHQ
  rules that detect it.
- **Red Team:** the CAPEC attack patterns that implement it, the weaknesses (CWE) they exploit and the threat
  groups that use it.
- **Vulnerabilities:** for a CVE, the NVD details, CISA KEV and EPSS, its CWE weaknesses, the CAPEC patterns
  that exploit them and the ATT&CK techniques those map to.

The intel worker (`docker compose --profile intel up -d`) downloads everything. The API never calls outside
services. Everything is shared by all organizations; nothing organization-specific is stored with it.

## Sources

| Feed | Source | Refresh | Sends anything? |
|---|---|---|---|
| `attack` | MITRE ATT&CK Enterprise STIX 2.1 (`mitre-attack/attack-stix-data` on GitHub) | 7 days | No |
| `d3fend` | MITRE D3FEND inferred mappings (`d3fend-full-mappings.json`) | 7 days | No |
| `capec` | MITRE CAPEC STIX 2.1 (`mitre/cti` on GitHub) | 7 days | No |
| `cwe` | MITRE CWE, Research Concepts view, CSV (`1000.csv.zip`) | 7 days | No |
| `sigma` | SigmaHQ release package, `SIGMA_PACKAGE` (default `core+`) | 1 day | No |
| `std_*` | OWASP Top 10:2025, OWASP API Security Top 10 (2023), OWASP ASVS 5.0, NIST CSF 2.0, NIST SP 800-61r3 | 30 days | No |
| `nvd` | NIST NVD CVE API 2.0, one CVE at a time | per CVE, 7 days | **CVE IDs, opt-in** |

Only one feed is downloaded per worker round (30 s), so the first full download takes a few minutes after
the blocklists. A failed download is shown on `/kb` and `/integrations`, keeps the previous data, and is
retried after an hour.

### What is stored

| Table | Contents |
|---|---|
| `attack_tactics`, `attack_techniques` | Tactics in matrix order; techniques and sub-techniques with description, tactics and platforms |
| `attack_mitigations`, `attack_technique_mitigations` | Mitigations and the "mitigates" relationships, with MITRE's note |
| `attack_groups`, `attack_group_techniques` | Threat groups, aliases and the techniques they use |
| `attack_revoked` | Revoked technique IDs and their replacement (T1562 → T1685 in ATT&CK v20) |
| `capec` | Attack patterns with CWE and ATT&CK links |
| `cwe` | Weakness names, abstraction, status and description |
| `d3fend_countermeasures` | Countermeasures per ATT&CK technique, with D3FEND tactic and artifact |
| `sigma_rules` | Rule metadata, ATT&CK tags, log source and the YAML text |
| `nvd_cve` | CVE description, CVSS (4.0, 3.1, 3.0 or 2.0, primary score first), CWE, affected vendor:product |
| `kb_standards` | Downloaded standard documents (text or PDF, at most 10 MB) |
| `kb_meta` | Publisher version per feed (ATT&CK `20.1`, Sigma package name) |

## ATT&CK catalogue

`mitre.py` uses the downloaded catalogue when it exists and a curated offline subset otherwise.

- Incidents accept any current technique or sub-technique (`T1110.001`). A revoked ID is stored as its
  replacement. IDs in the offline subset are accepted without a database; anything else is checked against
  the catalogue, and refused when it cannot be read (fail closed).
- The offline subset follows ATT&CK v20: Defense Evasion was split into **Stealth** (TA0005) and
  **Defense Impairment** (TA0112); T1562 Impair Defenses was revoked in favour of T1685 Disable or Modify Tools.
- The matrix on `/mitre` shows parent techniques. Incidents tagged with a sub-technique count towards the parent.

## NVD (opt-in)

NVD is the only source that receives anything: the IDs of CVEs that appear in any vulnerability register.
CVE IDs are public, but the set of them shows which weaknesses an organization has, so lookups are off until
`NVD_ENABLED=true` or `NVD_API_KEY` is set for the intel worker. Nothing else is sent: no organization,
asset or finding. The worker stays under NVD's public limits (4 lookups per round without a key, 20 with
one, with pauses), stops the round on HTTP 403, 429 or 503, and asks again after 7 days. A CVE that NVD does
not know is remembered for 7 days too.

## Sigma rules

Rules are parsed with `yaml.safe_load`, never executed or converted. Deprecated and unsupported rules,
rules without a UUID and files over 256 KB are skipped; a package is limited to 20,000 rules and 300 MB.
Nazar indexes rules by ATT&CK technique and shows them; running Sigma rules against SIEM events is a later
step. SigmaHQ rules are under the Detection Rule License (DRL) 1.1: the author is kept and shown.

## Standards library

`/kb` lists the downloaded standards. An administrator can import one into the organization's Knowledge
Center (`POST /kb/standards/{slug}/import`). The import uses the normal upload pipeline: sandboxed parsing,
prompt-injection screening, chunking and embedding. A second import is refused as a duplicate. Markdown
images and HTML tags are removed from OWASP text before it is stored. Licences: OWASP documents are
CC BY-SA 4.0; NIST publications are U.S. Government works in the public domain.

## API

| Route | Who | Returns |
|---|---|---|
| `GET /kb/techniques/{id}` | member | Technique, sub-techniques, mitigations, D3FEND, Sigma rules, CAPEC, groups, this organization's incident count; or `revoked` with the replacement |
| `GET /kb/cve/{id}` | member | NVD, KEV, EPSS, CWE, CAPEC, ATT&CK techniques, matching entries in this organization's register |
| `GET /kb/cwe/{id}` | member | CWE with CAPEC patterns and ATT&CK techniques |
| `GET /kb/sigma/{uuid}` | member | One rule with its YAML, source link and licence |
| `GET /kb/search?q=` | member | Techniques, groups, mitigations, CWE, CAPEC, Sigma rules, D3FEND countermeasures |
| `GET /kb/standards` | member | Standards, download state and whether this organization imported each |
| `POST /kb/standards/{slug}/import` | admin | Import into the Knowledge Center |
| `GET /intel/status` | member | Adds `knowledge`: state, entries and version of every feed above |

## Web

- `/kb`: search across all knowledge bases (a CVE ID opens the CVE), standards library, feed status.
- `/mitre`: full matrix with sub-technique counts; each technique opens `/mitre/{id}` with Blue Team and
  Red Team sections.
- `/kb/cve/{id}`, `/kb/cwe/{id}`, `/kb/sigma/{id}`; CVE and CWE IDs on `/vulnerabilities` link there.

## Verified (2026-12-13)

- **Real data:** ATT&CK Enterprise 20.1 (706 techniques and sub-techniques, 15 tactics, 44 mitigations,
  1,477 mitigation links, 178 groups, 4,815 group-technique links, 146 revoked IDs) and CAPEC (559 patterns,
  177 with ATT&CK links) were downloaded from GitHub, parsed and stored in PostgreSQL 16 twice in a row.
  OWASP Top 10:2025, API Top 10 and ASVS 5.0 were downloaded, and OWASP Top 10 was imported into a Knowledge
  Center through the web UI (110 chunks, 1 flagged as possible prompt injection: an attack example).
- **Recorded or built samples only:** CWE, D3FEND, the SigmaHQ package and NVD could not be reached from the
  development sandbox. Their parsers were tested with samples in the published formats (one real SigmaHQ
  rule). Before relying on them, start the intel worker and check `/kb`: each feed should show "working".
- **Not verified:** NIST PDF downloads, and SigmaHQ's `latest/download` redirect from a production network.
