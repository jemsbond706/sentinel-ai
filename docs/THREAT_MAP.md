# Attack map

`/threat-map` (Blue Team → Detect) draws where the attacks in the organization's own firewall logs come from,
live, on a world map or a globe. It complements the SIEM page; it does not create data of its own.

## Where the data comes from

- **Events:** SIEM attack events (`security_events`, family `attack`) that the analyzer extracted from syslog of
  FortiGate, Palo Alto, Check Point (CEF), Cisco ASA/FTD, Sophos, Suricata/Snort and other CEF devices. Only events
  with a source address are used.
- **Place:** an offline GeoIP database (`data/geoip/geoip.mmdb`, DB-IP "IP to City Lite", CC BY 4.0, or MaxMind
  GeoLite2-City). The lookup is local; no address leaves the network. Private, loopback and documentation
  addresses are never placed.
- **Without the database** the page still counts attacks per country, using the country the firewall itself
  wrote (`srccountry` and similar), and says that nothing can be drawn.
- **Home:** the organization's place, `NAZAR_MAP_HOME="name,latitude,longitude"` (default Tashkent).

Colours follow severity: critical red, high orange, medium yellow, low teal. The page reads new events every
5 seconds through `/api/threat-map` (same origin, session required) and the API `GET /siem/geo?hours=&since=`
(tenant-scoped, at most 2000 source/severity groups and 200 events per call). Totals count every attack in the
window, not only the 2000 busiest sources (`sampled` says when places and countries come from those); "not placed"
is the rest. With a database, a source it cannot place is "unknown" rather than the firewall's own spelling, so a
country never appears twice. Totals, countries and targets are made again at most every 10 seconds while new attacks arrive (kept up to 60 s
when none do); each 5-second poll reads
only new events, and a paused map resumes where it stopped.

## Demo

"Show a demo" (`?demo=1`) animates invented attacks from documentation addresses (198.51.100.0/24) so people
can see how the map moves before real logs arrive. It is labelled on the map, is never stored, is never counted
with real data and sends nothing to the API.

## Install the GeoIP database

```sh
./scripts/download-geoip.sh                     # saves data/geoip/geoip.mmdb (not committed to Git)
docker compose --env-file .env -f infra/docker/compose.yaml up -d api
```

DB-IP Lite needs attribution, which the page shows. Update the file monthly.

## Verified (2026-12-15)

- Unit tests with a small generated `.mmdb` (`tests/make_geoip_fixture.py`): public addresses are placed,
  private ones never; a missing database is not an error; totals, countries and placed events are computed per
  tenant.
- `syslog-smoke.mjs` on the Compose stack: a real FortiGate IPS line over UDP reaches the analyzer and appears
  on `/siem/geo` under the firewall's country without a database; another organization does not see it.
- `secops-browser.mjs`: the page and its demo open at 375 px without horizontal overflow.
- Not verified here: the full DB-IP file (not downloaded in CI) and the animation on real hardware with many
  thousands of events.
