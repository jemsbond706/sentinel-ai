"""Threat intelligence: public blocklists, CISA KEV, EPSS and opt-in per-address reputation services.

Two kinds of sources:

- Feeds downloaded whole by the intel worker (no data leaves Nazar): Spamhaus DROP, abuse.ch Feodo Tracker,
  blocklist.de, CINS Army, the CISA Known Exploited Vulnerabilities catalogue and FIRST EPSS scores.
- Reputation services asked about one address at a time, each only when its key is set: AbuseIPDB,
  GreyNoise, AlienVault OTX, VirusTotal and abuse.ch ThreatFox. Only public attacker addresses are ever
  sent; internal addresses, device names and configurations never are. Answers are cached for a day in
  PostgreSQL and every service has a daily budget below its free plan.
"""

import csv
import gzip
import io
import ipaddress
import json
import os
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from redis.exceptions import RedisError

from .storage import connect_redis

USER_AGENT = "Nazar-threat-intel/1.0"
CACHE_HOURS = 24
FEED_LIMIT = 300_000


def public_ip(value: str | None) -> str | None:
    try:
        address = ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None
    return str(address) if address.is_global else None


def http(
    url: str,
    opener=urlopen,
    headers: dict | None = None,
    data: bytes | None = None,
    timeout=6,
):
    request = Request(
        url, data=data, headers={"User-Agent": USER_AGENT, **(headers or {})}
    )
    with opener(request, timeout=timeout) as response:  # noqa: S310 - fixed https hosts only
        return response.read()


# ---------------------------------------------------------------- feeds (downloaded whole)


def _networks(lines, note=None):
    for line in lines:
        text = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text.split()[0], strict=False)
        except ValueError:
            continue
        if not (
            network.is_private
            or network.is_loopback
            or network.is_multicast
            or network.is_reserved
            or network.is_link_local
            or network.prefixlen < 8
        ):
            yield str(network), note


def parse_spamhaus(body: bytes):
    for line in body.decode("utf-8", "replace").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("cidr"):
            yield from _networks([row["cidr"]], row.get("sblid"))


def parse_feodo(body: bytes):
    for row in json.loads(body):
        malware = row.get("malware")
        yield from _networks(
            [row.get("ip_address") or ""], f"{malware} C2" if malware else "botnet C2"
        )


def parse_plain(body: bytes):
    yield from _networks(body.decode("utf-8", "replace").splitlines())


FEEDS: dict[str, dict] = {
    "spamhaus_drop": {
        "label": "Spamhaus DROP",
        "url": "https://www.spamhaus.org/drop/drop_v4.json",
        "parse": parse_spamhaus,
        "strong": True,
        "hours": 12,
    },
    "feodo": {
        "label": "abuse.ch Feodo Tracker (botnet C2)",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "parse": parse_feodo,
        "strong": True,
        "hours": 6,
    },
    "blocklist_de": {
        "label": "blocklist.de (reported attackers)",
        "url": "https://lists.blocklist.de/lists/all.txt",
        "parse": parse_plain,
        "strong": False,
        "hours": 6,
    },
    "cins": {
        "label": "CINS Army",
        "url": "https://cinsscore.com/list/ci-badguys.txt",
        "parse": parse_plain,
        "strong": False,
        "hours": 12,
    },
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def feed_label(feed: str) -> str:
    return FEEDS.get(feed, {}).get("label", feed)


def store_feed(connection, feed: str, entries: list[tuple[str, str | None]]) -> int:
    unique = dict(entries[:FEED_LIMIT])
    with connection.transaction():
        connection.execute("SET LOCAL statement_timeout = '120s'")
        connection.execute("DELETE FROM intel_indicators WHERE feed = %s", (feed,))
        with connection.cursor().copy(
            "COPY intel_indicators (feed, network, note) FROM STDIN"
        ) as copy:
            for network, note in unique.items():
                copy.write_row((feed, network, (note or None) and str(note)[:200]))
        connection.execute(
            """INSERT INTO intel_feeds (feed, fetched_at, attempted_at, entries, error)
               VALUES (%s, now(), now(), %s, NULL)
               ON CONFLICT (feed) DO UPDATE SET fetched_at = now(), attempted_at = now(),
                 entries = EXCLUDED.entries, error = NULL""",
            (feed, len(unique)),
        )
    return len(unique)


def feed_failed(connection, feed: str, error: str) -> None:
    connection.execute(
        """INSERT INTO intel_feeds (feed, attempted_at, error) VALUES (%s, now(), %s)
           ON CONFLICT (feed) DO UPDATE SET attempted_at = now(), error = EXCLUDED.error""",
        (feed, error[:200]),
    )


def refresh_feed(connection, feed: str, opener=urlopen) -> int:
    spec = FEEDS[feed]
    headers = {}
    if feed == "feodo" and os.getenv("ABUSECH_AUTH_KEY", "").strip():
        headers["Auth-Key"] = os.environ["ABUSECH_AUTH_KEY"].strip()
    try:
        body = http(spec["url"], opener, headers, timeout=60)
        entries = list(spec["parse"](body))
    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as error:
        feed_failed(connection, feed, f"{type(error).__name__}: {error}")
        return -1
    if not entries:
        feed_failed(connection, feed, "empty download")
        return -1
    return store_feed(connection, feed, entries)


def parse_kev(body: bytes) -> list[tuple]:
    rows = []
    for item in json.loads(body).get("vulnerabilities", []):
        cve = str(item.get("cveID") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        rows.append(
            (
                cve,
                str(item.get("vendorProject") or "")[:100],
                str(item.get("product") or "")[:100],
                str(item.get("vulnerabilityName") or "")[:200],
                item.get("dateAdded") or None,
                item.get("dueDate") or None,
                str(item.get("knownRansomwareCampaignUse") or "").lower() == "known",
            )
        )
    return rows


def refresh_kev(connection, opener=urlopen) -> int:
    try:
        rows = parse_kev(http(KEV_URL, opener, timeout=60))
    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as error:
        feed_failed(connection, "kev", f"{type(error).__name__}: {error}")
        return -1
    if not rows:
        feed_failed(connection, "kev", "empty download")
        return -1
    with connection.transaction():
        connection.execute("SET LOCAL statement_timeout = '120s'")
        connection.execute("DELETE FROM kev")
        with connection.cursor().copy(
            "COPY kev (cve, vendor, product, name, date_added, due_date, ransomware) FROM STDIN"
        ) as copy:
            for row in {r[0]: r for r in rows}.values():
                copy.write_row(row)
        connection.execute(
            """INSERT INTO intel_feeds (feed, fetched_at, attempted_at, entries, error) VALUES ('kev', now(), now(), %s, NULL)
               ON CONFLICT (feed) DO UPDATE SET fetched_at = now(), attempted_at = now(), entries = EXCLUDED.entries,
                 error = NULL""",
            (len(rows),),
        )
    return len(rows)


def parse_epss(body: bytes):
    text = io.TextIOWrapper(io.BytesIO(gzip.decompress(body)), encoding="utf-8")
    for row in csv.reader(line for line in text if not line.startswith("#")):
        if len(row) < 3 or not row[0].startswith("CVE-"):
            continue
        try:
            yield row[0], float(row[1]), float(row[2])
        except ValueError:
            continue


def refresh_epss(connection, opener=urlopen) -> int:
    try:
        rows = list(parse_epss(http(EPSS_URL, opener, timeout=120)))
    except (HTTPError, URLError, TimeoutError, OSError, ValueError, EOFError) as error:
        feed_failed(connection, "epss", f"{type(error).__name__}: {error}")
        return -1
    if len(rows) < 1000:
        feed_failed(connection, "epss", "download looks incomplete")
        return -1
    with connection.transaction():
        connection.execute("SET LOCAL statement_timeout = '120s'")
        connection.execute("DELETE FROM epss")
        with connection.cursor().copy(
            "COPY epss (cve, score, percentile) FROM STDIN"
        ) as copy:
            for row in rows:
                copy.write_row(row)
        connection.execute(
            """INSERT INTO intel_feeds (feed, fetched_at, attempted_at, entries, error) VALUES ('epss', now(), now(), %s, NULL)
               ON CONFLICT (feed) DO UPDATE SET fetched_at = now(), attempted_at = now(), entries = EXCLUDED.entries,
                 error = NULL""",
            (len(rows),),
        )
    return len(rows)


def feed_hits(connection, ip: str) -> list[dict]:
    """Which downloaded lists contain this address (local lookup, nothing is sent anywhere)."""
    if not public_ip(ip):
        return []
    rows = connection.execute(
        """SELECT feed, min(note) FROM intel_indicators WHERE network >>= %s::inet GROUP BY feed ORDER BY feed""",
        (ip,),
    ).fetchall()
    return [
        {
            "feed": feed,
            "label": feed_label(feed),
            "note": note,
            "strong": FEEDS.get(feed, {}).get("strong", False),
        }
        for feed, note in rows
    ]


# ---------------------------------------------------------------- reputation services (one address)


def _get_json(url, opener, headers, data=None):
    try:
        return json.loads(http(url, opener, headers, data=data))
    except HTTPError as error:
        if error.code == 404:
            return {"__not_found__": True}
        raise


def abuseipdb(ip, key, opener):
    body = _get_json(
        f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
        opener,
        {"Key": key, "Accept": "application/json"},
    )
    d = body.get("data") or {}
    return {
        "score": int(d.get("abuseConfidenceScore") or 0),
        "reports": int(d.get("totalReports") or 0),
        "usage": str(d.get("usageType") or "")[:60] or None,
        "isp": str(d.get("isp") or "")[:100] or None,
        "country": str(d.get("countryCode") or "")[:4] or None,
        "tor": bool(d.get("isTor")),
        "link": f"https://www.abuseipdb.com/check/{ip}",
    }


def greynoise(ip, key, opener):
    body = _get_json(
        f"https://api.greynoise.io/v3/community/{ip}", opener, {"key": key}
    )
    if body.get("__not_found__"):
        return {
            "seen": False,
            "noise": False,
            "riot": False,
            "classification": None,
            "name": None,
            "link": f"https://viz.greynoise.io/ip/{ip}",
        }
    return {
        "seen": True,
        "noise": bool(body.get("noise")),
        "riot": bool(body.get("riot")),
        "classification": str(body.get("classification") or "")[:20] or None,
        "name": str(body.get("name") or "")[:80] or None,
        "link": f"https://viz.greynoise.io/ip/{ip}",
    }


def otx(ip, key, opener):
    body = _get_json(
        f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
        opener,
        {"X-OTX-API-KEY": key},
    )
    pulses = (body.get("pulse_info") or {}).get("count") or 0
    return {
        "pulses": int(pulses),
        "link": f"https://otx.alienvault.com/indicator/ip/{ip}",
    }


def virustotal(ip, key, opener):
    body = _get_json(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        opener,
        {"x-apikey": key},
    )
    stats = ((body.get("data") or {}).get("attributes") or {}).get(
        "last_analysis_stats"
    ) or {}
    return {
        "malicious": int(stats.get("malicious") or 0),
        "suspicious": int(stats.get("suspicious") or 0),
        "engines": int(sum(int(v or 0) for v in stats.values())),
        "link": f"https://www.virustotal.com/gui/ip-address/{ip}",
    }


def threatfox(ip, key, opener):
    body = _get_json(
        "https://threatfox-api.abuse.ch/api/v1/",
        opener,
        {"Auth-Key": key, "Content-Type": "application/json"},
        data=json.dumps({"query": "search_ioc", "search_term": ip}).encode(),
    )
    data = body.get("data") if body.get("query_status") == "ok" else None
    items = data if isinstance(data, list) else []
    first = items[0] if items else {}
    return {
        "hits": len(items),
        "malware": str(first.get("malware_printable") or "")[:80] or None,
        "threat": str(first.get("threat_type") or "")[:40] or None,
        "link": f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{ip}",
    }


def _s(value, n=120):
    text = str(value or "").strip()
    return text[:n] or None


def _host(value):
    """A reverse-DNS name; services that have none echo an IP address back, which is not a name."""
    text = _s(value)
    try:
        ipaddress.ip_address(text or "")
    except ValueError:
        return text
    return None


def proxycheck(ip, key, opener):
    """proxycheck.io v3: VPN/proxy/Tor detection with the operator's name (NordVPN, ProtonVPN, Tor ...)."""
    query = f"?key={key}" if key else ""
    body = _get_json(f"https://proxycheck.io/v3/{ip}{query}", opener, {})
    if body.get("status") not in ("ok", "warning"):
        raise ValueError(str(body.get("message") or "proxycheck error")[:80])
    data = body.get(ip) or {}
    net, loc, det = (
        data.get("network") or {},
        data.get("location") or {},
        data.get("detections") or {},
    )
    operator = data.get("operator") or {}
    return {
        "vpn": bool(det.get("vpn")),
        "proxy": bool(det.get("proxy")),
        "tor": bool(det.get("tor")),
        "hosting": bool(det.get("hosting")),
        "anonymous": bool(det.get("anonymous")),
        "risk": int(det.get("risk") or 0),
        "operator": _s(operator.get("name"), 80),
        "operator_url": _s(operator.get("url"), 200)
        if str(operator.get("url") or "").startswith("https://")
        else None,
        "protocols": [str(p)[:30] for p in (operator.get("protocols") or [])][:6],
        "anonymity": _s(operator.get("anonymity"), 20),
        "asn": _s(net.get("asn"), 20),
        "range": _s(net.get("range"), 50),
        "hostname": _host(net.get("hostname")),
        "provider": _s(net.get("provider")),
        "organisation": _s(net.get("organisation")),
        "network_type": _s(net.get("type"), 30),
        "city": _s(loc.get("city_name"), 80),
        "region": _s(loc.get("region_name"), 80),
        "country": _s(loc.get("country_name"), 80),
        "country_code": _s(loc.get("country_code"), 4),
        "timezone": _s(loc.get("timezone"), 50),
        "link": f"https://proxycheck.io/threats/{ip}",
    }


IPHUB_BLOCK = {0: "residential", 1: "hosting", 2: "mixed"}


def iphub(ip, key, opener):
    body = _get_json(f"https://v2.api.iphub.info/ip/{ip}", opener, {"X-Key": key})
    return {
        "kind": IPHUB_BLOCK.get(body.get("block"), "mixed"),
        "isp": _s(body.get("isp")),
        "asn": f"AS{body['asn']}" if body.get("asn") else None,
        "hostname": _host(body.get("hostname")),
        "country_code": _s(body.get("countryCode"), 4),
        "link": f"https://iphub.info/?ip={ip}",
    }


def ipqs(ip, key, opener):
    """IPQualityScore: fraud score, VPN / active VPN / Tor, recent abuse, connection type."""
    body = _get_json(
        f"https://ipqualityscore.com/api/json/ip/{key}/{ip}?strictness=1", opener, {}
    )
    if not body.get("success", False):
        raise ValueError("ipqs error")
    return {
        "fraud_score": int(body.get("fraud_score") or 0),
        "vpn": bool(body.get("vpn")),
        "active_vpn": bool(body.get("active_vpn")),
        "proxy": bool(body.get("proxy")),
        "tor": bool(body.get("tor")),
        "recent_abuse": bool(body.get("recent_abuse")),
        "bot": bool(body.get("bot_status")),
        "connection": _s(body.get("connection_type"), 30),
        "isp": _s(body.get("ISP")),
        "organisation": _s(body.get("organization")),
        "asn": f"AS{body['ASN']}" if body.get("ASN") else None,
        "hostname": _host(body.get("host")),
        "city": _s(body.get("city"), 80),
        "region": _s(body.get("region"), 80),
        "country_code": _s(body.get("country_code"), 4),
        "link": f"https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/{ip}",
    }


def vpnapi(ip, key, opener):
    body = _get_json(f"https://vpnapi.io/api/{ip}?key={key}", opener, {})
    sec, loc, net = (
        body.get("security") or {},
        body.get("location") or {},
        body.get("network") or {},
    )
    if not sec and not net:
        raise ValueError("vpnapi error")
    return {
        "vpn": bool(sec.get("vpn")),
        "proxy": bool(sec.get("proxy")),
        "tor": bool(sec.get("tor")),
        "relay": bool(sec.get("relay")),
        "asn": _s(net.get("autonomous_system_number"), 20),
        "organisation": _s(net.get("autonomous_system_organization")),
        "range": _s(net.get("network"), 50),
        "city": _s(loc.get("city"), 80),
        "region": _s(loc.get("region"), 80),
        "country": _s(loc.get("country"), 80),
        "country_code": _s(loc.get("country_code"), 4),
        "timezone": _s(loc.get("time_zone"), 50),
        "link": f"https://vpnapi.io/ip/{ip}",
    }


# name -> (environment variable, function, daily budget, per-minute budget)
PROVIDERS: dict[str, tuple[str, Callable, int, int | None]] = {
    "abuseipdb": ("ABUSEIPDB_API_KEY", abuseipdb, 900, None),
    "greynoise": ("GREYNOISE_API_KEY", greynoise, 45, None),
    "otx": ("OTX_API_KEY", otx, 2000, None),
    "virustotal": ("VIRUSTOTAL_API_KEY", virustotal, 450, 4),
    "threatfox": ("ABUSECH_AUTH_KEY", threatfox, 1000, None),
    "proxycheck": ("PROXYCHECK_API_KEY", proxycheck, 900, None),
    "iphub": ("IPHUB_API_KEY", iphub, 900, None),
    "ipqs": ("IPQS_API_KEY", ipqs, 150, None),
    "vpnapi": ("VPNAPI_API_KEY", vpnapi, 900, None),
}
# proxycheck.io also answers without a key (about 100 lookups a day): PROXYCHECK_ENABLED=true turns that on.
KEYLESS = {"proxycheck": ("PROXYCHECK_ENABLED", 90)}
PROVIDER_LABELS = {
    "abuseipdb": "AbuseIPDB",
    "greynoise": "GreyNoise",
    "otx": "AlienVault OTX",
    "virustotal": "VirusTotal",
    "threatfox": "abuse.ch ThreatFox",
    "proxycheck": "proxycheck.io",
    "iphub": "IPHub",
    "ipqs": "IPQualityScore",
    "vpnapi": "vpnapi.io",
}


def key_of(name: str) -> str | None:
    """The key for a service, "" for a keyless service that was turned on, None when it is off."""
    env = PROVIDERS[name][0]
    if key := os.getenv(env, "").strip():
        return key
    if name in KEYLESS and os.getenv(KEYLESS[name][0], "").strip().lower() in (
        "1",
        "true",
        "yes",
    ):
        return ""
    return None


def configured() -> list[str]:
    return [name for name in PROVIDERS if key_of(name) is not None]


def daily_budget(name: str) -> int:
    if name in KEYLESS and key_of(name) == "":
        return KEYLESS[name][1]
    return PROVIDERS[name][2]


def within_budget(name: str, client=None) -> bool:
    """Count one call against the provider's daily (and per-minute) budget; False when it is spent."""
    _, _, _, per_minute = PROVIDERS[name]
    daily = daily_budget(name)
    now = datetime.now(UTC)
    try:
        with client or connect_redis() as redis:
            day_key = f"nazar:intel:budget:{name}:{now:%Y%m%d}"
            if redis.incr(day_key) > daily:
                return False
            redis.expire(day_key, 2 * 86400)
            if per_minute:
                minute_key = f"nazar:intel:budget:{name}:{now:%Y%m%d%H%M}"
                if redis.incr(minute_key) > per_minute:
                    return False
                redis.expire(minute_key, 120)
    except RedisError:
        return False
    return True


def ask_providers(ip: str, opener=urlopen, budget=within_budget) -> dict:
    """Ask every configured service about one public address, in parallel."""
    names = [n for n in configured() if budget(n)]

    def one(name):
        function = PROVIDERS[name][1]
        try:
            return name, function(ip, key_of(name) or "", opener)
        except (
            HTTPError,
            URLError,
            TimeoutError,
            OSError,
            ValueError,
            KeyError,
            TypeError,
        ):
            return name, {"error": True}

    if not names:
        return {}
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        return dict(pool.map(one, names))


def cached(connection, ip: str) -> dict | None:
    row = connection.execute(
        """SELECT data FROM intel_ip WHERE ip = %s::inet AND fetched_at > now() - make_interval(hours => %s)""",
        (ip, CACHE_HOURS),
    ).fetchone()
    return row[0] if row else None


def stored(connection, ip: str) -> tuple[dict, datetime] | None:
    row = connection.execute(
        "SELECT data, fetched_at FROM intel_ip WHERE ip = %s::inet", (ip,)
    ).fetchone()
    return (row[0], row[1]) if row else None


def remember(connection, ip: str, providers: dict) -> None:
    if not any("error" not in v for v in providers.values()):
        return
    connection.execute(
        """INSERT INTO intel_ip (ip, data, fetched_at) VALUES (%s::inet, %s::jsonb, now())
           ON CONFLICT (ip) DO UPDATE SET data = EXCLUDED.data, fetched_at = now()""",
        (ip, json.dumps(providers)),
    )


def verdict(feeds: list[dict], providers: dict) -> str:
    """malicious | suspicious | benign | unknown, from everything known about the address."""
    abuse = providers.get("abuseipdb") or {}
    grey = providers.get("greynoise") or {}
    vt = providers.get("virustotal") or {}
    tf = providers.get("threatfox") or {}
    if grey.get("riot") or grey.get("classification") == "benign":
        return "benign"
    if (
        any(f["strong"] for f in feeds)
        or abuse.get("score", 0) >= 75
        or grey.get("classification") == "malicious"
        or vt.get("malicious", 0) >= 3
        or tf.get("hits", 0) > 0
    ):
        return "malicious"
    if (
        feeds
        or abuse.get("score", 0) >= 25
        or (providers.get("otx") or {}).get("pulses", 0) > 0
        or vt.get("malicious", 0) >= 1
    ):
        return "suspicious"
    return "unknown"


def _first(*values):
    return next((v for v in values if v), None)


def profile(providers: dict) -> dict | None:
    """Who is behind the address: VPN / proxy / Tor and which operator, network and location, from every
    service that answered. None when no network/privacy service answered."""
    pc, hub, qs, va = (
        providers.get(k) or {} for k in ("proxycheck", "iphub", "ipqs", "vpnapi")
    )
    abuse = providers.get("abuseipdb") or {}
    if not any((pc, hub, qs, va, abuse)):
        return None
    answers = (("proxycheck", pc), ("ipqs", qs), ("vpnapi", va))
    flagged = {
        "tor": [n for n, d in (*answers, ("abuseipdb", abuse)) if d.get("tor")],
        "vpn": [n for n, d in answers if d.get("vpn")],
        "proxy": [n for n, d in answers if d.get("proxy") or d.get("relay")],
    }
    network_type = (pc.get("network_type") or "").lower()
    connection = (qs.get("connection") or "").lower()
    if flagged["tor"]:
        kind = "tor"
    elif flagged["vpn"]:
        kind = "vpn"
    elif flagged["proxy"]:
        kind = "proxy"
    elif (
        pc.get("hosting")
        or network_type == "hosting"
        or hub.get("kind") == "hosting"
        or "data center" in connection
    ):
        kind = "hosting"
    elif network_type == "wireless" or connection == "mobile":
        kind = "mobile"
    elif network_type in ("business", "education", "government") or connection in (
        "corporate",
        "education",
    ):
        kind = "business"
    elif "residential" in (hub.get("kind"), network_type, connection):
        kind = "residential"
    else:
        kind = "unknown"
    risks = {}
    if "risk" in pc:
        risks["proxycheck"] = pc["risk"]
    if "fraud_score" in qs:
        risks["ipqs"] = qs["fraud_score"]
    if "score" in abuse:
        risks["abuseipdb"] = abuse["score"]
    return {
        "kind": kind,
        "operator": pc.get("operator") or ("Tor" if kind == "tor" else None),
        "operator_url": pc.get("operator_url") if pc.get("operator") else None,
        "protocols": pc.get("protocols") or [],
        "anonymity": pc.get("anonymity"),
        "detected_by": sorted(
            {PROVIDER_LABELS[n] for names in flagged.values() for n in names}
        ),
        "isp": _first(
            hub.get("isp"), qs.get("isp"), pc.get("provider"), abuse.get("isp")
        ),
        "organisation": _first(
            pc.get("organisation"), qs.get("organisation"), va.get("organisation")
        ),
        "asn": _first(pc.get("asn"), hub.get("asn"), qs.get("asn"), va.get("asn")),
        "range": _first(pc.get("range"), va.get("range")),
        "hostname": _first(pc.get("hostname"), qs.get("hostname"), hub.get("hostname")),
        "usage": abuse.get("usage"),
        "city": _first(pc.get("city"), qs.get("city"), va.get("city")),
        "region": _first(pc.get("region"), qs.get("region"), va.get("region")),
        "country": _first(pc.get("country"), va.get("country")),
        "country_code": _first(
            pc.get("country_code"),
            va.get("country_code"),
            qs.get("country_code"),
            hub.get("country_code"),
            abuse.get("country"),
        ),
        "timezone": _first(pc.get("timezone"), va.get("timezone")),
        "risks": risks,
        "recent_abuse": bool(qs.get("recent_abuse")),
        "links": {
            PROVIDER_LABELS[n]: d["link"]
            for n, d in (
                ("proxycheck", pc),
                ("iphub", hub),
                ("ipqs", qs),
                ("vpnapi", va),
            )
            if d.get("link")
        },
    }


def lookup(connection, ip: str, *, online: bool = True, opener=urlopen) -> dict | None:
    """Everything known about one attacker address. With online=False nothing is sent outside."""
    address = public_ip(ip)
    if not address:
        return None
    feeds = feed_hits(connection, address)
    providers = cached(connection, address)
    if providers is None:
        providers = {}
        if online and configured():
            providers = ask_providers(address, opener)
            remember(connection, address, providers)
        elif (old := stored(connection, address)) is not None:
            providers = old[0]
    providers = {k: v for k, v in providers.items() if "error" not in v}
    return {
        "ip": address,
        "feeds": feeds,
        "providers": providers,
        "verdict": verdict(feeds, providers),
        "profile": profile(providers),
    }


def short(intel: dict | None) -> str | None:
    """One line for incidents and proposals: 'Spamhaus DROP; AbuseIPDB 100% (523 reports)'."""
    if not intel:
        return None
    parts = [f["label"] for f in intel["feeds"]]
    prof = intel.get("profile") or {}
    if prof.get("kind") in ("vpn", "tor", "proxy"):
        parts.append(
            prof["kind"].upper()
            + (
                f" {prof['operator']}"
                if prof.get("operator") and prof["kind"] != "tor"
                else ""
            )
        )
    p = intel["providers"]
    if "abuseipdb" in p:
        parts.append(
            f"AbuseIPDB {p['abuseipdb']['score']}% ({p['abuseipdb']['reports']} reports)"
        )
    if p.get("greynoise", {}).get("classification"):
        parts.append(f"GreyNoise {p['greynoise']['classification']}")
    if p.get("virustotal", {}).get("malicious"):
        parts.append(
            f"VirusTotal {p['virustotal']['malicious']}/{p['virustotal']['engines']}"
        )
    if p.get("threatfox", {}).get("hits"):
        parts.append(
            f"ThreatFox {p['threatfox']['malware'] or p['threatfox']['threat'] or 'IOC'}"
        )
    if p.get("otx", {}).get("pulses"):
        parts.append(f"OTX {p['otx']['pulses']} pulses")
    return "; ".join(parts) or None


def due(connection, feed: str, hours: int) -> bool:
    """A feed is fetched again after `hours`; a failed download is retried after an hour."""
    row = connection.execute(
        "SELECT fetched_at, attempted_at FROM intel_feeds WHERE feed = %s", (feed,)
    ).fetchone()
    if not row:
        return True
    fetched, attempted = row
    now = time.time()
    if attempted and now - attempted.timestamp() < 3600:
        return False
    return fetched is None or now - fetched.timestamp() > hours * 3600
