"""Blue team detection engine.

Every rule is a windowed query over the organization's own logs or traffic. The
engine is idempotent: running it again updates the same open incident (same rule
and dedup key) instead of creating duplicates. A closed incident is reopened only
by events newer than its closing time.

Statistical anomaly rules (log volume, denied traffic, latency) are the "AI
monitoring" baseline: they learn each organization's normal level from the last
24 hours and flag large deviations. They need no language model.
"""

import logging
import math
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from psycopg.types.json import Jsonb

from .storage import connect_postgres

logger = logging.getLogger(__name__)

SOURCE_IP = r"""coalesce(
    fields->>'srcip', fields->>'src', fields->>'remip',
    substring(message from 'from ([0-9]{1,3}(?:\.[0-9]{1,3}){3})'),
    substring(message from '([0-9]{1,3}(?:\.[0-9]{1,3}){3})'),
    host(source))"""

FAILED_LOGIN = (
    r"failed password|login fail|authentication fail|invalid user|logon failure|"
    r"failed login|login incorrect|auth fail|admin login failed|LOGIN_FAILED|"
    r"bad password|access denied for user"
)
CONFIG_CHANGE = (
    r"SYS-5-CONFIG_I|configured from|config(uration)? (was )?changed|changed by|"
    r"cfgpath=|logdesc=\"?(Object|Attribute) (attribute )?configured|"
    r"policy (installed|changed)|commit (succeeded|complete)"
)


@dataclass(frozen=True)
class Rule:
    key: str
    title: str
    severity: str
    mitre: str | None
    threshold: int
    window: int
    kind: str  # logs | traffic | anomaly


RULES = {
    rule.key: rule
    for rule in (
        Rule(
            "auth_bruteforce", "Repeated failed logins", "high", "T1110", 5, 300, "logs"
        ),
        Rule(
            "port_scan",
            "Port scan / denied connection burst",
            "medium",
            "T1046",
            20,
            120,
            "traffic",
        ),
        Rule(
            "ips_threat",
            "IPS / antivirus threat detected",
            "high",
            "T1190",
            1,
            600,
            "traffic",
        ),
        Rule(
            "ioc_match",
            "Traffic to or from a known bad indicator",
            "critical",
            "T1071",
            1,
            3600,
            "logs",
        ),
        Rule(
            "config_change",
            "Device configuration changed",
            "low",
            "T1562",
            1,
            600,
            "logs",
        ),
        Rule(
            "critical_log",
            "Critical or emergency log from a device",
            "medium",
            None,
            1,
            600,
            "logs",
        ),
        Rule(
            "log_volume_anomaly",
            "Unusual log volume",
            "medium",
            None,
            4,
            300,
            "anomaly",
        ),
        Rule(
            "deny_spike_anomaly",
            "Unusual spike of blocked traffic",
            "medium",
            "T1595",
            4,
            300,
            "anomaly",
        ),
        Rule(
            "latency_anomaly", "Unusual device latency", "low", None, 4, 300, "anomaly"
        ),
    )
}


def ensure_settings(connection, org_id) -> dict:
    connection.execute(
        "INSERT INTO org_settings (org_id) VALUES (%s) ON CONFLICT DO NOTHING",
        (org_id,),
    )
    rows = connection.execute(
        "SELECT key, enabled, threshold, window_seconds FROM detection_rules WHERE org_id = %s",
        (org_id,),
    ).fetchall()
    tuned = {row[0]: row[1:] for row in rows}
    effective = {}
    for key, rule in RULES.items():
        enabled, threshold, window = tuned.get(key, (True, rule.threshold, rule.window))
        effective[key] = (enabled, threshold, window)
    return effective


def upsert_incident(
    connection,
    org_id,
    rule: Rule,
    dedup: str,
    count: int,
    last_seen: datetime,
    evidence: list,
    *,
    source_ip: str | None = None,
    asset_id=None,
    simulated: bool = False,
    title: str | None = None,
) -> str | None:
    """Create or update the open incident. Returns "opened", "updated" or None."""
    closed = connection.execute(
        """SELECT max(closed_at) FROM incidents
           WHERE org_id = %s AND rule_key = %s AND dedup_key = %s AND closed_at IS NOT NULL""",
        (org_id, rule.key, dedup),
    ).fetchone()[0]
    if closed and last_seen <= closed:
        return None
    updated = connection.execute(
        """UPDATE incidents SET last_seen = greatest(last_seen, %s),
               event_count = greatest(event_count, %s),
               evidence = %s,
               simulated = simulated AND %s
           WHERE org_id = %s AND rule_key = %s AND dedup_key = %s
             AND status IN ('open', 'investigating')
           RETURNING id""",
        (last_seen, count, Jsonb(evidence[:10]), simulated, org_id, rule.key, dedup),
    ).fetchone()
    if updated:
        return "updated"
    incident_id = uuid4()
    connection.execute(
        """INSERT INTO incidents (org_id, id, rule_key, dedup_key, title, severity, mitre,
               asset_id, source_ip, first_seen, last_seen, event_count, evidence, simulated)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
           ON CONFLICT DO NOTHING""",
        (
            org_id,
            incident_id,
            rule.key,
            dedup,
            (title or rule.title)[:200],
            rule.severity,
            rule.mitre,
            asset_id,
            source_ip,
            last_seen,
            last_seen,
            count,
            Jsonb(evidence[:10]),
            simulated,
        ),
    )
    connection.execute(
        """INSERT INTO incident_events (org_id, incident_id, kind, detail)
           VALUES (%s, %s, 'opened', %s)""",
        (org_id, incident_id, f"{count} event(s)"),
    )
    return "opened"


def _log_rule(
    connection,
    org_id,
    rule,
    threshold,
    window,
    where,
    params,
    group=SOURCE_IP,
    group_params=(),
):
    rows = connection.execute(
        f"""SELECT {group} AS grp, count(*), max(received_at),
                   (array_agg(jsonb_build_object('id', id, 'at', received_at,
                        'source', host(source), 'message', left(message, 300))
                    ORDER BY id DESC))[1:5],
                   bool_and(coalesce(fields->>'simulated', '') = 'true'),
                   (array_agg(asset_id ORDER BY id DESC))[1]
            FROM syslog_messages
            WHERE org_id = %s AND received_at > clock_timestamp() - %s * interval '1 second'
              AND ({where})
            GROUP BY 1 HAVING count(*) >= %s""",
        (*group_params, org_id, window, *params, threshold),
    ).fetchall()
    results = []
    for group_value, count, last_seen, evidence, simulated, asset_id in rows:
        source = group_value if group_value and group_value.count(".") == 3 else None
        title = f"{rule.title}: {group_value}" if group_value else rule.title
        results.append(
            upsert_incident(
                connection,
                org_id,
                rule,
                str(group_value or "-"),
                count,
                last_seen,
                evidence,
                source_ip=source,
                asset_id=asset_id,
                simulated=bool(simulated),
                title=title,
            )
        )
    return results


def _traffic_rule(connection, org_id, rule, threshold, window, action):
    rows = connection.execute(
        """SELECT host(src), count(*), max(received_at), count(DISTINCT dst_port),
                  (array_agg(jsonb_build_object('at', received_at, 'src', host(src),
                       'dst', host(dst), 'port', dst_port, 'country', src_country,
                       'vendor', vendor) ORDER BY id DESC))[1:5],
                  bool_and(simulated), (array_agg(asset_id ORDER BY id DESC))[1],
                  max(src_country)
           FROM traffic_events
           WHERE org_id = %s AND action = %s
             AND received_at > clock_timestamp() - %s * interval '1 second'
           GROUP BY 1 HAVING count(*) >= %s""",
        (org_id, action, window, threshold),
    ).fetchall()
    return [
        upsert_incident(
            connection,
            org_id,
            rule,
            source,
            count,
            last_seen,
            evidence,
            source_ip=source,
            asset_id=asset_id,
            simulated=bool(simulated),
            title=f"{rule.title}: {source}"
            + (f" ({country})" if country else "")
            + (f", {ports} ports" if rule.key == "port_scan" else ""),
        )
        for source, count, last_seen, ports, evidence, simulated, asset_id, country in rows
    ]


def _ioc_rule(connection, org_id, rule, threshold, window):
    indicators = connection.execute(
        "SELECT kind, value FROM ioc_indicators WHERE org_id = %s", (org_id,)
    ).fetchall()
    results = []
    for kind, value in indicators:
        if kind == "ip":
            results += _log_rule(
                connection,
                org_id,
                rule,
                threshold,
                window,
                "strpos(message, %s) > 0 OR host(source) = %s",
                (value, value),
                group="%s::text",
                group_params=(value,),
            )
            hit = connection.execute(
                """SELECT count(*), max(received_at), bool_and(simulated) FROM traffic_events
                   WHERE org_id = %s AND (host(src) = %s OR host(dst) = %s)
                     AND received_at > clock_timestamp() - %s * interval '1 second'""",
                (org_id, value, value, window),
            ).fetchone()
            if hit[0]:
                results.append(
                    upsert_incident(
                        connection,
                        org_id,
                        rule,
                        value,
                        hit[0],
                        hit[1],
                        [{"indicator": value, "traffic_events": hit[0]}],
                        source_ip=value,
                        simulated=bool(hit[2]),
                        title=f"{rule.title}: {value}",
                    )
                )
        else:
            results += _log_rule(
                connection,
                org_id,
                rule,
                threshold,
                window,
                "strpos(lower(message), %s) > 0",
                (value.lower(),),
                group="%s::text",
                group_params=(value,),
            )
    return results


def _zscore(current: float, history: list[float]) -> float:
    if len(history) < 12:
        return 0.0
    mean = sum(history) / len(history)
    variance = sum((value - mean) ** 2 for value in history) / len(history)
    deviation = max(math.sqrt(variance), 1.0, mean * 0.1)
    return (current - mean) / deviation


def _anomalies(connection, org_id, effective) -> list:
    results = []
    for key, table, condition in (
        ("log_volume_anomaly", "syslog_messages", "true"),
        ("deny_spike_anomaly", "traffic_events", "action <> 'allow'"),
    ):
        enabled, threshold, window = effective[key]
        if not enabled:
            continue
        rows = connection.execute(
            f"""SELECT floor(extract(epoch FROM clock_timestamp() - received_at) / %s) AS bucket,
                       count(*)
                FROM {table}
                WHERE org_id = %s AND {condition}
                  AND received_at > clock_timestamp() - interval '24 hours'
                GROUP BY 1""",
            (window, org_id),
        ).fetchall()
        counts = {int(bucket): count for bucket, count in rows}
        current = counts.get(0, 0)
        buckets = int(86400 // window)
        history = [counts.get(index, 0) for index in range(1, buckets)]
        observed = [value for value in history if value]
        if len(observed) < 12 or current < 50:
            continue
        score = _zscore(current, history)
        if score >= threshold:
            results.append(
                upsert_incident(
                    connection,
                    org_id,
                    RULES[key],
                    "baseline",
                    current,
                    datetime.now().astimezone(),
                    [
                        {
                            "current": current,
                            "baseline_mean": round(sum(history) / len(history), 1),
                            "z_score": round(score, 1),
                            "window_seconds": window,
                        }
                    ],
                )
            )
    enabled, threshold, _window = effective["latency_anomaly"]
    if enabled:
        rows = connection.execute(
            """SELECT a.id, a.name, array_agg(s.latency_ms ORDER BY s.observed_at DESC)
               FROM assets a JOIN monitoring_samples s
                 ON s.org_id = a.org_id AND s.asset_id = a.id
               WHERE a.org_id = %s AND a.live AND s.latency_ms IS NOT NULL
                 AND s.observed_at > clock_timestamp() - interval '6 hours'
               GROUP BY a.id, a.name""",
            (org_id,),
        ).fetchall()
        for asset_id, name, samples in rows:
            if len(samples) < 20:
                continue
            current, history = samples[0], samples[1:]
            score = _zscore(current, history)
            if score >= threshold and current - sum(history) / len(history) >= 20:
                results.append(
                    upsert_incident(
                        connection,
                        org_id,
                        RULES["latency_anomaly"],
                        str(asset_id),
                        1,
                        datetime.now().astimezone(),
                        [
                            {
                                "latency_ms": current,
                                "baseline_ms": round(sum(history) / len(history), 1),
                                "z_score": round(score, 1),
                            }
                        ],
                        asset_id=asset_id,
                        title=f"{RULES['latency_anomaly'].title}: {name}",
                    )
                )
    return results


def run_for_org(connection, org_id) -> list:
    effective = ensure_settings(connection, org_id)
    results = []
    checks = {
        "auth_bruteforce": lambda t, w: _log_rule(
            connection,
            org_id,
            RULES["auth_bruteforce"],
            t,
            w,
            "message ~* %s",
            (FAILED_LOGIN,),
        ),
        "config_change": lambda t, w: _log_rule(
            connection,
            org_id,
            RULES["config_change"],
            t,
            w,
            "message ~* %s",
            (CONFIG_CHANGE,),
            group="coalesce((SELECT name FROM assets x WHERE x.org_id = syslog_messages.org_id AND x.id = syslog_messages.asset_id), host(source))",
        ),
        "critical_log": lambda t, w: _log_rule(
            connection,
            org_id,
            RULES["critical_log"],
            t,
            w,
            "severity <= 2",
            (),
            group="coalesce(hostname, host(source))",
        ),
        "port_scan": lambda t, w: _traffic_rule(
            connection, org_id, RULES["port_scan"], t, w, "deny"
        ),
        "ips_threat": lambda t, w: _traffic_rule(
            connection, org_id, RULES["ips_threat"], t, w, "threat"
        ),
        "ioc_match": lambda t, w: _ioc_rule(
            connection, org_id, RULES["ioc_match"], t, w
        ),
    }
    for key, check in checks.items():
        enabled, threshold, window = effective[key]
        if enabled:
            results += check(threshold, window)
    results += _anomalies(connection, org_id, effective)
    return [result for result in results if result]


def process_detections() -> int:
    """Run detection rules for organizations that have logs or traffic."""
    opened = 0
    with connect_postgres() as connection:
        organizations = [
            row[0]
            for row in connection.execute(
                """SELECT DISTINCT org_id FROM syslog_messages
                   WHERE received_at > clock_timestamp() - interval '1 day'
                   UNION SELECT DISTINCT org_id FROM traffic_events
                   WHERE received_at > clock_timestamp() - interval '1 day'
                   UNION SELECT DISTINCT org_id FROM assets WHERE live"""
            ).fetchall()
        ]
    for org_id in organizations:
        with connect_postgres() as connection:
            opened += run_for_org(connection, org_id).count("opened")
    return opened
