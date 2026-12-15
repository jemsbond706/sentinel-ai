from uuid import uuid4


def record_event(connection, org_id, alert_id, kind, occurred_at, actor_id=None):
    connection.execute(
        """INSERT INTO monitoring_alert_events
           (org_id, alert_id, kind, occurred_at, actor_id) VALUES (%s, %s, %s, %s, %s)""",
        (org_id, alert_id, kind, occurred_at, actor_id),
    )


def resolve_alert(connection, org_id, asset_id, kind="recovered", actor_id=None):
    row = connection.execute(
        """UPDATE monitoring_alerts SET resolved_at = clock_timestamp()
           WHERE org_id = %s AND asset_id = %s AND resolved_at IS NULL
           RETURNING id, resolved_at""",
        (org_id, asset_id),
    ).fetchone()
    if row:
        record_event(connection, org_id, row[0], kind, row[1], actor_id)


def open_alert(connection, org_id, asset_id, name, observed):
    alert = connection.execute(
        """INSERT INTO monitoring_alerts (org_id, id, asset_id, device_name, opened_at)
           VALUES (%s, %s, %s, %s, %s)
           ON CONFLICT (org_id, asset_id) WHERE resolved_at IS NULL
           DO NOTHING RETURNING id""",
        (org_id, uuid4(), asset_id, name, observed),
    ).fetchone()
    if alert:
        record_event(connection, org_id, alert[0], "opened", observed)
