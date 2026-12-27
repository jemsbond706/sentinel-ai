"""Fill a `*_bench` database with synthetic devices, events and logs, and measure the real syslog receiver.

    python scripts/bench_load.py seed <devices> <events> <logs>
    python scripts/bench_load.py ingest <messages> <per_second> <port>      the receiver must be running

Uses the POSTGRES_* and POSTGRES_OWNER_* variables. Refuses any database whose name does not end in `_bench`.
"""

import os
import secrets
import socket
import sys
import time
from uuid import uuid4

import psycopg

from sentinel_api import accounts
from sentinel_api.storage import connect_owner

if not os.environ.get("POSTGRES_DB", "").endswith("_bench"):
    sys.exit("only a database whose name ends in _bench")


def seed(devices: int, events: int, logs: int) -> None:
    accounts.migrate()
    password = secrets.token_urlsafe(18)
    with connect_owner() as c:
        c.execute("SET statement_timeout = 0")
        have = c.execute("SELECT id FROM organizations WHERE slug = 'bench'").fetchone()
        org = have[0] if have else uuid4()
        if not have:
            c.execute(
                "INSERT INTO organizations (id, slug) VALUES (%s, 'bench')", (org,)
            )
            c.execute(
                "INSERT INTO syslog_sources (org_id, id, name, network) VALUES (%s, %s, 'loopback', '127.0.0.0/16')",
                (org, uuid4()),
            )
        start = c.execute(
            "SELECT count(*) FROM assets WHERE org_id = %s", (org,)
        ).fetchone()[0]
        c.execute(
            """INSERT INTO assets (org_id, id, name, address, kind)
                     SELECT %s, gen_random_uuid(), 'dev-' || n, ('10.0.0.0'::inet + n), (ARRAY['server','router','switch','firewall','vm'])[1 + n %% 5]
                     FROM generate_series(%s::bigint, %s::bigint) n""",
            (org, start + 1, devices),
        )
        c.execute(
            """INSERT INTO monitoring_samples (org_id, asset_id, reachable, latency_ms)
                     SELECT org_id, id, random() > 0.02, (random() * 40)::int FROM assets WHERE org_id = %s""",
            (org,),
        )
        have = c.execute(
            "SELECT count(*) FROM security_events WHERE org_id = %s", (org,)
        ).fetchone()[0]
        c.execute(
            """INSERT INTO security_events (org_id, syslog_id, occurred_at, family, category, severity, name, device, src_ip, dst_ip, src_country, message)
                     SELECT %s, n, now() - random() * interval '7 days', 'attack', 'ips', (ARRAY['critical','high','medium','low'])[1 + n %% 4], 'Probe ' || n %% 50,
                            'dev-' || (1 + n %% %s::int), ('203.0.113.0'::inet + n %% 250), ('10.0.0.0'::inet + n %% %s::int), 'Testland', 'synthetic event ' || n
                     FROM generate_series(%s::bigint, %s::bigint) n""",
            (org, devices, devices, have + 1, events),
        )
        have = c.execute(
            "SELECT count(*) FROM syslog_messages WHERE org_id = %s", (org,)
        ).fetchone()[0]
        c.execute(
            """INSERT INTO syslog_messages (org_id, received_at, sender, transport, format, facility, severity, hostname, app, message)
                     SELECT %s, now() - (%s::bigint - n) * interval '0.5 second', ('10.0.0.0'::inet + n %% %s::int), 'udp', 'rfc3164', 4, n %% 8, 'dev-' || n %% %s, 'kernel', 'synthetic log line number ' || n || ' accepted connection'
                     FROM generate_series(%s::bigint, %s::bigint) n""",
            (org, logs, devices, devices, have + 1, logs),
        )
        if not c.execute(
            "SELECT 1 FROM local_accounts WHERE username = 'bench'"
        ).fetchone():
            c.commit()
            accounts.create_user("bench", password)
            c.execute(
                "INSERT INTO memberships (account_id, org_id, role) SELECT id, %s, 'admin' FROM local_accounts WHERE username = 'bench'",
                (org,),
            )
            print("BENCH_PASSWORD=" + password)
    with psycopg.connect(
        host=os.environ["POSTGRES_HOST"],
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_OWNER_USER"],
        password=os.environ["POSTGRES_OWNER_PASSWORD"],
        autocommit=True,
    ) as c:
        c.execute("ANALYZE")


def ingest(messages: int, rate: int, port: int) -> None:
    def state():
        with connect_owner() as c:
            return c.execute(
                "SELECT sum(received), sum(dropped) FROM syslog_sources WHERE org_id = (SELECT id FROM organizations WHERE slug = 'bench')"
            ).fetchone()

    before = state()
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    began = time.perf_counter()
    for n in range(messages):
        out.sendto(
            f"<134>Dec 27 21:00:00 bench app: synthetic message {n} status=accept srcip=203.0.113.{n % 250}".encode(),
            ("127.0.0.1", port),
        )
        if (
            n % 50 == 49
            and (ahead := (n + 1) / rate - (time.perf_counter() - began)) > 0
        ):
            time.sleep(ahead)
    took = time.perf_counter() - began
    last = None
    while (now := state()) != last:  # until nothing more arrives
        last = now
        time.sleep(3)
    received, dropped = now[0] - before[0], now[1] - before[1]
    print(
        f"sent {messages} in {took:.1f} s ({messages / took:.0f}/s): stored {received}, refused by the rate limit {dropped}, lost {messages - received - dropped}"
    )


if __name__ == "__main__":
    {"seed": seed, "ingest": ingest}[sys.argv[1]](*map(int, sys.argv[2:]))
