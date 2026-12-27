"""One disposable PostgreSQL container; never connect to the configured NAZAR DB."""

import json
import re
import subprocess
import time
from uuid import uuid4

DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
IMAGE = "sentinel-postgres-local"
SOURCE = "nazar_synthetic_source"
RESTORE = "nazar_synthetic_restore"
USER = "sentinel_qa"
DUMP = "/tmp/nazar-synthetic.dump"
FIXTURE = """
CREATE EXTENSION vector;
CREATE TABLE qa_orgs (id integer PRIMARY KEY, label text NOT NULL);
CREATE TABLE qa_assets (
    org_id integer REFERENCES qa_orgs(id), id integer, label text NOT NULL,
    embedding vector(3), PRIMARY KEY (org_id, id)
);
CREATE TABLE qa_readings (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id integer NOT NULL, asset_id integer NOT NULL,
    observed_at timestamptz NOT NULL, origin text NOT NULL
        CHECK (origin IN ('synthetic', 'unknown')),
    value integer NOT NULL,
    FOREIGN KEY (org_id, asset_id) REFERENCES qa_assets(org_id, id)
);
INSERT INTO qa_orgs VALUES (1, 'synthetic-a'), (2, 'synthetic-b');
INSERT INTO qa_assets VALUES
    (1, 10, 'ups-a', '[1,2,3]'), (2, 10, 'ups-b', '[3,2,1]');
INSERT INTO qa_readings (org_id, asset_id, observed_at, origin, value) VALUES
    (1, 10, '2026-01-01T00:00:00Z', 'synthetic', 42),
    (2, 10, '2026-01-01T00:01:00Z', 'unknown', 19);
"""
SNAPSHOT = """
SELECT jsonb_build_object(
    'orgs', (SELECT jsonb_agg(jsonb_build_array(id, label) ORDER BY id) FROM qa_orgs),
    'assets', (SELECT jsonb_agg(jsonb_build_array(org_id, id, label, embedding::text)
                               ORDER BY org_id, id) FROM qa_assets),
    'readings', (SELECT jsonb_agg(jsonb_build_array(
        id, org_id, asset_id, to_char(observed_at AT TIME ZONE 'UTC',
        'YYYY-MM-DD"T"HH24:MI:SS"Z"'), origin, value) ORDER BY id) FROM qa_readings),
    'constraints', (SELECT jsonb_agg(conname ORDER BY conname) FROM pg_constraint
                    WHERE conrelid IN ('qa_orgs'::regclass, 'qa_assets'::regclass,
                                       'qa_readings'::regclass)),
    'sequence', (SELECT jsonb_build_array(last_value, is_called) FROM qa_readings_id_seq),
    'vector', (SELECT extname FROM pg_extension WHERE extname = 'vector')
);
"""
EXPECTED = {
    "orgs": [[1, "synthetic-a"], [2, "synthetic-b"]],
    "assets": [[1, 10, "ups-a", "[1,2,3]"], [2, 10, "ups-b", "[3,2,1]"]],
    "readings": [
        [1, 1, 10, "2026-01-01T00:00:00Z", "synthetic", 42],
        [2, 2, 10, "2026-01-01T00:01:00Z", "unknown", 19],
    ],
    "constraints": [
        "qa_assets_org_id_fkey",
        "qa_assets_pkey",
        "qa_orgs_pkey",
        "qa_readings_org_id_asset_id_fkey",
        "qa_readings_origin_check",
        "qa_readings_pkey",
    ],
    "sequence": [2, True],
    "vector": "vector",
}


def run_docker(*args: str, sql: str | None = None, timeout: int = 60):
    return subprocess.run(
        [*DOCKER, *args],
        input=sql,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )


def run_drill(*, run=run_docker, sleep=time.sleep) -> dict:
    """Dump only generated rows, restore into a new DB, compare and remove container."""
    # Do not accept image, Docker host, databases, or credentials from environment
    # or arguments. No host or application volume is mounted.
    name = f"nazar-qa-backup-{uuid4().hex}"
    container = run(
        "run",
        "--detach",
        "--rm",
        "--pull=never",
        "--network=none",
        "--name",
        name,
        "--label",
        "nazar.qa=synthetic-backup",
        "--tmpfs",
        "/var/lib/postgresql/data:rw,nosuid,nodev,mode=0700",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,mode=1777",
        "--env",
        f"POSTGRES_USER={USER}",
        "--env",
        f"POSTGRES_DB={SOURCE}",
        "--env",
        "POSTGRES_PASSWORD=synthetic-fixture-only",
        IMAGE,
    ).stdout.strip()
    if not re.fullmatch(r"[a-f0-9]{64}", container):
        raise RuntimeError("Docker did not return a confirmed disposable container ID")

    def inside(*args, sql=None):
        return run("exec", "-i", "--user", "postgres", container, *args, sql=sql)

    def query(db, sql):
        return inside(
            "psql",
            "-X",
            "-qAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            USER,
            "-d",
            db,
            "-f",
            "-",
            sql=sql,
        ).stdout.strip()

    try:
        # The temporary server in postgres' entrypoint listens on a Unix socket only.
        # Wait on the final loopback listener inside the isolated network namespace.
        for _ in range(45):
            try:
                inside("pg_isready", "-h", "127.0.0.1", "-U", USER, "-d", SOURCE)
            except subprocess.CalledProcessError:
                sleep(1)
            else:
                break
        else:
            raise RuntimeError("Synthetic PostgreSQL did not become ready")

        query(SOURCE, FIXTURE)
        source = json.loads(query(SOURCE, SNAPSHOT))
        if source != EXPECTED:
            raise AssertionError("Synthetic source does not match expected fixture")

        inside(
            "pg_dump",
            "-U",
            USER,
            "--format=custom",
            "--no-owner",
            "--no-acl",
            f"--file={DUMP}",
            SOURCE,
        )
        inside("createdb", "-U", USER, RESTORE)
        inside(
            "pg_restore",
            "-U",
            USER,
            "--exit-on-error",
            "--no-owner",
            "--no-acl",
            f"--dbname={RESTORE}",
            DUMP,
        )
        restored = json.loads(query(RESTORE, SNAPSHOT))
        if restored != source:
            raise AssertionError("Restored synthetic data/schema differ from source")
        return {
            "organizations": len(restored["orgs"]),
            "assets": len(restored["assets"]),
            "readings": len(restored["readings"]),
            "constraints": len(restored["constraints"]),
            "sequence": restored["sequence"][0],
        }
    finally:
        # Only the full ID returned by this invocation is used for cleanup.
        run("rm", "-f", container)


if __name__ == "__main__":
    print(json.dumps(run_drill(), sort_keys=True))
