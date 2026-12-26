# PostgreSQL synthetic backup/restore drill (P1)

The API PostgreSQL live CI suite runs a separate dump/restore drill on the same
repository-built PostgreSQL + pgvector image already built by that suite. The drill
does **not** dump the application's database: it starts a new disposable container,
without network access, published ports, host-mounted data, or registry pulls.
Its two database names, fixture credentials and local Docker socket are fixed.
The data directory and custom-format dump are held in temporary memory filesystems.
It creates only synthetic organizations, assets and telemetry, including both
synthetic/unknown origin labels.

The drill validates the expected nonempty source, runs `pg_dump` in custom format
and `pg_restore --exit-on-error` into a distinct new database, then checks the exact
sorted rows, timestamps, organization keys, constraints, identity sequence and
pgvector values. A mismatch or command error fails the test. The confirmed
container ID is removed in a finally block; no existing container is removed by name.

- Mocked unit tests (no Docker required):
  `cd apps/api && python -m unittest tests.test_synthetic_backup_drill -v`
- Actual synthetic PostgreSQL drill (requires a **local** Docker daemon and the
  prebuilt `sentinel-postgres-local` image):
  `cd apps/api && python -m tests.synthetic_backup_drill`
- Existing CI live suite: `tests.test_live.SyntheticBackupRestoreLive`. Running
  the PostgreSQL live suite locally now also requires the local Docker image.
  The normal discovery suite skips the live class unless its existing explicit
  synthetic-live guard is set; it still runs the mocked unit suite. No workflow
  definition or extra job is added.

This is a representative synthetic schema, not a backup of NAZAR production or
an assertion of disaster recovery readiness. It does not test the entire migrated
schema, Redis, uploaded files, encryption/off-host backup retention, recovery
points or time objectives, or real-environment restore. Do not mount or read any
production volume or substitute credentials. See [DEPLOYMENT.md](DEPLOYMENT.md)
for the existing recovery requirements; full isolated application restore remains
a release acceptance item.
