# Activity log

Every organization has its own JSON-lines file, `<ACTIVITY_LOG_DIR>/<org_id>.jsonl`, in the
`activity-logs` Docker volume. The API and the collector worker append to it, and the **Activity log**
page (`/[locale]/logs`, all modes) shows it live, refreshing every 3 seconds.

## What is logged

| Area | Events |
|---|---|
| Sign-in | successful sign-in; failed sign-in for an existing account (`security` level) |
| Inventory | asset added, edited, deleted |
| Discovery | preview, import, scope refused (`security`), rate limited |
| Monitoring | schedule changed, alert opened (`error`), alert recovered, alert acknowledged, each check cycle (`debug`) |
| Collector | policy saved |
| AI | model selection changed; question asked (counts only), with withheld sources marked `security` |
| Knowledge | document uploaded (`security` when prompt-injection text was flagged), indexed, keyword-only, deleted, reindex |

**Never logged:** passwords, session tokens, document text, AI questions and answers, collector
credentials. `details` accepts only short scalar values, and keys that look sensitive (`pass`, `token`,
`key`, `secret`, `credential`, `question`, `answer`, `text`, `body`) are dropped before writing.

## Deleting the log

- **From the UI**: an administrator ticks the confirmation and presses **Delete log**. The file and its
  rotated copy are removed, so every entry disappears from the page.
- **From disk**: `docker compose --env-file .env -f infra/docker/compose.yaml exec api sh -c 'rm /var/log/sentinel/*.jsonl*'`.
  The page shows "There is no log file" within 3 seconds.

The next event creates a new file. Who deleted the log, when, and how many bytes is recorded in the
PostgreSQL table `activity_log_resets`, so deleting the file cannot hide that it was deleted. The
security audit tables (inventory, discovery, collector, AI) are not affected.

## Limits and behaviour

- The log rotates at `ACTIVITY_LOG_MAX_MB` (default 20 MB, range 1–500). One older copy (`.jsonl.1`) is kept.
- Writes take an exclusive `flock`, so the API and the collector never interleave lines.
- A failed write (full disk, missing volume) is reported in the container log and never fails the request.
- Reading tails the file from the end; filters scan the last 5,000 lines.
- Viewers can read; only administrators can delete. Each organization sees only its own file.
- Messages are stored in English. The UI translates levels and areas, not message text.

## API

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/activity?limit=&level=&category=&q=` | member | Newest first; `level` may repeat; returns `events`, `stats`, `role` |
| DELETE | `/activity` | admin | Removes the file and its rotated copy; records the reset |
| GET | `/activity/resets` | admin | Last 20 deletions |

## Tests

`apps/api/tests/test_activity.py` (13 tests: secrets dropped, deletion, rotation, filters, isolation,
path safety, corrupt lines, block-boundary tail, unwritable directory, concurrent writers, API RBAC),
`apps/web/scripts/logs-smoke.mjs` (end to end), and the activity-log test in `knowledge-browser.mjs`.
