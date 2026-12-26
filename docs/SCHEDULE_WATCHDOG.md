# Autonomous Operations Center — scheduler watchdog (stage 2a)

This read-only slice reuses the timetable and existing organization-scoped job records.
It adds an as-of snapshot to GET /schedule and a localized latest-record indicator in the existing State column.
No new database table, task type, write permission, job claim, retry, cancellation,
worker, model call, device action, notification or deployment is introduced.

- No record: no history, not "healthy". Missing/future timestamps: unknown.
- Running is a *recorded claim*, not a worker heartbeat. Review after the existing
  recovery threshold (2 × configured timeout + 60 seconds); exact boundary is not overdue.
- Retry waits until the current backoff limit (strictly later than the recorded finish
  plus 1, 2, 4... minutes), subject to enabled schedule, current slot/catchup and
  retry count. Due means eligible by this snapshot, not promised execution.
- A disabled schedule can still have a recorded manual or earlier claim.
- Completed, failed or cancelled are recorded outcomes, not current process health.
- UI supports Uzbek/Russian/English, uses stored timestamps and the API's observed-at
  timestamp; the existing Refresh button updates the snapshot.

Acceptance: seven synthetic pure tests; API test checks organization isolation,
old recorded claim, no history and unchanged run state; web unit covers translations
and warning/unknown presentation. Full CI is required; any conditional DB skip must
be matched to the isolated PostgreSQL suite.

Limitations: latest run *per key*, not the whole queue; older unfinished slots may
still exist, and a claimed job may be queued before work actually starts. No heartbeat,
attempt fencing, queue-wide recovery or automatic action is promised. A future
separate stage may add bounded resumable scheduling with explicit audit and tests.
No real equipment, real user data, active scans or external service needed.
