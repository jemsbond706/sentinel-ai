# Data Center: delayed measurements and origin changes

P1 follow-up to the synthetic/production separation in #74. A delayed synthetic,
production or unknown reading stays in its own historical origin. If a point
already has a reading, an **out-of-date reading of another origin** must not take
over that point or imply recovery, even when its measurement time is newer
than the existing point. A stale first reading can still be shown as unknown;
a later reading of the same origin can advance its history without closing
an alarm while stale.

This preserves the existing rule that a *fresh* reading of a different origin
can replace the current one even if its measurement time is slightly earlier
(for example a source switched from a simulator to a real connection). Alarm
retirement on an origin transition takes place only after freshness is checked.
No changes to source collection, device communication, authorization, thresholds
or the schema.

Regression acceptance: synthetic critical point + stale production history;
both older and newer stale cross-origin samples retain the point and open
alarm, while a fresh production sample updates the KPI and retires the
previous-origin alarm. The old readings remain in history. Existing same-origin
stale and source-recovery tests must continue passing. PostgreSQL CI exercises
only synthetic fixtures; real device verification remains required.
