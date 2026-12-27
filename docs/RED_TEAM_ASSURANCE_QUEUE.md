# Red Team: assessment priority queue

2026-12-26 — follow-up to #74. This is an assessment workflow, not a scanner or a penetration test.

The **Requirements and evidence → Priority work** tab uses stored control records and their current approval/retest standing. The API reports the highest risk first, overdue before non-overdue within the same risk, and then unmet/outdated/retest/partly/awaiting approval. It provides bounded server pagination, risk and state filters, and text search by standard, control, subject, asset and owner. A row opens its specific existing control record list. Unassessed requirements remain visible in the standards catalogue; approved exceptions and met controls are not outstanding work. Dates come from stored plans, not AI guesses.

No database migration, new permission, actual target interaction, external AI or new dependency. The endpoint uses the existing Red Team read permission and organization-scoped record loader. The queue currently orders the organization record list in memory and paginates the result; large-volume benchmarking is pending.

Validation: isolated standard-library tests check ranking, page bounds, mixed status and separation of deadlines; the existing PostgreSQL live assurance suite covers filters, role access and organization isolation. Browser test uses a synthetic queue response and the existing catalogue fixture. Local full-stack CI and real system verification are not claimed.
