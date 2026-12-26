# Shift handover presentation (P2)

Handover already stores incident and unresolved monitoring outage snapshots, including acknowledgement.
This patch presents these existing details, incident state, full current/historical period, author/recipient and acceptance time. All handover timestamps use an explicit UTC date, year and seconds, independent of workstation time zone. Invalid or offset-less timestamps are unavailable. The open lists are still limited to 50 by the existing API; the view labels this cap.

The API returns `can_view_monitoring` from the same existing permission check which removes device details from current and historical snapshots. An explicitly restricted response displays a permission message instead of implying that no outages exist. Counts retain existing semantics, historical facts are not recalculated, and no new role or operation is granted. The current snapshot uses one end instant for both its query and displayed period; the detailed view follows the selected report ID after reload.

Tests: fixed UTC/offset cases, isolated test-database role and snapshot regression, and browser fixture with current/historical outage and detail permission states. Existing UZ/RU/EN keys are maintained, with four translated new labels. No changes to export/report calculation, migration, real telemetry or external systems. The handover aggregates retain their existing origin policy; this view is not proof of production-only figures. Actual operator acceptance workflow and combined-draft regressions require CI/acceptance verification.
