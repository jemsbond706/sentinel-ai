# Rack snapshot status (P1)

The inventory retains the most recent reachability sample and its timestamp. The hall now interprets it relative to the API's existing `at` snapshot, using the same 24-hour cutoff as `passport.FRESH_HOURS`. Exactly 24 hours is fresh. A missing, invalid or future timestamp or absent boolean is unknown; older valid boolean observations are stale. A current down count excludes stale/unknown observations, and a count with no current evidence is unavailable, not zero.

- Flat rack list shows up/down/stale/unknown counts, and the hall shows the snapshot time.
- 3D rack bodies and device notes use the same classification; stale devices are amber and unknown devices muted, not green/red. Existing equipment warning/critical precedence remains.
- Rack details show the status and the original last observation time.
- Raw sample and backend behavior are unchanged. This is snapshot-relative, not live/polling while the view sits open, and not a new source-health or origin policy. Refresh to obtain a new snapshot.

Tests: fixed fictional rack and device samples, cutoff, invalid/future/missing input, zeros, all four 3D tones and existing UZ/RU/EN keys in the existing web unit suite. No live hardware, actual data, or network access. Independent sibling of #80; no backend, CI workflow or package changes. Production device telemetry and cross-draft browser regression still require verification.
