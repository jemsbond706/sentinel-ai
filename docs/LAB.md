# Nazar lab

Open Red Team → Lab at `/{locale}/lab` in Uzbek, Russian or English. Access requires a signed-in account, the Red workspace, the `redteam` view permission and the organization's Lab feature. Missing profile or feature information prevents the lab from opening.

Choose power, sign-in monitoring, branch connectivity or backup recovery. The first log appears immediately. Start advances one event every four seconds at 1×. The relative times on the events are simulated minutes and seconds. Pause, step or select a source in the timeline to inspect that point. Selecting a different exercise resets playback. Download saves the visible history in chronological order as JSON with a scenario ID and a synthetic flag on every row.

Playback runs in memory in the browser. It accepts no outside targets or credentials, calls no tools and does not write alerts or incidents into live storage. The host application still provides authentication, permissions and navigation. Only the web image changes. No migration, new environment variable or external service is needed.

## Verification

The existing Compose browser suite in `apps/web/scripts/secops-browser.mjs` covers mobile playback and export using synthetic fixtures. Run it against the disposable CI stack with its seeded accounts. Never load test fixtures into an operational database.

## Remaining roadmap

An isolated range with pinned training applications and per-adapter verification records remains a separate milestone. It requires a dedicated Compose project, disk capacity and an explicit decision to start it. Its network must have no path to production data or the internet. Practice never authorizes activity against a live system.

## Purple Team Labs

The Blue Team replay of prepared lab telemetry, the rule centre and the Red→Blue hand-off are described in
[PURPLE_TEAM_LABS.md](PURPLE_TEAM_LABS.md). This Red Team lab and its scenarios are unchanged.
