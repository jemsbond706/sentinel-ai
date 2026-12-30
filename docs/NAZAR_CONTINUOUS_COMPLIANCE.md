# NAZAR continuous control assessment

What is checked, how a verdict is reached, how numbers are counted and who decides. Code: `grc_policy.py` (rules, no
I/O), `grc_checks.py` (the checks), `grc.py` (engine and API, `/command-center/grc`), `grc_agents.py` (agents C01–C12).

**This is not a certificate, not an audit opinion and not a legal conclusion.** It reports what Nazar could verify from
its own records, and says what it could not. No standard's text is stored: a control carries reference *identifiers* only.

## Profiles

A profile is a versioned list of controls. Lifecycle: `draft → reviewed → approved → active ⇄ suspended → retired`.

- Review and approval are done by a person **other than the author**.
- Approval seals the exact content (HMAC over its digest). Content changed afterwards is detected: the profile cannot be
  switched on (`seal_invalid`), agent C02 reports it, and **every assessment re-checks the seal** — a profile whose
  content no longer fits is not assessed; its controls read `ERROR` (`profile_seal_broken`).
- Two people at least: the author cannot review or approve. The reviewer and the approver may be the same second person.
  If the author's account no longer exists, the request cannot be decided (`requester_gone`) and must be made again.
- A change is a new version; results of an older version say nothing about the new one.
- A profile can only name a **built-in check** and that check's own bounded numbers. There is no field for a command,
  script or query, and unknown fields are refused. The engine never generates or runs code.
- The shipped sample (`grc_profiles/nazar-baseline-demo.json`, 33 controls over all 26 domains) loads as a **draft marked
  DEMO**. It is an indicative crosswalk the owner must verify, not a regulatory baseline.

Mapping to a concrete framework or to national requirements (lex.uz) is the owner's work: write the profile, cite the
identifiers in `references`, have it reviewed and approved.

## Verdicts

| Verdict | Meaning |
|---|---|
| `PASS` | Fresh evidence shows the requirement is met. |
| `FAIL` | Fresh evidence shows it is not. |
| `PARTIAL` | Met in part. |
| `UNKNOWN` | There is nothing to judge from (no records, source never sent, unit not tied to devices). |
| `STALE` | The evidence, or the result itself, is past its time. |
| `NOT_ASSESSED` | Never checked. |
| `NOT_APPLICABLE` | Excluded for a reason another person approved. |
| `ERROR` | The check itself failed or timed out. |
| `MANUAL_REVIEW_REQUIRED` | A person must look; nothing verified yet. |

Rules that hold everywhere:

- Missing data is `UNKNOWN`, `STALE` or `ERROR`. It is never inferred and never a pass.
- A manual control passes only on a statement **verified by another person**, and only until `valid_until`.
- A hybrid control needs both the machine's pass and the person's.
- Every result expires (`freshness_hours`); after that it reads `STALE`.
- Results are append-only (the API's database role cannot update or delete them): the newest is the standing, the rest
  is history.
- The engine reads inside a read-only transaction with a statement timeout and reaches no device.
- No language model takes part. A verdict cannot be changed by an agent or by a model.

## The score

`A` = applicable instances (everything except approved `NOT_APPLICABLE`); `F` = fresh `PASS` or `FAIL`; `U` = the rest.

- coverage = `F / A`
- pass among decided = `PASS / F`
- verified pass = `PASS / A`

A zero denominator gives `null`, shown as **N/A** — never 0 % or 100 %. Counts stand beside every percentage. The pages,
the head's conclusion, each run's summary and the export are all counted from the same snapshot (`grc_store.snapshot`).

## Corrective actions (POA&M / CAPA)

One control instance has one corrective action. `FAIL` opens a *deviation* with a deadline by severity (critical 7,
high 30, medium 90, low 180 days); `UNKNOWN`/`STALE`/`ERROR` open a *request for evidence*. People set owner, plan and
`OPEN / IN_PROGRESS / READY_FOR_RETEST`. **Nobody closes by hand**: only a fresh `PASS` on re-test sets
`CLOSED_VERIFIED`, and a later failure reopens the same action and counts a recurrence. An approved "not applicable"
is a decision, not a verification: it closes nothing, and an action that was open stays open.

## Exceptions

An exception accepts the risk of an open deviation for a bounded time (at most 365 days), optionally naming a
compensating control. It is requested by one person and decided by another; it cannot be approved by its requester.

**An exception never turns FAIL into PASS.** The verdict and the score are untouched; only the action's disposition
changes (`ACCEPTED_UNTIL` or `COMPENSATING_CONTROL`). When it expires it simply stops counting (shown as *lapsed*);
nothing extends it silently.

## Schedule and stop

Job `grc_round` assesses everything assigned once an hour; "assess now" does it on request; a decision re-assesses at
once. The command centre's emergency stop stops assessment (scheduled and on request); people's decisions and the
import of a signed summary are still recorded while it is on.

The scheduled job runs under the worker's database role, which by design cannot read second-factor records. It
therefore does not judge `admin_second_factor`: that control's last result stands until it expires and then reads
`STALE` until somebody presses "assess now". Giving the worker that read right is the owner's decision.

## Export

`GET /command-center/grc/export/assessment-results` (needs the *export* right) returns the standing of every instance,
units, score and open actions in a shape **close to** OSCAL assessment-results. It is not validated against the OSCAL
schema and says so in its `limitations`.

## Rights

| Action | Right in module `agents` |
|---|---|
| Read pages | view |
| Assess now, submit a statement, ask for "not applicable", edit a corrective action, ask for an exception | execute |
| Review/approve a profile, verify a statement, decide "not applicable", decide or revoke an exception | approve |
| Registry, profiles, assignments, exchange keys, import, signed export | configure |
| Assessment-results export | export |

## Known limits

- 15 automated checks exist; the other controls of the sample are manual. See [NAZAR_CONTROL_COVERAGE_MATRIX](NAZAR_CONTROL_COVERAGE_MATRIX.md).
- Automated checks read Nazar's own tables. A control about a device's real configuration is only as good as the data
  Nazar already holds about it.
- `hardening_findings` and `audit_chain` have no freshness test of their own beyond the result's expiry.
- `datacenter_alarms` looks at the newest reading over all sources: one live source can hide a dead one.
- `exploited_vulnerabilities` and `incident_ownership` answer `UNKNOWN` when there is nothing on record at all — safe, but
  such a control cannot pass in an organization with no such records.
- A signed summary is exported with the *configure* right (it uses the unit's exchange key), not *export*.
- No notification on a critical FAIL beyond the pages, the agents and the activity log.
- Purple-team loop: detection replays feed control `IDS-01`; there is no automatic rule generation from a failed control.
