"""Agents C01-C12: what the stored results of control assessment say, each from its own side.

None of them judges a control: the engine (grc.py) did, and its verdicts are read here as they stand now. So an agent
can never report a control as passed that the engine did not pass, and "nothing assigned" or "nothing proven" is
`evidence_insufficient`, never a clean bill.

C04-C10 look at the controls of their own domains through one routine (`area`), each with its own selection and its
own words; C04 adds drift. C01, C02, C03, C11 and C12 have their own questions.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from . import grc_policy
from . import grc_store as store

UNDECIDED = ("UNKNOWN", "STALE", "ERROR", "NOT_ASSESSED")
ACCEPTED = ("ACCEPTED_UNTIL", "COMPENSATING_CONTROL")
STALE_AFTER = timedelta(hours=3)


def L(*args, **kwargs):
    return base.L(*args, **kwargs)


def out(*args, **kwargs):
    return base.out(*args, **kwargs)


def instances(c, org, at) -> list[dict]:
    return [
        {"assignment_id": r["assignment_id"], "unit": r["unit_code"], "id": r["control"]["id"], "domain": r["control"]["domain"], "check": r["control"]["check"],
         "method": r["control"]["method"], "severity": r["control"]["severity"], "verdict": r["verdict"], "checked_at": r["result"]["checked_at"] if r["result"] else None, "demo": r["demo"]}
        for r in store.snapshot(c, org, at)["rows"]
    ]  # fmt: skip


def ref(r: dict) -> dict:
    return base.R(
        "grc_control", f"{r['assignment_id']}/{r['id']}", f"{r['unit']} · {r['id']}"
    )


def refs(rows: list[dict]) -> list[dict]:
    return [ref(r) for r in rows[:6]]


def newest(rows: list[dict]):
    return max((r["checked_at"] for r in rows if r["checked_at"]), default=None)


def worst_of(rows: list[dict]) -> str:
    return base.worst(r["severity"] for r in rows)


def lacking(missing: list[str], decisive: int) -> list[str]:
    """An answer that proves nothing always says what is missing, also when every control is partial or not applicable."""
    return missing or ([] if decisive else ["nothing_decided"])


# ---------- C01 Federated SOC Governance & Scope ----------


def read_c01(c, org, start, end) -> dict:
    return {"units": [{"id": u["id"], "code": u["code"], "kind": u["kind"], "state": u["state"], "mode": u["mode"], "link": u["link"], "gaps": u["gaps"],
                       "mapped": u["org_unit_id"] is not None, "newest": u["newest"], "demo": u["demo"]} for u in store.units_of(c, org, end)]}  # fmt: skip


def judge_c01(d, start, end) -> dict:
    units = [u for u in d["units"] if u["state"] != "offboarded"]
    if not units:
        return out(
            start,
            end,
            L("c01.none"),
            missing=["no_unit_registered"],
            advice=["register_units"],
            confidence=0.3,
            insufficient=True,
        )
    unit = lambda u: base.R("grc_unit", u["id"], u["code"])  # noqa: E731
    working = [u for u in units if u["state"] == "active"]
    stale = [u for u in working if u["link"] == "STALE"]
    never = [u for u in working if u["link"] == "NOT_CONNECTED"]
    gaps = [u for u in units if u["state"] == "onboarding" and u["gaps"]]
    loose = [u for u in working if u["mode"] == "local" and not u["mapped"]]
    by = Counter(u["state"] for u in units)
    facts = [
        L(
            "c01.states",
            active=by["active"],
            onboarding=by["onboarding"],
            suspended=by["suspended"],
            offboarded=len(d["units"]) - len(units),
        )
    ]
    if stale:
        # A unit that stopped reporting keeps its last picture, marked as old. It is not healthy and not compliant.
        facts.append(
            L("c01.stale", [unit(u) for u in stale[:6]], "blind", n=len(stale))
        )
    if never:
        facts.append(
            L("c01.never", [unit(u) for u in never[:6]], "blind", n=len(never))
        )
    if loose:
        facts.append(
            L("c01.unmapped", [unit(u) for u in loose[:6]], "blind", n=len(loose))
        )
    if gaps:
        facts.append(L("c01.gaps", [unit(u) for u in gaps[:6]], "open", n=len(gaps)))
    drill = [u for u in units if u["demo"]]
    if drill:
        facts.append(L("c01.demo", n=len(drill)))
    connected = len(working) - len(stale) - len(never)
    return out(start, end, L("c01.summary", n=len(units), connected=connected, stale=len(stale), never=len(never)), facts,
               severity="high" if stale else "medium" if never or loose or gaps else "information", newest=max((u["newest"] for u in working if u["newest"]), default=None),
               stale_after=timedelta(hours=24), demo=len(drill) == len(units), insufficient=connected == 0, confidence=0.9 if connected else 0.3,
               missing=([] if working else ["no_unit_active"]) + (["units_silent"] if stale or never else []) + (["unit_scope_not_mapped"] if loose else []), advice=["finish_onboarding"] if gaps else [])  # fmt: skip


# ---------- C02 Security Requirements & Control Catalog ----------


def read_c02(c, org, start, end) -> dict:
    secret = store.seal_key()
    rows = c.execute("SELECT p.id, p.key, p.version, p.state, p.demo, p.controls, p.digest, p.seal, (SELECT count(*) FROM grc_assignments a WHERE a.org_id = p.org_id AND a.profile_id = p.id AND a.active) AS assigned FROM grc_profiles p WHERE p.org_id = %s ORDER BY p.key, p.version", (org,)).fetchall()  # fmt: skip
    return {
        "profiles": [{"id": p["id"], "key": p["key"], "version": p["version"], "state": p["state"], "demo": p["demo"], "assigned": p["assigned"], "domains": sorted({x["domain"] for x in p["controls"]}),
                      # None: never sealed, or no key here to check it with.
                      "intact": grc_policy.sealed(secret, p["controls"], p["digest"], p["seal"]) if secret and p["seal"] else None, "sealed": p["seal"] is not None} for p in rows],
        "units_without": sum(1 for u in store.units_of(c, org, end) if u["state"] in ("onboarding", "active") and u["profiles"] == 0),
    }  # fmt: skip


def judge_c02(d, start, end) -> dict:
    profiles = [p for p in d["profiles"] if p["state"] != "retired"]
    if not profiles:
        return out(
            start,
            end,
            L("c02.none"),
            missing=["no_profile_in_force"],
            advice=["draft_profile"],
            confidence=0.3,
            insufficient=True,
        )
    profile = lambda p: base.R("grc_profile", p["id"], f"{p['key']} v{p['version']}")  # noqa: E731
    active = [p for p in profiles if p["state"] == "active"]
    waiting = [p for p in profiles if p["state"] in ("draft", "reviewed")]
    broken = [p for p in profiles if p["sealed"] and p["intact"] is False]
    unchecked = [p for p in active if p["intact"] is None]
    idle = [p for p in active if not p["assigned"]]
    covered = sorted({x for p in active if p["assigned"] for x in p["domains"]})
    facts = [L("c02.domains", covered=len(covered), total=grc_policy.DOMAINS)]
    if broken:
        facts.append(
            L(
                "c02.seal_broken",
                [profile(p) for p in broken[:6]],
                "open",
                n=len(broken),
            )
        )
    if unchecked:
        facts.append(
            L(
                "c02.seal_unchecked",
                [profile(p) for p in unchecked[:6]],
                "blind",
                n=len(unchecked),
            )
        )
    if waiting:
        facts.append(
            L("c02.waiting", [profile(p) for p in waiting[:6]], "open", n=len(waiting))
        )
    if idle:
        facts.append(
            L("c02.unassigned", [profile(p) for p in idle[:6]], "open", n=len(idle))
        )
    if d["units_without"]:
        facts.append(L("c02.units_without", (), "open", n=d["units_without"]))
    drill = [p for p in active if p["demo"]]
    if drill:
        facts.append(L("c02.demo", n=len(drill)))
    return out(start, end, L("c02.summary", active=len(active), waiting=len(waiting), n=len(profiles)), facts,
               severity="critical" if broken else "medium" if waiting or idle or d["units_without"] or not active else "information", insufficient=not active, confidence=0.9 if active else 0.3,
               demo=bool(active) and len(drill) == len(active), missing=(["no_profile_in_force"] if not active else []) + (["domains_not_covered"] if len(covered) < grc_policy.DOMAINS else []),
               advice=["restore_profile"] if broken else [])  # fmt: skip


# ---------- C03 Continuous Control Assessment ----------


def read_rows(c, org, start, end) -> dict:
    last = c.execute(
        "SELECT max(finished_at) AS at FROM grc_runs WHERE org_id = %s", (org,)
    ).fetchone()
    return {"rows": instances(c, org, end), "last_run": last["at"] if last else None}


def share(value) -> str:
    return "N/A" if value is None else f"{value}%"


def judge_c03(d, start, end) -> dict:
    rows = d["rows"]
    if not rows:
        return out(
            start,
            end,
            L("c03.none"),
            missing=["no_control_assigned"],
            advice=["assign_profile"],
            confidence=0.3,
            insufficient=True,
        )
    total = grc_policy.score(r["verdict"] for r in rows)
    counts = total["counts"]
    failed = [r for r in rows if r["verdict"] == "FAIL"]
    unknown = [r for r in rows if r["verdict"] in UNDECIDED]
    manual = [r for r in rows if r["verdict"] == "MANUAL_REVIEW_REQUIRED"]
    facts = [
        L(
            "c03.counts",
            partial=counts["PARTIAL"],
            unknown=counts["UNKNOWN"],
            stale=counts["STALE"],
            never=counts["NOT_ASSESSED"],
            error=counts["ERROR"],
            manual=counts["MANUAL_REVIEW_REQUIRED"],
            na=counts["NOT_APPLICABLE"],
        )
    ]
    facts.append(
        L("c03.last_run", at=d["last_run"])
        if d["last_run"]
        else L("c03.no_run", (), "blind")
    )
    if failed:
        facts.append(L("c03.failed", refs(failed), "open", n=len(failed)))
    if unknown:
        facts.append(L("c03.unknown", refs(unknown), "blind", n=len(unknown)))
    if manual:
        facts.append(L("c03.manual", refs(manual), "open", n=len(manual)))
    summary = L(
        "c03.summary",
        a=total["applicable"],
        f=total["decisive"],
        passed=counts["PASS"],
        failed=counts["FAIL"],
        u=total["undecided"],
        coverage=share(total["coverage"]),
    )
    if not total["decisive"]:
        # Assigned and not one control proven either way: that is not a result, it is the lack of one.
        summary = L("c03.nothing_proven", a=total["applicable"])
    return out(start, end, summary, facts, severity=worst_of(failed) if failed else "medium" if total["undecided"] else "information", insufficient=not total["decisive"],
               newest=d["last_run"], stale_after=STALE_AFTER, demo=all(r["demo"] for r in rows), confidence=0.9 if total["decisive"] else 0.3,
               missing=lacking((["never_assessed"] if not d["last_run"] else []) + (["controls_unknown"] if unknown else []) + (["manual_review_owed"] if manual else []), total["decisive"]), advice=["run_assessment"] if not d["last_run"] else [])  # fmt: skip


# ---------- C04-C10: one side of the controls each ----------


def area(code: str, domains: set[int], extra=None):
    """The judge of one area: the controls of its domains, as the engine left them."""

    def judge(d, start, end) -> dict:
        rows = [r for r in d["rows"] if r["domain"] in domains]
        if not rows:
            return out(
                start,
                end,
                L(f"{code}.none"),
                missing=["no_control_assigned"],
                advice=["assign_profile"],
                confidence=0.3,
                insufficient=True,
            )
        by = Counter(r["verdict"] for r in rows)
        failed = [r for r in rows if r["verdict"] == "FAIL"]
        partial = [r for r in rows if r["verdict"] == "PARTIAL"]
        unknown = [r for r in rows if r["verdict"] in UNDECIDED]
        manual = [r for r in rows if r["verdict"] == "MANUAL_REVIEW_REQUIRED"]
        attested = [
            r for r in rows if r["verdict"] == "PASS" and r["method"] == "MANUAL"
        ]
        facts = []
        if failed:
            facts.append(L("grc.area.failed", refs(failed), "open", n=len(failed)))
        if partial:
            facts.append(L("grc.area.partial", refs(partial), "open", n=len(partial)))
        if unknown:
            facts.append(L("grc.area.unknown", refs(unknown), "blind", n=len(unknown)))
        if manual:
            facts.append(L("grc.area.manual", refs(manual), "open", n=len(manual)))
        if attested:
            # Said apart: these stand on a person's verified statement, not on something Nazar measured.
            facts.append(L("grc.area.attested", refs(attested), n=len(attested)))
        if extra:
            facts += extra(d, rows)
        decisive = by["PASS"] + by["FAIL"]
        undecided = len(rows) - decisive - by["NOT_APPLICABLE"]
        summary = (
            L(
                f"{code}.summary",
                n=len(rows),
                passed=by["PASS"],
                failed=by["FAIL"],
                undecided=undecided,
            )
            if decisive
            else L(f"{code}.nothing_proven", n=len(rows))
        )
        return out(start, end, summary, facts, severity=worst_of(failed) if failed else "medium" if undecided else "information", insufficient=not decisive, newest=newest(rows),
                   stale_after=timedelta(hours=24), demo=all(r["demo"] for r in rows), confidence=0.9 if decisive else 0.3,
                   missing=lacking((["controls_unknown"] if unknown else []) + (["manual_review_owed"] if manual else []), decisive))  # fmt: skip

    return judge


def read_c04(c, org, start, end) -> dict:
    # The two newest results of every control: one that passed and now fails is drift.
    turned = c.execute(
        """SELECT assignment_id, control FROM (SELECT assignment_id, control, verdict, lag(verdict) OVER (PARTITION BY assignment_id, control ORDER BY id) AS before,
                                                      row_number() OVER (PARTITION BY assignment_id, control ORDER BY id DESC) AS n
                                                 FROM grc_results WHERE org_id = %s AND checked_at >= %s) t WHERE n = 1 AND verdict = 'FAIL' AND before = 'PASS'""",
        (org, end - timedelta(days=30)),
    ).fetchall()
    return {
        **read_rows(c, org, start, end),
        "drift": [f"{r['assignment_id']}/{r['control']}" for r in turned],
    }


def drift(d, rows) -> list[dict]:
    turned = [
        r
        for r in rows
        if f"{r['assignment_id']}/{r['id']}" in set(d.get("drift", ()))
        and r["verdict"] == "FAIL"
    ]
    return [L("c04.drift", refs(turned), "open", n=len(turned))] if turned else []


# ---------- C11 Risk Treatment, Exceptions & CAPA ----------


def read_c11(c, org, start, end) -> dict:
    found = store.findings_of(c, org, end)
    return {
        "findings": [{"id": f["id"], "seq": f["seq"], "unit": f["unit_code"], "control": f["control"], "kind": f["kind"], "state": f["state"], "severity": f["severity"], "owner": f["owner"],
                      "due_at": f["due_at"], "disposition": f["disposition"], "lapsed": f["lapsed"], "overdue": f["overdue"], "recurrence": f["recurrence"],
                      "expires": [e["expires_at"] for e in f["exceptions"] if e["state"] == "approved" and e["expires_at"] > end]} for f in found],
        "assessed": c.execute("SELECT 1 FROM grc_runs WHERE org_id = %s AND finished_at IS NOT NULL LIMIT 1", (org,)).fetchone() is not None,
    }  # fmt: skip


def judge_c11(d, start, end) -> dict:
    if not d["assessed"]:
        # No corrective action because nothing was ever assessed is not "nothing to correct".
        return out(
            start,
            end,
            L("c11.none"),
            missing=["never_assessed"],
            advice=["run_assessment"],
            confidence=0.3,
            insufficient=True,
        )

    def action(f):
        return base.R(
            "grc_finding", f["id"], f"#{f['seq']} {f['unit']} · {f['control']}"
        )

    named = lambda rows: [action(f) for f in rows[:6]]  # noqa: E731
    open_ = [f for f in d["findings"] if f["state"] != "CLOSED_VERIFIED"]
    closed = len(d["findings"]) - len(open_)
    if not open_:
        return out(
            start,
            end,
            L("c11.clean", closed=closed),
            [L("c11.closed", n=closed)],
            stale_after=None,
        )
    overdue = [f for f in open_ if f["overdue"]]
    loose = [f for f in open_ if not f["owner"]]
    lapsed = [f for f in open_ if f["lapsed"]]
    accepted = [f for f in open_ if f["disposition"] in ACCEPTED]
    soon = [
        f for f in accepted if any(e - end <= timedelta(days=14) for e in f["expires"])
    ]
    again = [f for f in open_ if f["recurrence"]]
    deviations = [f for f in open_ if f["kind"] == "deviation"]
    facts = [
        L(
            "c11.kinds",
            deviations=len(deviations),
            evidence=len(open_) - len(deviations),
        )
    ]
    if overdue:
        facts.append(L("c11.overdue", named(overdue), "open", n=len(overdue)))
    if loose:
        facts.append(L("c11.no_owner", named(loose), "open", n=len(loose)))
    if lapsed:
        facts.append(L("c11.lapsed", named(lapsed), "open", n=len(lapsed)))
    if soon:
        facts.append(L("c11.expiring", named(soon), "open", n=len(soon)))
    if accepted:
        # Accepted is how the deviation is treated. The control behind it still fails.
        facts.append(L("c11.accepted", named(accepted), n=len(accepted)))
    if again:
        facts.append(L("c11.recurring", named(again), n=len(again)))
    facts.append(L("c11.closed", n=closed))
    return out(start, end, L("c11.summary", open=len(open_), overdue=len(overdue), accepted=len(accepted)), facts,
               severity="high" if overdue or lapsed else base.worst(f["severity"] for f in deviations) if deviations else "medium", advice=["assign_owners"] if loose else [])  # fmt: skip


# ---------- C12 Independent Compliance Audit & Reporting ----------


def read_c12(c, org, start, end) -> dict:
    return {**read_rows(c, org, start, end), "waiting": dict(store.waiting(c, org))}


def judge_c12(d, start, end) -> dict:
    rows = d["rows"]
    if not rows:
        return out(
            start,
            end,
            L("c12.none"),
            missing=["no_control_assigned"],
            advice=["assign_profile"],
            confidence=0.3,
            insufficient=True,
        )
    total = grc_policy.score(r["verdict"] for r in rows)
    counts, waiting = total["counts"], d["waiting"]
    attested = sum(
        1 for r in rows if r["verdict"] == "PASS" and r["method"] == "MANUAL"
    )
    facts = [
        L(
            "c12.wording",
            f=total["decisive"],
            a=total["applicable"],
            failed=counts["FAIL"],
            u=total["undecided"],
        ),
        L("c12.attested", n=attested, measured=counts["PASS"] - attested),
        L("c12.not_certificate"),
    ]
    owed = waiting["attestations"] + waiting["applicability"] + waiting["exceptions"]
    if owed:
        facts.append(
            L(
                "c12.waiting",
                (),
                "open",
                attestations=waiting["attestations"],
                applicability=waiting["applicability"],
                exceptions=waiting["exceptions"],
            )
        )
    if total["undecided"]:
        facts.append(
            L(
                "c12.undecided",
                refs(
                    [
                        r
                        for r in rows
                        if r["verdict"] not in ("PASS", "FAIL", "NOT_APPLICABLE")
                    ]
                ),
                "blind",
                n=total["undecided"],
            )
        )
    return out(start, end, L("c12.summary", f=total["decisive"], a=total["applicable"], failed=counts["FAIL"], u=total["undecided"]), facts,
               severity="high" if counts["FAIL"] else "medium" if total["undecided"] or owed else "information", insufficient=not total["decisive"], newest=d["last_run"],
               stale_after=STALE_AFTER, demo=all(r["demo"] for r in rows), confidence=0.9 if total["decisive"] else 0.3, missing=lacking(["controls_unknown"] if total["undecided"] else [], total["decisive"]))  # fmt: skip


# Which of the 26 domains each area agent answers for. 22, 23 and 26 (people, governance, Nazar itself) have no area
# agent: C03 and C12 look at every control, those included.
AREAS = {
    "C04": {5, 6, 9, 11, 18, 19, 25},
    "C05": {3, 4, 24},
    "C06": {12, 13},
    "C07": {7, 8, 14, 15, 21},
    "C08": {1, 2, 10},
    "C09": {16, 17},
    "C10": {20},
}
HANDLERS = {
    "C01": (read_c01, judge_c01),
    "C02": (read_c02, judge_c02),
    "C03": (read_rows, judge_c03),
    "C04": (read_c04, area("c04", AREAS["C04"], drift)),
    **{
        key: (read_rows, area(key.lower(), AREAS[key]))
        for key in ("C05", "C06", "C07", "C08", "C09", "C10")
    },
    "C11": (read_c11, judge_c11),
    "C12": (read_c12, judge_c12),
}
# What goes into the head's briefing (agent_director.py).
BRIEFING = ("C03", "C01", "C11", "C12")


# Taken in last: agent_handlers itself ends by taking this module in, so whichever is imported first, both are whole.
from . import agent_handlers as base  # noqa: E402
