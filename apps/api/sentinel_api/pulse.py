"""How much of the organization the first dashboard is speaking for, and how old its newest record is.

A quiet screen means nothing by itself: it is quiet too when half of the devices are not watched or nothing has arrived
for an hour. Real devices only; demonstration ones are counted when there is nothing else, and then named as such.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from . import datacenter, insight, passport
from .cache import cached
from .common import database, now

# After this long without a new record the figure is called old.
LIMIT = {"system": timedelta(minutes=15), "blue": timedelta(minutes=15), "red": timedelta(days=30), "ai": timedelta(days=1)}  # fmt: skip
NEEDS = {"system": "monitoring", "blue": "siem", "red": "redteam", "ai": "ai_defense"}
LOOKED = """SELECT x.asset_id FROM pentest_engagement_assets x JOIN pentest_engagements e ON e.org_id = x.org_id AND e.id = x.engagement_id WHERE x.org_id = %(o)s AND e.starts_at BETWEEN now() - interval '1 year' AND now()
    UNION SELECT asset_id FROM control_audits WHERE org_id = %(o)s AND asset_id IS NOT NULL AND created_at > now() - interval '1 year'"""


def share(name: str, n: int, of: int) -> dict:
    return {"key": name, "n": n, "of": of, "percent": round(100 * n / of) if of else None}  # fmt: skip


def read(member, workspace: str) -> dict:
    """{coverage: [{key, n, of, percent}], newest, state, origin}. Nothing for a module the person may not open."""
    if not member.can(NEEDS[workspace], "view") or (workspace == "ai" and member.units is not None):  # fmt: skip
        return {"coverage": [], "newest": None, "state": "none", "origin": None}

    def work(c):
        rows, _, demo = passport.actual(passport.live(passport.fleet(member)))
        p = {"o": member.org_id, "u": member.units}
        first = lambda sql: c.execute(sql, p).fetchone()  # noqa: E731
        origin, newest = "synthetic" if demo else "production", None
        if workspace == "system":
            out = [share("monitored", sum(r["monitoring"] == "fresh" for r in rows), len(rows))]  # fmt: skip
            newest = max((r["observed_at"] for r in rows if r["observed_at"]), default=None)  # fmt: skip
            if member.can("datacenter", "view"):
                got = [r for e in datacenter.everything(c, member.org_id, member.units)["equipment"] for r in e["readings"].values() if r["origin"] == origin]  # fmt: skip
                if got:
                    out.append(share("dc_fresh", sum(r["fresh"] for r in got), len(got)))  # fmt: skip
        elif workspace == "blue":
            out = [share("logging", sum(r["logging"] == "fresh" for r in rows), len(rows))]  # fmt: skip
            newest = first(f"SELECT max(occurred_at) AS at FROM security_events WHERE org_id = %(o)s AND occurred_at BETWEEN now() - interval '30 days' AND now() + interval '10 minutes' AND {insight.MY_EVENTS}")["at"]  # fmt: skip
        elif workspace == "red":
            seen = {r["asset_id"] for r in c.execute(LOOKED, p)}
            out = [share("assessed", sum(r["id"] in seen for r in rows), len(rows))]
            newest = first(f"SELECT greatest((SELECT max(first_seen) FROM vulnerabilities WHERE org_id = %(o)s AND {insight.MINE}), (SELECT max(created_at) FROM control_audits WHERE org_id = %(o)s AND {insight.MINE})) AS at")["at"]  # fmt: skip
        else:
            a = first("SELECT count(*) AS n, count(*) FILTER (WHERE approved) AS good FROM ai_assets WHERE org_id = %(o)s")  # fmt: skip
            out, origin = [share("ai_approved", a["good"], a["n"])], "production"
            newest = first("SELECT max(occurred_at) AS at FROM ai_usage WHERE org_id = %(o)s")["at"]  # fmt: skip
        return {"coverage": out, "newest": newest, "state": age(newest, LIMIT[workspace]), "origin": origin}  # fmt: skip

    return cached(member, "pulse", lambda: database(work), workspace)


def age(newest: datetime | None, limit: timedelta) -> str:
    return "none" if newest is None else "fresh" if now() - newest <= limit else "stale"
