"""Read-only prioritization of existing assessment records (no target or network access)."""

from datetime import date

STATES = ("not_met", "outdated", "retest_due", "partly", "waiting_approval")
RISKS = ("critical", "high", "medium", "low")
FIELDS = (
    "id",
    "standard",
    "control_id",
    "subject",
    "asset",
    "owner",
    "due_on",
    "retest_on",
    "standing",
    "risk",
)


def queue_page(
    rows: list[dict],
    today: date,
    page: int,
    size: int,
    risk: str = "all",
    state: str = "all",
    query: str = "",
) -> dict:
    """Prioritize known open assessments; unassessed controls remain in the catalogue."""
    found = []
    needle = query.strip().casefold()
    for row in rows:
        if row["standing"] not in STATES:
            continue
        if risk != "all" and row["risk"] != risk:
            continue
        if state != "all" and row["standing"] != state:
            continue
        haystack = " ".join(
            str(row.get(key) or "")
            for key in ("standard", "control_id", "subject", "asset", "owner")
        ).casefold()
        if needle and needle not in haystack:
            continue
        dates = [row.get("due_on")]
        if row.get("retest_result") is None:
            dates.append(row.get("retest_on"))
        deadline = min((d for d in dates if d is not None), default=None)
        found.append(
            {
                **{key: row[key] for key in FIELDS},
                "deadline": deadline,
                "overdue": deadline is not None and deadline < today,
            }
        )
    found.sort(
        key=lambda item: (
            RISKS.index(item["risk"]),
            not item["overdue"],
            STATES.index(item["standing"]),
            item["deadline"] or date.max,
            item["standard"],
            item["control_id"],
            str(item["id"]),
        )
    )
    total = len(found)
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    return {
        "items": found[(page - 1) * size : page * size],
        "total": total,
        "page": page,
        "pages": pages,
    }
