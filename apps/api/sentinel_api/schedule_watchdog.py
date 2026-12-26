"""Read-only assessment of the latest recorded schedule run (not a worker heartbeat)."""

from datetime import datetime, timedelta


def _valid(value, at: datetime) -> bool:
    return isinstance(value, datetime) and value.utcoffset() is not None and value <= at


def assess(
    last: dict | None,
    setting: dict,
    at: datetime,
    current_slot: datetime | None,
) -> dict:
    """Use existing recovery/backoff thresholds, without claiming or changing a job."""
    status, boundary = "no_history", None
    if last:
        state = last.get("state")
        started, finished = last.get("started_at"), last.get("finished_at")
        if state == "running" and _valid(started, at):
            boundary = started + timedelta(seconds=setting["timeout_seconds"] * 2 + 60)
            status = "review_needed" if at > boundary else "claimed"
        elif state == "retry" and _valid(finished, at):
            attempts = last.get("attempts")
            if (
                not isinstance(attempts, int)
                or isinstance(attempts, bool)
                or attempts < 1
            ):
                status = "unknown"
            elif (
                not setting["enabled"]
                or current_slot is None
                or last.get("slot") != current_slot
            ):
                status = "retry_not_current"
            elif attempts > setting["retries"]:
                status = "retry_exhausted"
            else:
                boundary = finished + timedelta(minutes=2 ** (attempts - 1))
                status = "retry_due" if at > boundary else "retry_wait"
        elif state in ("done", "cancelled", "failed") and _valid(finished, at):
            status = state
        else:
            status = "unknown"
    return {"status": status, "observed_at": at, "review_after": boundary}
