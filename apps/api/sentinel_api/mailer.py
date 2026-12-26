"""Alert mail: a second way out besides Telegram, for every kind of alert group (attacks, outages, data centre).

Off until SMTP_HOST is set and an administrator switches it on for the organization. One letter carries everything new,
so a flood of alerts is one letter and not a thousand. Device addresses and log lines are never in it. Only real
equipment is reported; simulators are not. A letter that could not be sent is tried again with the next round.
"""

from __future__ import annotations

import logging
import os
import signal
import smtplib
import ssl
import threading
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends
from pydantic import Field

from .auth import BoundedBodyRoute, no_cache
from .common import Strict, database, fail, log
from .inventory import Member

logger = logging.getLogger("sentinel.mail")
router = APIRouter(prefix="/mail", tags=["mail"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
TICK = 60
MOST = 30
LEVELS = {"critical": ["critical"], "high": ["critical", "high"], "medium": ["critical", "high", "medium"]}  # fmt: skip
WORDS = {
    "uz": {"new": "Yangi ogohlantirishlar: {n}", "closed": "Yopilgan ogohlantirishlar: {n}", "test": "NAZAR: sinov xati", "test_body": "Bu sinov xati. Email orqali ogohlantirish ishlayapti.", "more": "va yana {n} ta", "open": "Ochish", "why": "Bu xat NAZAR sozlamalarida ko‘rsatilgan manzillarga yuboriladi.", "critical": "KRITIK", "high": "YUQORI", "medium": "O‘RTA"},
    "ru": {"new": "Новые оповещения: {n}", "closed": "Закрытые оповещения: {n}", "test": "NAZAR: пробное письмо", "test_body": "Это пробное письмо. Оповещения по почте работают.", "more": "и ещё {n}", "open": "Открыть", "why": "Письмо отправляется на адреса из настроек NAZAR.", "critical": "КРИТИЧНО", "high": "ВЫСОКИЙ", "medium": "СРЕДНИЙ"},
    "en": {"new": "New alerts: {n}", "closed": "Closed alerts: {n}", "test": "NAZAR: test letter", "test_body": "This is a test letter. Alert mail works.", "more": "and {n} more", "open": "Open", "why": "This letter goes to the addresses set in NAZAR.", "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM"},
}  # fmt: skip


def configured() -> bool:
    return bool(os.getenv("SMTP_HOST") and os.getenv("SMTP_FROM"))


class MailError(RuntimeError):
    pass


def send(recipients: list[str], subject: str, text: str) -> None:
    host, port = os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "587"))
    mode, user = os.getenv("SMTP_TLS", "starttls"), os.getenv("SMTP_USER", "")
    if mode not in ("starttls", "tls", "none"):
        raise MailError("bad_settings")
    if mode == "none" and user:
        raise MailError("password_needs_tls")
    letter = EmailMessage()
    letter["From"], letter["Subject"] = os.environ["SMTP_FROM"], subject
    # Recipients do not see each other.
    letter["To"], letter["Date"], letter["Message-ID"] = os.environ["SMTP_FROM"], formatdate(), make_msgid(domain="nazar.local")  # fmt: skip
    letter["Auto-Submitted"] = "auto-generated"
    letter.set_content(text)
    context = ssl.create_default_context(cafile=os.getenv("SMTP_CA_FILE") or None)
    try:
        with smtplib.SMTP_SSL(host, port, timeout=15, context=context) if mode == "tls" else smtplib.SMTP(host, port, timeout=15) as line:  # fmt: skip
            if mode == "starttls":
                line.starttls(context=context)
            if user:
                line.login(user, os.getenv("SMTP_PASSWORD", ""))
            line.send_message(letter, to_addrs=recipients)
    except smtplib.SMTPAuthenticationError as error:
        raise MailError("sign_in_refused") from error
    except smtplib.SMTPRecipientsRefused as error:
        raise MailError("recipient_refused") from error
    except ssl.SSLError as error:
        raise MailError("tls_failed") from error
    except (smtplib.SMTPException, OSError) as error:
        raise MailError("server_unavailable") from error


def one_line(value) -> str:
    return " ".join(str(value or "").split())[:160]


def compose(locale: str, slug: str, new: list[dict], closed: list[dict]) -> tuple[str, str]:  # fmt: skip
    t = WORDS[locale]
    base = os.getenv("NAZAR_PUBLIC_URL", "").rstrip("/")
    base = base if urlsplit(base).scheme in ("http", "https") else ""
    parts = []
    for title, rows in ((t["new"], new), (t["closed"], closed)):
        if not rows:
            continue
        parts.append(title.format(n=len(rows)))
        for g in rows[:MOST]:
            what = one_line(g["what"]) or "—"
            parts.append(f"[{t.get(g['severity'], g['severity'])}] {what}\n    {g['first_at']:%Y-%m-%d %H:%M} UTC" + (f"\n    {t['open']}: {base}/{locale}/alert-groups?open={g['id']}" if base else ""))  # fmt: skip
        if len(rows) > MOST:
            parts.append(t["more"].format(n=len(rows) - MOST))
    worst = next((s for s in ("critical", "high", "medium") if any(g["severity"] == s for g in new)), None)  # fmt: skip
    head = t["new"].format(n=len(new)) if new else t["closed"].format(n=len(closed))
    subject = f"NAZAR {slug}: {t[worst] + ', ' if worst else ''}{head}"
    return subject, "\n\n".join(parts) + "\n\n--\n" + t["why"]


FIELDS = """g.id, g.severity, g.first_at, (SELECT string_agg(x.line, '; ') FROM (SELECT m.name || coalesce(' (' || m.device || ')', '') AS line
    FROM alert_members m WHERE m.org_id = g.org_id AND m.group_id = g.id ORDER BY m.first_at LIMIT 3) x) AS what"""


def waiting(c, s: dict) -> tuple[list[dict], list[dict]]:
    """Groups of real equipment opened since mail was switched on and not reported yet, also when they grew worse later."""
    new = c.execute(
        f"""SELECT {FIELDS} FROM alert_groups g WHERE g.org_id = %(o)s AND g.created_at >= %(at)s AND g.created_at > now() - interval '3 days'
              AND g.state IN ('new', 'acknowledged') AND g.origin = 'production' AND g.severity = ANY(%(s)s)
              AND NOT EXISTS (SELECT 1 FROM mail_log l WHERE l.org_id = g.org_id AND l.group_id = g.id)
            ORDER BY g.created_at LIMIT 500""",
        {"o": s["org_id"], "at": s["cursor_at"], "s": LEVELS[s["level"]]},
    ).fetchall()  # fmt: skip
    closed = c.execute(
        f"""SELECT {FIELDS} FROM mail_log l JOIN alert_groups g ON g.org_id = l.org_id AND g.id = l.group_id
            WHERE l.org_id = %s AND l.cleared_sent_at IS NULL AND g.state = 'closed' ORDER BY g.closed_at LIMIT 500""",
        (s["org_id"],),
    ).fetchall()  # fmt: skip
    return new, closed


def tend(s: dict) -> int:
    """One organization. The letter goes first and is written down after: twice is better than never."""
    org = s["org_id"]
    try:
        if s["test_requested_at"]:
            send(s["recipients"], WORDS[s["locale"]]["test"], WORDS[s["locale"]]["test_body"])  # fmt: skip
        new, closed = database(lambda c: waiting(c, s)) if s["enabled"] else ([], [])
        if new or closed:
            send(s["recipients"], *compose(s["locale"], s["slug"], new, closed))
    except MailError as error:
        code = str(error)
        database(lambda c: c.execute("UPDATE mail_settings SET last_error = %s, test_requested_at = NULL WHERE org_id = %s", (code, org)))  # fmt: skip
        logger.warning("Mail failed: %s", code)
        return 0

    def done(c):
        for g in new:
            c.execute("INSERT INTO mail_log (org_id, group_id, severity) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING", (org, g["id"], g["severity"]))  # fmt: skip
        c.execute("UPDATE mail_log SET cleared_sent_at = now() WHERE org_id = %s AND group_id = ANY(%s)", (org, [g["id"] for g in closed]))  # fmt: skip
        c.execute("DELETE FROM mail_log WHERE org_id = %s AND sent_at < now() - interval '90 days'", (org,))  # fmt: skip
        if new or closed or s["test_requested_at"]:
            c.execute("UPDATE mail_settings SET last_error = NULL, last_sent_at = now(), test_requested_at = NULL WHERE org_id = %s", (org,))  # fmt: skip

    database(done)
    return len(new)


def tick() -> None:
    database(lambda c: c.execute("INSERT INTO mail_worker_status VALUES (1, now(), %s) ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(), configured = EXCLUDED.configured", (configured(),)))  # fmt: skip
    if not configured():
        return
    for s in database(lambda c: c.execute("SELECT s.*, o.slug FROM mail_settings s JOIN organizations o ON o.id = s.org_id WHERE (s.enabled OR s.test_requested_at IS NOT NULL) AND cardinality(s.recipients) > 0").fetchall()):  # fmt: skip
        try:
            tend(s)
        except Exception:  # noqa: BLE001 - one organization must not stop the others
            logger.exception("Mail round failed")


# ---------- settings ----------


class MailInput(Strict):
    enabled: bool
    recipients: Annotated[list[Annotated[str, Field(max_length=200, pattern=r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")]], Field(max_length=20)]  # fmt: skip
    locale: Literal["uz", "ru", "en"] = "uz"
    level: Literal["critical", "high", "medium"] = "high"


@router.get("")
def read(member: Member) -> dict:
    def work(c):
        s = c.execute("SELECT enabled, recipients, locale, level, last_sent_at, last_error, test_requested_at FROM mail_settings WHERE org_id = %s", (member.org_id,)).fetchone()  # fmt: skip
        w = c.execute("SELECT configured, heartbeat_at > now() - interval '5 minutes' AS online FROM mail_worker_status WHERE id = 1").fetchone()  # fmt: skip
        return {**(s or {"enabled": False, "recipients": [], "locale": "uz", "level": "high", "last_sent_at": None, "last_error": None, "test_requested_at": None}), "server": "ready" if w and w["online"] and w["configured"] else "missing"}  # fmt: skip

    return database(work)


@router.put("", status_code=204)
def save(payload: MailInput, member: Member) -> None:
    if payload.enabled and not payload.recipients:
        raise fail(422, "recipients_required")
    database(
        lambda c: c.execute(
            """INSERT INTO mail_settings (org_id, enabled, recipients, locale, level) VALUES (%(o)s, %(e)s, %(r)s, %(l)s, %(v)s)
               ON CONFLICT (org_id) DO UPDATE SET recipients = EXCLUDED.recipients, locale = EXCLUDED.locale, level = EXCLUDED.level, updated_at = now(),
                 -- Switched on again: what happened while it was off is not sent as news.
                 cursor_at = CASE WHEN EXCLUDED.enabled AND NOT mail_settings.enabled THEN now() ELSE mail_settings.cursor_at END, enabled = EXCLUDED.enabled""",
            {"o": member.org_id, "e": payload.enabled, "r": payload.recipients, "l": payload.locale, "v": payload.level},
        )
    )  # fmt: skip
    log(member, "system", "system.mail", f"Alert mail {'on' if payload.enabled else 'off'}, {len(payload.recipients)} recipients", level="security")  # fmt: skip


@router.post("/test", status_code=202)
def test(member: Member) -> None:
    if not database(lambda c: c.execute("UPDATE mail_settings SET test_requested_at = now(), last_error = NULL WHERE org_id = %s AND cardinality(recipients) > 0", (member.org_id,)).rowcount):  # fmt: skip
        raise fail(409, "recipients_required")


def main() -> None:
    from .monitoring_worker import heartbeat

    logging.basicConfig(level=logging.INFO)
    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    while not stop.is_set():
        try:
            tick()
            heartbeat()
        except Exception:  # noqa: BLE001
            logger.warning("Mail round failed; trying again")
        stop.wait(TICK)


if __name__ == "__main__":
    main()
