"""AI situation brief for the home dashboard (`/dashboard/brief`).

Turns the numbers Nazar already computes into a short, plain-language summary that a non-expert
owner or manager understands at a glance: a posture (good / attention / critical), a one-line
headline, two to four plain highlights, and the single next thing to do.

Two guarantees:
- It always returns something. The brief is built deterministically from real figures first
  (`fallback`), so the dashboard is never empty and never waits on a model. Every number comes
  from `GET /dashboard/security`; nothing is estimated.
- When a local model is connected, `POST /dashboard/brief` asks it only to *rewrite those facts*
  in fluent, plain language in the chosen locale, constrained by a schema. It may not introduce a
  number or a claim that is not in the facts; the output is sanitised. The slow call is cached per
  (organization, language) so the page renders instantly and a person refreshes on demand.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row

from . import ai, ai_firewall
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .dashboard_api import security as dashboard_security
from .inventory import Admin, Member
from .storage import connect_postgres

try:  # The gateway is import-time optional in some test paths.
    from sentinel_ai_gateway import ChatMessage, ProviderError
except Exception:  # pragma: no cover - defensive
    ChatMessage = None  # type: ignore[assignment]

    class ProviderError(Exception):  # type: ignore[no-redef]
        code = "unavailable"


router = APIRouter(
    prefix="/dashboard",
    tags=["dashboard"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

Locale = Literal["uz", "en", "ru"]
Posture = Literal["good", "attention", "critical"]
STALE_AFTER_SECONDS = (
    600  # a stored AI brief older than this is still shown, but flagged stale
)

# Plain-language building blocks, by locale. {n} is substituted. One clause per fact.
PHRASES: dict[str, dict[str, dict[str, str]]] = {
    "uz": {
        "headline": {
            "good": "Tizim barqaror — jiddiy muammo yo‘q",
            "attention": "Bir nechta narsa e’tibor talab qiladi",
            "critical": "Darhol chora ko‘rish kerak",
        },
        "h": {
            "events": "So‘nggi 24 soatda {n} ta xavfsizlik hodisasi qayd etildi.",
            "quiet": "So‘nggi 24 soatda sezilarli hujum faolligi kuzatilmadi.",
            "attackers": "{n} ta manbadan yuqori darajali hujum urinishi bo‘ldi.",
            "incidents": "{n} ta ochiq insident tekshiruvni kutmoqda.",
            "kev": "{n} ta zaiflik real hujumlarda ishlatilmoqda (KEV) — eng ustuvori.",
            "vulns": "{n} ta jiddiy zaiflik ochiq turibdi.",
            "overdue": "{n} ta zaiflik muddati o‘tgan.",
            "devices": "{n} ta qurilma yoki xizmatda muammo bor.",
            "sources": "{n} ta jurnal manbasi faol — monitoring ishlayapti.",
            "allclear": "Ochiq insident va jiddiy zaiflik yo‘q.",
        },
        "a": {
            "kev": "Avval KEV zaifliklarini yopib, keyin jiddiylarini bartaraf qiling.",
            "incidents": "Ochiq insidentlarni ko‘rib chiqib, eng xavflisidan boshlang.",
            "vulns": "Jiddiy zaifliklarni rejaga solib, muddati o‘tganlarini birinchi qiling.",
            "devices": "Muammoli qurilmalarni tekshirib, ulanishni tiklang.",
            "monitor": "Hammasi joyida — monitoringni davom ettiring va qamrovni kuzating.",
        },
    },
    "en": {
        "headline": {
            "good": "Systems are steady — nothing serious",
            "attention": "A few things need attention",
            "critical": "Action is needed now",
        },
        "h": {
            "events": "{n} security events were recorded in the last 24 hours.",
            "quiet": "No significant attack activity in the last 24 hours.",
            "attackers": "High-severity attack attempts came from {n} sources.",
            "incidents": "{n} open incidents are waiting for review.",
            "kev": "{n} vulnerabilities are being used in real attacks (KEV) — the top priority.",
            "vulns": "{n} serious vulnerabilities are open.",
            "overdue": "{n} vulnerabilities are past their due date.",
            "devices": "{n} devices or services have a problem.",
            "sources": "{n} log sources are active — monitoring is working.",
            "allclear": "No open incidents and no serious vulnerabilities.",
        },
        "a": {
            "kev": "Close the KEV vulnerabilities first, then the critical ones.",
            "incidents": "Review the open incidents, starting with the most severe.",
            "vulns": "Schedule the serious vulnerabilities; take the overdue ones first.",
            "devices": "Check the affected devices and restore connectivity.",
            "monitor": "All clear — keep monitoring and watch coverage.",
        },
    },
    "ru": {
        "headline": {
            "good": "Системы стабильны — ничего серьёзного",
            "attention": "Несколько вещей требуют внимания",
            "critical": "Нужны действия прямо сейчас",
        },
        "h": {
            "events": "За последние 24 часа зафиксировано {n} событий безопасности.",
            "quiet": "За последние 24 часа заметной атакующей активности нет.",
            "attackers": "Попытки атак высокого уровня исходили от {n} источников.",
            "incidents": "{n} открытых инцидентов ждут разбора.",
            "kev": "{n} уязвимостей используются в реальных атаках (KEV) — высший приоритет.",
            "vulns": "{n} серьёзных уязвимостей открыто.",
            "overdue": "{n} уязвимостей просрочено.",
            "devices": "У {n} устройств или сервисов есть проблема.",
            "sources": "{n} источников журналов активны — мониторинг работает.",
            "allclear": "Нет открытых инцидентов и серьёзных уязвимостей.",
        },
        "a": {
            "kev": "Сначала закройте уязвимости KEV, затем критические.",
            "incidents": "Разберите открытые инциденты, начиная с самых серьёзных.",
            "vulns": "Запланируйте серьёзные уязвимости; просроченные — в первую очередь.",
            "devices": "Проверьте затронутые устройства и восстановите связь.",
            "monitor": "Всё спокойно — продолжайте мониторинг и следите за охватом.",
        },
    },
}

SYSTEM_PROMPT = (
    "You are a security operations assistant writing a short status brief for a non-technical "
    "manager. You are given FACTS as JSON. Rewrite them as plain, calm, concrete language in the "
    "requested language. Rules: use ONLY the numbers and items in FACTS; never invent a number, a "
    "threat, or a recommendation that is not in FACTS. No code, no markdown, no jargon. Keep each "
    "sentence short. Return JSON matching the schema: posture is the given posture; headline is one "
    "short line; highlights is 2 to 4 short sentences; action is one sentence naming the single most "
    "important next step."
)

SCHEMA = {
    "type": "object",
    "properties": {
        "posture": {"type": "string", "enum": ["good", "attention", "critical"]},
        "headline": {"type": "string"},
        "highlights": {"type": "array", "items": {"type": "string"}},
        "action": {"type": "string"},
    },
    "required": ["posture", "headline", "highlights", "action"],
}

_CODE = re.compile(r"`+|```")
_WS = re.compile(r"\s+")


def _clean(text: str, limit: int) -> str:
    return _WS.sub(" ", _CODE.sub("", text or "")).strip()[:limit]


def collect(member: Member) -> dict:
    """Pull the figures the brief needs from the existing dashboard summary. Never estimates."""
    data = dashboard_security(member)
    counts = data["counts"]
    events = data["events"]
    grade = data["posture"]["grade"]
    posture: Posture = (
        "good" if grade == "good" else "attention" if grade == "fair" else "critical"
    )
    return {
        "posture": posture,
        "score": data["posture"]["score"],
        "events_24h": int(events["last_24_hours"] or 0),
        "log_sources": int(events["sources"] or 0),
        "attackers": int(counts.get("attackers") or 0),
        "open_incidents": int(counts.get("open_incidents") or 0),
        "critical_incidents": int(counts.get("critical_incidents") or 0),
        "high_incidents": int(counts.get("high_incidents") or 0),
        "kev": int(counts.get("kev") or 0),
        "critical_vulns": int(counts.get("critical_vulns") or 0),
        "high_vulns": int(counts.get("high_vulns") or 0),
        "overdue_vulns": int(counts.get("overdue_vulns") or 0),
        "device_problems": int(counts.get("device_problems") or 0),
    }


def fallback(facts: dict, locale: str) -> dict:
    """A correct, plain-language brief built straight from the figures, with no model."""
    p = PHRASES.get(locale, PHRASES["en"])
    h, a = p["h"], p["a"]
    posture: str = facts["posture"]
    serious_vulns = facts["critical_vulns"] + facts["high_vulns"]
    highlights: list[str] = []

    if facts["events_24h"]:
        highlights.append(h["events"].format(n=facts["events_24h"]))
    else:
        highlights.append(h["quiet"])
    if facts["attackers"]:
        highlights.append(h["attackers"].format(n=facts["attackers"]))
    if facts["open_incidents"]:
        highlights.append(h["incidents"].format(n=facts["open_incidents"]))
    if facts["kev"]:
        highlights.append(h["kev"].format(n=facts["kev"]))
    elif serious_vulns:
        highlights.append(h["vulns"].format(n=serious_vulns))
    if facts["overdue_vulns"]:
        highlights.append(h["overdue"].format(n=facts["overdue_vulns"]))
    if facts["device_problems"]:
        highlights.append(h["devices"].format(n=facts["device_problems"]))
    if (
        not facts["open_incidents"]
        and not serious_vulns
        and not facts["device_problems"]
    ):
        highlights.append(h["allclear"])
    if facts["log_sources"]:
        highlights.append(h["sources"].format(n=facts["log_sources"]))

    if facts["kev"]:
        action = a["kev"]
    elif facts["open_incidents"]:
        action = a["incidents"]
    elif serious_vulns:
        action = a["vulns"]
    elif facts["device_problems"]:
        action = a["devices"]
    else:
        action = a["monitor"]

    return {
        "posture": posture,
        "headline": p["headline"][posture],
        "highlights": highlights[:4],
        "action": action,
    }


def narrate(
    facts: dict, locale: str, provider, model: str
) -> tuple[dict | None, str | None]:
    """Ask the local model to rewrite the facts in plain language. Returns (brief, error)."""
    if provider is None or ChatMessage is None or model.startswith("mock"):
        return None, "disabled"
    language = {"uz": "Uzbek (Latin)", "en": "English", "ru": "Russian"}.get(
        locale, "English"
    )
    user = (
        f"LANGUAGE: {language}\nPOSTURE: {facts['posture']}\nFACTS:\n"
        f"{json.dumps(facts, ensure_ascii=False)}"
    )
    try:
        with ai.queue():
            result = provider.chat(
                model,
                [ChatMessage("system", SYSTEM_PROMPT), ChatMessage("user", user)],
                schema=SCHEMA,
                max_tokens=600,
            )
    except ProviderError as error:
        return None, getattr(error, "code", "unavailable")
    try:
        parsed = json.loads(result.text)
    except (json.JSONDecodeError, TypeError):
        return None, "unparsable"
    headline = _clean(str(parsed.get("headline", "")), 200)
    highlights = [
        _clean(str(s), 300)
        for s in (parsed.get("highlights") or [])
        if isinstance(s, (str, int, float)) and _clean(str(s), 300)
    ][:4]
    action = _clean(str(parsed.get("action", "")), 400)
    if not headline or not highlights:
        return None, "empty"
    brief = {
        "posture": facts[
            "posture"
        ],  # the posture is ours, computed from data, never the model's
        "headline": headline,
        "highlights": highlights,
        "action": action,
        "tokens": (
            getattr(result, "prompt_tokens", 0),
            getattr(result, "completion_tokens", 0),
            getattr(result, "duration_ms", None),
        ),
    }
    return brief, None


def _row_to_brief(row: dict, stale: bool) -> dict:
    return {
        "posture": row["posture"],
        "headline": row["headline"],
        "highlights": row["highlights"],
        "action": row["action"],
        "facts": row["facts"],
        "generated_at": row["generated_at"],
        "model": row["model"],
        "ai_used": row["ai_used"],
        "stale": stale,
    }


@router.get("/brief")
def get_brief(member: Member, locale: Locale = "en") -> dict:
    """The latest brief for this language, or a fresh fallback built from current figures."""
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            row = cursor.execute(
                """SELECT posture, headline, highlights, action, facts, generated_at, model, ai_used
                   FROM dashboard_briefs WHERE org_id = %s AND locale = %s""",
                (member.org_id, locale),
            ).fetchone()
    except psycopg.Error as error:
        raise HTTPException(503, "Service temporarily unavailable") from error
    if row and row["ai_used"]:
        age = (datetime.now(UTC) - row["generated_at"]).total_seconds()
        return _row_to_brief(row, stale=age > STALE_AFTER_SECONDS)
    facts = collect(member)
    brief = fallback(facts, locale)
    return {
        **brief,
        "facts": facts,
        "generated_at": None,
        "model": None,
        "ai_used": False,
        "stale": False,
    }


@router.post("/brief")
def refresh_brief(member: Admin, locale: Locale = "en") -> dict:
    """Recompute the figures and, when a local model is connected, rewrite them in plain language."""
    facts = collect(member)
    provider = ai.provider()
    with connect_postgres() as connection:
        model = ai.org_models(connection, member.org_id).chat
    text, error = narrate(
        facts,
        locale,
        ai_firewall.guard(provider, member.org_id, member.actor_id, member.username),
        model,
    )
    ai_used = text is not None
    brief = text or fallback(facts, locale)
    if ai_used:
        prompt_tokens, completion_tokens, duration_ms = brief.pop("tokens")
        ai.record_usage(
            member.org_id,
            member.actor_id,
            "chat",
            model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            duration_ms=duration_ms,
        )
    now = datetime.now(UTC)
    try:
        with connect_postgres() as connection:
            connection.execute(
                """INSERT INTO dashboard_briefs
                     (org_id, locale, generated_at, generated_by, posture, headline, highlights, action,
                      facts, model, ai_used)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (org_id, locale) DO UPDATE SET
                     generated_at = EXCLUDED.generated_at, generated_by = EXCLUDED.generated_by,
                     posture = EXCLUDED.posture, headline = EXCLUDED.headline,
                     highlights = EXCLUDED.highlights, action = EXCLUDED.action,
                     facts = EXCLUDED.facts, model = EXCLUDED.model, ai_used = EXCLUDED.ai_used""",
                (
                    member.org_id,
                    locale,
                    now,
                    member.actor_id,
                    brief["posture"],
                    brief["headline"],
                    json.dumps(brief["highlights"], ensure_ascii=False),
                    brief["action"],
                    json.dumps(facts, ensure_ascii=False),
                    model if ai_used else None,
                    ai_used,
                ),
            )
    except psycopg.Error as db_error:
        raise HTTPException(503, "Service temporarily unavailable") from db_error
    write_event(
        member.org_id,
        "ai",
        "brief",
        f"Dashboard brief refreshed ({'AI' if ai_used else 'computed'}, {locale})",
        level="info",
        actor=member.username,
        details={"ai_used": ai_used, "posture": brief["posture"], "error": error},
    )
    return {
        "posture": brief["posture"],
        "headline": brief["headline"],
        "highlights": brief["highlights"],
        "action": brief["action"],
        "facts": facts,
        "generated_at": now,
        "model": model if ai_used else None,
        "ai_used": ai_used,
        "stale": False,
        "error": None if ai_used else error,
    }
