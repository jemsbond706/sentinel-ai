"""G11, the AI SOC Director: one briefing for a head, made of what the other agents can prove right now.

No model writes it. Every line is the answer of a named agent, judged from the records at the moment of asking, with
its references; a guess stays under "hypotheses" and what could not be seen has a section of its own. The reader's own
rights decide which agents take part: an area the reader may not open is left out and counted, never summarized.

A question is matched against a short list of intents by plain patterns. Its text is never executed, never sent to a
model and never becomes part of an instruction; a question nobody understands is answered with what can be asked.
"""

from __future__ import annotations

import re

from .agent_handlers import BRIEFING, HANDLERS, R
from .agent_registry import AGENTS
from .agent_words import LEVEL, ref, say

SECTIONS = (
    "overall",
    "confirmed",
    "hypotheses",
    "actions",
    "open",
    "blind",
    "approvals",
    "sources",
)
# intent -> (pattern over uz/ru/en, sections it answers with)
INTENTS: dict[str, tuple[re.Pattern, tuple[str, ...]]] = {
    "approvals": (re.compile(r"tasdi[qg]|одобр|утвержд|согласов|approv", re.I), ("approvals",)),
    "blind": (re.compile(r"ko'?rinma|ko'?rmay|yetishma|yo'?q ma'?lumot|не вид|слеп|не хватает|blind|missing|cannot see|can't see|not see", re.I), ("blind", "sources")),
    "open": (re.compile(r"ochiq|vazifa|задач|открыт|open|task|todo|pending", re.I), ("open", "approvals")),
    "hypotheses": (re.compile(r"gipotez|taxmin|гипотез|предполож|hypothes|guess|suspect", re.I), ("hypotheses",)),
    "actions": (re.compile(r"bajaril|qilindi|nima ish|сделан|выполн|done|action|did you", re.I), ("actions",)),
    "sources": (re.compile(r"manba|dalil|источник|доказ|source|evidence|proof", re.I), ("sources", "blind")),
    "risks": (re.compile(r"xavf|tahdid|hujum|risk|риск|угроз|атак|threat|attack|danger", re.I), ("confirmed", "hypotheses")),
    "status": (re.compile(r"holat|vaziyat|ahvol|nima bo'?l|обстанов|статус|состояни|что происход|status|overview|what.{0,12}happen|situation|summary|brief", re.I), SECTIONS),
}  # fmt: skip
SUGGESTIONS = ("ask.status", "ask.risks", "ask.blind", "ask.open", "ask.approvals")


def gather(c, org_id, can, start, end) -> tuple[dict, list[str]]:
    """The present answer of every briefing agent the reader may see, and the ids of those left out."""
    parts, hidden = {}, []
    for key in BRIEFING:
        if not all(
            can(scope["module"], scope["action"]) for scope in AGENTS[key]["scopes"]
        ):
            hidden.append(key)
            continue
        read, judge = HANDLERS[key]
        parts[key] = judge(read(c, org_id, start, end), start, end)
    return parts, hidden


def compose(
    parts: dict, hidden: list[str], control: dict, runs: dict, lang: str
) -> list[dict]:
    """The eight sections. Pure: the same parts always make the same briefing."""
    name = lambda key: f"{key} {AGENTS[key]['name']}"  # noqa: E731
    who = lambda key: ref(R("agent", key, name(key)))  # noqa: E731

    def made(code: str, level: str, refs=(), **params) -> dict:
        return {"text": say(code, lang, params), "level": level, "refs": list(refs)}

    def of(key: str, found: dict, level: str) -> dict:
        text = say(
            "director.part",
            lang,
            {"agent": name(key), "text": say(found["code"], lang, found["params"])},
        )
        return {
            "text": text,
            "level": level,
            "refs": [who(key), *[ref(r) for r in found["refs"][:6]]],
        }

    sound = {k: o for k, o in parts.items() if o["status"] == "ok"}
    serious = [k for k, o in sound.items() if o["severity"] in ("high", "critical")]
    warn = [k for k, o in sound.items() if o["severity"] == "medium"]
    unknown = [k for k in parts if k not in sound]

    overall = [made("director.overall", "bad" if serious else "warn" if warn or unknown else "ok", n=len(parts), serious=len(serious), warn=len(warn), unknown=len(unknown))] if parts else [made("director.nothing_visible", "info")]  # fmt: skip
    if control.get("stopped"):
        overall.append(made("director.stopped", "bad", by=control.get("stopped_by") or "—", at=control["stopped_at"].isoformat() if control.get("stopped_at") else None))  # fmt: skip
    overall.append(made("director.mode", "info", mode=control.get("mode", "observer")))
    if hidden:
        overall.append(made("director.hidden", "info", n=len(hidden)))

    confirmed = [
        of(k, sound[k]["summary"], LEVEL[sound[k]["severity"]]) for k in serious + warn
    ]
    for k in serious + warn:
        confirmed += [
            of(k, fact, "info") for fact in sound[k]["facts"] if not fact.get("tag")
        ][:3]
    # "Nothing confirmed" is only as good as what was visible, and it says so.
    confirmed = confirmed or [
        made("director.nothing_confirmed", "info" if unknown or hidden else "ok")
    ]

    guesses = [of(k, h, "warn") for k, o in parts.items() for h in o["hypotheses"]] or [made("director.no_hypotheses", "info")]  # fmt: skip

    actions = [made("director.runs", "warn" if runs.get("failed") else "info", n=runs.get("n", 0), failed=runs.get("failed", 0))]  # fmt: skip
    actions += [
        of(k, f, "info")
        for k, o in parts.items()
        for f in o["facts"]
        if f["code"] == "g08.decided"
    ]
    actions.append(made("g04.nothing_executed", "info"))

    def tagged(tag):
        return [
            (k, f)
            for k, o in parts.items()
            for f in o["facts"]
            if f.get("tag") == tag and f["code"] != "g08.waiting"
        ]

    todo = [of(k, f, "warn") for k, f in tagged("open")] or [
        made("director.nothing_open", "ok")
    ]

    blind = [of(k, parts[k]["summary"], "bad") for k in unknown]
    blind += [of(k, f, "warn") for k, f in tagged("blind")]
    told = {k for k, _ in tagged("blind")} | set(unknown)
    seen: set[str] = set()
    for k, o in parts.items():
        for code in o["missing_data"]:
            if k not in told and code not in seen:
                seen.add(code)
                blind.append({"text": say("director.part", lang, {"agent": name(k), "text": say(code, lang)}), "level": "warn", "refs": [who(k)]})  # fmt: skip
    blind = blind or [made("director.nothing_blind", "ok")]

    waiting = [of(k, f, "warn") for k, o in parts.items() for f in o["facts"] if f["code"] == "g08.waiting"] or [made("director.no_approvals", "ok")]  # fmt: skip

    sources = []
    for k, o in parts.items():
        newest = o["freshness"]["newest_at"]
        weak = o["freshness"]["stale"] or o["status"] != "ok"
        sources.append(made("director.source" if newest else "director.source_none", "warn" if weak else "info", [who(k)], agent=name(k), at=newest))  # fmt: skip
    sources = sources or [made("director.nothing_visible", "info")]

    lines = dict(
        zip(
            SECTIONS,
            (overall, confirmed, guesses, actions, todo, blind, waiting, sources),
            strict=True,
        )
    )
    return [
        {"key": key, "title": say(f"section.{key}", lang), "lines": lines[key]}
        for key in SECTIONS
    ]


def intent(question: str) -> str | None:
    for key, (pattern, _) in INTENTS.items():
        if pattern.search(question):
            return key
    return None


def answer(question: str, sections: list[dict], lang: str) -> dict:
    """The sections that answer the question, or an honest "not understood" with what can be asked."""
    found = intent(question)
    suggestions = [say(code, lang) for code in SUGGESTIONS]
    if not found:
        return {
            "understood": False,
            "intent": None,
            "sections": [],
            "suggestions": suggestions,
        }
    wanted = INTENTS[found][1]
    return {"understood": True, "intent": found, "sections": [s for s in sections if s["key"] in wanted], "suggestions": suggestions}  # fmt: skip
