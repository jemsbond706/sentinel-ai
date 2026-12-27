"""Proactive intelligence, baselines, change intelligence and the assistant (`/insight`).

Everything here is computed by rules over stored data: no model is asked and nothing leaves Nazar. The assistant turns
a question into one of the prepared, read-only answers below, within the person's own rights. It never writes SQL or a
command, and when it does not understand or has no data it says so.
"""

from __future__ import annotations

import re

from statistics import median
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query

from . import coverage, detections, metrics, passport, twin
from .auth import BoundedBodyRoute, no_cache
from .cache import cached
from .common import RANK, Strict, Text, database, fail, now, one
from .inventory import Member

router = APIRouter(prefix="/insight", tags=["insight"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
NEEDED_SAMPLES = 50
FS = 'node_filesystem_avail_bytes{fstype!~"tmpfs|overlay|squashfs|ramfs"}'
DISK = f"(({FS} / -deriv({FS}[24h])) / 86400 > 0 < 21) and ({FS} offset 12h)"


# ---------- baseline ----------


def baselines(c, org_id, asset: UUID | None = None, units=None) -> list[dict]:
    """Usual answer time per device over 14 days against the last hour. Under 50 samples there is no baseline."""
    rows = c.execute(
        """SELECT a.id, a.name, u.name AS unit,
                  count(*) FILTER (WHERE s.observed_at < now() - interval '1 hour') AS n,
                  percentile_cont(0.5) WITHIN GROUP (ORDER BY s.latency_ms) FILTER (WHERE s.observed_at < now() - interval '1 hour') AS usual,
                  percentile_cont(0.95) WITHIN GROUP (ORDER BY s.latency_ms) FILTER (WHERE s.observed_at < now() - interval '1 hour') AS high,
                  percentile_cont(0.5) WITHIN GROUP (ORDER BY s.latency_ms) FILTER (WHERE s.observed_at >= now() - interval '1 hour') AS current,
                  count(*) FILTER (WHERE s.observed_at >= now() - interval '1 hour') AS recent
           FROM assets a JOIN monitoring_samples s ON s.org_id = a.org_id AND s.asset_id = a.id LEFT JOIN org_units u ON u.org_id = a.org_id AND u.id = a.unit_id
           WHERE a.org_id = %(o)s AND s.reachable AND s.latency_ms IS NOT NULL AND s.observed_at > now() - interval '14 days' AND (%(a)s::uuid IS NULL OR a.id = %(a)s)
             AND (%(u)s::uuid[] IS NULL OR a.unit_id = ANY(%(u)s::uuid[]))
           GROUP BY a.id, a.name, u.name ORDER BY a.name""",
        {"o": org_id, "a": asset, "u": units},
    ).fetchall()
    for r in rows:
        ready = r["n"] >= NEEDED_SAMPLES
        r["state"] = "learning" if not ready else "no_recent" if not r["recent"] else "high" if r["current"] > max(r["high"] * 1.5, r["usual"] + 20) else "usual"  # fmt: skip
    order = ("high", "no_recent", "learning", "usual")
    return sorted(rows, key=lambda r: (order.index(r["state"]), r["name"]))


def usual(member) -> list[dict]:
    return cached(member, "baseline", lambda: database(lambda c: baselines(c, member.org_id, units=member.units)), shared=True)  # fmt: skip


@router.get("/baseline")
def baseline(member: Member) -> dict:
    rows = usual(member)
    return {"devices": rows[:500], "total": len(rows), "high": sum(r["state"] == "high" for r in rows), "needed": NEEDED_SAMPLES}  # fmt: skip


# ---------- change intelligence ----------


@router.get("/changes")
def changes(member: Member, hours: Annotated[int, Query(ge=1, le=72)] = 24, days: Annotated[int, Query(ge=1, le=90)] = 30) -> dict:  # fmt: skip
    """Changes and what followed on the same device within `hours`. Order in time is not proof of a cause."""

    def work(c):
        p = {"o": member.org_id, "h": hours, "d": days, "i": member.can("incidents", "view"), "u": member.units}  # fmt: skip
        return c.execute(
            """WITH made AS (
                 SELECT 'asset' AS kind, e.asset_id, e.action, e.occurred_at AS at, u.username AS actor FROM asset_events e LEFT JOIN local_accounts u ON u.id = e.actor_id
                   WHERE e.org_id = %(o)s AND e.occurred_at > now() - make_interval(days => %(d)s)
                 UNION ALL SELECT 'config', a.asset_id, a.name, a.created_at, u.username FROM control_audits a LEFT JOIN local_accounts u ON u.id = a.created_by
                   WHERE a.org_id = %(o)s AND a.asset_id IS NOT NULL AND a.created_at > now() - make_interval(days => %(d)s)
                 UNION ALL SELECT 'dependency', l.source_id, 'linked', l.valid_from, u.username FROM twin_links l LEFT JOIN local_accounts u ON u.id = l.created_by
                   WHERE l.org_id = %(o)s AND l.valid_from > now() - make_interval(days => %(d)s))
               SELECT m.kind, m.action, m.at, m.actor, a.id AS asset_id, a.name AS asset,
                 (SELECT jsonb_agg(jsonb_build_object('kind', 'outage', 'at', x.opened_at, 'minutes', round(extract(epoch FROM x.opened_at - m.at) / 60))) FROM monitoring_alerts x
                    WHERE x.org_id = %(o)s AND x.asset_id = m.asset_id AND x.opened_at >= m.at AND x.opened_at < m.at + make_interval(hours => %(h)s)) AS outages,
                 CASE WHEN %(i)s THEN (SELECT jsonb_agg(jsonb_build_object('kind', 'incident', 'id', i.id, 'title', i.title, 'at', i.created_at, 'minutes', round(extract(epoch FROM i.created_at - m.at) / 60))) FROM incidents i
                    WHERE i.org_id = %(o)s AND i.asset_id = m.asset_id AND i.created_at >= m.at AND i.created_at < m.at + make_interval(hours => %(h)s)) END AS incidents
               FROM made m JOIN assets a ON a.org_id = %(o)s AND a.id = m.asset_id
               WHERE (%(u)s::uuid[] IS NULL OR a.unit_id = ANY(%(u)s::uuid[])) ORDER BY m.at DESC LIMIT 300""",
            p,
        ).fetchall()

    rows = database(work)
    if not member.can("redteam", "view"):
        for r in rows:
            if r["kind"] == "config":
                r["action"] = "—"  # the name of an audit belongs to the audit workspace
    return {"changes": rows, "followed": sum(bool(r["outages"] or r["incidents"]) for r in rows), "hours": hours}  # fmt: skip


# ---------- proactive ----------


def signals(c, member) -> list[dict]:
    org, may, out = member.org_id, member.can, []

    def add(
        code,
        subject,
        priority,
        confidence,
        affected,
        action,
        link,
        owner=None,
        **evidence,
    ):
        out.append({"key": f"{code}:{subject}", "code": code, "priority": priority, "confidence": confidence, "affected": affected, "action": action, "link": link, "owner": owner, "evidence": evidence})  # fmt: skip

    rows = passport.live(passport.actual(passport.fleet(member))[0])
    p, whole = {"o": org, "u": member.units}, member.units is None
    everyone = "all" if whole else "branch"
    if may("monitoring", "view"):
        try:
            # Metrics are not tied to branches, so only someone who sees everything is told about them.
            for x in (
                [] if not whole else metrics.query(metrics.available(member), DISK)
            ):
                days = metrics.number(x["value"][1])
                name = x["metric"].get("name") or x["metric"].get("instance", "?")
                mount = x["metric"].get("mountpoint", "")
                add("disk_filling", f"{name}{mount}", 90 if days < 3 else 70, 60, [f"{name} {mount}"], "free_disk", "/dashboards/tpl:storage", days=days)  # fmt: skip
        except (HTTPException, *metrics.ERRORS):
            pass  # Prometheus is absent or silent: there is nothing to predict from.
        quiet = [r for r in rows if r["monitoring"] == "stale"]
        if quiet:
            add("quiet_devices", everyone, 65, 95, [r["name"] for r in quiet[:10]], "check_collector", "/coverage", n=len(quiet), oldest=min(r["observed_at"] for r in quiet))  # fmt: skip
        slow = [b for b in usual(member) if b["state"] == "high"]
        if slow:
            add("slow_answers", everyone, 60 if len(slow) < 3 else 75, 80, [b["name"] for b in slow[:10]], "check_channel", "/insight", n=len(slow), usual=round(median(b["usual"] for b in slow)), current=round(median(b["current"] for b in slow)))  # fmt: skip
        down = [r for r in rows if r["monitoring"] == "fresh" and r["reachable"] is False]  # fmt: skip
        for r in down[:20]:
            add("device_down", r["id"], 85 if (r["criticality"] or 0) >= 3 else 72, 95, [r["name"]], "check_device", f"/passport/{r['id']}", r["owner"], last=r["observed_at"])  # fmt: skip
    if may("assets", "view"):
        for r in rows:
            if r["backup"] is False:
                add("backup_failed", r["id"], 78, 90 if r["last_backup_at"] else 60, [r["name"]], "check_backup", f"/passport/{r['id']}", r["owner"], last=r["last_backup_at"])  # fmt: skip
        for i in c.execute(f"SELECT i.id, i.title, i.kind, i.due_on, u.username AS owner FROM calendar_items i LEFT JOIN local_accounts u ON u.id = i.owner_id WHERE i.org_id = %(o)s AND i.done_at IS NULL AND i.due_on <= current_date + 14 AND {coverage.MINE}", p):  # fmt: skip
            left = (i["due_on"] - now().date()).days
            add("due_soon", i["id"], 80 if left <= 2 else 55, 100, [i["title"]], "do_planned", "/calendar", i["owner"], days=left, kind=i["kind"])  # fmt: skip
    if may("vulnerabilities", "view"):
        due = c.execute(f"SELECT v.id, v.title, v.severity, v.due_at, a.name AS asset, u.username AS owner FROM vulnerabilities v LEFT JOIN assets a ON a.org_id = v.org_id AND a.id = v.asset_id LEFT JOIN local_accounts u ON u.id = v.assignee_id WHERE v.org_id = %(o)s AND {coverage.MINE} AND v.status IN ('open', 'in_progress') AND v.due_at < now() + interval '7 days' ORDER BY v.due_at LIMIT 20", p).fetchall()  # fmt: skip
        for f in due:
            late = f["due_at"] < now()
            add("finding_late" if late else "finding_due", f["id"], min(60 + 8 * RANK[f["severity"]] + (5 if late else 0), 98), 100, [x for x in (f["title"], f["asset"]) if x], "fix_findings", "/vulnerabilities", f["owner"], due=f["due_at"], severity=f["severity"])  # fmt: skip
    if may("incidents", "view"):
        for i in c.execute(f"SELECT id, seq, title, severity, created_at FROM incidents WHERE org_id = %(o)s AND {coverage.MINE} AND status NOT IN ('resolved', 'closed') AND assignee_id IS NULL AND severity IN ('critical', 'high') ORDER BY created_at LIMIT 10", p):  # fmt: skip
            add("incident_unowned", i["id"], 95 if i["severity"] == "critical" else 82, 100, [f"#{i['seq']} {i['title']}"], "assign_incident", f"/incidents/{i['id']}", since=i["created_at"], severity=i["severity"])  # fmt: skip
    if whole and may("siem", "view"):
        blind = [r for r in detections.inventory(c, org) if r["state"] == "active" and r["status"] == "missing_source"]  # fmt: skip
        for r in blind[:10]:
            add("rule_blind", r["id"], 58, 95, [r["title"]], "send_logs", "/detections", r["owner"], fields=", ".join(r["missing_fields"]) or r["category"].get("category", ""))  # fmt: skip
    if whole and may("datasources", "view"):
        for r in c.execute("SELECT id, name, last_error, last_ok_at FROM connectors WHERE org_id = %s AND enabled AND failures >= 3", (org,)):  # fmt: skip
            add("connector_down", r["id"], 62, 95, [r["name"]], "check_connector", "/engine", error=r["last_error"], last=r["last_ok_at"])  # fmt: skip
    hidden = {r["key"] for r in c.execute("SELECT key FROM advice_state WHERE org_id = %s AND (until IS NULL OR until > now())", (org,))}  # fmt: skip
    seen: dict[str, dict] = {}
    for s in out:
        if s["key"] not in hidden:
            seen.setdefault(s["key"], s)
    return sorted(seen.values(), key=lambda s: (-s["priority"], s["key"]))


@router.get("/advice")
def advice(member: Member) -> dict:
    return cached(member, "advice", lambda: {"advice": database(lambda c: signals(c, member)), "engine": "rules", "at": now(), "can_hide": member.units is None and member.can("monitoring", "acknowledge")})  # fmt: skip


class Hide(Strict):
    key: Text(200, 3)
    days: Annotated[int, Query(ge=1, le=30)] = 1


@router.post("/advice/hide", status_code=204)
def hide(payload: Hide, member: Member) -> None:
    database(
        lambda c: c.execute(
            "INSERT INTO advice_state (org_id, key, state, until, actor_id) VALUES (%s, %s, 'snoozed', now() + make_interval(days => %s), %s) ON CONFLICT (org_id, key) DO UPDATE SET until = EXCLUDED.until, actor_id = EXCLUDED.actor_id, at = now()",
            (member.org_id, payload.key, payload.days, member.actor_id),
        )
    )


# ---------- assistant ----------

# intent -> word beginnings in Uzbek (Latin and Cyrillic), Russian and English. Every group of one line must be present.
INTENTS: dict[str, list[list[str]]] = {
    "ups": [["ups", "упс", "ибп", "batare", "батаре", "battery", "elektr", "электр", "generator", "генератор", "power"]],
    "climate": [["harorat", "температур", "ҳарорат", "temperature", "sovit", "охлажд", "cooling", "namlik", "влажн", "humidity", "konditsioner", "кондиционер"]],
    "forecast": [["prognoz", "прогноз", "forecast", "predict", "kutilayot", "qachon to'la", "qachon tuga"]],
    "alerts": [["alert", "ogohlantirish", "алерт", "оповещен", "огоҳлантириш", "guruhlan"]],
    "compare": [["taqqos", "solishtir", "таққос", "сравн", "compar", "yesterday", "kecha", "вчера"]],
    "briefing": [["ma'lumotnoma", "malumotnoma", "hisobot", "маълумотнома", "справк", "отчет", "отчёт", "briefing", "report"]],
    "charts": [["grafik", "diagramma", "график", "диаграмм", "chart", "graph"]],
    "impact": [["servis", "xizmat", "сервис", "хизмат", "service"], ["ta'sir", "tasir", "uzil", "таъсир", "влия", "отказ", "impact", "outage", "fail"]],
    "outages": [["internet", "интернет", "aloqa", "связ", "uzil", "обрыв", "outage", "offline", "disconnect"], ["filial", "филиал", "internet", "интернет", "branch", "qurilma", "устройств", "device"]],
    "branches": [["filial", "филиал", "branch"], ["taqqos", "holat", "qaysi", "eng ", "yomon", "сравн", "состоян", "какой", "какие", "which", "compar", "worst", "status"]],
    "silent": [["log", "лог", "журнал"], ["kelma", "yo'q", "yoq", "bermay", "yubormay", "не ", "нет", "келма", "not ", "missing", "no ", "silent", "stopped"]],
    "incidents": [["incident", "insident", "инцидент", "ҳодиса"]],
    "coverage": [["qamrov", "қамров", "покрыт", "охват", "coverage"]],
    "backup": [["backup", "bekap", "zaxira", "бэкап", "резерв", "захира"]],
    "score": [["ball", "score", "балл", "оценк", "baho", "posture"]],
    "findings": [["topilma", "zaiflik", "kamchilik", "уязвим", "находк", "заифлик", "finding", "vulnerab"]],
    "attackers": [["hujum", "ҳужум", "атак", "attack"]],
    "advice": [["tavsiya", "nima qil", "совет", "рекоменд", "что делать", "advice", "recommend", "what should"]],
    "summary": [["24", "sodir", "nima bo'l", "nimalar", "содир", "произош", "случил", "happen", "bugun", "сегодня", "today"]],
    "devices": [["qurilma", "holat", "server", "устройств", "состоян", "сервер", "қурилма", "device", "status", "fortigate"]],
}  # fmt: skip
SAY = {
    "ups": ("Elektr uskunalari: {n} ta, e’tibor talab qiladigani: {bad} ta, ma’lumoti eskirgan yoki kelmagani: {unknown} ta.", "Оборудование питания: {n}, требуют внимания: {bad}, данных нет или они устарели: {unknown}.", "Power equipment: {n}. Needs attention: {bad}. Without fresh data: {unknown}."),
    "climate": ("Eng yuqori harorat: {top}. Me’yordan chiqqan ko‘rsatkichlar: {bad} ta, ma’lumoti eskirgani: {unknown} ta.", "Самая высокая температура: {top}. Вне нормы: {bad}, устаревших показаний: {unknown}.", "Highest temperature: {top}. Out of range: {bad}. Out of date: {unknown}."),
    "forecast": ("14 kun ichida chegaraga yetishi mumkin bo‘lgan ko‘rsatkichlar: {n} ta. Bu taxmin, aniq sana emas.", "Показателей, которые могут достичь предела за 14 дней: {n}. Это оценка, а не точная дата.", "{n} measurements may reach a limit within 14 days. This is an estimate, not a date."),
    "alerts": ("Ochiq alert guruhlari: {n} ta, muddati o‘tgani: {late} ta. 24 soatdagi signallar {signals} tadan {groups} ta guruhga yig‘ilgan.", "Открытых групп оповещений: {n}, просрочено: {late}. Сигналы за 24 часа: {signals}, собраны в группы: {groups}.", "{n} alert groups are open, {late} are late. {signals} signals of 24 hours were gathered into {groups} groups."),
    "branches": ("Filiallar bo‘yicha holat. Avval javob bermayotgan qurilmasi ko‘pi turadi.", "Состояние филиалов. Первыми идут те, где больше неотвечающих устройств.", "State of the branches. Those with more silent devices come first."),
    "summary": ("So‘nggi 24 soat: {attacks} ta hujum hodisasi, {incidents} ta yangi incident, {down} ta uzilish. Hozir {offline} ta qurilma javob bermayapti.", "За 24 часа: событий атак {attacks}, новых инцидентов {incidents}, обрывов {down}. Сейчас не отвечают устройств: {offline}.", "Last 24 hours: {attacks} attack events, {incidents} new incidents, {down} outages. {offline} devices do not answer now."),
    "outages": ("So‘nggi 7 kunda {n} ta uzilish qayd etilgan.", "За 7 дней зафиксировано обрывов: {n}.", "{n} outages were recorded in the last 7 days."),
    "silent": ("{n} ta qurilmadan so‘nggi 24 soatda log kelmagan.", "Устройств без журналов за 24 часа: {n}.", "{n} devices sent no logs in the last 24 hours."),
    "devices": ("{total} ta qurilma topildi: {up} tasi ishlayapti, {down} tasi javob bermayapti, {unknown} tasi tekshirilmagan.", "Найдено устройств: {total}. Работают {up}, не отвечают {down}, не проверены {unknown}.", "{total} devices found: {up} up, {down} not answering, {unknown} not checked."),
    "incidents": ("Yopilmagan incidentlar: {n} ta, shundan kritik: {critical} ta.", "Незакрытых инцидентов: {n}, из них критических: {critical}.", "{n} incidents are open, {critical} of them critical."),
    "coverage": ("Monitoring qamrovi {percent}%: {assets} ta ma’lum qurilmadan {monitored} tasi kuzatilyapti. Ro‘yxatda yo‘q qurilmalar bu hisobga kirmaydi.", "Покрытие мониторингом {percent}%: под наблюдением {monitored} из {assets} известных устройств. Незарегистрированные устройства не учтены.", "Monitoring coverage is {percent}%: {monitored} of {assets} known devices are watched. Unregistered devices are not counted."),
    "backup": ("Zaxira nusxasi muvaffaqiyatsiz: {bad} ta. Ma’lumoti yo‘q: {unknown} ta server.", "Неудачное резервное копирование: {bad}. Нет сведений: {unknown}.", "Failed backups: {bad}. Servers without information: {unknown}."),
    "impact": ("Xizmatlarni to‘xtatib qo‘yadigan yagona nuqtalar: {n} ta.", "Единых точек отказа: {n}.", "{n} single points of failure can stop a service."),
    "compare": ("So‘nggi 24 soat undan oldingi 24 soat bilan solishtirildi.", "Последние 24 часа сравнены с предыдущими 24 часами.", "The last 24 hours compared with the 24 hours before."),
    "score": ("Umumiy xavfsizlik bali: {score}. Har bir ball qanday chiqqani Ballar sahifasida yozilgan.", "Общая оценка безопасности: {score}. Как она получена, показано на странице оценок.", "Overall security score: {score}. The scores page shows how each figure is made."),
    "findings": ("Ochiq topilmalar: {n} ta, muddati o‘tgani: {late} ta.", "Открытых находок: {n}, просрочено: {late}.", "{n} findings are open, {late} are overdue."),
    "attackers": ("So‘nggi 24 soatda eng faol manbalar. Manzil hujumchining shaxsini bildirmaydi.", "Самые активные источники за 24 часа. Адрес не указывает на личность атакующего.", "Most active sources in 24 hours. An address does not identify a person."),
    "advice": ("Hozir e’tibor talab qiladigan {n} ta holat bor.", "Требуют внимания: {n}.", "{n} things need attention now."),
    "briefing": ("Ma’lumotnoma Hisobotlar bo‘limida tuziladi va tasdiqdan o‘tadi. So‘nggi 24 soat raqamlari quyida.", "Справка создаётся в разделе отчётов и проходит утверждение. Ниже цифры за 24 часа.", "The briefing is made and approved under Reports. The figures of the last 24 hours are below."),
    "charts": ("So‘nggi 7 kun, kunlar bo‘yicha.", "За 7 дней по дням.", "The last 7 days, day by day."),
    "address": ("{v} manzili bo‘yicha yozuvlar tergov sahifasida ochiladi.", "Записи по адресу {v} открываются на странице расследования.", "Records about {v} open on the investigation page."),
    "none": ("Bu savolga mos tayyor javob topilmadi. Men faqat Nazar’dagi ma’lumot bo‘yicha quyidagi mavzularga javob beraman.", "Готового ответа на этот вопрос нет. Я отвечаю по данным Nazar на темы ниже.", "There is no prepared answer to this. I answer from the data in Nazar on the subjects below."),
    "no_right": ("Bu ma’lumotni ko‘rishga ruxsatingiz yo‘q.", "У вас нет права видеть эти данные.", "You do not have the right to see this data."),
    "no_scope": ("Bu javob butun tashkilot bo‘yicha hisoblanadi. Sizning huquqingiz o‘z filiallaringiz bilan cheklangan.", "Этот ответ считается по всей организации, а ваш доступ ограничен вашими филиалами.", "This answer covers the whole organization, and your access is limited to your branches."),
    "note_demo": ("Diqqat: bu sintetik (demo) qurilmalar, real holat emas.", "Внимание: это синтетические (демо) устройства, а не реальное состояние.", "Note: these are synthetic (demo) devices, not the real state."),
    "note_left": ("Sintetik (demo) qurilmalar hisobga kirmadi: {n} ta.", "Синтетические (демо) устройства не учтены: {n}.", "Synthetic (demo) devices are not counted: {n}."),
    "note_trial": ("Diqqat: bu sintetik sinov ma’lumoti, real o‘lchov emas.", "Внимание: это данные синтетической проверки, а не реальные измерения.", "Note: this is synthetic test data, not a real measurement."),
    "note_groups": ("Sintetik sinov guruhlari alohida, hisobga kirmadi: {n} ta.", "Группы синтетической проверки ведутся отдельно и не учтены: {n}.", "Groups of synthetic tests are kept apart and not counted: {n}."),
    "no_data": ("Javob berish uchun ma’lumot yetarli emas.", "Для ответа недостаточно данных.", "There is not enough data to answer."),
}  # fmt: skip
AT = {"uz": 0, "ru": 1, "en": 2}
NEEDS = {"ups": "datacenter", "climate": "datacenter", "forecast": "datacenter", "alerts": "alerts", "branches": "monitoring", "summary": "monitoring", "outages": "monitoring", "silent": "assets", "devices": "assets", "incidents": "incidents", "coverage": "monitoring", "backup": "assets", "impact": "topology", "compare": "monitoring", "score": "monitoring", "findings": "vulnerabilities", "attackers": "siem", "advice": "overview", "briefing": "overview", "charts": "monitoring"}  # fmt: skip


def intent(question: str) -> str:
    text = " " + re.sub(r"[‘’ʻʼ`´]", "'", question.lower()) + " "
    if re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text):
        return "address"
    for name, groups in INTENTS.items():
        if all(any(w in text for w in group) for group in groups):
            return name
    return "none"


class Question(Strict):
    question: Text(500, 2)
    language: Literal["uz", "ru", "en"] = "uz"


# Events name their device by text; alerts, incidents and findings point to it.
MY_EVENTS = "(%(u)s::uuid[] IS NULL OR lower(device) IN (SELECT lower(name) FROM assets WHERE org_id = %(o)s AND unit_id = ANY(%(u)s::uuid[])))"
MINE = coverage.MINE


# An outage of a demonstration device is not an outage, unless there is nothing but demonstration devices.
REAL = "(%(sim)s OR NOT EXISTS (SELECT 1 FROM assets s WHERE s.org_id = %(o)s AND s.id = asset_id AND s.simulated))"


def period(c, org_id, start: int, end: int, units=None, sim: bool = False) -> dict:
    """Counts between `start` and `end` hours ago."""
    return c.execute(
        f"""SELECT (SELECT count(*) FROM security_events WHERE org_id = %(o)s AND {MY_EVENTS} AND family = 'attack' AND occurred_at >= now() - make_interval(hours => %(a)s) AND occurred_at < now() - make_interval(hours => %(z)s)) AS attacks,
                  (SELECT count(*) FROM incidents WHERE org_id = %(o)s AND {MINE} AND created_at >= now() - make_interval(hours => %(a)s) AND created_at < now() - make_interval(hours => %(z)s)) AS incidents,
                  (SELECT count(*) FROM monitoring_alerts WHERE org_id = %(o)s AND {MINE} AND {REAL} AND opened_at >= now() - make_interval(hours => %(a)s) AND opened_at < now() - make_interval(hours => %(z)s)) AS down,
                  (SELECT count(*) FROM vulnerabilities WHERE org_id = %(o)s AND {MINE} AND first_seen >= now() - make_interval(hours => %(a)s) AND first_seen < now() - make_interval(hours => %(z)s)) AS findings""",
        {"o": org_id, "a": start, "z": end, "u": units, "sim": sim},
    ).fetchone()


def visible(member, counts: dict) -> dict:
    need = {"attacks": "siem", "incidents": "incidents", "down": "monitoring", "findings": "vulnerabilities"}  # fmt: skip
    return {k: v if member.can(need[k], "view") else None for k, v in counts.items()}


def answer(c, member, name: str, question: str) -> tuple[dict, list[dict], str]:
    """(values for the sentence, blocks, page to open)."""
    org = member.org_id
    known, left, demo = passport.actual(passport.live(passport.fleet(member)))
    p = {"o": org, "u": member.units, "sim": demo}
    note = {"_note": ("demo", 0) if demo else ("left", left) if left else None}
    many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
    table = lambda rows, *cols: {"kind": "table", "columns": list(cols), "rows": [{k: r[k] for k in cols} for r in rows[:20]], "total": len(rows)}  # noqa: E731  # fmt: skip
    if name in ("summary", "briefing", "compare"):
        a, b = visible(member, period(c, org, 24, 0, member.units, demo)), visible(member, period(c, org, 48, 24, member.units, demo))  # fmt: skip
        off = sum(r["reachable"] is False for r in known)  # fmt: skip
        rows = [{"figure": k, "now": a[k], "before": b[k]} for k in a if a[k] is not None]  # fmt: skip
        return {**{k: "—" if v is None else v for k, v in a.items()}, "offline": off, **note}, [table(rows, "figure", "now", "before")], "/briefings" if name == "briefing" else "/insight"  # fmt: skip
    if name == "outages":
        rows = many("SELECT coalesce(u.name, '—') AS unit, m.device_name AS device, count(*) AS count, max(m.opened_at) AS last FROM monitoring_alerts m LEFT JOIN assets a ON a.org_id = m.org_id AND a.id = m.asset_id LEFT JOIN org_units u ON u.org_id = a.org_id AND u.id = a.unit_id WHERE m.org_id = %(o)s AND (%(u)s::uuid[] IS NULL OR a.unit_id = ANY(%(u)s::uuid[])) AND (%(sim)s OR a.simulated IS NOT TRUE) AND m.opened_at > now() - interval '7 days' GROUP BY 1, 2 ORDER BY 3 DESC")  # fmt: skip
        return {"n": sum(r["count"] for r in rows), **note}, [table(rows, "unit", "device", "count", "last")], "/alerts"  # fmt: skip
    if name in ("silent", "devices", "backup", "coverage"):
        rows = known
        if name == "coverage":
            seen = sum(r["monitoring"] == "fresh" for r in rows)
            if not rows:
                raise LookupError
            missing = [r for r in rows if r["monitoring"] != "fresh"]
            return {"percent": round(100 * seen / len(rows)), "assets": len(rows), "monitored": seen}, [table(missing, "name", "address", "monitoring")], "/coverage"  # fmt: skip
        if name == "silent":
            quiet = [{**r, "last": r["last_log_at"]} for r in rows if r["logging"] != "fresh"]  # fmt: skip
            return {"n": len(quiet)}, [table(quiet, "name", "address", "last")], "/coverage"  # fmt: skip
        if name == "backup":
            servers = [r for r in rows if r["kind"] in coverage.ENDPOINT_KINDS and r["backup_required"] is not False]  # fmt: skip
            bad, unknown = [r for r in servers if r["backup"] is False], [r for r in servers if r["backup"] is None]  # fmt: skip
            listed = [{"name": r["name"], "address": r["address"], "backup": "failed" if r["backup"] is False else "unknown"} for r in bad + unknown]  # fmt: skip
            return {"bad": len(bad), "unknown": len(unknown)}, [table(listed, "name", "address", "backup")], "/coverage"  # fmt: skip
        words = [w for w in re.findall(r"[a-z0-9][\w-]{3,}", question.lower())]
        hit = [r for r in rows if any(w.startswith(r["name"].lower().split("-")[0]) and len(r["name"].split("-")[0]) > 3 for w in words)]  # fmt: skip
        rows = hit or rows
        status = {True: "online", False: "offline", None: "unknown"}
        listed = [{"name": r["name"], "address": r["address"], "status": status[r["reachable"]], "last": r["observed_at"]} for r in rows]  # fmt: skip
        listed.sort(key=lambda r: ("offline", "unknown", "online").index(r["status"]))
        count = lambda v: sum(r["status"] == v for r in listed)  # noqa: E731
        return {"total": len(rows), "up": count("online"), "down": count("offline"), "unknown": count("unknown")}, [table(listed, "name", "address", "status", "last")], "/passport"  # fmt: skip
    if name in ("ups", "climate"):
        from . import datacenter

        kinds = {"ups": ("utility", "ups", "generator", "pdu", "ats"), "climate": ()}[
            name
        ]
        metrics_ = ("temperature", "inlet_temperature", "supply_temperature", "return_temperature", "battery_temperature", "humidity")  # fmt: skip
        d = datacenter.everything(c, org, member.units)
        of = {r["origin"] for e in d["equipment"] for r in e["readings"].values()}
        # Real readings, and only real ones. Simulated ones are an answer only when nothing real is connected.
        side = "production" if "production" in of or not of else "synthetic"
        listed = [
            {"name": e["name"], "metric": k, "value": f"{r['value']:g} {r['unit']}".strip() if r["value"] is not None else None, "status": r["state"], "last": r["at"]}
            for e in d["equipment"] for k, r in e["readings"].items() if r["origin"] == side and (e["kind"] in kinds if kinds else k in metrics_)
        ]  # fmt: skip
        if not listed:
            raise LookupError
        listed.sort(key=lambda r: ("critical", "high", "unknown", "good").index(r["status"]))  # fmt: skip
        heat = [(r["value"], e["name"]) for e in d["equipment"] for k, r in e["readings"].items() if k.endswith("temperature") and k != "battery_temperature" and r["fresh"] and r["origin"] == side]  # fmt: skip
        bad, unknown = sum(r["status"] in ("critical", "high") for r in listed), sum(r["status"] == "unknown" for r in listed)  # fmt: skip
        top = "{:g} °C, {}".format(*max(heat)) if heat else "—"
        return {"n": len({r["name"] for r in listed}), "bad": bad, "unknown": unknown, "top": top, "_note": ("trial", 0) if side == "synthetic" else None}, [table(listed, "name", "metric", "value", "status", "last")], "/datacenter"  # fmt: skip
    if name == "forecast":
        rows = many("SELECT body->>'name' AS name, metric, body->'limit'->>'days' AS days, body->'limit'->>'earliest' AS earliest, body->>'confidence' AS confidence, body->>'hours' AS hours, body ? 'limit' AS hit, origin FROM forecasts f WHERE org_id = %(o)s AND (%(u)s::uuid[] IS NULL OR EXISTS (SELECT 1 FROM dc_equipment e JOIN dc_rooms r ON r.org_id = e.org_id AND r.id = e.room_id WHERE e.org_id = f.org_id AND e.id = f.subject_id AND r.unit_id = ANY(%(u)s))) ORDER BY (body->'limit'->>'days')::float NULLS LAST")  # fmt: skip
        if not rows:
            raise LookupError
        real = [r for r in rows if r["origin"] == "production"]
        hit = [r for r in real or rows if r["hit"]]
        return {"n": len(hit), "_note": None if real else ("trial", 0)}, [table(hit, "name", "metric", "days", "earliest", "confidence", "hours")], "/datacenter?tab=forecast"  # fmt: skip
    if name == "alerts":
        from . import autopilot

        got = autopilot.listing(member, size=20)
        rows = [{"id": f"#{g['seq']}", "title": g["name"], "score": g["score"], "severity": g["severity"], "since": g["first_at"]} for g in got["groups"]]  # fmt: skip
        return {"n": got["total"], "late": got["kpi"]["late"], "signals": got["kpi"]["signals_24h"], "groups": got["kpi"]["groups_24h"], "_note": ("groups", got["synthetic_open"]) if got["synthetic_open"] else None}, [table(rows, "id", "title", "score", "severity", "since")], "/alert-groups"  # fmt: skip
    if name == "branches":
        groups: dict = {}
        for r in known:
            groups.setdefault(r["unit"] or "—", []).append(r)
        rows = [{"unit": k, "devices": len(g), "monitored": sum(r["monitoring"] == "fresh" for r in g), "down": sum(r["monitoring"] == "fresh" and r["reachable"] is False for r in g)} for k, g in groups.items()]  # fmt: skip
        rows.sort(key=lambda r: (-r["down"], r["monitored"] / r["devices"], r["unit"]))
        if not rows:
            raise LookupError
        return (
            dict(note),
            [table(rows, "unit", "devices", "monitored", "down")],
            "/coverage",
        )
    if name == "incidents":
        rows = many(f"SELECT '#' || seq AS id, title, severity, status, created_at AS since FROM incidents WHERE org_id = %(o)s AND {MINE} AND status NOT IN ('resolved', 'closed') ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, created_at")  # fmt: skip
        return {"n": len(rows), "critical": sum(r["severity"] == "critical" for r in rows)}, [table(rows, "id", "title", "severity", "status", "since")], "/incidents"  # fmt: skip
    if name == "findings":
        rows = many(f"SELECT title, severity, status, due_at AS due, due_at < now() AS late FROM vulnerabilities WHERE org_id = %(o)s AND {MINE} AND status IN ('open', 'in_progress') ORDER BY due_at")  # fmt: skip
        return {"n": len(rows), "late": sum(r["late"] for r in rows)}, [table(rows, "title", "severity", "status", "due")], "/vulnerabilities"  # fmt: skip
    if name == "attackers":
        rows = many(f"SELECT host(src_ip) AS address, max(src_country) AS country, count(*) AS count, max(occurred_at) AS last FROM security_events WHERE org_id = %(o)s AND {MY_EVENTS} AND family = 'attack' AND src_ip IS NOT NULL AND occurred_at > now() - interval '24 hours' GROUP BY 1 ORDER BY 3 DESC LIMIT 10")  # fmt: skip
        if not rows:
            raise LookupError
        return {}, [table(rows, "address", "country", "count", "last")], "/siem"
    if name == "impact":
        m = twin.model(c, org)
        rows = [{"name": s["name"], "kind": s["kind"], "services": ", ".join(s["services"])} for s in twin.single_points(m)]  # fmt: skip
        if not any(n["kind"] in twin.BUSINESS for n in m["nodes"].values()):
            raise LookupError
        return {"n": len(rows)}, [table(rows, "name", "kind", "services")], "/twin"
    if name == "score":
        _, every = coverage.everything(member)
        rows = [{"score": k, "value": v["score"], "confidence": v["confidence"]} for k, v in every.items()]  # fmt: skip
        return {"score": every["overall"]["score"] if every["overall"]["score"] is not None else "—"}, [table(rows, "score", "value", "confidence")], "/scores"  # fmt: skip
    if name == "advice":
        rows = signals(c, member)
        listed = [{"priority": r["priority"], "code": r["code"], "affected": ", ".join(r["affected"])} for r in rows]  # fmt: skip
        return {"n": len(rows)}, [table(listed, "priority", "code", "affected")], "/insight"  # fmt: skip
    # charts
    blocks = []
    for key, module, sql in (
        ("attacks", "siem", f"SELECT count(*) FROM security_events e WHERE e.org_id = %(o)s AND {MY_EVENTS} AND e.family = 'attack' AND e.occurred_at >= d AND e.occurred_at < d + interval '1 day'"),
        ("down", "monitoring", f"SELECT count(*) FROM monitoring_alerts e WHERE e.org_id = %(o)s AND {MINE} AND {REAL} AND e.opened_at >= d AND e.opened_at < d + interval '1 day'"),
        ("incidents", "incidents", f"SELECT count(*) FROM incidents e WHERE e.org_id = %(o)s AND {MINE} AND e.created_at >= d AND e.created_at < d + interval '1 day'"),
    ):  # fmt: skip
        if member.can(module, "view"):
            rows = c.execute(f"SELECT d::date AS day, ({sql}) AS value FROM generate_series(date_trunc('day', now()) - interval '6 days', date_trunc('day', now()), interval '1 day') d", p).fetchall()  # fmt: skip
            blocks.append({"kind": "chart", "figure": key, "points": rows})
    return dict(note), blocks, "/insight"


def stands_out(name: str, blocks: list[dict]) -> list[dict]:
    """What to notice in an answer and what to do about it: computed from the answer's own rows, worded by the interface."""
    out: list[dict] = []

    def add(code: str, action: str | None = None, **facts):
        out.append({"code": code, "action": action, **facts})

    rows = blocks[0]["rows"] if blocks and blocks[0]["kind"] == "table" else []
    days = lambda at: max((now() - at).days, 0)  # noqa: E731
    if name in ("summary", "compare", "briefing"):
        for r in rows:
            more = r["now"] - r["before"]
            # A change worth a word: at least half as much again, and not one event more than one.
            if abs(more) >= max(3, r["before"] / 2):
                add("so_more" if more > 0 else "so_less", None, figure=r["figure"], now=r["now"], before=r["before"])  # fmt: skip
        if rows and not out:
            add("so_same")
    if name in ("ups", "climate") and (bad := [r for r in rows if r["status"] in ("critical", "high")]):  # fmt: skip
        add("so_limit", "check_device", name=bad[0]["name"], figure=bad[0]["metric"], n=bad[0]["value"])  # fmt: skip
    if name == "branches" and rows and rows[0]["down"]:
        add("so_down", "check_device", names=", ".join(r["unit"] for r in rows if r["down"])[:200])  # fmt: skip
    if name == "incidents" and rows:
        if worst := [r for r in rows if r["severity"] == "critical"]:
            add("so_critical", None, name=f"{worst[0]['id']} {worst[0]['title']}")
        old = min(rows, key=lambda r: r["since"])
        if days(old["since"]):
            add("so_oldest", None, name=f"{old['id']} {old['title']}", days=days(old["since"]))  # fmt: skip
    if name == "findings" and (late := [r for r in rows if r["due"] < now()]):
        add("so_late", "fix_findings", name=late[0]["title"], days=days(late[0]["due"]))
    if name == "devices":
        down = [r for r in rows if r["status"] == "offline"]
        if down:
            add("so_down", "check_device", names=", ".join(r["name"] for r in down[:3]))
        if never := sum(r["status"] == "unknown" for r in rows):
            add("so_never", "connect_monitoring", n=never)
    if name == "outages" and rows:
        add("so_most_outages", "check_channel", name=rows[0]["device"], n=rows[0]["count"])  # fmt: skip
    if name == "silent" and (never := [r["name"] for r in rows if not r["last"]]):
        add("so_never_logged", "send_logs", names=", ".join(never[:3]))
    if name == "backup" and (bad := [r["name"] for r in rows if r["backup"] == "failed"]):  # fmt: skip
        add("so_backup", "check_backup", names=", ".join(bad[:3]))
    if name == "coverage" and rows:
        add("so_unwatched", "connect_monitoring", names=", ".join(r["name"] for r in rows[:3]))  # fmt: skip
    if name == "score":
        known = [r for r in rows if r["value"] is not None and r["score"] != "overall"]
        if known:
            low = min(known, key=lambda r: r["value"])
            add("so_lowest", None, figure=low["score"], n=low["value"])
        if blank := [r["score"] for r in rows if r["value"] is None]:
            add("so_unmeasured", None, n=len(blank))
    if name == "attackers" and len(rows) > 1:
        whole = sum(r["count"] for r in rows)
        add("so_top_source", None, name=rows[0]["address"], n=round(100 * rows[0]["count"] / whole))  # fmt: skip
    if name == "impact" and rows:
        first = max(rows, key=lambda r: r["services"].count(",") + 1)
        add("so_single", None, name=first["name"], names=first["services"])
    if name == "charts":
        for b in blocks:
            top = max(b["points"], key=lambda p: p["value"])
            if top["value"]:
                add("so_peak", None, figure=b["figure"], day=str(top["day"]), n=top["value"])  # fmt: skip
    return out[:4]


WHOLE_ONLY = ("impact", "address")


def reply(member, name: str, question: str, language: str) -> dict:
    """The prepared answer of one subject, within the person's rights and branches."""
    at = AT[language]
    base = {"intent": name, "engine": "rules", "at": now(), "blocks": [], "link": None, "values": {}, "insights": []}  # fmt: skip
    if name in WHOLE_ONLY and member.units is not None:
        return {**base, "text": SAY["no_scope"][at]}
    if name == "address":
        value = re.search(r"\d{1,3}(\.\d{1,3}){3}", question)[0]
        return {**base, "text": SAY["address"][at].format(v=value), "link": f"/investigate?kind=ip&value={value}"}  # fmt: skip
    if name == "none":
        return {**base, "text": SAY["none"][at], "subjects": subjects(member)}
    if not member.can(NEEDS[name], "view"):
        return {**base, "text": SAY["no_right"][at]}
    try:
        values, blocks, link = database(lambda c: answer(c, member, name, question))
    except LookupError:
        return {**base, "text": SAY["no_data"][at]}
    note = values.pop("_note", None)
    text = SAY[name][at].format(**values)
    if (
        note
    ):  # said in the answer itself: a reader must not take a simulator for the building
        text += " " + SAY[f"note_{note[0]}"][at].format(n=note[1])
    return {**base, "text": text, "values": values, "blocks": blocks, "link": link, "insights": stands_out(name, blocks)}  # fmt: skip


def subjects(member) -> list[str]:
    return [k for k in INTENTS if member.can(NEEDS[k], "view") and (member.units is None or k not in WHOLE_ONLY)]  # fmt: skip


@router.get("/device/{asset_id}")
def device(asset_id: UUID, member: Member) -> dict:
    def work(c):
        one(c, "assets", member.org_id, asset_id)
        if member.units is not None and not passport.estate(c, member.org_id, asset_id, member.units):  # fmt: skip
            raise fail(404, "not_found")
        return {
            "baseline": next(
                iter(baselines(c, member.org_id, asset_id, member.units)), None
            )
        }

    return database(work)
