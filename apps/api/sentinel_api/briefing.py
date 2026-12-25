"""Executive briefings (`/briefings`): official reports whose every figure comes from a query.

A briefing is written once from the data of its period and stored. Approving freezes it; a correction is a new version.
Events, alerts and incidents are separate figures and are never added together.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Response
from psycopg.types.json import Jsonb

from . import coverage, documents, insight, passport
from .auth import BoundedBodyRoute, no_cache
from .common import Strict, database, fail, log, now, one
from .inventory import Member

router = APIRouter(prefix="/briefings", tags=["briefings"], route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)])  # fmt: skip
ALL = ("coverage", "situation", "incidents", "risks", "solved", "unsolved", "units", "compare", "advice", "decisions", "sources")  # fmt: skip
KINDS: dict[str, tuple[int, tuple[str, ...]]] = {
    "daily": (1, ALL), "weekly": (7, ALL), "monthly": (30, ALL), "quarterly": (91, ALL), "annual": (365, ALL),
    "incident": (1, ("situation", "incidents", "unsolved", "decisions", "sources")),
    "units": (30, ("units", "coverage", "compare", "sources")),
    "infrastructure": (7, ("coverage", "situation", "units", "compare", "advice", "sources")),
    "audit": (30, ("risks", "solved", "unsolved", "sources")),
    "remediation": (30, ("solved", "unsolved", "risks", "decisions", "sources")),
    "soc": (30, ("situation", "incidents", "response", "compare", "sources")),
    "datacenter": (7, ("power", "climate", "dc_alarms", "forecast", "sources")),
    "assurance": (30, ("standards", "exercises", "risks", "sources")),
    "alerts": (7, ("alert_groups", "situation", "incidents", "sources")),
    "shift": (1, ("situation", "incidents", "unsolved", "advice", "sources")),
}  # fmt: skip
# A stored report may only be opened by someone who could have written it: these modules must all be visible.
USES = {"power": {"datacenter"}, "climate": {"datacenter"}, "dc_alarms": {"datacenter"}, "forecast": {"datacenter"}, "standards": {"redteam"}, "exercises": {"siem"}, "alert_groups": {"alerts"}, "coverage": {"monitoring"}, "situation": {"siem", "incidents", "monitoring"}, "incidents": {"incidents"}, "risks": {"vulnerabilities"}, "solved": {"incidents", "vulnerabilities"},
    "unsolved": {"incidents", "vulnerabilities"}, "units": {"vulnerabilities"}, "compare": {"siem", "incidents", "monitoring", "vulnerabilities"}, "response": {"incidents"},
    "advice": {"monitoring", "incidents", "vulnerabilities"}, "decisions": {"incidents", "vulnerabilities"}}  # fmt: skip
W = {
    "titles": {
        "daily": ("Kunlik vaziyat hisoboti", "Суточный отчёт об обстановке", "Daily situation report"), "weekly": ("Haftalik xavfsizlik hisoboti", "Недельный отчёт о безопасности", "Weekly security report"),
        "monthly": ("Oylik xavfsizlik hisoboti", "Месячный отчёт о безопасности", "Monthly security report"), "quarterly": ("Choraklik boshqaruv hisoboti", "Квартальный управленческий отчёт", "Quarterly management report"),
        "annual": ("Yillik xavfsizlik hisoboti", "Годовой отчёт о безопасности", "Annual security report"), "incident": ("Muhim incidentlar hisoboti", "Отчёт о критических инцидентах", "Critical incident report"),
        "units": ("Filiallar taqqoslash hisoboti", "Сравнительный отчёт по филиалам", "Branch comparison report"), "infrastructure": ("Infratuzilma holati hisoboti", "Отчёт о состоянии инфраструктуры", "Infrastructure health report"),
        "audit": ("Audit topilmalari hisoboti", "Отчёт о находках аудита", "Audit findings report"), "remediation": ("Kamchiliklarni bartaraf etish hisoboti", "Отчёт об устранении недостатков", "Remediation progress report"),
        "soc": ("SOC samaradorligi hisoboti", "Отчёт о работе SOC", "SOC performance report"), "shift": ("Smena topshirish hisoboti", "Отчёт о передаче смены", "Shift handover report"),
        "datacenter": ("Data center hisoboti", "Отчёт о центре обработки данных", "Data centre report"), "assurance": ("Talablar va himoya sinovi hisoboti", "Отчёт о соответствии и проверке защиты", "Assurance report"), "alerts": ("Ogohlantirishlar hisoboti", "Отчёт об оповещениях", "Alert report"),
    },
    "power": ("Elektr ta’minoti", "Электропитание", "Power"), "climate": ("Harorat va sovutish", "Температура и охлаждение", "Temperature and cooling"), "dc_alarms": ("Data center signallari", "Сигналы ЦОД", "Data centre alarms"), "forecast": ("Yaqin kunlar prognozi (taxmin)", "Прогноз на ближайшие дни (оценка)", "The coming days (estimate)"),
    "standards": ("Talablar holati", "Состояние требований", "Requirements"), "exercises": ("Himoya sinovlari (sintetik namunalar)", "Проверки защиты (синтетические образцы)", "Defence checks (synthetic samples)"), "alert_groups": ("Alert guruhlari", "Группы оповещений", "Alert groups"),
    "period": ("Hisobot davri", "Отчётный период", "Period"), "org": ("Tashkilot", "Организация", "Organization"),
    "coverage": ("Monitoring qamrovi", "Охват мониторинга", "Monitoring coverage"),
    "coverage_text": ("Ro‘yxatdagi {assets} ta qurilmadan {fresh} tasi kuzatuvda. Ro‘yxatga olinmagan qurilmalar bu hisobga kirmaydi.", "Под наблюдением {fresh} из {assets} зарегистрированных устройств. Незарегистрированные устройства в расчёт не входят.", "{fresh} of {assets} registered devices are watched. Unregistered devices are not included."),
    "situation": ("Umumiy vaziyat", "Общая обстановка", "Situation"),
    "situation_text": ("Hisobot davrida {incidents} ta incident ochildi va {down} ta qurilma uzilishi qayd etildi. Hujum hodisalari soni: {attacks}. Hodisa, ogohlantirish va incident alohida hisoblanadi.", "За отчётный период открыто инцидентов: {incidents}, зафиксировано отказов устройств: {down}. Событий атак: {attacks}. События, оповещения и инциденты считаются отдельно.", "In this period {incidents} incidents were opened and {down} device outages recorded. Attack events: {attacks}. Events, alerts and incidents are counted separately."),
    "incidents": ("Muhim incidentlar", "Значимые инциденты", "Main incidents"), "risks": ("Aniqlangan xavflar", "Выявленные риски", "Risks found"),
    "solved": ("Bartaraf etilgan muammolar", "Устранённые проблемы", "Resolved problems"), "unsolved": ("Hal qilinmagan muammolar", "Нерешённые проблемы", "Open problems"),
    "units": ("Filiallar holati", "Состояние филиалов", "Branches"), "compare": ("Oldingi davr bilan taqqoslash", "Сравнение с предыдущим периодом", "Compared with the previous period"),
    "advice": ("Tavsiya etilgan choralar", "Рекомендуемые меры", "Recommended measures"), "decisions": ("Qaror talab qiladigan masalalar", "Вопросы, требующие решения", "Decisions needed"),
    "response": ("Javob berish ko‘rsatkichlari", "Показатели реагирования", "Response figures"), "sources": ("Ma’lumot manbalari", "Источники данных", "Data sources"),
    "apart_text": ("Sintetik sinov ma’lumoti bu hisobotga kirmagan: {devices} ta demo qurilma, {sources} ta simulyator manbasi, {groups} ta sinov alert guruhi.", "Синтетические данные в отчёт не вошли: демо-устройств {devices}, источников-симуляторов {sources}, тестовых групп оповещений {groups}.", "Synthetic data is not part of this report: {devices} demo devices, {sources} simulator sources, {groups} test alert groups."),
    "sources_text": ("Barcha raqamlar Nazar bazasidan {at} UTC holatiga olingan: inventar, monitoring tekshiruvlari, xavfsizlik hodisalari, incidentlar va topilmalar.", "Все цифры взяты из базы Nazar по состоянию на {at} UTC: инвентарь, проверки мониторинга, события безопасности, инциденты и находки.", "All figures come from the Nazar database as of {at} UTC: inventory, monitoring checks, security events, incidents and findings."),
    "none": ("Bunday yozuv yo‘q.", "Таких записей нет.", "No such records."), "no_right": ("Hisobot tuzuvchining bu ma’lumotni ko‘rish huquqi yo‘q.", "У составителя нет права на эти данные.", "The author has no right to see this data."),
    "cols": {
        "name": ("Nomi", "Название", "Name"), "severity": ("Daraja", "Уровень", "Severity"), "status": ("Holat", "Статус", "Status"), "device": ("Qurilma", "Устройство", "Device"), "owner": ("Mas’ul", "Ответственный", "Owner"),
        "opened": ("Ochilgan", "Открыт", "Opened"), "closed": ("Yopilgan", "Закрыт", "Closed"), "due": ("Muddat", "Срок", "Due"), "figure": ("Ko‘rsatkich", "Показатель", "Figure"), "now": ("Shu davr", "Этот период", "This period"), "before": ("Oldingi davr", "Прошлый период", "Previous"),
        "change": ("O‘zgarish", "Изменение", "Change"), "unit": ("Filial", "Филиал", "Branch"), "devices": ("Qurilmalar", "Устройства", "Devices"), "watched": ("Kuzatuvda", "Под наблюдением", "Watched"), "offline": ("Javob bermaydi", "Не отвечают", "Not answering"), "findings": ("Ochiq topilmalar", "Открытые находки", "Open findings"),
        "metric": ("O‘lchov", "Измерение", "Measurement"), "days": ("Kun", "Дней", "Days"), "sure": ("Ishonch, %", "Уверенность, %", "Confidence, %"), "met": ("Bajarilgan", "Выполнено", "Met"), "assessed": ("Baholangan", "Оценено", "Assessed"), "total": ("Jami", "Всего", "Total"), "edition": ("Nashr", "Редакция", "Edition"), "outcome": ("Aniqlandi / o‘tkazildi / noto‘g‘ri signal / jim", "Обнаружено / пропущено / ложных / тишина", "Detected / missed / false / quiet"), "score": ("Ball", "Балл", "Score"),
        "measure": ("Chora", "Мера", "Measure"), "subject": ("Obyekt", "Объект", "Subject"), "priority": ("Ustuvorlik", "Приоритет", "Priority"), "value": ("Qiymat", "Значение", "Value"),
    },
    "figures": {
        "attacks": ("Hujum hodisalari", "События атак", "Attack events"), "alerts": ("Qurilma uzilishlari", "Отказы устройств", "Device outages"), "opened": ("Ochilgan incidentlar", "Открыто инцидентов", "Incidents opened"), "resolved": ("Hal qilingan incidentlar", "Решено инцидентов", "Incidents resolved"),
        "found": ("Yangi topilmalar", "Новые находки", "New findings"), "fixed": ("Tuzatilgan topilmalar", "Устранено находок", "Findings fixed"), "hours": ("Incidentni hal qilish medianasi, soat", "Медиана решения инцидента, ч", "Median time to resolve, hours"), "on_time": ("Muddatida hal qilingan, %", "Решено в срок, %", "Resolved on time, %"),
    },
    "severity": {"critical": ("Kritik", "Критический", "Critical"), "high": ("Yuqori", "Высокий", "High"), "medium": ("O‘rta", "Средний", "Medium"), "low": ("Past", "Низкий", "Low"), "information": ("Ma’lumot", "Информация", "Information")},
    "status": {"open": ("Ochiq", "Открыт", "Open"), "investigating": ("Tekshirilmoqda", "Расследуется", "Investigating"), "contained": ("Cheklangan", "Локализован", "Contained"), "resolved": ("Hal qilingan", "Решён", "Resolved"), "closed": ("Yopilgan", "Закрыт", "Closed"), "in_progress": ("Tuzatilmoqda", "В работе", "In progress"), "fixed": ("Tuzatilgan", "Устранено", "Fixed"), "accepted": ("Qabul qilingan", "Принято", "Accepted"), "false_positive": ("Noto‘g‘ri topilma", "Ложная", "False positive")},
    "actions": {
        "free_disk": ("Diskda joy bo‘shatish", "Освободить место на диске", "Free disk space"), "check_collector": ("Yig‘uvchini tekshirish", "Проверить сборщик", "Check the collector"), "check_channel": ("Aloqa kanalini tekshirish", "Проверить канал связи", "Check the channel"), "check_device": ("Qurilmani tekshirish", "Проверить устройство", "Check the device"),
        "check_backup": ("Zaxira nusxalashni tiklash", "Восстановить резервное копирование", "Restore backups"), "do_planned": ("Rejadagi ishni bajarish", "Выполнить плановую работу", "Do the planned work"), "fix_findings": ("Topilmani bartaraf etish", "Устранить находку", "Fix the finding"), "assign_incident": ("Incidentga mas’ul tayinlash", "Назначить ответственного за инцидент", "Assign the incident"),
        "send_logs": ("Loglarni ulash", "Подключить журналы", "Connect the logs"), "check_connector": ("Integratsiyani tekshirish", "Проверить интеграцию", "Check the integration"),
    },
}  # fmt: skip
LATIN = {"uz": 0, "uz-cyrl": 0, "ru": 1, "en": 2}

PAIRS = (("o‘", "ў"), ("g‘", "ғ"), ("sh", "ш"), ("ch", "ч"), ("yo", "ё"), ("yu", "ю"), ("ya", "я"), ("ye", "е"), ("ts", "ц"))  # fmt: skip
SINGLE = dict(zip("abdefghijklmnopqrstuvxyz", "абдефгҳижклмнопқрстувхйз", strict=True))
KEEP = {"SOC", "Nazar", "UTC", "AI", "ID", "NAZAR"}


def cyrillic(text: str) -> str:
    """Official Uzbek Latin to Cyrillic, word by word. Product names stay as they are."""
    import re

    def word(match):
        w = match[0]
        if w in KEEP:
            return w
        out, at, low = "", 0, w.lower()
        while at < len(w):
            pair = next(
                (
                    p
                    for p in PAIRS
                    if low.startswith(p[0], at)
                    and not (p[0] == "yo" and low[at + 2 : at + 3] == "‘")
                ),
                None,
            )
            if pair:
                got, size = pair[1], 2
            elif low[at] in "’ʼ'":
                got, size = "ъ", 1
            elif low[at] == "e" and (at == 0 or low[at - 1] in "aeiou‘"):
                got, size = "э", 1
            else:
                got, size = SINGLE.get(low[at], w[at]), 1
            out += got.upper() if w[at].isupper() else got
            at += size
        return out

    return re.sub(r"[A-Za-z‘’ʼ']+", word, text)


def counts(c, org_id, a: datetime, z: datetime) -> dict:
    return c.execute(
        """SELECT (SELECT count(*) FROM security_events WHERE org_id = %(o)s AND family = 'attack' AND occurred_at >= %(a)s AND occurred_at < %(z)s) AS attacks,
                  (SELECT count(*) FROM monitoring_alerts m WHERE org_id = %(o)s AND opened_at >= %(a)s AND opened_at < %(z)s AND NOT EXISTS (SELECT 1 FROM assets s WHERE s.org_id = m.org_id AND s.id = m.asset_id AND s.simulated)) AS alerts,
                  (SELECT count(*) FROM incidents WHERE org_id = %(o)s AND created_at >= %(a)s AND created_at < %(z)s) AS opened,
                  (SELECT count(*) FROM incidents WHERE org_id = %(o)s AND resolved_at >= %(a)s AND resolved_at < %(z)s) AS resolved,
                  (SELECT count(*) FROM vulnerabilities WHERE org_id = %(o)s AND first_seen >= %(a)s AND first_seen < %(z)s) AS found,
                  (SELECT count(*) FROM vulnerabilities WHERE org_id = %(o)s AND status = 'fixed' AND resolved_at >= %(a)s AND resolved_at < %(z)s) AS fixed,
                  (SELECT round((percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM resolved_at - created_at)) / 3600)::numeric, 1)::float FROM incidents WHERE org_id = %(o)s AND resolved_at >= %(a)s AND resolved_at < %(z)s) AS hours,
                  (SELECT round(100.0 * count(*) FILTER (WHERE extract(epoch FROM resolved_at - created_at) / 3600 <= CASE severity WHEN 'critical' THEN 24 WHEN 'high' THEN 72 WHEN 'medium' THEN 168 ELSE 336 END) / nullif(count(*), 0))::int
                     FROM incidents WHERE org_id = %(o)s AND resolved_at >= %(a)s AND resolved_at < %(z)s) AS on_time""",
        {"o": org_id, "a": a, "z": z},
    ).fetchone()


OF = {"attacks": "siem", "alerts": "monitoring", "opened": "incidents", "resolved": "incidents", "found": "vulnerabilities", "fixed": "vulnerabilities", "hours": "incidents", "on_time": "incidents"}  # fmt: skip


def write(c, member, kind: str, language: str, a: datetime, z: datetime) -> dict:
    at, org = LATIN[language], member.org_id
    may = lambda module: member.can(module, "view")  # noqa: E731
    say = lambda key: W[key][at]  # noqa: E731
    col = lambda *keys: [W["cols"][k][at] for k in keys]  # noqa: E731
    day = lambda v: f"{v:%Y-%m-%d %H:%M}" if v else None  # noqa: E731
    level = lambda v: W["severity"][v][at]  # noqa: E731
    stat = lambda v: W["status"][v][at]  # noqa: E731
    p = {"o": org, "a": a, "z": z}
    many = lambda sql: c.execute(sql, p).fetchall()  # noqa: E731
    figures, before = counts(c, org, a, z), counts(c, org, a - (z - a), a)
    # A report is about what is real. Demonstration devices, simulators and their alarms are counted in one sentence only.
    every = passport.live(passport.estate(c, org))
    rows = [r for r in every if not r["simulated"]]
    fresh = [r for r in rows if r["monitoring"] == "fresh"]
    name = c.execute("SELECT coalesce(nullif(display_name, ''), slug) AS n FROM organizations WHERE id = %s", (org,)).fetchone()["n"]  # fmt: skip
    shown = lambda k: figures[k] if may(OF[k]) else "—"  # noqa: E731

    def table(columns, items):
        return {"columns": columns, "rows": items} if items else {"text": [say("none")]}

    def section(key):
        if key == "coverage":
            return {"text": [say("coverage_text").format(assets=len(rows), fresh=len(fresh))]} if may("monitoring") else None  # fmt: skip
        if key == "situation":
            return {"text": [say("situation_text").format(incidents=shown("opened"), down=shown("alerts"), attacks=shown("attacks"))]}  # fmt: skip
        if key == "incidents":
            found = many("SELECT i.seq, i.title, i.severity, i.status, i.created_at, a.name AS device FROM incidents i LEFT JOIN assets a ON a.org_id = i.org_id AND a.id = i.asset_id WHERE i.org_id = %(o)s AND i.created_at < %(z)s AND (i.resolved_at IS NULL OR i.resolved_at >= %(a)s) AND i.severity IN ('critical', 'high') ORDER BY CASE i.severity WHEN 'critical' THEN 0 ELSE 1 END, i.created_at DESC LIMIT 25")  # fmt: skip
            return table(col("name", "severity", "status", "device", "opened"), [[f"#{r['seq']} {r['title']}", level(r["severity"]), stat(r["status"]), r["device"], day(r["created_at"])] for r in found]) if may("incidents") else None  # fmt: skip
        if key == "risks":
            found = many("SELECT v.title, v.severity, v.status, v.due_at, a.name AS device FROM vulnerabilities v LEFT JOIN assets a ON a.org_id = v.org_id AND a.id = v.asset_id WHERE v.org_id = %(o)s AND v.status IN ('open', 'in_progress') ORDER BY CASE v.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, v.due_at LIMIT 25")  # fmt: skip
            return table(col("name", "severity", "status", "device", "due"), [[r["title"], level(r["severity"]), stat(r["status"]), r["device"], day(r["due_at"])] for r in found]) if may("vulnerabilities") else None  # fmt: skip
        if key == "solved":
            found = many("SELECT '#' || seq || ' ' || title AS title, severity, resolved_at FROM incidents WHERE org_id = %(o)s AND resolved_at >= %(a)s AND resolved_at < %(z)s ORDER BY resolved_at DESC LIMIT 25") if may("incidents") else []  # fmt: skip
            found += many("SELECT title, severity, resolved_at FROM vulnerabilities WHERE org_id = %(o)s AND status = 'fixed' AND resolved_at >= %(a)s AND resolved_at < %(z)s ORDER BY resolved_at DESC LIMIT 25") if may("vulnerabilities") else []  # fmt: skip
            return table(col("name", "severity", "closed"), [[r["title"], level(r["severity"]), day(r["resolved_at"])] for r in found])  # fmt: skip
        if key == "unsolved":
            found = many("SELECT '#' || i.seq || ' ' || i.title AS title, i.severity, i.status, u.username AS owner, i.created_at FROM incidents i LEFT JOIN local_accounts u ON u.id = i.assignee_id WHERE i.org_id = %(o)s AND i.status NOT IN ('resolved', 'closed') ORDER BY i.created_at LIMIT 25") if may("incidents") else []  # fmt: skip
            found += many("SELECT v.title, v.severity, v.status, u.username AS owner, v.first_seen AS created_at FROM vulnerabilities v LEFT JOIN local_accounts u ON u.id = v.assignee_id WHERE v.org_id = %(o)s AND v.status IN ('open', 'in_progress') AND v.due_at < %(z)s ORDER BY v.due_at LIMIT 25") if may("vulnerabilities") else []  # fmt: skip
            return table(col("name", "severity", "status", "owner", "opened"), [[r["title"], level(r["severity"]), stat(r["status"]), r["owner"], day(r["created_at"])] for r in found])  # fmt: skip
        if key == "units":
            groups: dict = {}
            for r in rows:
                groups.setdefault(r["unit"] or "—", []).append(r)
            finds = (lambda g: sum(len(r["open_findings"]) for r in g)) if may("vulnerabilities") else (lambda g: None)  # fmt: skip
            return table(col("unit", "devices", "watched", "offline", "findings"), [[k, len(g), sum(r["monitoring"] == "fresh" for r in g), sum(r["monitoring"] == "fresh" and r["reachable"] is False for r in g), finds(g)] for k, g in sorted(groups.items())])  # fmt: skip
        if key in ("compare", "response"):
            keys = ("hours", "on_time", "opened", "resolved") if key == "response" else tuple(OF)  # fmt: skip
            out = []
            for k in keys:
                if may(OF[k]):
                    x, y = figures[k], before[k]
                    out.append([W["figures"][k][at], x, y, None if x is None or y is None else f"{x - y:+g}"])  # fmt: skip
            return table(col("figure", "now", "before", "change"), out)
        if key == "advice":
            found = insight.signals(c, member)[:12]
            return table(col("priority", "measure", "subject", "owner"), [[s["priority"], W["actions"].get(s["action"], (s["action"],) * 3)[at], ", ".join(s["affected"][:4]), s["owner"]] for s in found])  # fmt: skip
        if key in ("power", "climate"):
            if not may("datacenter"):
                return None
            from . import datacenter

            power = ("utility", "ups", "generator", "pdu", "ats")
            got = [
                [e["name"], k, f"{r['value']:g} {r['unit']}".strip() if r["fresh"] else None, day(r["at"])]
                for e in datacenter.everything(c, org)["equipment"] for k, r in e["readings"].items() if r["origin"] == "production" and (e["kind"] in power if key == "power" else "temperature" in k or k == "humidity") and not (key == "climate" and k == "battery_temperature")
            ]  # fmt: skip
            return table(col("name", "metric", "value", "opened"), got)  # fmt: skip
        if key == "dc_alarms":
            found = many("SELECT e.name, x.metric, x.severity, x.value, x.opened_at, x.cleared_at FROM dc_alarms x JOIN dc_equipment e ON e.org_id = x.org_id AND e.id = x.equipment_id WHERE x.org_id = %(o)s AND x.origin = 'production' AND x.opened_at < %(z)s AND (x.cleared_at IS NULL OR x.cleared_at >= %(a)s) ORDER BY x.opened_at DESC LIMIT 100")  # fmt: skip
            return table(col("name", "metric", "severity", "value", "opened", "closed"), [[r["name"], r["metric"], level(r["severity"]), round(r["value"], 2), day(r["opened_at"]), day(r["cleared_at"])] for r in found]) if may("datacenter") else None  # fmt: skip
        if key == "forecast":
            found = many("SELECT body->>'name' AS name, metric, (body->'limit'->>'days')::float AS days, (body->>'confidence')::int AS sure FROM forecasts WHERE org_id = %(o)s AND origin = 'production' AND body ? 'limit' ORDER BY 3")  # fmt: skip
            return table(col("name", "metric", "days", "sure"), [[r["name"], r["metric"], r["days"], r["sure"]] for r in found]) if may("datacenter") else None  # fmt: skip
        if key == "standards":
            if not may("redteam"):
                return None
            from . import assurance

            kept = assurance.records(c, org)
            tallies = [(s, assurance.tally(s, [r for r in kept if r["standard"] == k])) for k, s in assurance.standards().items()]  # fmt: skip
            return table(col("name", "edition", "total", "assessed", "met"), [[s["name"], s["edition"], t["total"], t["assessed"], t["met"]] for s, t in tallies])  # fmt: skip
        if key == "exercises":
            if not may("siem"):
                return None
            from . import assurance

            tried = [x for x in assurance.board(c, org) if x["last"] and not x["last"]["stale"]]  # fmt: skip
            return table(col("name", "outcome", "closed"), [[x["title"][at], "{tp} / {fn} / {fp} / {tn}".format(**x["last"]), day(x["last"]["at"])] for x in tried])  # fmt: skip
        if key == "alert_groups":
            if not may("alerts"):
                return None
            from . import autopilot

            found = c.execute(f"SELECT g.seq, g.score, g.severity, g.first_at, g.closed_at, (SELECT m.name FROM alert_members m WHERE m.org_id = g.org_id AND m.group_id = g.id AND {autopilot.MINE} ORDER BY m.count DESC LIMIT 1) AS name FROM alert_groups g WHERE g.org_id = %(o)s AND g.origin = 'production' AND g.last_at >= %(a)s AND g.first_at < %(z)s AND {autopilot.SHOWN} ORDER BY g.score DESC LIMIT 50", {**p, **autopilot.reader(member)}).fetchall()  # fmt: skip
            return table(col("score", "name", "severity", "opened", "closed"), [[r["score"], f"#{r['seq']} {r['name']}", level(r["severity"]), day(r["first_at"]), day(r["closed_at"])] for r in found])  # fmt: skip
        if key == "decisions":
            found = []
            if may("vulnerabilities"):
                found = [[r["title"], level(r["severity"]), day(r["due_at"])] for r in many("SELECT title, severity, due_at FROM vulnerabilities WHERE org_id = %(o)s AND status IN ('open', 'in_progress') AND severity IN ('critical', 'high') AND (assignee_id IS NULL OR due_at < now()) ORDER BY due_at LIMIT 15")]  # fmt: skip
            if may("incidents"):
                found += [[f"#{r['seq']} {r['title']}", level(r["severity"]), None] for r in many("SELECT seq, title, severity FROM incidents WHERE org_id = %(o)s AND status NOT IN ('resolved', 'closed') AND assignee_id IS NULL AND severity IN ('critical', 'high') LIMIT 15")]  # fmt: skip
            return table(col("name", "severity", "due"), found)
        text = [say("sources_text").format(at=f"{now():%Y-%m-%d %H:%M}")]
        apart = c.execute("SELECT (SELECT count(*) FROM dc_sources WHERE org_id = %(o)s AND synthetic) AS sources, (SELECT count(*) FROM alert_groups WHERE org_id = %(o)s AND origin <> 'production' AND last_at >= %(a)s AND first_at < %(z)s) AS groups", p).fetchone()  # fmt: skip
        if len(every) > len(rows) or apart["sources"] or apart["groups"]:
            text.append(say("apart_text").format(devices=len(every) - len(rows), sources=apart["sources"], groups=apart["groups"]))  # fmt: skip
        return {"text": text}

    doc = {
        "title": W["titles"][kind][at],
        "subtitle": f"{say('org')}: {name} · {say('period')}: {a:%Y-%m-%d %H:%M} – {z:%Y-%m-%d %H:%M} UTC",
        "sections": [{"heading": say(k), **(section(k) or {"text": [say("no_right")]})} for k in KINDS[kind][1]],
    }  # fmt: skip
    if language == "uz-cyrl":
        # Only Nazar's own words change script; names, titles and codes from the data stay exactly as recorded.
        own = {W[k][0]: cyrillic(W[k][0]) for k in W if isinstance(W[k], tuple)}
        for group in ("titles", "cols", "figures", "severity", "status", "actions"):
            own |= {v[0]: cyrillic(v[0]) for v in W[group].values()}
        doc["title"] = own[doc["title"]]
        doc["subtitle"] = doc["subtitle"].replace(say("org"), own[say("org")]).replace(say("period"), own[say("period")])  # fmt: skip
        for s in doc["sections"]:
            s["heading"] = own[s["heading"]]
            s["text"] = [cyrillic(t) for t in s.get("text", [])]
            if "columns" in s:
                s["columns"] = [own[x] for x in s["columns"]]
                s["rows"] = [[own.get(v, v) if isinstance(v, str) else v for v in r] for r in s["rows"]]  # fmt: skip
    doc["figures"] = {k: v if may(OF[k]) else None for k, v in figures.items()}
    used = set().union(*(USES.get(k, set()) for k in KINDS[kind][1]))
    doc["modules"] = sorted(m for m in used if may(m))
    doc["assets"], doc["watched"] = len(rows), len(fresh)
    doc["scores"] = {k: v["score"] for k, v in coverage.scores(c, org, rows).items()} if may("monitoring") else {}  # fmt: skip
    return doc


def readable(member, modules: list[str]) -> bool:
    return all(member.can(m, "view") for m in modules)


def open_one(c, member, item_id: UUID) -> dict:
    row = one(c, "briefings", member.org_id, item_id)
    if not readable(member, row["body"].get("modules", [])):
        raise fail(403, "permission_denied")
    return row


@router.get("")
def listing(member: Member) -> dict:
    rows = database(
        lambda c: c.execute(
            "SELECT b.id, b.seq, b.kind, b.language, b.starts_at, b.ends_at, b.version, b.state, b.created_at, b.decided_at, u.username AS author, d.username AS decided_by, b.created_by = %s AS mine, b.body->'modules' AS modules FROM briefings b LEFT JOIN local_accounts u ON u.id = b.created_by LEFT JOIN local_accounts d ON d.id = b.decided_by WHERE b.org_id = %s ORDER BY b.seq DESC LIMIT 200",
            (member.actor_id, member.org_id),
        ).fetchall()
    )
    rows = [r for r in rows if readable(member, r.pop("modules") or [])]
    can = member.can
    return {"briefings": rows, "kinds": {k: v[0] for k, v in KINDS.items()}, "can_create": can("reports", "create"), "can_approve": can("reports", "approve"), "can_export": can("reports", "export")}  # fmt: skip


class BriefingInput(Strict):
    kind: Literal[tuple(KINDS)]
    language: Literal["uz", "uz-cyrl", "ru", "en"] = "uz"
    starts_at: datetime | None = None
    ends_at: datetime | None = None


@router.post("", status_code=201)
def create(payload: BriefingInput, member: Member) -> dict:
    end = payload.ends_at or now().replace(second=0, microsecond=0)
    start = payload.starts_at or end - timedelta(days=KINDS[payload.kind][0])
    if start.tzinfo is None or end.tzinfo is None or not timedelta(0) < end - start <= timedelta(days=370) or end > now() + timedelta(minutes=5):  # fmt: skip
        raise fail(422, "bad_period")
    new = uuid4()

    def work(c):
        doc = write(c, member, payload.kind, payload.language, start, end)
        version = c.execute(
            "SELECT coalesce(max(version), 0) + 1 AS n FROM briefings WHERE org_id = %s AND kind = %s AND language = %s AND starts_at = %s AND ends_at = %s",
            (member.org_id, payload.kind, payload.language, start, end),
        ).fetchone()["n"]
        c.execute(
            "INSERT INTO briefings (org_id, id, kind, language, starts_at, ends_at, version, body, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (member.org_id, new, payload.kind, payload.language, start, end, version, Jsonb(doc), member.actor_id),
        )  # fmt: skip

    database(work)
    log(member, "system", "briefing.created", f"Briefing {payload.kind}")
    return {"id": new}


@router.get("/{item_id}")
def read(item_id: UUID, member: Member) -> dict:
    row = database(lambda c: open_one(c, member, item_id))
    return {k: v for k, v in row.items() if k != "org_id"}


class Decision(Strict):
    state: Literal["approved", "archived"]


@router.post("/{item_id}/decision", status_code=204)
def decide(item_id: UUID, payload: Decision, member: Member) -> None:
    def work(c):
        open_one(c, member, item_id)
        row = one(c, "briefings", member.org_id, item_id, lock=True)
        if (row["state"], payload.state) not in (("draft", "approved"), ("draft", "archived"), ("approved", "archived")):  # fmt: skip
            raise fail(409, "already_decided")
        c.execute("UPDATE briefings SET state = %s, decided_by = %s, decided_at = now() WHERE org_id = %s AND id = %s", (payload.state, member.actor_id, member.org_id, item_id))  # fmt: skip

    database(work)
    log(member, "system", f"briefing.{payload.state}", "Briefing decided", level="security")  # fmt: skip


@router.get("/{item_id}/file")
def download(item_id: UUID, member: Member, format: Literal["docx", "pdf", "xlsx", "pptx", "csv", "html", "json"] = "docx") -> Response:  # fmt: skip
    row = database(lambda c: open_one(c, member, item_id))
    log(member, "system", "briefing.exported", f"Briefing {row['kind']}", format=format)
    doc = {**row["body"], "subtitle": f"{row['body']['subtitle']} · v{row['version']} · {row['state']}"}  # fmt: skip
    return Response(documents.render(doc, format), media_type=documents.MEDIA[format],
        headers={"Content-Disposition": f'attachment; filename="nazar-{row["kind"]}-{row["seq"]}.{format}"', "Cache-Control": "no-store"})  # fmt: skip
