"""Ready dashboards. Each is configuration for the one dashboard engine, not a page of its own.

A template is available as `tpl:<key>` to every member whose role may read its data. Layout is a 24-column
grid; heights are rows, and the web app stretches the rows to fill one screen.
"""

from __future__ import annotations


def T(uz: str, en: str, ru: str) -> dict[str, str]:
    return {"uz": uz, "en": en, "ru": ru}


ATT = "event.family:attack"


def _p(
    title,
    box,
    dataset,
    viz,
    query="",
    metric="count",
    field=None,
    by=(),
    over=False,
    limit=10,
    **extra,
) -> dict:
    x, y, w, h = box
    return {
        "type": "query", "title": title, "dataset": dataset, "query": query, "viz": viz,
        "metric": {"op": metric, "field": field}, "by": list(by), "over_time": over, "limit": limit,
        "x": x, "y": y, "w": w, "h": h, **extra,
    }  # fmt: skip


def _kpis(*items) -> list[dict]:
    """A top row of equal stat tiles: (title, dataset, query, metric, field, extra)."""
    width = 24 // len(items)
    return [
        _p(
            title,
            (i * width, 0, width, 4),
            dataset,
            "stat",
            query,
            metric,
            field,
            **extra,
        )
        for i, (title, dataset, query, metric, field, extra) in enumerate(items)
    ]


BAD = {"good": "down"}
# What is open right now, whenever it began: the time filter must never hide an old open finding.
NOW = {"good": "down", "all_time": True}
UP = {"good": "up"}
K = {
    "assets": (T("Qurilmalar", "Assets", "Устройства"), "assets", "", "count", None, {}),
    "offline": (T("Aloqasi yo‘q", "Offline devices", "Не в сети"), "assets", "status:offline", "count", None, {**BAD, "warn": 1, "critical": 3}),
    "uptime": (T("Tizim mavjudligi", "Availability", "Доступность"), "availability", "", "percent", "device.up", {**UP, "unit": "%", "warn": 99, "critical": 95}),
    "alerts": (T("Ochiq ogohlantirishlar", "Open alerts", "Открытые оповещения"), "alerts", "status:open", "count", None, {**NOW, "warn": 1}),
    "incidents": (T("Faol insidentlar", "Active incidents", "Активные инциденты"), "incidents", "incident.active:true", "count", None, {**NOW, "warn": 1}),
    "critical": (T("Kritik insidentlar", "Critical incidents", "Критические инциденты"), "incidents", "incident.active:true AND severity:critical", "count", None, {**NOW, "critical": 1}),
    "attacks": (T("Hujum hodisalari", "Attack events", "События атак"), "events", ATT, "count", None, BAD),
    "attackers": (T("Hujum manbalari", "Attack sources", "Источники атак"), "events", ATT, "unique", "source.ip", BAD),
    "severe": (T("Kritik hodisalar", "Critical events", "Критические события"), "events", ATT + " AND severity:critical", "count", None, {**BAD, "critical": 1}),
    "vulns": (T("Ochiq zaifliklar", "Open vulnerabilities", "Открытые уязвимости"), "vulnerabilities", "finding.active:true", "count", None, {**NOW, "warn": 1}),
    "critvulns": (T("Kritik zaifliklar", "Critical vulnerabilities", "Критические уязвимости"), "vulnerabilities", "finding.active:true AND severity:critical", "count", None, {**NOW, "critical": 1}),
    "overdue": (T("Muddati o‘tgan", "Overdue fixes", "Просроченные исправления"), "vulnerabilities", "finding.overdue:true", "count", None, {**NOW, "critical": 1}),
    "latency": (T("O‘rtacha kechikish", "Average latency", "Средняя задержка"), "availability", "", "avg", "network.latency", {**BAD, "unit": "ms"}),
    "p95": (T("Kechikish p95", "Latency p95", "Задержка p95"), "availability", "", "p95", "network.latency", {**BAD, "unit": "ms"}),
    "logs": (T("Log xabarlari", "Log messages", "Сообщения журналов"), "logs", "", "count", None, {}),
    "logsources": (T("Log yuborayotgan qurilmalar", "Devices sending logs", "Устройства с журналами"), "logs", "", "unique", "device.name", UP),
    "logerrors": (T("Jiddiy loglar", "Severe logs", "Серьёзные записи"), "logs", "severity:(critical OR high)", "count", None, BAD),
    "resolve": (T("O‘rtacha hal qilish", "Mean time to resolve", "Среднее время решения"), "incidents", "", "avg", "incident.hours_to_resolve", {**BAD, "unit": "h"}),
}  # fmt: skip


def k(*names) -> list[dict]:
    return _kpis(*(K[n] for n in names))


SEV_EVENTS = T("Hujumlar, daraja bo‘yicha", "Attacks by severity", "Атаки по уровню")
INCIDENT_LIST = T("Faol insidentlar ro‘yxati", "Active incidents", "Активные инциденты")
OFFLINE = T("Aloqasi yo‘q qurilmalar", "Devices offline", "Устройства не в сети")


def _incidents(box, **extra):
    return _p(INCIDENT_LIST, box, "incidents", "table", "incident.active:true",
              columns=["severity", "incident.title", "device.name", "status", "time"], sort="severity", limit=30, all_time=True, **extra)  # fmt: skip


def _attacks(box, **extra):
    return _p(
        SEV_EVENTS,
        box,
        "events",
        "bars",
        ATT,
        by=["severity"],
        over=True,
        limit=5,
        **extra,
    )


# key -> (title, description, category, signals (first is the main one), panels)
TEMPLATES: dict[str, tuple[dict, dict, str, list[str], list[dict]]] = {
    "executive": (
        T("Rahbar uchun umumiy ko‘rinish", "Executive overview", "Обзор для руководителя"),
        T("Infratuzilma va xavfsizlik holati bitta ekranda", "Infrastructure and security on one screen", "Инфраструктура и безопасность на одном экране"),
        "executive",
        ["incident", "availability", "vuln", "attack"],
        [
            *k("uptime", "offline", "critical", "incidents", "critvulns", "attacks"),
            _attacks((0, 4, 10, 8)),
            _p(T("Insidentlar darajasi", "Incident severity", "Уровень инцидентов"), (10, 4, 6, 8), "incidents", "donut", "incident.active:true", by=["severity"], all_time=True),
            _p(T("Mavjudlik, eng past qurilmalar", "Lowest availability", "Низкая доступность"), (16, 4, 8, 8), "availability", "hbar", "", "percent", "device.up", by=["device.name"], ascending=True, limit=6, unit="%"),
            _incidents((0, 12, 14, 8)),
            _p(T("Zaif qurilmalar", "Assets by open findings", "Уязвимые устройства"), (14, 12, 10, 8), "vulnerabilities", "hbar", "finding.active:true", by=["device.name"], limit=6, all_time=True),
        ],
    ),
    "soc-overview": (
        T("SOC umumiy ko‘rinishi", "SOC overview", "Обзор SOC"),
        T("Hujumlar, manbalar va ochiq insidentlar", "Attacks, sources and open incidents", "Атаки, источники и открытые инциденты"),
        "soc",
        ["attack", "incident"],
        [
            *k("severe", "attacks", "attackers", "critical", "incidents", "logerrors"),
            _attacks((0, 4, 14, 8)),
            _p(T("Hujum turlari", "Attack types", "Типы атак"), (14, 4, 10, 8), "events", "hbar", ATT, by=["event.name"], limit=7),
            _incidents((0, 12, 12, 8)),
            _p(T("Eng faol manbalar", "Top sources", "Активные источники"), (12, 12, 6, 8), "events", "hbar", ATT, by=["source.ip"], limit=7),
            _p(T("Qanday chora ko‘rildi", "Action taken", "Принятое действие"), (18, 12, 6, 8), "events", "donut", ATT, by=["event.action"], limit=5),
        ],
    ),
    "attack-analytics": (
        T("Firewall va hujum tahlili", "Firewall and attack analytics", "Аналитика firewall и атак"),
        T("Kim, qayerga va qanday hujum qilmoqda", "Who attacks what, and how", "Кто, что и как атакует"),
        "firewall",
        ["attack"],
        [
            *k("severe", "attacks", "attackers"),
            _p(T("Davlatdan nishonga oqim", "Country to target", "Страна → цель"), (0, 4, 10, 9), "events", "sankey", ATT, by=["source.country", "destination.ip"], limit=24),
            _p(T("Turlar vaqt bo‘yicha", "Types over time", "Типы по времени"), (10, 4, 14, 9), "events", "stacked", ATT, by=["event.category"], over=True, limit=6),
            _p(T("Nishon portlar", "Targeted ports", "Целевые порты"), (0, 13, 6, 7), "events", "hbar", ATT, by=["destination.port"], limit=6),
            _p(T("Nishon manzillar", "Targeted addresses", "Целевые адреса"), (6, 13, 6, 7), "events", "hbar", ATT, by=["destination.ip"], limit=6),
            _p(T("So‘nggi kritik hodisalar", "Latest critical events", "Последние критические события"), (12, 13, 12, 7), "events", "table", ATT + " AND severity:critical", columns=["time", "event.name", "source.ip", "destination.ip", "event.action"], limit=30),
        ],
    ),
    "threat-geography": (
        T("Hujumlar geografiyasi", "Threat geography", "География атак"),
        T("IP joylashuvi taxminiy; hujumchi shaxsini bildirmaydi", "IP location is approximate and does not identify an attacker", "Геолокация IP приблизительна и не указывает на личность"),
        "security",
        ["attack"],
        [
            *k("attacks", "attackers", "severe"),
            _p(T("Davlatlar ulushi", "Share by country", "Доля стран"), (0, 4, 12, 9), "events", "treemap", ATT, by=["source.country"], limit=20),
            _p(T("Davlat va daraja", "Country by severity", "Страна и уровень"), (12, 4, 12, 9), "events", "heatmap", ATT, by=["source.country", "severity"], limit=50),
            _p(T("Davlatlar vaqt bo‘yicha", "Countries over time", "Страны по времени"), (0, 13, 24, 7), "events", "stacked", ATT, by=["source.country"], over=True, limit=6),
        ],
    ),
    "authentication": (
        T("Kirish urinishlari tahlili", "Authentication analytics", "Аналитика входов"),
        T("Muvaffaqiyatsiz kirishlar va ularning manbalari", "Failed sign-ins and where they come from", "Неудачные входы и их источники"),
        "security",
        ["auth"],
        [
            *_kpis(
                (T("Muvaffaqiyatsiz kirishlar", "Failed sign-ins", "Неудачные входы"), "events", "event.category:login", "count", None, BAD),
                (T("Manba manzillar", "Source addresses", "Адреса источников"), "events", "event.category:login", "unique", "source.ip", BAD),
                (T("Nishonlar", "Targets", "Цели"), "events", "event.category:login", "unique", "destination.ip", BAD),
            ),
            _p(T("Urinishlar vaqt bo‘yicha", "Attempts over time", "Попытки по времени"), (0, 4, 15, 8), "events", "area", "event.category:login", over=True),
            _p(T("Manbalar", "Sources", "Источники"), (15, 4, 9, 8), "events", "hbar", "event.category:login", by=["source.ip"], limit=8),
            _p(T("So‘nggi urinishlar", "Latest attempts", "Последние попытки"), (0, 12, 24, 8), "events", "table", "event.category:login", columns=["time", "severity", "event.name", "source.ip", "source.country", "destination.ip", "device.name"], limit=40),
        ],
    ),
    "vpn": (
        T("VPN tunnellari", "VPN monitoring", "Мониторинг VPN"),
        T("Tunnel uzilishlari va tiklanishlari (syslog)", "Tunnel drops and recoveries (syslog)", "Обрывы и восстановления туннелей (syslog)"),
        "vpn",
        ["vpn"],
        [
            *_kpis(
                (T("Uzilishlar", "Drops", "Обрывы"), "events", "event.category:vpn AND event.state:problem", "count", None, BAD),
                (T("Tiklanishlar", "Recoveries", "Восстановления"), "events", "event.category:vpn AND event.state:recovered", "count", None, {}),
                (T("Tunnellar", "Tunnels", "Туннели"), "events", "event.category:vpn", "unique", "event.subject", {}),
            ),
            _p(T("Holat o‘zgarishlari", "State changes", "Изменения состояния"), (0, 4, 15, 8), "events", "bars", "event.category:vpn", by=["event.state"], over=True),
            _p(T("Tunnellar bo‘yicha uzilish", "Drops by tunnel", "Обрывы по туннелям"), (15, 4, 9, 8), "events", "hbar", "event.category:vpn AND event.state:problem", by=["event.subject"], limit=8),
            _p(T("So‘nggi voqealar", "Latest events", "Последние события"), (0, 12, 24, 8), "events", "table", "event.category:vpn", columns=["time", "event.state", "event.name", "event.subject", "device.name", "message"], limit=40),
        ],
    ),
    "infrastructure": (
        T("Infratuzilma holati", "Infrastructure overview", "Состояние инфраструктуры"),
        T("Qurilmalar, mavjudlik va uzilishlar", "Devices, availability and outages", "Устройства, доступность и сбои"),
        "infrastructure",
        ["availability"],
        [
            *k("assets", "offline", "uptime", "alerts", "latency", "logerrors"),
            _p(T("Mavjudlik vaqt bo‘yicha", "Availability over time", "Доступность по времени"), (0, 4, 14, 8), "availability", "area", "", "percent", "device.up", over=True, unit="%"),
            _p(T("Holat", "Status", "Состояние"), (14, 4, 4, 8), "assets", "donut", "", by=["status"]),
            _p(T("Qurilma turlari", "Device types", "Типы устройств"), (18, 4, 6, 8), "assets", "hbar", "", by=["device.kind"], limit=6),
            _p(OFFLINE, (0, 12, 10, 8), "alerts", "table", "status:(open OR acknowledged)", columns=["device.name", "device.ip", "status", "alert.minutes", "time"], limit=30, all_time=True),
            _p(T("Barcha qurilmalar", "All devices", "Все устройства"), (10, 12, 14, 8), "assets", "table", "", columns=["device.name", "device.ip", "device.kind", "status", "network.latency", "location"], sort="status", limit=100),
        ],
    ),
    "network": (
        T("Tarmoq kechikishi", "Network latency", "Задержки сети"),
        T("Qurilmalargacha javob vaqti va yo‘qotishlar", "Response time and loss per device", "Время ответа и потери по устройствам"),
        "network",
        ["availability"],
        [
            *k("latency", "p95", "uptime", "offline"),
            _p(T("Kechikish, qurilmalar bo‘yicha", "Latency by device", "Задержка по устройствам"), (0, 4, 24, 9), "availability", "line", "", "avg", "network.latency", by=["device.name"], over=True, limit=6, unit="ms"),
            _p(T("Eng sekin qurilmalar", "Slowest devices", "Самые медленные"), (0, 13, 12, 7), "availability", "hbar", "", "p95", "network.latency", by=["device.name"], limit=7, unit="ms"),
            _p(T("Javobsiz tekshiruvlar", "Failed checks", "Неудачные проверки"), (12, 13, 12, 7), "availability", "hbar", "device.up:false", by=["device.name"], limit=7),
        ],
    ),
    "incidents": (
        T("Insidentlar tahlili", "Incident analytics", "Аналитика инцидентов"),
        T("Navbat, egalar va hal qilish vaqti", "Queue, owners and time to resolve", "Очередь, ответственные и время решения"),
        "soc",
        ["incident"],
        [
            *k("critical", "incidents", "resolve"),
            _p(T("Ochilgan insidentlar", "Incidents opened", "Открытые инциденты"), (0, 4, 14, 7), "incidents", "bars", "", by=["severity"], over=True),
            _p(T("Holati", "Status", "Статус"), (14, 4, 5, 7), "incidents", "donut", "", by=["status"], all_time=True),
            _p(T("Mas’ullar", "Assignees", "Ответственные"), (19, 4, 5, 7), "incidents", "hbar", "incident.active:true", by=["incident.assignee"], limit=6, all_time=True),
            _incidents((0, 11, 24, 9)),
        ],
    ),
    "risk-findings": (
        T("Zaifliklar va bartaraf etish", "Vulnerabilities and remediation", "Уязвимости и устранение"),
        T("Topilmalar, muddatlar va xavfli qurilmalar", "Findings, deadlines and risky assets", "Находки, сроки и рискованные активы"),
        "risk",
        ["vuln"],
        [
            *k("critvulns", "vulns", "overdue"),
            _p(T("Daraja bo‘yicha", "By severity", "По уровню"), (0, 4, 6, 7), "vulnerabilities", "donut", "finding.active:true", by=["severity"], all_time=True),
            _p(T("Holat bo‘yicha", "By status", "По статусу"), (6, 4, 6, 7), "vulnerabilities", "hbar", "", by=["status"], all_time=True),
            _p(T("Qurilma va daraja", "Asset by severity", "Устройство и уровень"), (12, 4, 12, 7), "vulnerabilities", "heatmap", "finding.active:true", by=["device.name", "severity"], limit=40, all_time=True),
            _p(T("Ochiq topilmalar", "Open findings", "Открытые находки"), (0, 11, 24, 9), "vulnerabilities", "table", "finding.active:true", columns=["severity", "finding.title", "finding.cve", "finding.cvss", "device.name", "finding.due", "status"], sort="severity", limit=60, all_time=True),
        ],
    ),
    "log-analytics": (
        T("Loglar tahlili", "Log analytics", "Аналитика журналов"),
        T("Syslog hajmi, manbalar va jiddiy yozuvlar", "Syslog volume, sources and severe records", "Объём syslog, источники и серьёзные записи"),
        "infrastructure",
        ["logs"],
        [
            *k("logs", "logsources", "logerrors"),
            _p(T("Hajm, daraja bo‘yicha", "Volume by severity", "Объём по уровню"), (0, 4, 16, 8), "logs", "bars", "", by=["severity"], over=True, limit=5),
            _p(T("Qurilmalar", "Devices", "Устройства"), (16, 4, 8, 8), "logs", "hbar", "", by=["device.name"], limit=8),
            _p(T("Jiddiy yozuvlar", "Severe records", "Серьёзные записи"), (0, 12, 24, 8), "logs", "table", "severity:(critical OR high)", columns=["time", "severity", "device.name", "log.app", "message"], limit=60),
        ],
    ),
    "platform-health": (
        T("Ma’lumot oqimi salomatligi", "Data ingestion health", "Состояние потоков данных"),
        T("Qaysi manba ma’lumot yuboryapti, qaysi biri jim", "Which sources deliver data and which are silent", "Какие источники передают данные, а какие молчат"),
        "platform",
        ["logs", "availability"],
        [
            *k("logs", "logsources", "uptime", "alerts"),
            _p(T("Loglar oqimi", "Log flow", "Поток журналов"), (0, 4, 12, 8), "logs", "area", "", over=True),
            _p(T("Tekshiruvlar oqimi", "Check flow", "Поток проверок"), (12, 4, 12, 8), "availability", "area", "", over=True),
            _p(T("Log manbalari", "Log sources", "Источники журналов"), (0, 12, 12, 8), "logs", "hbar", "", by=["device.name"], limit=8),
            _p(T("Hodisa ishlab chiqaruvchilari", "Event vendors", "Вендоры событий"), (12, 12, 12, 8), "events", "hbar", "", by=["vendor"], limit=8),
        ],
    ),
}  # fmt: skip


def template(key: str) -> dict | None:
    got = TEMPLATES.get(key)
    if not got:
        return None
    title, description, category, signals, panels = got
    return {
        "id": f"tpl:{key}",
        "name": title,
        "description": description,
        "category": category,
        "signals": signals,
        "layout": [{**p, "id": f"p{i}"} for i, p in enumerate(panels)],
        "settings": {"last": "24h", "refresh": 60},
    }
