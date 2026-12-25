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


def _m(title, box, series, viz, **extra) -> dict:
    """A panel over the organization's own Prometheus."""
    x, y, w, h = box
    return {
        "type": "metrics",
        "title": title,
        "series": series,
        "viz": viz,
        "x": x,
        "y": y,
        "w": w,
        "h": h,
        **extra,
    }


def _advice(box) -> dict:
    x, y, w, h = box
    return {
        "type": "advice",
        "title": T("AI tavsiyalari", "AI recommendations", "Рекомендации AI"),
        "viz": "advice",
        "x": x,
        "y": y,
        "w": w,
        "h": h,
    }


def _five(*items) -> list[dict]:
    """The five figures at the top of a workspace: (panel without a place)."""
    widths = (5, 5, 5, 5, 4)
    return [
        {**p, "x": sum(widths[:i]), "y": 0, "w": widths[i], "h": 3}
        for i, p in enumerate(items)
    ]


def _s(title, dataset, query="", metric="count", field=None, **extra) -> dict:
    return _p(title, (0, 0, 4, 4), dataset, "stat", query, metric, field, **extra)


ACTIVE_ALERTS = T("Faol alertlar", "Active alerts", "Активные оповещения")
TRAFFIC = T("Tarmoq trafigi", "Network traffic", "Сетевой трафик")
CPU_RAM = T("CPU va RAM", "CPU and RAM", "CPU и RAM")
LOAD = T("Server yuklamasi", "Server load", "Загрузка серверов")
CRITICAL = T("Kritik", "Critical", "Критические")
AI_TIME = T("AI javob vaqti", "AI response time", "Время ответа AI")

# key -> (title, description, category, signals (first is the main one), panels)
TEMPLATES: dict[str, tuple[dict, dict, str, list[str], list[dict]]] = {
    "system-main": (
        T("Tizim monitoringi", "System monitoring", "Мониторинг систем"),
        T("Qurilmalar, tarmoq va serverlar bitta ekranda", "Devices, network and servers on one screen", "Устройства, сеть и серверы на одном экране"),
        "infrastructure",
        ["availability", "vpn", "logs"],
        [
            *_five(
                _s(T("Qurilmalar", "Devices", "Устройства"), "assets", icon="layers", tint="blue"),
                _s(T("Online", "Online", "В сети"), "assets", "status:online", **UP, icon="monitor", tint="teal"),
                _s(T("Offline", "Offline", "Не в сети"), "assets", "status:offline", good="down", warn=1, critical=3, icon="alert", tint="amber"),
                _s(T("VPN", "VPN", "VPN"), "tunnels", "", "percent", "tunnel.up", unit="ratio", all_time=True, good="up", warn=100, icon="shieldalert", tint="red"),
                _s(T("Uzluksizlik", "Uptime", "Доступность"), "availability", "", "percent", "device.up", good="up", unit="%", warn=99, critical=95, icon="activity", tint="blue"),
            ),
            _m(TRAFFIC, (0, 3, 14, 7), "traffic", "area", unit="bps"),
            _p(T("Filiallar holati", "Branch status", "Состояние филиалов"), (14, 3, 10, 7), "availability", "state", "", "percent", "device.up", by=["site"], over=True, limit=8, ascending=True, unit="%"),
            _m(CPU_RAM, (0, 10, 14, 7), "cpu_ram", "area", unit="%"),
            _m(LOAD, (14, 10, 10, 7), "servers", "hbar", unit="%"),
            _p(ACTIVE_ALERTS, (0, 17, 24, 7), "alerts", "table", "status:(open OR acknowledged)", columns=["time", "severity", "device.name", "alert.event", "status"], sort="time", limit=10, all_time=True),
        ],
    ),
    "blue-main": (
        T("SOC", "SOC", "SOC"),
        T("Hodisalar, alertlar va incidentlar bitta ekranda", "Events, alerts and incidents on one screen", "События, оповещения и инциденты на одном экране"),
        "soc",
        ["attack", "incident"],
        [
            *_five(
                _s(T("Hodisalar", "Events", "События"), "events", icon="layers", tint="blue"),
                _s(T("Alertlar", "Alerts", "Оповещения"), "soc_alerts", **BAD, icon="bell", tint="teal"),
                _s(T("Incidentlar", "Incidents", "Инциденты"), "incidents", "incident.active:true", **NOW, warn=1, icon="alert", tint="amber"),
                _s(CRITICAL, "incidents", "incident.active:true AND severity:critical", **NOW, critical=1, icon="shieldalert", tint="red"),
                _s(T("Tahlilda", "Investigating", "В работе"), "incidents", "status:investigating", **NOW, icon="search", tint="blue"),
            ),
            _p(T("Hodisalar dinamikasi", "Events over time", "Динамика событий"), (0, 3, 14, 7), "events", "bars", "", by=["severity"], over=True, limit=5),
            _advice((14, 3, 10, 7)),
            _p(T("Trafik geografiyasi", "Traffic geography", "География трафика"), (0, 10, 14, 7), "events", "map", ATT, by=["source.country"], limit=60),
            _p(T("Top manbalar", "Top sources", "Топ источников"), (14, 10, 10, 7), "events", "hbar", ATT, by=["source.ip"], limit=5),
            _p(ACTIVE_ALERTS, (0, 17, 24, 7), "soc_alerts", "table", "", columns=["time", "severity", "device.name", "event.name", "source.ip", "alert.events", "alert.state"], sort="severity", limit=10),
        ],
    ),
    "red-main": (
        T("Xavfsizlik auditlari", "Security audits", "Аудиты безопасности"),
        T("Auditlar, topilmalar va tuzatish rejasi", "Audits, findings and the remediation plan", "Аудиты, находки и план устранения"),
        "risk",
        ["vuln", "overdue"],
        [
            *_five(
                _s(T("Auditlar", "Audits", "Аудиты"), "audits", all_time=True, icon="clipboard", tint="red"),
                _s(T("Ochiq topilmalar", "Open findings", "Открытые находки"), "vulnerabilities", "finding.active:true", **NOW, warn=1, icon="search", tint="blue"),
                _s(CRITICAL, "vulnerabilities", "finding.active:true AND severity:critical", **NOW, critical=1, icon="shieldalert", tint="red"),
                _s(T("Tuzatildi", "Fixed", "Устранено"), "vulnerabilities", "status:fixed", all_time=True, good="up", icon="check", tint="green"),
                _s(T("Muddati o‘tgan", "Overdue", "Просрочено"), "vulnerabilities", "finding.overdue:true", **NOW, critical=1, icon="clock", tint="amber"),
            ),
            _p(T("Topilmalar dinamikasi", "Findings over time", "Динамика находок"), (0, 3, 14, 7), "vulnerabilities", "bars", "", by=["severity"], over=True, limit=5),
            _p(T("Xavf darajasi", "Risk level", "Уровень риска"), (14, 3, 10, 7), "vulnerabilities", "donut", "finding.active:true", by=["severity"], all_time=True),
            _p(T("Auditlar bajarilishi", "Audit completion", "Выполнение аудитов"), (0, 10, 14, 7), "audits", "progress", "", "percent", "audit.done", by=["audit.kind"], all_time=True, unit="%"),
            _advice((14, 10, 10, 7)),
            _p(T("Tuzatish rejasi", "Remediation plan", "План устранения"), (0, 17, 24, 7), "vulnerabilities", "table", "finding.active:true", columns=["device.name", "finding.title", "severity", "finding.assignee", "finding.due", "status"], sort="severity", limit=10, all_time=True),
        ],
    ),
    "ai-main": (
        T("AI markazi", "AI center", "Центр AI"),
        T("Modellar, agentlar va so‘rovlar bitta ekranda", "Models, agents and requests on one screen", "Модели, агенты и запросы на одном экране"),
        "ai",
        ["ai_errors", "ai_threats", "ai_agents"],
        [
            *_five(
                _s(T("Modellar", "Models", "Модели"), "ai_models", icon="layers", tint="purple"),
                _s(T("Faol agentlar", "Active agents", "Активные агенты"), "ai_agents", "status:approved", icon="bot", tint="teal"),
                _s(T("So‘rovlar", "Requests", "Запросы"), "ai_requests", icon="chat", tint="amber"),
                _s(T("Javob vaqti", "Response time", "Время ответа"), "ai_requests", "", "avg", "ai.duration", unit="ms", good="down", icon="bolt", tint="red"),
                _m(T("GPU", "GPU", "GPU"), (0, 0, 4, 4), "gpu", "stat", unit="%", icon="cpu", tint="purple"),
            ),
            _p(T("So‘rovlar dinamikasi", "Requests over time", "Динамика запросов"), (0, 3, 14, 7), "ai_requests", "bars", "", by=["ai.outcome"], over=True, limit=2),
            _m(T("Resurslar", "Resources", "Ресурсы"), (14, 3, 10, 7), "resources",
                "progress", unit="%"),
            _p(AI_TIME, (0, 10, 14, 7), "ai_requests", "line", "ai.ok:true", "latency", "ai.duration", over=True, unit="ms"),
            _p(T("Agentlar holati", "Agent status", "Состояние агентов"), (14, 10, 10, 7), "ai_agents", "table", "", columns=["agent.name", "status", "ai.requests", "agent.last"], sort="ai.requests", limit=20),
            _p(T("AI modellari", "AI models", "Модели AI"), (0, 17, 24, 7), "ai_models", "table", "", columns=["ai.model", "ai.origin", "ai.requests", "ai.duration", "ai.outcome"], sort="ai.requests", limit=10),
        ],
    ),
    "ai-performance": (
        T("Model samaradorligi", "Model performance", "Производительность моделей"),
        T("Javob vaqti, tokenlar va xatolar", "Response time, tokens and errors", "Время ответа, токены и ошибки"),
        "ai",
        ["ai_errors"],
        [
            *_five(
                _s(T("So‘rovlar", "Requests", "Запросы"), "ai_requests"),
                _s(T("Muvaffaqiyat", "Success rate", "Успешность"), "ai_requests", "", "percent", "ai.ok", unit="%", good="up", warn=95, critical=80),
                _s(T("Xatolar", "Errors", "Ошибки"), "ai_requests", "ai.outcome:error", good="down", warn=1),
                _s(T("P95 javob vaqti", "P95 response time", "P95 времени ответа"), "ai_requests", "", "p95", "ai.duration", unit="ms", good="down"),
                _s(T("Tokenlar", "Tokens", "Токены"), "ai_requests", "", "sum", "ai.tokens"),
            ),
            _p(AI_TIME, (0, 3, 14, 7), "ai_requests", "line", "ai.ok:true", "latency", "ai.duration", over=True, unit="ms"),
            _p(T("Model bo‘yicha o‘rtacha vaqt", "Average time by model", "Среднее время по моделям"), (14, 3, 10, 7), "ai_requests", "hbar", "ai.ok:true", "avg", "ai.duration", by=["ai.model"], limit=8, unit="ms"),
            _p(T("Tokenlar vaqt bo‘yicha", "Tokens over time", "Токены по времени"), (0, 10, 14, 7), "ai_requests", "area", "", "sum", "ai.tokens", over=True),
            _p(T("Xato sabablari", "Error reasons", "Причины ошибок"), (14, 10, 10, 7), "ai_requests", "hbar", "ai.outcome:error", by=["ai.error"], limit=8),
        ],
    ),
    "ai-requests": (
        T("AI so‘rovlari", "AI requests", "Запросы AI"),
        T("Kim, qaysi model va qanday natija. Matnlar saqlanmaydi", "Who, which model and what outcome. Texts are not stored", "Кто, какая модель и результат. Тексты не хранятся"),
        "ai",
        ["ai_errors"],
        [
            _p(T("So‘rovlar dinamikasi", "Requests over time", "Динамика запросов"), (0, 0, 16, 8), "ai_requests", "bars", "", by=["ai.outcome"], over=True, limit=2),
            _p(T("Foydalanuvchilar", "People", "Пользователи"), (16, 0, 8, 8), "ai_requests", "hbar", "", by=["user.name"], limit=8),
            _p(T("So‘nggi so‘rovlar", "Latest requests", "Последние запросы"), (0, 8, 24, 12), "ai_requests", "table", "", columns=["time", "ai.model", "ai.operation", "ai.outcome", "ai.duration", "ai.tokens", "user.name"], sort="time", limit=20),
        ],
    ),
    "ai-resources": (
        T("Resurslar va GPU", "Resources and GPU", "Ресурсы и GPU"),
        T("GPU, VRAM, CPU va RAM (Prometheus)", "GPU, VRAM, CPU and RAM (Prometheus)", "GPU, VRAM, CPU и RAM (Prometheus)"),
        "ai",
        ["ai_errors"],
        [
            _m(T("Resurslar", "Resources", "Ресурсы"), (0, 0, 16, 10), "resources", "line", unit="%"),
            _m(LOAD, (16, 0, 8, 10), "servers", "hbar", unit="%"),
            _m(T("GPU qurilmalari", "GPU devices", "Устройства GPU"), (0, 10, 12, 10), "gpus", "table"),
            _m(T("Serverlar", "Servers", "Серверы"), (12, 10, 12, 10), "servers", "table"),
        ],
    ),
    "ai-threats": (
        T("AI himoyasi", "AI defense", "Защита AI"),
        T("AI firewall aniqlagan tahdidlar", "Threats the AI firewall found", "Угрозы, найденные AI firewall"),
        "ai",
        ["ai_threats"],
        [
            _p(T("Tahdidlar dinamikasi", "Threats over time", "Динамика угроз"), (0, 0, 14, 8), "ai_events", "bars", "", by=["severity"], over=True, limit=4),
            _p(T("Turlar", "Types", "Типы"), (14, 0, 10, 8), "ai_events", "hbar", "", by=["event.category"], limit=8),
            _p(T("So‘nggi tahdidlar", "Latest threats", "Последние угрозы"), (0, 8, 24, 12), "ai_events", "table", "", columns=["time", "severity", "event.name", "event.category", "event.action", "status"], sort="time", limit=20),
        ],
    ),
    "remediation": (
        T("Tuzatish rejasi", "Remediation plan", "План устранения"),
        T("Kim, nimani va qachongacha tuzatadi", "Who fixes what, and by when", "Кто, что и к какому сроку исправляет"),
        "risk",
        ["overdue"],
        [
            *_five(
                _s(T("Muddati o‘tgan", "Overdue", "Просрочено"), "vulnerabilities", "finding.overdue:true", **NOW, critical=1),
                _s(T("Mas’ulsiz", "No owner", "Без ответственного"), "vulnerabilities", "finding.active:true AND NOT finding.assignee:*", **NOW, warn=1),
                _s(T("Jarayonda", "In progress", "В работе"), "vulnerabilities", "status:in_progress", all_time=True),
                _s(T("Tuzatildi", "Fixed", "Устранено"), "vulnerabilities", "status:fixed", all_time=True, good="up"),
                _s(T("Yopilgan ulush", "Closed share", "Доля закрытых"), "vulnerabilities", "", "percent", "finding.closed", all_time=True, unit="%", good="up"),
            ),
            _p(T("Mas’ullar bo‘yicha", "By owner", "По ответственным"), (0, 3, 12, 6), "vulnerabilities", "hbar", "finding.active:true", by=["finding.assignee"], limit=8, all_time=True),
            _p(T("Qurilmalarda yopilgan ulush", "Closed share by asset", "Доля закрытых по устройствам"), (12, 3, 12, 6), "vulnerabilities", "progress", "", "percent", "finding.closed", by=["device.name"], limit=8, all_time=True, unit="%", ascending=True),
            _p(T("Reja", "Plan", "План"), (0, 9, 24, 9), "vulnerabilities", "table", "finding.active:true", columns=["device.name", "finding.title", "severity", "finding.assignee", "finding.due", "status"], sort="finding.due", ascending=True, limit=20, all_time=True),
        ],
    ),
    "ownership": (
        T("Topilmalar mas’uliyati", "Finding ownership", "Ответственность за находки"),
        T("Mas’uli yo‘q ochiq topilmalar", "Open findings nobody owns", "Открытые находки без ответственного"),
        "risk",
        ["unowned"],
        [
            _p(T("Mas’ulsiz, daraja bo‘yicha", "No owner, by severity", "Без ответственного, по уровню"), (0, 0, 8, 8), "vulnerabilities", "donut", "finding.active:true AND NOT finding.assignee:*", by=["severity"], all_time=True),
            _p(T("Mas’ulsiz, qurilma bo‘yicha", "No owner, by asset", "Без ответственного, по устройствам"), (8, 0, 16, 8), "vulnerabilities", "hbar", "finding.active:true AND NOT finding.assignee:*", by=["device.name"], limit=8, all_time=True),
            _p(T("Mas’ul kutayotgan topilmalar", "Findings waiting for an owner", "Находки, ждущие ответственного"), (0, 8, 24, 12), "vulnerabilities", "table", "finding.active:true AND NOT finding.assignee:*", columns=["severity", "device.name", "finding.title", "finding.due", "status"], sort="severity", limit=20, all_time=True),
        ],
    ),
    "audits": (
        T("Auditlar tarixi", "Audit history", "История аудитов"),
        T("Pentest, nazorat auditi va veb skanerlar", "Pentests, control audits and web scans", "Пентесты, аудит контролей и веб-сканы"),
        "risk",
        ["vuln"],
        [
            _p(T("Turlari", "Types", "Типы"), (0, 0, 7, 8), "audits", "donut", "", by=["audit.kind"], all_time=True),
            _p(T("Holati", "Status", "Статус"), (7, 0, 7, 8), "audits", "hbar", "", by=["status"], all_time=True, limit=8),
            _p(T("Oylar bo‘yicha", "Over time", "По времени"), (14, 0, 10, 8), "audits", "bars", "", by=["audit.kind"], over=True, all_time=True, limit=3),
            _p(T("Barcha auditlar", "All audits", "Все аудиты"), (0, 8, 24, 12), "audits", "table", "", columns=["time", "audit.kind", "audit.name", "status", "audit.lead", "audit.score"], sort="time", limit=20, all_time=True),
        ],
    ),
    "servers": (
        T("Serverlar", "Servers", "Серверы"),
        T("CPU, RAM va disk (Prometheus)", "CPU, RAM and disk (Prometheus)", "CPU, RAM и диск (Prometheus)"),
        "infrastructure",
        ["availability"],
        [
            _m(CPU_RAM, (0, 0, 14, 9), "cpu_ram", "line", unit="%"),
            _m(LOAD, (14, 0, 10, 9), "servers", "hbar", unit="%"),
            _m(T("Barcha serverlar", "All servers", "Все серверы"), (0, 9, 24, 11), "servers", "table"),
        ],
    ),
    "interfaces": (
        T("Interfeyslar", "Interfaces", "Интерфейсы"),
        T("Server interfeyslari: holat, tezlik va xatolar", "Server interfaces: state, rate and errors", "Интерфейсы серверов: состояние, скорость, ошибки"),
        "network",
        ["availability"],
        [
            _m(TRAFFIC, (0, 0, 24, 8), "traffic", "area", unit="bps"),
            _m(T("Interfeyslar", "Interfaces", "Интерфейсы"), (0, 8, 24, 12), "interfaces", "table"),
        ],
    ),
    "storage": (
        T("Storage", "Storage", "Хранилище"),
        T("Disklar bandligi va bo‘sh joy", "Disk usage and free space", "Заполнение дисков"),
        "infrastructure",
        ["availability"],
        [_m(T("Storage", "Storage", "Хранилище"), (0, 0, 24, 18), "storage", "table")],
    ),
    "hardware": (
        T("Hardware Health", "Hardware health", "Состояние оборудования"),
        T("Sensorlar harorati", "Sensor temperatures", "Температура датчиков"),
        "infrastructure",
        ["availability"],
        [_m(T("Hardware Health", "Hardware health", "Состояние оборудования"), (0, 0, 24, 18), "hardware", "table")],
    ),
    "services": (
        T("Xizmatlar", "Services", "Службы"),
        T("systemd xizmatlari holati", "systemd service state", "Состояние служб systemd"),
        "infrastructure",
        ["availability"],
        [_m(T("Xizmatlar", "Services", "Службы"), (0, 0, 24, 18), "services", "table")],
    ),
    "containers": (
        T("Containers", "Containers", "Контейнеры"),
        T("Konteynerlar yuklamasi (cAdvisor)", "Container load (cAdvisor)", "Нагрузка контейнеров (cAdvisor)"),
        "infrastructure",
        ["availability"],
        [_m(T("Containers", "Containers", "Контейнеры"), (0, 0, 24, 18), "containers", "table")],
    ),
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
    "attack-bars": (
        T("Hujumlar 3D", "Attacks in 3D", "Атаки в 3D"),
        T("Balandlik hodisalar sonini bildiradi, har ustunda raqami yozilgan", "Height is the number of events; the figure stands on every bar", "Высота означает число событий, на каждом столбце указана цифра"),
        "security",
        ["attack", "3d"],
        [
            *k("attacks", "attackers", "severe"),
            _p(T("Davlat va daraja", "Country by severity", "Страна и уровень"), (0, 4, 12, 13), "events", "bars3d", ATT, by=["source.country", "severity"], limit=50),
            _p(T("Qurilma va daraja", "Device by severity", "Устройство и уровень"), (12, 4, 12, 13), "events", "bars3d", ATT, by=["device.name", "severity"], limit=50),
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


# Which workspaces offer each ready dashboard. The first one listed is its home.
WORKSPACES: dict[str, tuple[str, ...]] = {
    **dict.fromkeys(
        ("system-main", "infrastructure", "network", "vpn", "servers", "interfaces", "storage", "hardware",
         "services", "containers", "platform-health", "executive"), ("system",)),
    **dict.fromkeys(
        ("blue-main", "soc-overview", "attack-analytics", "attack-bars", "threat-geography", "authentication", "incidents"), ("blue",)),
    **dict.fromkeys(("red-main", "risk-findings", "remediation", "ownership", "audits"), ("red",)),
    **dict.fromkeys(("ai-main", "ai-performance", "ai-requests", "ai-resources", "ai-threats"), ("ai",)),
    "log-analytics": ("system", "blue"),
}  # fmt: skip
WORKSPACES["vpn"] = ("system", "blue")
WORKSPACES["executive"] = ("system", "blue", "red")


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
        "workspaces": list(WORKSPACES[key]),
        "workspace": WORKSPACES[key][0],
        "overview": key
        in ("executive", "system-main", "blue-main", "red-main", "ai-main"),
        "layout": [{**p, "id": f"p{i}"} for i, p in enumerate(panels)],
        "settings": {"last": "24h", "refresh": 60},
    }
