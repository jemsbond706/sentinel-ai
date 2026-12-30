"""Roles, the permission matrix and the one place where an API route is tied to a permission.

Three separate ideas, never mixed:
  * professional role  -> which actions a person may do, per module (this file, enforced on every request);
  * interface mode     -> how much detail the screens show (display only, never a permission);
  * resource scope     -> which part of the organization (branches, departments) the data comes from.

Default deny: a route that no rule below names is refused, and a module or action a role does not list is
refused. `tests/test_permissions.py` fails when a new route is added without a rule.
"""

from __future__ import annotations

import re

ACTIONS = (
    "view",
    "search",
    "create",
    "edit",
    "delete",
    "export",
    "import",
    "share",
    "assign",
    "acknowledge",
    "resolve",
    "approve",
    "execute",
    "configure",
    "manage",
    "sensitive",
)
MODULES = (
    "overview",
    "dashboards",
    "discover",
    "assets",
    "topology",
    "monitoring",
    "datacenter",
    "alerts",
    "collectors",
    "siem",
    "logs",
    "incidents",
    "vulnerabilities",
    "redteam",
    "knowledge",
    "ai",
    "ai_defense",
    "automation",
    "datasources",
    "reports",
    "settings",
    "iam",
    "audit",
    "approvals",
    "agents",
)

# (method pattern, path pattern) -> (module, action). First match wins. Paths are route templates.
_RULES: list[tuple[str, str, str, str]] = [
    # Personal endpoints every member needs, whatever the role.
    ("GET", r"/inventory/access", "self", "view"),
    ("GET", r"/iam/me", "self", "view"),
    (".*", r"/telegram/.*", "self", "view"),
    ("GET", r"/features", "self", "view"),
    ("GET", r"/license", "settings", "view"),
    ("GET", r"/mail", "settings", "view"),
    (".*", r"/mail.*", "settings", "configure"),
    # Identity
    ("GET", r"/iam/audit", "audit", "view"),
    ("GET", r"/iam/.*", "iam", "view"),
    (".*", r"/iam/.*", "iam", "manage"),
    # Approvals
    ("GET", r"/approvals.*", "approvals", "view"),
    ("PUT", r"/approvals/policy", "approvals", "configure"),
    ("POST", r"/approvals/\{.*", "approvals", "approve"),
    # AI Agent Command Center: reading, running an agent, deciding a plan. Stopping needs less than resuming.
    # Control assessment: taking results out needs the right to export; statements, requests and corrective work are
    # ordinary work; whatever turns a claim into a fact (verifying, approving, accepting a risk) is a decision.
    ("GET", r"/command-center/grc/export/.*", "agents", "export"),
    ("GET", r"/command-center.*", "agents", "view"),
    (
        "POST",
        r"/command-center/grc/(assessments|attestations|applicability|findings/\{[^/]*\}/exceptions)",
        "agents",
        "execute",
    ),
    ("PUT", r"/command-center/grc/findings/\{[^/]*\}", "agents", "execute"),
    (
        "POST",
        r"/command-center/grc/(attestations/\{[^/]*\}/review|applicability/\{[^/]*\}/(decision|withdraw)|exceptions/\{[^/]*\}/(decision|revoke)|profiles/\{[^/]*\}/(review|approve))",
        "agents",
        "approve",
    ),
    ("POST", r"/command-center/director/ask", "agents", "search"),
    ("POST", r"/command-center/agents/\{[^/]*\}/runs", "agents", "execute"),
    ("POST", r"/command-center/tasks/\{[^/]*\}/cancel", "agents", "execute"),
    ("POST", r"/command-center/plans", "agents", "execute"),
    ("POST", r"/command-center/plans/\{[^/]*\}/decision", "agents", "approve"),
    ("POST", r"/command-center/control/stop", "agents", "approve"),
    (".*", r"/command-center.*", "agents", "configure"),
    # Dashboards and discovery
    ("GET", r"/dashboard/.*", "overview", "view"),
    ("POST", r"/dashboard/brief", "ai", "configure"),
    ("GET", r"/(custom-)?dashboards.*", "dashboards", "view"),
    ("POST", r"/dashboards/panels/query", "dashboards", "view"),
    (
        "POST",
        r"/dashboards/\{[^/]*\}/(favorite|view|snooze|feedback)",
        "dashboards",
        "view",
    ),
    ("POST", r"/dashboards/\{[^/]*\}/panels/.*", "dashboards", "view"),
    ("PUT", r"/dashboards/priority/weights", "dashboards", "configure"),
    ("POST", r"/dashboards/\{[^/]*\}/copy", "dashboards", "create"),
    ("POST", r"/dashboards/import", "dashboards", "import"),
    ("POST", r"/(custom-)?dashboards", "dashboards", "create"),
    ("DELETE", r"/(custom-)?dashboards.*", "dashboards", "delete"),
    (".*", r"/(custom-)?dashboards.*", "dashboards", "edit"),
    ("GET", r"/discover/.*", "discover", "view"),
    ("POST", r"/discover/export", "discover", "export"),
    ("POST", r"/discover/ask", "ai", "execute"),
    (".*", r"/discover/.*", "discover", "search"),
    # Data sources
    ("GET", r"/datasources.*", "datasources", "view"),
    ("POST", r"/datasources/\{[^/]*\}/query", "datasources", "execute"),
    ("DELETE", r"/datasources.*", "datasources", "delete"),
    (".*", r"/datasources.*", "datasources", "configure"),
    # Inventory, topology, monitoring
    ("GET", r"/inventory/audit", "audit", "view"),
    ("GET", r"/assets.*", "assets", "view"),
    ("POST", r"/assets", "assets", "create"),
    ("PUT", r"/assets.*", "assets", "edit"),
    ("DELETE", r"/assets.*", "assets", "delete"),
    ("GET", r"/discovery/audit", "audit", "view"),
    ("POST", r"/discovery", "assets", "execute"),
    ("GET", r"/systems.*", "assets", "view"),
    ("POST", r"/systems", "assets", "create"),
    ("DELETE", r"/systems.*", "assets", "delete"),
    ("GET", r"/topology", "topology", "view"),
    (".*", r"/topology/.*", "topology", "edit"),
    ("POST", r"/monitoring/alerts/.*/acknowledge", "monitoring", "acknowledge"),
    ("GET", r"/monitoring.*", "monitoring", "view"),
    (".*", r"/monitoring.*", "monitoring", "configure"),
    ("GET", r"/(live|metrics)/.*", "monitoring", "view"),
    ("GET", r"/collectors?/(audit|events)", "audit", "view"),
    ("GET", r"/collectors?", "collectors", "view"),
    (".*", r"/collectors?.*", "collectors", "configure"),
    # Data centre
    ("GET", r"/datacenter.*", "datacenter", "view"),
    ("POST", r"/datacenter/alarms/.*", "datacenter", "acknowledge"),
    (".*", r"/datacenter/sources.*", "datacenter", "configure"),
    ("PUT", r"/datacenter/equipment/\{[^/]*\}/points", "datacenter", "configure"),
    ("DELETE", r"/datacenter/\{what\}/.*", "datacenter", "delete"),
    (".*", r"/datacenter/.*", "datacenter", "edit"),
    # Alert groups and planned work
    ("GET", r"/(alert-groups|maintenance).*", "alerts", "view"),
    ("POST", r"/alert-groups/.*/(acknowledge|reopen)", "alerts", "acknowledge"),
    ("PUT", r"/alert-groups/.*/owner", "alerts", "assign"),
    ("POST", r"/alert-groups/.*/close", "alerts", "resolve"),
    (".*", r"/maintenance.*", "alerts", "configure"),
    ("GET", r"/schedule.*", "settings", "view"),
    (".*", r"/schedule.*", "settings", "configure"),
    ("GET", r"/forecasts", "datacenter", "view"),
    # Detection and response
    ("GET", r"/siem/search", "logs", "search"),
    ("GET", r"/siem/.*", "siem", "view"),
    ("GET", r"/defense/.*", "siem", "view"),
    ("GET", r"/intel/.*", "siem", "view"),
    ("POST", r"/intel/lookup", "siem", "search"),
    ("GET", r"/malware.*", "siem", "view"),
    ("POST", r"/malware/analyze", "siem", "execute"),
    ("POST", r"/malware/[^/]+/review", "ai", "execute"),
    ("GET", r"/syslog/messages", "logs", "view"),
    ("GET", r"/syslog/.*", "logs", "view"),
    (".*", r"/syslog/.*", "logs", "configure"),
    ("GET", r"/(incidents|playbooks|mitre).*", "incidents", "view"),
    ("POST", r"/incidents", "incidents", "create"),
    ("POST", r"/incidents/.*/status", "incidents", "resolve"),
    (".*", r"/incidents/.*", "incidents", "edit"),
    ("GET", r"/automation", "automation", "view"),
    ("POST", r"/automation/preview", "automation", "view"),
    (".*", r"/automation.*", "automation", "configure"),
    ("GET", r"/agent", "automation", "view"),
    (".*", r"/agent/.*", "automation", "approve"),
    # Authorized testing and findings
    ("GET", r"/vulnerabilities.*", "vulnerabilities", "view"),
    ("POST", r"/vulnerabilities", "vulnerabilities", "create"),
    ("PUT", r"/vulnerabilities/.*/assignee", "vulnerabilities", "assign"),
    (".*", r"/vulnerabilities/.*", "vulnerabilities", "resolve"),
    ("GET", r"/scope/events", "audit", "view"),
    ("POST", r"/scope/check", "redteam", "view"),
    ("POST", r"/scope/authorizations/.*/(approve|revoke)", "redteam", "approve"),
    ("DELETE", r"/scope/.*", "redteam", "delete"),
    (
        "GET",
        r"/(scope|pentest|webscans|assessment|control-audit|redteam-ai).*",
        "redteam",
        "view",
    ),
    ("POST", r"/pentest/engagements/.*/import", "redteam", "import"),
    (
        "POST",
        r"/(webscans|assessment/run|control-audit/analyze|redteam-ai)",
        "redteam",
        "execute",
    ),
    ("DELETE", r"/assessment/.*", "redteam", "delete"),
    (".*", r"/(scope|pentest|assessment)/.*", "redteam", "edit"),
    # Security intelligence
    ("GET", r"/passport/identity/candidates", "assets", "view"),
    ("GET", r"/passport/.*/export", "assets", "export"),
    ("GET", r"/passport.*", "assets", "view"),
    (".*", r"/passport/.*", "assets", "edit"),
    ("GET", r"/coverage.*", "monitoring", "view"),
    ("PUT", r"/coverage/scores/weights", "dashboards", "configure"),
    ("GET", r"/twin/graph", "assets", "view"),
    ("GET", r"/twin", "topology", "view"),
    ("POST", r"/twin/simulate", "topology", "search"),
    (".*", r"/twin/.*", "topology", "edit"),
    ("GET", r"/detections.*", "siem", "view"),
    ("POST", r"/detections/(validate|\{[^/]*\}/test)", "siem", "execute"),
    (".*", r"/detections.*", "automation", "configure"),
    # Detection Engineering Center: reading is SIEM work, writing rules is automation configuration, and
    # publishing needs the approval right (and, in the code, a different person and a passed regression).
    ("GET", r"/rule-center/(export|rules/\{[^/]*\}/download)", "siem", "export"),
    ("GET", r"/rule-center.*", "siem", "view"),
    ("POST", r"/rule-center/(validate|rules/\{[^/]*\}/test)", "siem", "execute"),
    ("POST", r"/rule-center/rules/\{[^/]*\}/approve", "automation", "approve"),
    (".*", r"/rule-center.*", "automation", "configure"),
    # Purple Team Labs: offline replays of synthetic scenarios; Red Team reports come in as imports only.
    (
        "GET",
        r"/purple-lab/(runs/\{[^/]*\}/report|imports/\{[^/]*\}/events\.csv)",
        "siem",
        "export",
    ),
    ("GET", r"/purple-lab.*", "siem", "view"),
    ("POST", r"/purple-lab/scenarios/\{[^/]*\}/runs", "siem", "execute"),
    ("POST", r"/purple-lab/runs/\{[^/]*\}/drafts", "automation", "configure"),
    ("POST", r"/purple-lab/imports", "redteam", "import"),
    # IOC catalogue
    ("GET", r"/ioc-catalog/export\.stix\.json", "siem", "export"),
    ("GET", r"/ioc-catalog.*", "siem", "view"),
    ("DELETE", r"/ioc-catalog/.*", "incidents", "delete"),
    (".*", r"/ioc-catalog.*", "incidents", "edit"),
    ("GET", r"/purple/red", "vulnerabilities", "view"),
    ("GET", r"/purple/blue", "siem", "view"),
    ("GET", r"/replay", "siem", "view"),
    ("GET", r"/evidence/.*/file", "incidents", "export"),
    ("GET", r"/assurance.*", "redteam", "view"),
    ("POST", r"/assurance/records/.*/approve", "redteam", "approve"),
    (".*", r"/assurance.*", "redteam", "edit"),
    ("GET", r"/exercises/navigator", "siem", "export"),
    ("GET", r"/exercises.*", "siem", "view"),
    ("POST", r"/exercises/scenarios/.*/rule", "automation", "configure"),
    ("POST", r"/exercises/runs/.*/approve", "incidents", "resolve"),
    (".*", r"/exercises.*", "siem", "execute"),
    ("POST", r"/investigations/.*/look", "ai", "execute"),
    ("GET", r"/investigations/.*/(report|exchange)", "incidents", "export"),
    ("GET", r"/(investigations|evidence|lessons|handovers).*", "incidents", "view"),
    (".*", r"/(investigations|evidence|lessons|handovers).*", "incidents", "edit"),
    ("GET", r"/calendar", "overview", "view"),
    (".*", r"/calendar.*", "assets", "edit"),
    ("GET", r"/engine.*", "datasources", "view"),
    ("DELETE", r"/engine/.*", "datasources", "delete"),
    (".*", r"/engine/.*", "datasources", "configure"),
    ("GET", r"/healing", "monitoring", "view"),
    ("PUT", r"/healing/policy", "approvals", "configure"),
    ("POST", r"/healing/requests/.*/decision", "approvals", "approve"),
    ("POST", r"/healing/(stop|requests)", "monitoring", "configure"),
    ("GET", r"/insight/(baseline|changes|device/.*)", "monitoring", "view"),
    ("GET", r"/insight/advice", "overview", "view"),
    ("POST", r"/insight/advice/hide", "monitoring", "acknowledge"),
    ("POST", r"/insight/(ask|explain|dashboard)", "ai", "execute"),
    ("GET", r"/briefings/.*/file", "reports", "export"),
    ("GET", r"/briefings.*", "reports", "view"),
    ("POST", r"/briefings/.*/decision", "reports", "approve"),
    ("POST", r"/briefings", "reports", "create"),
    # Knowledge and AI
    ("GET", r"/(knowledge|kb)/.*", "knowledge", "view"),
    ("POST", r"/knowledge/ask", "ai", "execute"),
    ("POST", r"/knowledge/search", "knowledge", "search"),
    (".*", r"/(knowledge|kb)/.*", "knowledge", "manage"),
    ("GET", r"/ai/audit", "audit", "view"),
    ("GET", r"/ai/.*", "ai", "view"),
    (".*", r"/ai/.*", "ai", "configure"),
    ("GET", r"/ai-defense/.*", "ai_defense", "view"),
    ("POST", r"/ai-defense/events/.*", "ai_defense", "resolve"),
    (".*", r"/ai-defense/.*", "ai_defense", "configure"),
    # Platform
    ("GET", r"/activity/resets", "audit", "view"),
    ("GET", r"/activity/integrity", "audit", "view"),
    ("GET", r"/activity", "logs", "view"),
    ("DELETE", r"/activity", "audit", "delete"),
    (".*", r"/features/.*", "settings", "configure"),
]
RULES = [
    (re.compile(m + r"\Z"), re.compile(p + r"\Z"), mod, act)
    for m, p, mod, act in _RULES
]

# Routes that filter their answer by branch/department. A person limited to some units is refused everywhere
# else: a module that cannot filter must not show them the whole organization.
SCOPE_AWARE = [
    re.compile(p + r"\Z")
    for p in (
        r"GET /inventory/access",
        r"GET /features",
        r"GET /iam/me",
        r".* /telegram/.*",
        r"GET /assets.*",
        r".* /dashboards.*",
        r".* /discover/.*",
        r"(GET|PUT) /passport(/\{asset_id\}(/export)?)?",
        r"GET /coverage(/scores)?",
        r"GET /purple/(red|blue)",
        r"GET /insight/(baseline|changes|advice|device/\{asset_id\})",
        r"POST /insight/(ask|explain|dashboard)",
        r"GET /alert-groups(/.*)?",
        r"(POST|PUT) /alert-groups/.*/(acknowledge|owner|close|reopen)",
        r"GET /datacenter(/catalog|/equipment/\{equipment_id\})?",
        r"POST /datacenter/alarms/\{alarm_id\}/acknowledge",
        r"GET /forecasts",
        # A person given some parts of the organization sees the attached units of those parts, and only reads.
        r"GET /command-center/grc/(overview|units|controls(/\{assignment_id\}/\{control_id\})?|findings|report|effectiveness|assignments|checks|profiles(/\{profile_id\})?)",
    )
]


def required(method: str, path: str) -> tuple[str, str] | None:
    for m, p, module, action in RULES:
        if m.match(method) and p.match(path):
            return module, action
    return None


def scope_aware(method: str, path: str) -> bool:
    return any(rule.match(f"{method} {path}") for rule in SCOPE_AWARE)


# ---------- roles ----------

R = ("view", "search")
RX = ("view", "search", "export")
Matrix = dict[str, tuple[str, ...]]


def _all() -> Matrix:
    return {module: ACTIONS for module in MODULES}


def _read(*modules: str, export: bool = False) -> Matrix:
    return {module: RX if export else R for module in modules}


_OPS = ("overview", "dashboards", "discover", "assets", "topology", "monitoring", "datacenter")  # fmt: skip
_SEC = ("siem", "logs", "incidents", "knowledge")
_AI_ASK = {"ai": ("view", "execute")}
_BOARDS = {
    "dashboards": (
        "view",
        "search",
        "create",
        "edit",
        "delete",
        "share",
        "export",
        "import",
    )
}
_WORK = {
    "incidents": (
        "view",
        "search",
        "create",
        "edit",
        "assign",
        "acknowledge",
        "resolve",
        "export",
    ),
    "monitoring": ("view", "search", "acknowledge"),
}
_EXEC = {
    **_read(
        "overview",
        "dashboards",
        "discover",
        "assets",
        "monitoring",
        "incidents",
        "vulnerabilities",
        "reports",
        export=True,
    ),
    **_AI_ASK,
    "approvals": ("view", "approve"),
}

# key -> (default interface mode, default workspace dashboard, matrix)
ROLES: dict[str, tuple[str, str, Matrix]] = {
    "org_admin": ("expert", "tpl:executive", _all()),
    "director": ("easy", "tpl:executive", _EXEC),
    "deputy_director": ("easy", "tpl:executive", _EXEC),
    "ciso": (
        "professional",
        "tpl:executive",
        {
            **_read(
                *_OPS,
                *_SEC,
                "vulnerabilities",
                "redteam",
                "ai_defense",
                "automation",
                "datasources",
                "reports",
                "audit",
                export=True,
            ),
            **_BOARDS,
            **_AI_ASK,
            "approvals": ("view", "approve", "configure"),
            "redteam": ("view", "search", "approve", "export"),
        },
    ),
    "soc_manager": (
        "professional",
        "tpl:soc-overview",
        {
            **_read(
                *_OPS,
                *_SEC,
                "vulnerabilities",
                "ai_defense",
                "reports",
                "audit",
                export=True,
            ),
            **_BOARDS,
            **_WORK,
            **_AI_ASK,
            "automation": ("view", "search", "approve", "configure"),
            "approvals": ("view", "approve"),
        },
    ),
    "shift_supervisor": (
        "professional",
        "tpl:soc-overview",
        {
            **_read(*_OPS, *_SEC, "reports"),
            **_WORK,
            **_AI_ASK,
            "automation": ("view", "approve"),
        },
    ),
    "monitoring_operator": (
        "professional",
        "tpl:infrastructure",
        {
            **_read(*_OPS, "siem", "logs", "knowledge"),
            "monitoring": ("view", "search", "acknowledge"),
            # Creates an incident, comments and hands it over; closing it is an analyst's decision.
            "incidents": ("view", "search", "create", "edit", "assign", "acknowledge"),
            **_AI_ASK,
        },
    ),
    "soc_l1": (
        "professional",
        "tpl:soc-overview",
        {
            **_read(*_OPS, *_SEC),
            "monitoring": ("view", "search", "acknowledge"),
            "incidents": ("view", "search", "create", "edit", "acknowledge"),
            **_AI_ASK,
        },
    ),
    "soc_l2": (
        "professional",
        "tpl:soc-overview",
        {
            **_read(*_OPS, *_SEC, "vulnerabilities", "ai_defense", export=True),
            **_WORK,
            **_AI_ASK,
            "siem": ("view", "search", "export", "execute"),
            "automation": ("view",),
        },
    ),
    "soc_l3": (
        "expert",
        "tpl:attack-analytics",
        {
            **_read(*_OPS, *_SEC, "vulnerabilities", "ai_defense", export=True),
            **_BOARDS,
            **_WORK,
            **_AI_ASK,
            "siem": ("view", "search", "export", "execute"),
            "logs": ("view", "search", "export", "sensitive"),
            "automation": ("view", "approve", "configure"),
            "ai_defense": ("view", "search", "resolve", "export"),
        },
    ),
    "blue_team": (
        "expert",
        "tpl:attack-analytics",
        {
            **_read(*_OPS, *_SEC, "vulnerabilities", "ai_defense", export=True),
            **_BOARDS,
            **_WORK,
            **_AI_ASK,
            "siem": ("view", "search", "export", "execute"),
            "automation": ("view", "configure"),
            "logs": ("view", "search", "export", "configure"),
        },
    ),
    "red_team": (
        "expert",
        "tpl:risk-findings",
        {
            **_read(
                "overview", "dashboards", "discover", "assets", "topology", "knowledge"
            ),
            **_AI_ASK,
            # Prepares and runs assessments; approving a scope is always another person's right.
            "redteam": (
                "view",
                "search",
                "create",
                "edit",
                "delete",
                "import",
                "export",
                "execute",
            ),
            "vulnerabilities": ("view", "search", "create", "export"),
        },
    ),
    "network_admin": (
        "professional",
        "tpl:network",
        {
            **_read(*_OPS, "logs", "siem", "collectors", "knowledge", "datasources"),
            **_BOARDS,
            **_AI_ASK,
            "assets": ("view", "search", "create", "edit", "execute"),
            "topology": ("view", "search", "edit"),
            "monitoring": ("view", "search", "acknowledge", "configure"),
            "collectors": ("view", "search", "configure"),
            "logs": ("view", "search", "configure"),
            "incidents": ("view", "search", "create", "edit"),
        },
    ),
    "system_admin": (
        "professional",
        "tpl:infrastructure",
        {
            **_read(
                *_OPS,
                "logs",
                "collectors",
                "knowledge",
                "vulnerabilities",
                "datasources",
            ),
            **_BOARDS,
            **_AI_ASK,
            "assets": ("view", "search", "create", "edit", "delete", "execute"),
            "monitoring": ("view", "search", "acknowledge", "configure"),
            "collectors": ("view", "search", "configure"),
            "incidents": ("view", "search", "create", "edit"),
            "vulnerabilities": ("view", "search", "resolve"),
        },
    ),
    "datacenter_engineer": (
        "professional",
        "tpl:infrastructure",
        {
            **_read(*_OPS, "logs", "collectors", "knowledge", "reports", export=True),
            **_BOARDS,
            **_AI_ASK,
            "datacenter": (
                "view",
                "search",
                "create",
                "edit",
                "delete",
                "acknowledge",
                "configure",
                "export",
            ),
            "monitoring": ("view", "search", "acknowledge"),
            "assets": ("view", "search", "create", "edit", "export"),
            "topology": ("view", "search", "edit"),
            "incidents": ("view", "search", "create", "edit"),
        },  # fmt: skip
    ),
    "database_admin": (
        "professional",
        "tpl:infrastructure",
        {
            **_read(*_OPS, "logs", "knowledge"),
            **_BOARDS,
            **_AI_ASK,
            "datasources": ("view", "search", "configure", "delete", "execute"),
        },
    ),
    "incident_responder": (
        "expert",
        "tpl:incidents",
        {
            **_read(*_OPS, *_SEC, "vulnerabilities", export=True),
            **_WORK,
            **_AI_ASK,
            "automation": ("view", "approve"),
            "siem": ("view", "search", "export", "execute"),
        },
    ),
    "forensics": (
        "expert",
        "tpl:log-analytics",
        {
            **_read("overview", "dashboards", "discover", "assets", *_SEC, export=True),
            **_AI_ASK,
            "siem": ("view", "search", "export", "execute"),
            "logs": ("view", "search", "export", "sensitive"),
            "incidents": ("view", "search", "edit", "export"),
        },
    ),
    "threat_intel": (
        "expert",
        "tpl:attack-analytics",
        {
            **_read(
                "overview",
                "dashboards",
                "discover",
                *_SEC,
                "vulnerabilities",
                export=True,
            ),
            **_BOARDS,
            **_AI_ASK,
        },
    ),
    "vuln_manager": (
        "professional",
        "tpl:risk-findings",
        {
            **_read(
                "overview",
                "dashboards",
                "discover",
                "assets",
                "redteam",
                "knowledge",
                "reports",
                export=True,
            ),
            **_AI_ASK,
            "vulnerabilities": (
                "view",
                "search",
                "create",
                "edit",
                "assign",
                "resolve",
                "export",
                "import",
            ),
        },
    ),
    "auditor": (
        "professional",
        "tpl:risk-findings",
        {
            **_read(*[m for m in MODULES if m not in ("ai", "settings")], export=True),
            "iam": ("view", "search"),
            "datasources": ("view", "search"),
        },
    ),
    "ai_admin": (
        "expert",
        "tpl:platform-health",
        {
            **_read("overview", "dashboards", "discover"),
            "ai": ("view", "search", "execute", "configure", "manage"),
            "ai_defense": ("view", "search", "resolve", "configure"),
            "knowledge": ("view", "search", "manage"),
        },
    ),
    "report_manager": (
        "professional",
        "tpl:executive",
        {
            **_read(
                "overview",
                "discover",
                "assets",
                "incidents",
                "vulnerabilities",
                export=True,
            ),
            **_BOARDS,
            "reports": ("view", "search", "create", "edit", "export", "share"),
        },
    ),
    # Same rights the pre-existing `viewer` membership always had.
    "viewer": (
        "professional",
        "tpl:executive",
        {
            **_read(
                *[
                    m
                    for m in MODULES
                    if m not in ("iam", "approvals", "settings", "audit")
                ]
            ),
            **_AI_ASK,
            "siem": ("view", "search", "execute"),
        },
    ),
    "guest": ("easy", "tpl:executive", _read("overview", "dashboards")),
}


# The command center: who may read it, run an agent (execute), decide a proposal or stop everything (approve).
# Resuming, the mode and switching an agent off are `configure`, which only the administrator has.
_COMMAND = {
    **dict.fromkeys(("director", "deputy_director"), ("view", "search", "approve")),
    "ciso": ("view", "search", "approve", "export"),
    "soc_manager": ("view", "search", "execute", "approve"),
    **dict.fromkeys(("shift_supervisor", "soc_l2", "soc_l3", "blue_team", "incident_responder", "network_admin", "system_admin", "datacenter_engineer", "ai_admin"), ("view", "search", "execute")),
    **dict.fromkeys(("soc_l1", "monitoring_operator", "red_team", "vuln_manager", "threat_intel", "forensics", "database_admin", "report_manager"), ("view", "search")),
}  # fmt: skip
for _key, _rights in _COMMAND.items():
    ROLES[_key][2]["agents"] = _rights


def _alerts(matrix: Matrix) -> tuple[str, ...]:
    """Alert groups stand on incidents, monitoring and the data centre: nobody can do more to a group than to those."""
    has = lambda action, *modules: any(action in matrix.get(m, ()) for m in modules)  # noqa: E731
    if not has("view", "siem", "monitoring", "datacenter", "incidents"):
        return ()
    out = ["view", "search"]
    if has("acknowledge", "incidents", "monitoring", "datacenter"):
        out.append("acknowledge")
    if has("assign", "incidents"):
        out.append("assign")
    if has("resolve", "incidents") or has("configure", "datacenter"):
        out.append("resolve")
    if has("configure", "monitoring", "datacenter"):
        out.append("configure")
    return tuple(out)


for _role in ROLES.values():
    if "alerts" not in _role[2] and _alerts(_role[2]):
        _role[2]["alerts"] = _alerts(_role[2])


def clean_matrix(value: dict) -> dict[str, list[str]]:
    """Validate a custom role's matrix. Raises ValueError on anything unknown."""
    if not isinstance(value, dict) or not value:
        raise ValueError("empty")
    out: dict[str, list[str]] = {}
    for module, actions in value.items():
        if module not in MODULES or not isinstance(actions, list):
            raise ValueError(f"module:{module}")
        if any(a not in ACTIONS for a in actions):
            raise ValueError(f"action:{module}")
        picked = [a for a in ACTIONS if a in actions]
        # An action without `view` would be a right to change something one cannot see.
        if picked and "view" not in picked:
            picked.insert(0, "view")
        if picked:
            out[module] = picked
    return out


def matrix_of(
    role_key: str | None, legacy: str, custom: dict | None
) -> dict[str, frozenset[str]]:
    """Effective matrix. An unknown role key grants nothing."""
    if custom is not None:
        return {m: frozenset(a) for m, a in custom.items() if m in MODULES}
    key = role_key or ("org_admin" if legacy == "admin" else "viewer")
    role = ROLES.get(key)
    return {m: frozenset(a) for m, a in role[2].items()} if role else {}


def restrict(
    matrix: dict[str, frozenset[str]],
    modules: list[str] | None,
    allow_export: bool,
    allow_ai: bool,
) -> dict[str, frozenset[str]]:
    """Per-person limits only ever take rights away."""
    out = {m: a for m, a in matrix.items() if modules is None or m in modules}
    if not allow_ai:
        out.pop("ai", None)
    if not allow_export:
        out = {m: a - {"export"} for m, a in out.items()}
    return out


WORKSPACES = ("system", "blue", "red", "ai")
# The fifth direction has no dashboards of its own kind, so it is not in the list above: it is the `agents` module.
COMMAND = "command"
# Modules that belong to a workspace. The rest (dashboards, discover, assets, people...) serve all four.
WORKSPACE_OF = {
    "monitoring": {"system"},
    "topology": {"system"},
    "datacenter": {"system"},
    "alerts": {"system", "blue"},
    "collectors": {"system"},
    "logs": {"system", "blue"},
    "siem": {"blue"},
    "incidents": {"blue"},
    "automation": {"blue"},
    "redteam": {"red"},
    "vulnerabilities": {"red"},
    "ai": {"ai"},
    "ai_defense": {"ai"},
    "knowledge": {"ai", "blue", "red"},
    "agents": {"command"},
}


def within_workspaces(
    matrix: dict[str, frozenset[str]], allowed: list[str] | None
) -> dict[str, frozenset[str]]:
    """Without a workspace a person has none of its modules, whatever the role says."""
    if allowed is None:
        return matrix
    kept = {
        m: a
        for m, a in matrix.items()
        if m not in WORKSPACE_OF or WORKSPACE_OF[m] & set(allowed)
    }
    # The assistant is a tool of every workspace: it answers from what the person may see there. The AI workspace
    # itself (models, requests, settings) stays closed.
    if "ai" not in kept and "execute" in matrix.get("ai", ()):
        kept["ai"] = frozenset({"execute"})
    return kept


def workspaces_of(matrix: dict[str, frozenset[str]]) -> list[str]:
    """Workspaces with something to see: each needs one of its own leading modules."""
    lead = {
        "system": ("monitoring",),
        "blue": ("siem", "incidents"),
        "red": ("redteam", "vulnerabilities"),
        "ai": ("ai", "ai_defense"),
        COMMAND: ("agents",),
    }
    return [
        w
        for w, modules in lead.items()
        if any("view" in matrix.get(m, ()) for m in modules)
    ]


def covers(mine: dict, theirs: dict) -> bool:
    """Whether every right in `theirs` is also in `mine` (nobody can hand out more than they have)."""
    return all(
        set(actions) <= set(mine.get(module, ())) for module, actions in theirs.items()
    )
