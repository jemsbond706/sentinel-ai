"""AI analysis for incidents and the security posture.

Two providers:
- builtin: deterministic expert templates. Always available, offline, no model.
- ollama: a local model served by Ollama (OLLAMA_URL, OLLAMA_MODEL). Only private
  or loopback hosts are allowed unless OLLAMA_ALLOW_REMOTE=true, so incident data
  stays inside the organization. Output is advisory; AI never changes devices.
"""

import json
import os
import socket
from ipaddress import ip_address
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

MITRE_NAMES = {
    "T1110": "Brute Force",
    "T1046": "Network Service Discovery",
    "T1190": "Exploit Public-Facing Application",
    "T1071": "Application Layer Protocol (C2)",
    "T1562": "Impair Defenses",
    "T1595": "Active Scanning",
}

TEMPLATES = {
    "auth_bruteforce": {
        "uz": (
            "{source} manzilidan qisqa vaqt ichida {count} ta muvaffaqiyatsiz kirish urinishi qayd etildi.",
            "Bu parolni taxmin qilish (brute force) hujumiga xos. Muvaffaqiyatli kirish bo‘lsa, qurilma nazorati yo‘qotilishi mumkin.",
            [
                "Manba IP’ni firewall’da vaqtincha bloklang yoki boshqaruv portlarini faqat ishonchli tarmoqqa oching.",
                "Shu manbadan muvaffaqiyatli kirish bo‘lgan-bo‘lmaganini Loglar sahifasida tekshiring.",
                "Administrator parollarini almashtiring, MFA yoki kalit bilan kirishni yoqing.",
                "Hisobni bloklash (lockout) siyosatini yoqing.",
            ],
        ),
        "en": (
            "{count} failed login attempts were recorded from {source} in a short time.",
            "This matches password guessing (brute force). A successful login could give the attacker control of the device.",
            [
                "Temporarily block the source IP or restrict management ports to trusted networks.",
                "Check the Logs page for any successful login from this source.",
                "Rotate administrator passwords and enable MFA or key-based login.",
                "Enable an account lockout policy.",
            ],
        ),
    },
    "port_scan": {
        "uz": (
            "{source} manzilidan {count} ta bloklangan ulanish urinishi qayd etildi.",
            "Bu odatda port skanerlash — hujumchi ochiq servislarni qidirmoqda. Firewall to‘sib turibdi, ammo bu razvedka bosqichi.",
            [
                "Manba IP’ni bloklash ro‘yxatiga (IOC) qo‘shing.",
                "“Hujum yuzasi” sahifasida tashqariga ochiq portlarni tekshiring.",
                "Firewall’da GeoIP yoki rate-limit qoidalarini ko‘rib chiqing.",
            ],
        ),
        "en": (
            "{count} blocked connection attempts came from {source}.",
            "This usually indicates port scanning — reconnaissance for open services. The firewall is blocking it.",
            [
                "Add the source IP to the indicator (IOC) list.",
                "Review exposed ports on the Attack surface page.",
                "Consider GeoIP or rate-limit rules on the firewall.",
            ],
        ),
    },
    "ips_threat": {
        "uz": (
            "Firewall/IPS {source} bilan bog‘liq {count} ta tahdidni aniqladi.",
            "IPS imzosi ekspluatatsiya, zararli dastur yoki shubhali trafikka mos kelgan.",
            [
                "Tahdid nomi va maqsad qurilmani Loglar sahifasida aniqlang.",
                "Maqsad qurilmada yangilanishlar o‘rnatilganini tekshiring.",
                "Agar ruxsat berilgan bo‘lsa (allow), qurilmani izolyatsiya qilib tekshiring.",
            ],
        ),
        "en": (
            "The firewall/IPS detected {count} threat event(s) involving {source}.",
            "An IPS signature matched exploitation, malware or suspicious traffic.",
            [
                "Identify the signature and target on the Logs page.",
                "Make sure the target is patched.",
                "If traffic was allowed, isolate and inspect the target.",
            ],
        ),
    },
    "ioc_match": {
        "uz": (
            "Ma’lum xavfli indikator {source} trafik yoki loglarda {count} marta uchradi.",
            "Indikatorlar ro‘yxatidagi manzil bilan aloqa — kompromatsiya yoki zararli serverga ulanish belgisi bo‘lishi mumkin.",
            [
                "Aloqa qilgan ichki qurilmani aniqlang va tarmoqdan ajrating.",
                "Qurilmani antivirus/EDR bilan tekshiring.",
                "Indikatorni firewall’da bloklang.",
            ],
        ),
        "en": (
            "Known bad indicator {source} appeared {count} time(s) in traffic or logs.",
            "Contact with a listed indicator may mean compromise or a connection to a malicious server.",
            [
                "Identify the internal host involved and isolate it.",
                "Scan the host with antivirus/EDR.",
                "Block the indicator on the firewall.",
            ],
        ),
    },
    "config_change": {
        "uz": (
            "{source} qurilmasida konfiguratsiya o‘zgartirildi.",
            "Rejalashtirilmagan o‘zgarish xatolik yoki ruxsatsiz kirish belgisi bo‘lishi mumkin.",
            [
                "O‘zgarish rejalashtirilganini mas’ul xodim bilan tasdiqlang.",
                "Kim va qayerdan kirganini Loglar sahifasida ko‘ring.",
                "Konfiguratsiya zaxira nusxasini yangilang.",
            ],
        ),
        "en": (
            "The configuration of {source} was changed.",
            "An unplanned change can be a mistake or unauthorized access.",
            [
                "Confirm the change was planned.",
                "Check who logged in and from where on the Logs page.",
                "Update the configuration backup.",
            ],
        ),
    },
}

GENERIC = {
    "uz": (
        "{title}. Hodisalar soni: {count}.",
        "Qurilma yoki tarmoq odatiy holatdan chetga chiqdi.",
        [
            "Dalillar bo‘limidagi loglarni ko‘rib chiqing.",
            "Qurilma egasi bilan bog‘laning.",
            "Agar bu kutilgan holat bo‘lsa, hodisani “noto‘g‘ri signal” deb belgilang.",
        ],
    ),
    "en": (
        "{title}. Events: {count}.",
        "A device or the network deviated from its usual behaviour.",
        [
            "Review the evidence logs.",
            "Contact the device owner.",
            "If this is expected, mark the incident as a false positive.",
        ],
    ),
}


def builtin_explanation(incident: dict, locale: str) -> str:
    locale = "uz" if locale == "uz" else "en"
    what, why, steps = TEMPLATES.get(incident["rule_key"], GENERIC)[locale]
    values = {
        "source": incident.get("source_ip") or incident.get("dedup_key") or "—",
        "count": incident.get("event_count", 1),
        "title": incident.get("title", ""),
    }
    heading = (
        ("Nima bo‘ldi", "Nega muhim", "Tavsiya etilgan qadamlar", "MITRE ATT&CK")
        if locale == "uz"
        else ("What happened", "Why it matters", "Recommended steps", "MITRE ATT&CK")
    )
    lines = [
        f"**{heading[0]}.** {what.format(**values)}",
        f"**{heading[1]}.** {why}",
        f"**{heading[2]}:**",
    ]
    lines += [f"{index}. {step}" for index, step in enumerate(steps, 1)]
    if incident.get("mitre"):
        lines.append(
            f"**{heading[3]}:** {incident['mitre']} {MITRE_NAMES.get(incident['mitre'], '')}".rstrip()
        )
    return "\n".join(lines)


def _allowed_host(url: str) -> bool:
    if os.getenv("OLLAMA_ALLOW_REMOTE", "false").lower() == "true":
        return True
    host = urlparse(url).hostname or ""
    if host in {"localhost", "host.docker.internal", "ollama"}:
        return True
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError:
        return False
    return all(not ip_address(address).is_global for address in addresses)


def ollama_config() -> dict:
    url = os.getenv("OLLAMA_URL", "").rstrip("/")
    return {
        "url": url,
        "model": os.getenv("OLLAMA_MODEL", "qwen2.5:3b"),
        "allowed": bool(url) and _allowed_host(url),
    }


def ollama_status() -> dict:
    config = ollama_config()
    status = {
        "configured": bool(config["url"]),
        "model": config["model"],
        "reachable": False,
        "model_ready": False,
        "allowed": config["allowed"],
    }
    if not config["url"] or not config["allowed"]:
        return status
    try:
        with urlopen(config["url"] + "/api/tags", timeout=2) as response:
            tags = json.load(response)
        status["reachable"] = True
        names = {model.get("name") for model in tags.get("models", [])}
        status["model_ready"] = (
            config["model"] in names or f"{config['model']}:latest" in names
        )
    except (URLError, OSError, ValueError):
        pass
    return status


class AiUnavailable(RuntimeError):
    pass


def ollama_generate(prompt: str) -> str:
    config = ollama_config()
    if not config["url"]:
        raise AiUnavailable("OLLAMA_URL is not configured")
    if not config["allowed"]:
        raise AiUnavailable("OLLAMA_URL points outside the private network")
    body = json.dumps(
        {
            "model": config["model"],
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 700},
        }
    ).encode()
    request = Request(
        config["url"] + "/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
    )
    timeout = float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "90"))
    try:
        with urlopen(request, timeout=timeout) as response:
            answer = json.load(response).get("response", "")
    except (URLError, OSError, ValueError) as error:
        raise AiUnavailable("Ollama request failed") from error
    answer = answer.strip()
    if not answer:
        raise AiUnavailable("Empty model response")
    return answer[:6000]


SYSTEM = {
    "uz": "Sen SOC tahlilchisisan. Faqat o‘zbek tilida (lotin yozuvida) javob ber. "
    "Quyidagi ma’lumotlardan tashqariga chiqma, taxmin qilsang shuni ayt. "
    "Javob tuzilishi: Nima bo‘ldi; Nega muhim; Tavsiya etilgan qadamlar (raqamlangan); Ishonch darajasi.",
    "en": "You are a SOC analyst. Answer in English. Use only the data below; say when you are unsure. "
    "Structure: What happened; Why it matters; Recommended steps (numbered); Confidence.",
}


def incident_prompt(incident: dict, locale: str) -> str:
    facts = {
        key: incident.get(key)
        for key in (
            "title",
            "rule_key",
            "severity",
            "mitre",
            "source_ip",
            "event_count",
            "first_seen",
            "last_seen",
        )
    }
    evidence = [
        {key: str(value)[:300] for key, value in item.items()}
        for item in (incident.get("evidence") or [])[:8]
    ]
    return (
        f"{SYSTEM['uz' if locale == 'uz' else 'en']}\n\nINCIDENT:\n"
        f"{json.dumps(facts, default=str, ensure_ascii=False)}\n\nEVIDENCE:\n"
        f"{json.dumps(evidence, ensure_ascii=False)}\n"
    )


def posture_prompt(question: str, context: dict, locale: str) -> str:
    return (
        f"{SYSTEM['uz' if locale == 'uz' else 'en']}\n\nSECURITY CONTEXT (last 24h):\n"
        f"{json.dumps(context, default=str, ensure_ascii=False)[:8000]}\n\n"
        f"QUESTION:\n{question[:1000]}\n"
    )


def builtin_posture(context: dict, locale: str) -> str:
    uz = locale == "uz"
    incidents = context.get("open_incidents", [])
    findings = context.get("open_findings", {})
    lines = [
        "**Xavfsizlik holati (o‘rnatilgan tahlil)**"
        if uz
        else "**Security posture (built-in analysis)**"
    ]
    lines.append(
        (
            f"Ochiq hodisalar: {len(incidents)}."
            if uz
            else f"Open incidents: {len(incidents)}."
        )
    )
    for item in incidents[:5]:
        lines.append(f"- [{item['severity']}] {item['title']}")
    total_findings = sum(findings.values())
    lines.append(
        (
            f"Hujum yuzasidagi ochiq kamchiliklar: {total_findings}"
            if uz
            else f"Open attack-surface findings: {total_findings}"
        )
        + (
            f" ({', '.join(f'{k}: {v}' for k, v in findings.items())})."
            if findings
            else "."
        )
    )
    if context.get("top_blocked_countries"):
        top = ", ".join(
            f"{row['country']} ({row['n']})"
            for row in context["top_blocked_countries"][:5]
        )
        lines.append(
            ("Eng ko‘p bloklangan manbalar: " if uz else "Most blocked sources: ")
            + top
            + "."
        )
    lines.append("**Tavsiya:**" if uz else "**Recommendation:**")
    if any(item["severity"] in {"critical", "high"} for item in incidents):
        lines.append(
            "1. Avval kritik va yuqori darajadagi hodisalarni ko‘rib chiqing."
            if uz
            else "1. Triage critical and high incidents first."
        )
    if total_findings:
        lines.append(
            "2. Hujum yuzasidagi yuqori xavfli portlarni yoping."
            if uz
            else "2. Close high-risk exposed ports on the attack surface."
        )
    lines.append(
        (
            "Savolga erkin javob uchun lokal Ollama modelini ulang (AI tahlil sahifasi)."
            if uz
            else "Connect a local Ollama model (AI analysis page) for free-form answers."
        )
    )
    return "\n".join(lines)


CLAUDE_GUIDANCE = {
    "uz": "Javob 250 so‘zdan oshmasin. Faqat berilgan ma’lumotlarga tayan. [HOST-1], [ASSET-1], [USER-1] "
    "kabi belgilar maxfiylik uchun almashtirilgan qiymatlar — ularni o‘zgartirmasdan ishlat. "
    "Hech qachon qurilmani o‘zgartiradigan buyruqni avtomatik bajarishni taklif qilma; "
    "har bir o‘zgarish inson tasdig‘i bilan bo‘lsin.",
    "en": "Keep the answer under 250 words. Rely only on the data given. Tokens such as [HOST-1], "
    "[ASSET-1], [USER-1] are redacted values; keep them unchanged. Never propose automatic "
    "changes to devices; every change needs human approval.",
}


def claude_system(locale: str) -> str:
    key = "uz" if locale == "uz" else "en"
    return f"{SYSTEM[key]}\n{CLAUDE_GUIDANCE[key]}"


def incident_user_message(incident: dict) -> str:
    facts = {
        key: incident.get(key)
        for key in (
            "title",
            "rule_key",
            "severity",
            "mitre",
            "source_ip",
            "event_count",
            "first_seen",
            "last_seen",
            "asset_name",
        )
    }
    evidence = [
        {key: str(value)[:300] for key, value in item.items()}
        for item in (incident.get("evidence") or [])[:8]
    ]
    return (
        f"INCIDENT:\n{json.dumps(facts, default=str, ensure_ascii=False)}\n\n"
        f"EVIDENCE:\n{json.dumps(evidence, ensure_ascii=False)}"
    )


def posture_user_message(question: str, context: dict) -> str:
    return (
        f"SECURITY CONTEXT (last 24h):\n"
        f"{json.dumps(context, default=str, ensure_ascii=False)[:12000]}\n\nQUESTION:\n{question[:1000]}"
    )
