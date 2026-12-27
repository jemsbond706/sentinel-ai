"""The written draft of an investigation. It words the codes of a conclusion; it adds no fact of its own."""

from __future__ import annotations

from .briefing import LATIN, cyrillic
from .common import now

W = {
    "title": ("Tergov hisoboti (qoralama)", "Отчёт о расследовании (черновик)", "Investigation report (draft)"),
    "made": ("Nazar qoidalari asosida avtomatik tuzilgan; mas’ul xodim tasdiqlamaguncha qoralama hisoblanadi.", "Составлено автоматически по правилам Nazar; до утверждения ответственным является черновиком.", "Compiled automatically by Nazar's rules; a draft until the responsible person approves it."),
    "facts": ("Aniqlangan faktlar", "Установленные факты", "Established facts"), "timeline": ("Voqealar ketma-ketligi", "Хронология", "Timeline"),
    "causes": ("Ehtimoliy sabablar (taxmin)", "Вероятные причины (предположение)", "Probable causes (assumption)"), "against": ("Taxminga zid ma’lumotlar", "Данные против предположения", "Evidence against"),
    "evidence": ("Dalillar", "Доказательства", "Evidence"),
    "synthetic": ("DIQQAT: bu ish sintetik sinov ma’lumotidan tuzilgan, real hodisa emas.", "ВНИМАНИЕ: дело построено на данных синтетической проверки, это не реальное событие.", "NOTE: this case was made from synthetic test data. It is not a real event."),
    "engine": ("Xulosani qoidalar yozgan (versiya {v}), til modeli ishlatilmagan. Umumiy ishonch: {sure}.", "Вывод составлен правилами (версия {v}), языковая модель не использовалась. Общая уверенность: {sure}.", "Written by rules (version {v}), without a language model. Overall confidence: {sure}."),
    "sure": {"high": ("yuqori", "высокая", "high"), "medium": ("o‘rta", "средняя", "medium"), "low": ("past", "низкая", "low")},
    "source": {"event": ("Hodisa", "Событие", "Event"), "outage": ("Uzilish", "Обрыв", "Outage"), "slow": ("Sekinlashish", "Замедление", "Slow answer"), "datacenter": ("Data center", "ЦОД", "Data centre"), "ai": ("AI hodisasi", "Событие AI", "AI event"), "finding": ("Topilma", "Находка", "Finding"), "indicator": ("Indikator", "Индикатор", "Indicator")},
    "missing": ("Yetishmayotgan ma’lumotlar", "Недостающие данные", "Missing data"), "impact": ("Biznesga ta’siri", "Влияние на бизнес", "Business impact"),
    "actions": ("Tavsiya etilgan choralar", "Рекомендуемые меры", "Recommended measures"), "conclusion": ("Mas’ul xodim xulosasi", "Заключение ответственного", "Conclusion of the responsible person"),
    "notes": ("Tergovchi qaydlari", "Заметки следователя", "Investigator's notes"), "none": ("Bunday ma’lumot yo‘q.", "Таких данных нет.", "No such data."), "hidden": ("Huquqingiz doirasidan tashqaridagi {n} ta yozuv ko‘rsatilmadi.", "Не показано записей вне ваших прав: {n}.", "{n} records outside your rights are not shown."),
    "basis": {"measured": ("O‘lchov bilan tasdiqlangan", "Подтверждено измерением", "Confirmed by measurement"), "dependency": ("Bog‘liqlik bo‘yicha taxmin", "Предположение по зависимости", "Assumed from the dependency")},
    "cols": {"source": ("Manba", "Источник", "Source"), "id": ("Dalil raqami", "Номер доказательства", "Evidence id"), "at": ("Vaqt (UTC)", "Время (UTC)", "Time (UTC)"), "what": ("Hodisa", "Событие", "Event"), "n": ("Soni", "Кол-во", "Count"), "severity": ("Daraja", "Уровень", "Severity"), "cause": ("Sabab", "Причина", "Cause"), "sure": ("Ishonch, %", "Уверенность, %", "Confidence, %"), "name": ("Nomi", "Название", "Name"), "basis": ("Asos", "Основание", "Basis"), "crit": ("Muhimligi (1–4)", "Важность (1–4)", "Criticality (1–4)"), "author": ("Muallif", "Автор", "Author"), "text": ("Matn", "Текст", "Text")},
    "severity": {"critical": ("Kritik", "Критический", "Critical"), "high": ("Yuqori", "Высокий", "High"), "medium": ("O‘rta", "Средний", "Medium"), "low": ("Past", "Низкий", "Low"), "information": ("Ma’lumot", "Информация", "Information")},
    "say": {
        "seen_event": ("“{name}” hujum hodisasi {n} marta qayd etilgan.", "Событие атаки «{name}» зафиксировано раз: {n}.", "The attack event “{name}” was recorded {n} times."),
        "seen_outage": ("“{name}” qurilmasi javob bermay qolgan.", "Устройство «{name}» перестало отвечать.", "The device “{name}” stopped answering."),
        "seen_datacenter": ("Data center uskunasi “{name}” signal bergan ({metric}).", "Оборудование ЦОД «{name}» подало сигнал ({metric}).", "Data centre equipment “{name}” raised an alarm ({metric})."),
        "seen_slow": ("“{name}” odatdagidan ancha sekin javob bermoqda ({metric}).", "«{name}» отвечает намного медленнее обычного ({metric}).", "“{name}” answers much slower than usual ({metric})."),
        "stale_sensor": ("Datchik ma’lumoti eskirgan: {name}. Xulosa ishonchi pasaytirildi.", "Данные датчика устарели: {name}. Уверенность вывода снижена.", "Sensor data is out of date: {name}. The confidence was lowered."),
        "seen_ai": ("AI himoyasi hodisasi: “{name}”.", "Событие защиты ИИ: «{name}».", "AI defence event: “{name}”."),
        "blocked": ("{n} ta urinish himoya vositasi tomonidan to‘silgan.", "Заблокировано средством защиты: {n}.", "{n} attempts were blocked by the protection."),
        "not_blocked": ("{n} ta urinish to‘silmagan.", "Не заблокировано: {n}.", "{n} attempts were not blocked."),
        "listed": ("Manzil tahdidlar ro‘yxatida bor: {name}.", "Адрес есть в списке угроз: {name}.", "The address is on a threat list: {name}."),
        "findings": ("Qurilmada {n} ta jiddiy ochiq topilma bor.", "На устройстве серьёзных открытых находок: {n}.", "The device has {n} serious open findings."),
        "upstream": ("Boshqa signallar bog‘liq bo‘lgan “{name}” uskunasidagi nosozlik", "Неисправность «{name}», от которого зависят остальные", "Trouble at “{name}”, which the others depend on"),
        "after_change": ("Yaqinda qilingan o‘zgarish: “{name}”", "Недавнее изменение: «{name}»", "A recent change: “{name}”"),
        "attack_and_outage": ("Hujum va uzilish bir qurilmada kuzatilgan", "Атака и отказ на одном устройстве", "An attack and an outage on one device"),
        "password_guessing": ("Parol tanlashga urinish", "Подбор пароля", "Password guessing"), "exploit_attempts": ("Zaiflikdan foydalanishga urinish", "Попытки эксплуатации уязвимости", "Attempts to use a weakness"),
        "began_earlier": ("“{name}” signali undan oldin boshlangan.", "Сигнал «{name}» начался раньше.", "The signal “{name}” began earlier."), "only_time": ("Bog‘liqlik faqat vaqt yaqinligiga asoslangan, bu sabab isboti emas.", "Связь основана только на близости по времени, это не доказательство причины.", "The link rests on closeness in time only, which proves no cause."),
        "came_back": ("{n} ta uzilish allaqachon tiklangan.", "Уже восстановлено отказов: {n}.", "{n} outages have already recovered."), "all_blocked": ("Ko‘rilgan urinishlarning hammasi to‘silgan.", "Все замеченные попытки заблокированы.", "Every attempt seen was blocked."),
        "no_verdict": ("{n} ta hodisada to‘silgan-to‘silmagani yozilmagan.", "В событиях без указания результата: {n}.", "{n} events do not say whether they were blocked."), "no_cause": ("Sababni ko‘rsatadigan dalil yetarli emas.", "Недостаточно доказательств причины.", "There is not enough evidence of a cause."),
        "unknown_device": ("Qurilma ro‘yxatda topilmadi.", "Устройство не найдено в реестре.", "The device is not in the inventory."), "no_services": ("Qurilmaga bog‘liq xizmatlar ko‘rsatilmagan.", "Не указаны сервисы, зависящие от устройства.", "No services are recorded for the device."),
        "no_dependencies": ("Uskunalar orasidagi bog‘liqlik kiritilmagan.", "Зависимости между оборудованием не введены.", "Dependencies between the equipment are not recorded."),
    },
    "act": {
        "check_passed": ("To‘silmagan urinishlar natijasini tekshirish", "Проверить результат незаблокированных попыток", "Check what the attempts that passed led to"), "consider_block": ("Manzilni to‘sishni ko‘rib chiqish (tasdiq bilan)", "Рассмотреть блокировку адреса (с утверждением)", "Consider blocking the address (with approval)"),
        "fix_findings": ("Ochiq topilmalarni bartaraf etish", "Устранить открытые находки", "Fix the open findings"), "check_change": ("Oxirgi o‘zgarishni ko‘rib chiqish", "Проверить последнее изменение", "Review the latest change"), "check_accounts": ("Hisoblarga kirishlarni tekshirish", "Проверить входы в учётные записи", "Check sign-ins to the accounts"),
        "check_patches": ("Yangilanishlar o‘rnatilganini tekshirish", "Проверить установку обновлений", "Check that updates are installed"), "check_power": ("Elektr ta’minoti va UPSni joyida tekshirish", "Проверить питание и ИБП на месте", "Check the power and the UPS on site"), "check_cooling": ("Sovutishni joyida tekshirish", "Проверить охлаждение на месте", "Check the cooling on site"),
        "go_to_room": ("Server xonasiga zudlik bilan borish", "Немедленно пройти в серверную", "Go to the server room at once"), "check_service": ("Xizmat ishini foydalanuvchi tomonidan tekshirish", "Проверить работу сервиса со стороны пользователя", "Check the service from a user's side"), "check_device": ("Qurilma va aloqa kanalini tekshirish", "Проверить устройство и канал связи", "Check the device and its channel"), "assign_incident": ("Incident ochib, mas’ul tayinlash", "Открыть инцидент и назначить ответственного", "Open an incident and name an owner"), "follow_incident": ("Ochiq incident bo‘yicha ishni davom ettirish", "Продолжить работу по открытому инциденту", "Continue the open incident"),
    },
}  # fmt: skip


def write(c, member, case: dict, language: str) -> dict:
    at, cyr = LATIN[language], language == "uz-cyrl"
    own = (lambda t: cyrillic(t)) if cyr else (lambda t: t)

    def say(item: dict) -> str:
        """Nazar's own words change script; a name from the data stays exactly as it was recorded."""
        text = own(W["say"][item["code"]][at].replace("{name}", "\0").replace("{n}", "\1").replace("{metric}", "\2"))  # fmt: skip
        return text.replace("\0", str(item.get("name") or "—")).replace("\1", str(item.get("n") or 0)).replace("\2", str(item.get("metric") or ""))  # fmt: skip

    head = lambda key: own(W[key][at])  # noqa: E731
    col = lambda *keys: [own(W["cols"][k][at]) for k in keys]  # noqa: E731
    lines = lambda items: {"text": [say(x) for x in items] or [head("none")]}  # noqa: E731
    f = case["findings"] or {"facts": [], "causes": [], "against": [], "missing": [], "actions": [], "timeline": [], "services": []}  # fmt: skip
    notes = c.execute("SELECT n.at, n.text, u.username AS author FROM investigation_notes n LEFT JOIN local_accounts u ON u.id = n.author_id WHERE n.org_id = %s AND n.investigation_id = %s ORDER BY n.id LIMIT 500", (member.org_id, case["id"])).fetchall()  # fmt: skip

    def table(columns, rows):
        return {"columns": columns, "rows": rows} if rows else {"text": [head("none")]}

    sections = [
        {"heading": head("facts"), **lines(f["facts"])},
        {"heading": head("timeline"), **table(col("at", "what", "n", "severity"), [[str(x["at"])[:19].replace("T", " "), x["name"], x["n"], own(W["severity"][x["severity"]][at])] for x in f["timeline"]])},
        {"heading": head("causes"), **table(col("cause", "sure"), [[say(x), x["confidence"]] for x in f["causes"]])},
        {"heading": head("against"), **lines(f["against"])},
        {"heading": head("missing"), **lines(f["missing"])},
        {"heading": head("impact"), **table(col("name", "crit", "basis"), [[s["name"], s["criticality"], own(W["basis"][s["basis"]][at])] for s in f["services"]])},
        {"heading": head("actions"), "text": [own(W["act"][a][at]) for a in f["actions"]] or [head("none")]},
        {"heading": head("notes"), **table(col("at", "author", "text"), [[f"{n['at']:%Y-%m-%d %H:%M}", n["author"], n["text"]] for n in notes])},
        {"heading": head("conclusion"), "text": [case["conclusion"] or head("none")]},
    ]  # fmt: skip
    proofs = [[own(W["source"].get(e["source"], (e["source"],) * 3)[at]), str(e["id"]), str(e["at"])[:19].replace("T", " "), say(x)] for x in f["facts"] for e in x.get("evidence", [])]  # fmt: skip
    sections.insert(1, {"heading": head("evidence"), **table(col("source", "id", "at", "what"), proofs[:200])})  # fmt: skip
    first = [head("made")]
    if case["findings"]:
        first.append(own(W["engine"][at]).replace("{v}", str(f["engine_version"])).replace("{sure}", own(W["sure"][f["confidence"]][at])))  # fmt: skip
        if f.get("origin", "production") != "production":
            first.insert(0, head("synthetic"))
    if f.get("hidden"):
        first.append(own(W["hidden"][at].replace("{n}", "\1")).replace("\1", str(f["hidden"])))  # fmt: skip
    sections[0]["text"] = first + sections[0]["text"]
    return {"title": head("title"), "subtitle": f"#{case['seq']} {case['title']} · v{case['version']} · {now():%Y-%m-%d %H:%M} UTC", "sections": sections}  # fmt: skip
