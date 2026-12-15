"""Built-in incident response playbooks: human checklists organised by the NIST SP 800-61 phases.
Nazar never executes a step; a person performs it and ticks it off, and every tick is audited."""

PHASES = ("detect", "contain", "eradicate", "recover", "lessons")


def step(phase: str, en: str, uz: str, ru: str) -> dict:
    if phase not in PHASES:
        raise ValueError(phase)
    return {"phase": phase, "en": en, "uz": uz, "ru": ru}


PLAYBOOKS: dict[str, dict] = {
    "phishing": {
        "title": {
            "en": "Phishing email",
            "uz": "Fishing xat",
            "ru": "Фишинговое письмо",
        },
        "techniques": ["T1566", "T1204", "T1078"],
        "steps": [
            step(
                "detect",
                "Collect the original email with full headers; do not forward it as an attachment to users",
                "Asl xatni to‘liq sarlavhalari bilan oling; uni foydalanuvchilarga ilova qilib yubormang",
                "Сохраните исходное письмо с полными заголовками; не пересылайте его пользователям вложением",
            ),
            step(
                "detect",
                "Identify every recipient and who clicked a link or opened an attachment",
                "Barcha qabul qiluvchilarni va kim havolani bosgani yoki ilovani ochganini aniqlang",
                "Определите всех получателей и тех, кто перешёл по ссылке или открыл вложение",
            ),
            step(
                "contain",
                "Block the sender domain and the linked URLs on the mail gateway and web proxy",
                "Yuboruvchi domen va havolalarni pochta shlyuzi va web-proksida bloklang",
                "Заблокируйте домен отправителя и ссылки на почтовом шлюзе и веб-прокси",
            ),
            step(
                "contain",
                "Reset passwords and revoke sessions of users who entered credentials",
                "Parolini kiritgan foydalanuvchilarning parolini almashtiring va sessiyalarini bekor qiling",
                "Смените пароли и отзовите сессии пользователей, которые ввели учётные данные",
            ),
            step(
                "eradicate",
                "Remove the email from all mailboxes",
                "Xatni barcha pochta qutilaridan o‘chiring",
                "Удалите письмо из всех почтовых ящиков",
            ),
            step(
                "recover",
                "Check sign-in logs of affected accounts for the next 7 days",
                "Zarar ko‘rgan hisoblarning kirish loglarini keyingi 7 kun kuzating",
                "Отслеживайте журналы входа пострадавших учётных записей следующие 7 дней",
            ),
            step(
                "lessons",
                "Share a short awareness note with staff",
                "Xodimlarga qisqa ogohlantirish xabarini yuboring",
                "Разошлите сотрудникам короткое предупреждение",
            ),
        ],
    },
    "ransomware": {
        "title": {
            "en": "Ransomware",
            "uz": "Ransomware (shifrlovchi zararli dastur)",
            "ru": "Программа-вымогатель",
        },
        "techniques": ["T1486", "T1490", "T1489", "T1021"],
        "steps": [
            step(
                "detect",
                "Record the ransom note, file extension and first affected host; do not pay or contact the attacker",
                "Talab xati, fayl kengaytmasi va birinchi zararlangan hostni qayd eting; to‘lamang va hujumchi bilan bog‘lanmang",
                "Зафиксируйте записку с требованием, расширение файлов и первый поражённый хост; не платите и не связывайтесь с атакующим",
            ),
            step(
                "contain",
                "Disconnect affected hosts from the network; keep them powered on for evidence",
                "Zararlangan hostlarni tarmoqdan uzing; dalil uchun o‘chirmang",
                "Отключите поражённые хосты от сети; не выключайте их ради сохранения улик",
            ),
            step(
                "contain",
                "Disable accounts used by the attacker and block lateral remote access (RDP, SMB) between segments",
                "Hujumchi ishlatgan hisoblarni o‘chiring va segmentlar orasidagi RDP, SMB kirishni yoping",
                "Отключите учётные записи атакующего и закройте удалённый доступ (RDP, SMB) между сегментами",
            ),
            step(
                "contain",
                "Protect backups: take them offline and verify they are not encrypted",
                "Zaxira nusxalarni himoyalang: tarmoqdan uzing va shifrlanmaganini tekshiring",
                "Защитите резервные копии: отключите их от сети и убедитесь, что они не зашифрованы",
            ),
            step(
                "eradicate",
                "Rebuild affected systems from trusted images; do not decrypt in place",
                "Zararlangan tizimlarni ishonchli obrazdan qayta o‘rnating; joyida tiklashga urinmang",
                "Переустановите поражённые системы из доверенных образов; не расшифровывайте на месте",
            ),
            step(
                "recover",
                "Restore data from verified backups and monitor restored hosts closely",
                "Ma’lumotni tekshirilgan zaxiradan tiklang va tiklangan hostlarni diqqat bilan kuzating",
                "Восстановите данные из проверенных копий и внимательно наблюдайте за восстановленными хостами",
            ),
            step(
                "lessons",
                "Report to management and, where required, to the regulator",
                "Rahbariyatga va talab qilinsa, nazorat organiga xabar bering",
                "Сообщите руководству и, если требуется, регулятору",
            ),
        ],
    },
    "malware": {
        "title": {
            "en": "Malware on a host",
            "uz": "Hostdagi zararli dastur",
            "ru": "Вредоносная программа на хосте",
        },
        "techniques": ["T1204", "T1059", "T1547", "T1071"],
        "steps": [
            step(
                "detect",
                "Record the alert, file hash and process path",
                "Alert, fayl xeshi va jarayon yo‘lini qayd eting",
                "Зафиксируйте оповещение, хеш файла и путь процесса",
            ),
            step(
                "contain",
                "Isolate the host from the network",
                "Hostni tarmoqdan ajrating",
                "Изолируйте хост от сети",
            ),
            step(
                "detect",
                "Search other hosts for the same hash or network indicators",
                "Boshqa hostlarda shu xesh yoki tarmoq belgilarini qidiring",
                "Найдите тот же хеш или сетевые индикаторы на других хостах",
            ),
            step(
                "eradicate",
                "Remove the malware or re-image the host",
                "Zararli dasturni o‘chiring yoki hostni qayta o‘rnating",
                "Удалите вредоносную программу или переустановите хост",
            ),
            step(
                "recover",
                "Return the host to service and watch it for 72 hours",
                "Hostni ishga qaytaring va 72 soat kuzating",
                "Верните хост в работу и наблюдайте за ним 72 часа",
            ),
            step(
                "lessons",
                "Record how it arrived and which control should have stopped it",
                "U qanday kirgani va qaysi nazorat uni to‘xtatishi kerak edi — qayd eting",
                "Зафиксируйте, как она попала и какая мера защиты должна была её остановить",
            ),
        ],
    },
    "account": {
        "title": {
            "en": "Compromised account",
            "uz": "Buzilgan hisob",
            "ru": "Скомпрометированная учётная запись",
        },
        "techniques": ["T1078", "T1110", "T1098", "T1136"],
        "steps": [
            step(
                "detect",
                "Confirm unusual sign-ins (time, location, device) with the account owner",
                "G‘ayrioddiy kirishlarni (vaqt, joy, qurilma) hisob egasi bilan tasdiqlang",
                "Подтвердите необычные входы (время, место, устройство) у владельца учётной записи",
            ),
            step(
                "contain",
                "Reset the password, revoke sessions and tokens, require MFA",
                "Parolni almashtiring, sessiya va tokenlarni bekor qiling, MFA talab qiling",
                "Смените пароль, отзовите сессии и токены, включите MFA",
            ),
            step(
                "detect",
                "Review what the account accessed and changed during the suspicious period",
                "Shubhali davrda hisob nimaga kirgani va nimani o‘zgartirganini ko‘rib chiqing",
                "Проверьте, к чему учётная запись обращалась и что меняла в подозрительный период",
            ),
            step(
                "eradicate",
                "Remove accounts, mail rules or keys the attacker created",
                "Hujumchi yaratgan hisoblar, pochta qoidalari yoki kalitlarni o‘chiring",
                "Удалите учётные записи, почтовые правила и ключи, созданные атакующим",
            ),
            step(
                "recover",
                "Restore changed permissions and data",
                "O‘zgartirilgan ruxsatlar va ma’lumotlarni tiklang",
                "Восстановите изменённые права и данные",
            ),
            step(
                "lessons",
                "Check whether the password was reused elsewhere",
                "Parol boshqa joyda ham ishlatilganini tekshiring",
                "Проверьте, не использовался ли пароль где-то ещё",
            ),
        ],
    },
    "ddos": {
        "title": {
            "en": "Denial of service",
            "uz": "Xizmatdan chiqarish (DoS/DDoS)",
            "ru": "Отказ в обслуживании (DoS/DDoS)",
        },
        "techniques": ["T1498", "T1499"],
        "steps": [
            step(
                "detect",
                "Confirm the outage is an attack: traffic volume, sources and target service",
                "Uzilish hujum ekanini tasdiqlang: trafik hajmi, manbalar va nishon xizmat",
                "Убедитесь, что сбой — это атака: объём трафика, источники и целевой сервис",
            ),
            step(
                "contain",
                "Contact the internet provider or DDoS protection service",
                "Internet provayder yoki DDoS himoya xizmati bilan bog‘laning",
                "Свяжитесь с интернет-провайдером или сервисом защиты от DDoS",
            ),
            step(
                "contain",
                "Apply rate limits or filtering upstream, not only on the affected server",
                "Tezlik chegarasi yoki filtrlashni faqat serverda emas, yuqori bosqichda qo‘llang",
                "Применяйте ограничение скорости или фильтрацию выше по цепочке, а не только на сервере",
            ),
            step(
                "recover",
                "Bring services back gradually and watch capacity",
                "Xizmatlarni bosqichma-bosqich qaytaring va quvvatni kuzating",
                "Возвращайте сервисы постепенно и следите за нагрузкой",
            ),
            step(
                "lessons",
                "Record peak traffic and time to mitigate",
                "Eng yuqori trafik va bartaraf etish vaqtini qayd eting",
                "Зафиксируйте пиковый трафик и время устранения",
            ),
        ],
    },
    "data_leak": {
        "title": {
            "en": "Data leak",
            "uz": "Ma’lumot sizib chiqishi",
            "ru": "Утечка данных",
        },
        "techniques": ["T1567", "T1048", "T1041", "T1052"],
        "steps": [
            step(
                "detect",
                "Identify what data left, how much, and through which channel",
                "Qanday ma’lumot, qancha va qaysi kanal orqali chiqqanini aniqlang",
                "Определите, какие данные ушли, в каком объёме и по какому каналу",
            ),
            step(
                "contain",
                "Close the channel: revoke the share link, block the destination, disable the account",
                "Kanalni yoping: ulashish havolasini bekor qiling, manzilni bloklang, hisobni o‘chiring",
                "Закройте канал: отзовите ссылку, заблокируйте получателя, отключите учётную запись",
            ),
            step(
                "detect",
                "Preserve logs and evidence for legal review",
                "Huquqiy ko‘rib chiqish uchun log va dalillarni saqlang",
                "Сохраните журналы и улики для юридической проверки",
            ),
            step(
                "recover",
                "Inform data owners and, where the law requires, affected people and the regulator",
                "Ma’lumot egalarini va qonun talab qilsa, zarar ko‘rganlar va nazorat organini xabardor qiling",
                "Уведомите владельцев данных и, если требует закон, пострадавших и регулятора",
            ),
            step(
                "lessons",
                "Add a DLP rule or access restriction to prevent repetition",
                "Takrorlanmasligi uchun DLP qoidasi yoki kirish cheklovini qo‘shing",
                "Добавьте правило DLP или ограничение доступа, чтобы не допустить повторения",
            ),
        ],
    },
}


def catalog() -> list[dict]:
    return [{"key": key, **value} for key, value in PLAYBOOKS.items()]
