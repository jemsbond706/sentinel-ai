"""The words of the command center in Uzbek, Russian and English.

Agents store codes and numbers; a sentence is made here, when somebody reads it, in the reader's language. So one
stored answer reads the same in all three languages, and no text of a log line or a device is ever part of a template:
whatever came from outside goes in as a parameter and stays data.
"""

from __future__ import annotations

import re

from . import agent_words_ai, agent_words_blue, agent_words_ops, grc_words

LANGS = ("uz", "ru", "en")
STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})")

# code -> (uz, ru, en)
W: dict[str, tuple[str, str, str]] = {
    # ----- B01
    "b01.unknown": ("Hujum hodisalari kelmayapti: holatni baholab bo'lmaydi", "События атак не поступают: оценить обстановку нельзя", "No attack events are arriving: the situation cannot be assessed"),
    "b01.summary": ("Davrda {total} ta hujum hodisasi qayd etildi", "За период записано событий атак: {total}", "{total} attack events were recorded in the period"),
    "b01.by_severity": ("Darajalar: kritik {critical}, yuqori {high}, o'rta {medium}, past {low}", "По уровням: критических {critical}, высоких {high}, средних {medium}, низких {low}", "By severity: critical {critical}, high {high}, medium {medium}, low {low}"),
    "b01.peak": ("Eng band soat: {hour} — {n} ta hodisa", "Самый нагруженный час: {hour} — событий: {n}", "Busiest hour: {hour} — {n} events"),
    "b01.latest_serious": ("So'nggi jiddiy hodisalar: {n} ta", "Последние серьёзные события: {n}", "Latest serious events: {n}"),
    # ----- B02
    "b02.empty": ("Ochiq signal guruhlari yo'q", "Открытых групп сигналов нет", "There are no open alert groups"),
    "b02.summary": ("Ochiq signal guruhlari: {n}, egasiz: {unowned}, muddati o'tgan: {overdue}", "Открытых групп сигналов: {n}, без ответственного: {unowned}, просрочено: {overdue}", "Open alert groups: {n}, unowned: {unowned}, overdue: {overdue}"),
    "b02.queue": ("Navbat ustuvorlik bo'yicha: {n} ta guruh", "Очередь по приоритету: групп {n}", "Queue by priority: {n} groups"),
    "b02.unowned": ("Egasi tayinlanmagan guruhlar: {n}", "Группы без ответственного: {n}", "Groups without an owner: {n}"),
    "b02.overdue": ("Muddati o'tgan guruhlar: {n}", "Просроченные группы: {n}", "Overdue groups: {n}"),
    "b02.same_root": ("Bir xil ildiz sababli takrorlanayotgan guruhlar: {n} ta sabab", "Повторяющиеся группы с одной первопричиной: причин {n}", "Root causes shared by several groups: {n}"),
    # ----- B03
    "b03.no_sources": ("Syslog manbasi ulanmagan: log sifati haqida ma'lumot yo'q", "Источник syslog не подключён: о качестве логов данных нет", "No syslog source is connected: nothing is known about log quality"),
    "b03.summary": ("Syslog manbalari: {sources}, jim: {silent}, tashlab yuborilgan: {percent}%", "Источников syslog: {sources}, молчат: {silent}, отброшено: {percent}%", "Syslog sources: {sources}, silent: {silent}, dropped: {percent}%"),
    "b03.totals": ("{sources} ta manba: qabul qilindi {received}, tashlandi {dropped} ({percent}%), rad etildi {refused}", "Источников {sources}: принято {received}, отброшено {dropped} ({percent}%), отклонено {refused}", "{sources} sources: received {received}, dropped {dropped} ({percent}%), refused {refused}"),
    "b03.formats": ("Davrdagi {n} ta xabar formati: {formats}", "Форматы сообщений за период ({n}): {formats}", "Formats of the period's {n} messages: {formats}"),
    "b03.silent": ("Bir soatdan beri jim manbalar: {n}", "Источники, молчащие больше часа: {n}", "Sources silent for over an hour: {n}"),
    # ----- B06
    "b06.none": ("Davrda NGFW/IPS hodisasi yo'q: bu xavfsizlik isboti emas", "За период событий NGFW/IPS нет: это не доказательство безопасности", "No NGFW/IPS events in the period: that is not proof of safety"),
    "b06.summary": ("NGFW/IPS: {total} ta hodisa, {kinds} ta toifa", "NGFW/IPS: событий {total}, категорий {kinds}", "NGFW/IPS: {total} events in {kinds} categories"),
    "b06.categories": ("{n} ta hodisa toifalar bo'yicha: {categories}", "События ({n}) по категориям: {categories}", "{n} events by category: {categories}"),
    "b06.signatures": ("Eng ko'p uchragan signaturalar: {names}", "Самые частые сигнатуры: {names}", "Most frequent signatures: {names}"),
    "b06.sources": ("Eng faol manba manzillar: {n} ta", "Самые активные адреса-источники: {n}", "Most active source addresses: {n}"),
    "b06.not_blocked": ("{n} ta hodisa ({percent}%) bloklanmagan bo'lishi mumkin: harakat maydoni ruxsat/aniqlash deb yozilgan", "{n} событий ({percent}%) могли быть не заблокированы: в поле действия записано «разрешено/обнаружено»", "{n} events ({percent}%) may not have been blocked: the action field says allowed/detected"),
    # ----- B14
    "b14.no_feeds": ("Tahdid manbalari (feed) yuklanmagan", "Источники угроз (фиды) не загружены", "No threat feed has been loaded"),
    "b14.summary": ("Tahdid feedlari: {feeds}, eskirgan: {stale}, hujum manbalari bilan mos kelgan: {matches}", "Фидов угроз: {feeds}, устарело: {stale}, совпадений с источниками атак: {matches}", "Threat feeds: {feeds}, stale: {stale}, matches with attack sources: {matches}"),
    "b14.feeds": ("{n} ta feed, jami {entries} ta yozuv", "Фидов {n}, всего записей {entries}", "{n} feeds holding {entries} entries"),
    "b14.stale": ("48 soatdan beri yangilanmagan feedlar: {n}", "Фиды без обновления более 48 часов: {n}", "Feeds not refreshed for over 48 hours: {n}"),
    "b14.failed": ("Oxirgi yuklash xato bergan feedlar: {n}", "Фиды с ошибкой последней загрузки: {n}", "Feeds whose last fetch failed: {n}"),
    "b14.matches": ("Qora ro'yxatlarda bor hujum manbalari: {n}", "Источники атак, найденные в чёрных списках: {n}", "Attack sources found on blocklists: {n}"),
    # ----- B25
    "b25.empty": ("Ochiq zaiflik yo'q", "Открытых уязвимостей нет", "There are no open vulnerabilities"),
    "b25.summary": ("Ochiq zaifliklar: {n}, KEV ro'yxatida: {kev}, muddati o'tgan: {overdue}", "Открытых уязвимостей: {n}, в списке KEV: {kev}, просрочено: {overdue}", "Open vulnerabilities: {n}, on the KEV list: {kev}, overdue: {overdue}"),
    "b25.queue": ("Birinchi navbatda tuzatiladiganlar ({n} tadan)", "Исправить в первую очередь (из {n})", "To fix first (of {n})"),
    "b25.kev": ("Amalda ekspluatatsiya qilinayotgan (KEV) zaifliklar: {n}", "Уязвимости, эксплуатируемые на практике (KEV): {n}", "Vulnerabilities exploited in the wild (KEV): {n}"),
    "b25.epss": ("Ekspluatatsiya ehtimoli yuqori (EPSS ≥ 0.5): {n}", "Высокая вероятность эксплуатации (EPSS ≥ 0.5): {n}", "High exploitation probability (EPSS ≥ 0.5): {n}"),
    "b25.overdue": ("Tuzatish muddati o'tgan: {n}", "Срок исправления истёк: {n}", "Past their fix date: {n}"),
    # ----- B29
    "b29.empty": ("Ochiq intsident yo'q. Davrda ochildi {opened}, yopildi {closed}", "Открытых инцидентов нет. За период открыто {opened}, закрыто {closed}", "No open incidents. Opened in the period: {opened}, closed: {closed}"),
    "b29.summary": ("Ochiq intsidentlar: {n}, egasiz: {unowned}, 24 soat tegilmagan: {untouched}", "Открытых инцидентов: {n}, без ответственного: {unowned}, без движения 24 часа: {untouched}", "Open incidents: {n}, unowned: {unowned}, untouched for 24 hours: {untouched}"),
    "b29.period": ("Davrda ochildi {opened}, yopildi {closed}", "За период открыто {opened}, закрыто {closed}", "Opened in the period: {opened}, closed: {closed}"),
    "b29.by_status": ("{n} ta ochiq intsident holat bo'yicha: {statuses}", "Открытые инциденты ({n}) по статусам: {statuses}", "{n} open incidents by status: {statuses}"),
    "b29.critical": ("Kritik ochiq intsidentlar: {n}", "Критические открытые инциденты: {n}", "Critical open incidents: {n}"),
    "b29.unowned": ("Mas'uli tayinlanmagan intsidentlar: {n}", "Инциденты без ответственного: {n}", "Incidents without an assignee: {n}"),
    "b29.untouched": ("24 soatdan beri yangilanmagan intsidentlar: {n}", "Инциденты без обновления более 24 часов: {n}", "Incidents not updated for over 24 hours: {n}"),
    # ----- B30
    "b30.summary": ("DoS/flood hodisalari: {n}, javob bermayotgan qurilmalar: {down}", "Событий DoS/flood: {n}, недоступных устройств: {down}", "DoS/flood events: {n}, unreachable devices: {down}"),
    "b30.count": ("Davrda {n} ta DoS/flood hodisasi; oldingi hafta bo'yicha odatiy miqdor {usual}", "За период событий DoS/flood: {n}; обычное значение по прошлой неделе {usual}", "{n} DoS/flood events in the period; the usual figure from the week before is {usual}"),
    "b30.unreachable": ("So'nggi soatda javob bermagan qurilmalar: {n}", "Устройства, не отвечавшие в последний час: {n}", "Devices that did not answer in the last hour: {n}"),
    "b30.surge": ("DoS/flood hodisalari odatdagidan {times} baravar ko'p ({n} ta): hujum bo'lishi mumkin", "Событий DoS/flood в {times} раза больше обычного ({n}): возможна атака", "DoS/flood events are {times} times the usual ({n}): an attack is possible"),
    "b30.impact": ("{n} ta qurilmaning javob bermasligi shu hujum bilan bog'liq bo'lishi mumkin", "Недоступность устройств ({n}) может быть связана с этой атакой", "The {n} unreachable devices may be an effect of this attack"),
    # ----- S01
    "s01.empty": ("Inventar bo'sh: qurilmalar ro'yxatga olinmagan", "Инвентарь пуст: устройства не зарегистрированы", "The inventory is empty: no device is registered"),
    "s01.summary": ("Qurilmalar: {n}, manzili takrorlangan: {duplicates}, hech kuzatilmagan: {never}", "Устройств: {n}, с повторяющимся адресом: {duplicates}, ни разу не наблюдались: {never}", "Devices: {n}, with a duplicated address: {duplicates}, never observed: {never}"),
    "s01.totals": ("{n} ta qurilma turlar bo'yicha: {kinds}", "Устройства ({n}) по типам: {kinds}", "{n} devices by kind: {kinds}"),
    "s01.duplicates": ("Bir xil manzilli yozuvlar: {n}", "Записи с одинаковым адресом: {n}", "Records sharing an address: {n}"),
    "s01.never_seen": ("Monitoring hali bir marta ham ko'rmagan qurilmalar: {n}", "Устройства, которые мониторинг ещё ни разу не видел: {n}", "Devices monitoring has never seen: {n}"),
    "s01.simulated": ("Namoyish (DEMO) qurilmalari: {n}", "Демонстрационные (DEMO) устройства: {n}", "Demonstration (DEMO) devices: {n}"),
    # ----- S04
    "s04.unknown": ("VPN va kanal haqida log yo'q: tunnel holati noma'lum", "Логов о VPN и каналах нет: состояние туннелей неизвестно", "There is no VPN or link log: the state of the tunnels is unknown"),
    "s04.summary": ("Kuzatilgan VPN/kanal obyektlari: {n}, o'chgan tunnellar: {tunnels}, o'chgan kanallar: {links}", "Наблюдаемых объектов VPN/каналов: {n}, упавших туннелей: {tunnels}, упавших каналов: {links}", "VPN/link objects seen: {n}, tunnels down: {tunnels}, links down: {links}"),
    "s04.seen": ("{events} ta hodisada {n} ta tunnel/kanal uchradi", "В {events} событиях встретилось туннелей/каналов: {n}", "{n} tunnels/links appear in {events} events"),
    "s04.tunnels_down": ("Oxirgi xabari «uzildi» bo'lgan VPN tunnellar: {n}", "VPN-туннели, последнее сообщение о которых — «упал»: {n}", "VPN tunnels whose latest word is “down”: {n}"),
    "s04.links_down": ("Oxirgi xabari «uzildi» bo'lgan kanallar: {n}", "Каналы, последнее сообщение о которых — «упал»: {n}", "Links whose latest word is “down”: {n}"),
    "s04.flapping": ("{n} ta tunnel/kanal davrda uch va undan ko'p marta uzilgan: beqaror bo'lishi mumkin", "Туннелей/каналов, падавших три и более раз: {n} — возможна нестабильность", "{n} tunnels/links went down three or more times: they may be unstable"),
    # ----- S11 / S12 / dc
    "s11.unknown": ("Data-markaz manbasi ulanmagan: elektr ta'minoti holati noma'lum", "Источник данных ЦОД не подключён: состояние электропитания неизвестно", "No data centre source is connected: the state of power is unknown"),
    "s11.summary": ("Elektr ta'minoti bo'yicha ochiq signallar: {n}, tasdiqlanmagan: {waiting}", "Открытых сигналов по электропитанию: {n}, не подтверждено: {waiting}", "Open power alarms: {n}, unacknowledged: {waiting}"),
    "s11.alarms": ("Ochiq elektr signallari: {n}", "Открытые сигналы электропитания: {n}", "Open power alarms: {n}"),
    "s12.unknown": ("Data-markaz manbasi ulanmagan: harorat va sovutish holati noma'lum", "Источник данных ЦОД не подключён: состояние климата и охлаждения неизвестно", "No data centre source is connected: the state of cooling is unknown"),
    "s12.summary": ("Muhit va sovutish bo'yicha ochiq signallar: {n}, tasdiqlanmagan: {waiting}", "Открытых сигналов по климату и охлаждению: {n}, не подтверждено: {waiting}", "Open environment and cooling alarms: {n}, unacknowledged: {waiting}"),
    "s12.alarms": ("Ochiq muhit signallari (harorat, namlik, suv, tutun, eshik): {n}", "Открытые сигналы среды (температура, влажность, вода, дым, дверь): {n}", "Open environment alarms (temperature, humidity, water, smoke, door): {n}"),
    "dc.unacknowledged": ("Hech kim tasdiqlamagan signallar: {n}", "Сигналы, которые никто не подтвердил: {n}", "Alarms nobody has acknowledged: {n}"),
    "dc.sources_failing": ("Data-markaz manbalaridan {n} tasi ({of} tadan) xato bermoqda", "Источники ЦОД с ошибками: {n} из {of}", "{n} of {of} data centre sources are failing"),
    # ----- S15
    "s15.nothing_connected": ("Hech qanday telemetriya manbasi ulanmagan", "Не подключён ни один источник телеметрии", "No telemetry source is connected at all"),
    "s15.summary": ("Kuzatuv zanjiridagi muammolar: {n}", "Проблем в цепочке наблюдения: {n}", "Problems in the observability pipeline: {n}"),
    "s15.syslog_silent": ("Jim syslog manbalari: {n} ({of} tadan)", "Молчащие источники syslog: {n} из {of}", "Silent syslog sources: {n} of {of}"),
    "s15.collectors_lost": ("Aloqasi uzilgan kollektorlar: {n} ({of} tadan)", "Коллекторы без связи: {n} из {of}", "Collectors out of contact: {n} of {of}"),
    "s15.receiver_stopped": ("Syslog qabul qiluvchi xizmat javob bermayapti (oxirgi belgi: {at})", "Служба приёма syslog не отвечает (последняя отметка: {at})", "The syslog receiver is not answering (last heartbeat: {at})"),
    "s15.analyzer_stopped": ("Tahlil xizmati javob bermayapti (oxirgi belgi: {at}): yangi loglar hodisaga aylanmayapti", "Служба анализа не отвечает (последняя отметка: {at}): новые логи не становятся событиями", "The analyzer is not answering (last heartbeat: {at}): new logs are not becoming events"),
    "s15.jobs_failed": ("Davrda xato bilan tugagan rejali ishlar: {n}", "Плановые задания, завершившиеся ошибкой: {n}", "Scheduled jobs that failed in the period: {n}"),
    "s15.signals_stuck": ("Yetkazib bo'lmagan va qayta urinilmaydigan signallar: {n}", "Сигналы, которые не удалось доставить и которые больше не повторяются: {n}", "Signals that could not be delivered and are no longer retried: {n}"),
    # ----- R01
    "r01.none": ("Tekshiruv uchun ruxsatnoma yo'q: hech qanday baholashni boshlash mumkin emas", "Разрешений на проверку нет: начинать оценку нельзя", "There is no authorization: no assessment may start"),
    "r01.summary": ("Amaldagi ruxsatnomalar: {valid}, 7 kunda tugaydi: {expiring}, muddati o'tgan: {expired}", "Действующих разрешений: {valid}, истекают за 7 дней: {expiring}, истекло: {expired}", "Valid authorizations: {valid}, expiring within 7 days: {expiring}, expired: {expired}"),
    "r01.valid": ("Hozir amalda bo'lgan ruxsatnomalar: {n}", "Действующие сейчас разрешения: {n}", "Authorizations valid now: {n}"),
    "r01.expiring": ("7 kun ichida tugaydigan ruxsatnomalar: {n}", "Разрешения, истекающие в течение 7 дней: {n}", "Authorizations expiring within 7 days: {n}"),
    "r01.expired": ("Muddati o'tgan ruxsatnomalar: {n}", "Истёкшие разрешения: {n}", "Expired authorizations: {n}"),
    "r01.drafts": ("Tasdiqlanmagan qoralamalar: {n}", "Неутверждённые черновики: {n}", "Drafts not yet approved: {n}"),
    # ----- R11
    "r11.empty": ("Zaiflik yozuvlari yo'q", "Записей об уязвимостях нет", "There are no vulnerability records"),
    "r11.summary": ("Ochiq: {open}, tuzatilgandan keyin qayta paydo bo'lgan: {reappeared}, muddati o'tgan: {overdue}", "Открыто: {open}, вернулись после исправления: {reappeared}, просрочено: {overdue}", "Open: {open}, back after a fix: {reappeared}, overdue: {overdue}"),
    "r11.totals": ("Ochiq {open} ta; davrda tuzatilgan {fixed} ta", "Открыто {open}; исправлено за период {fixed}", "{open} open; {fixed} fixed in the period"),
    "r11.reappeared": ("«Tuzatildi» deb belgilangandan keyin yana ko'ringan zaifliklar: {n}", "Уязвимости, снова замеченные после отметки «исправлено»: {n}", "Vulnerabilities seen again after being marked fixed: {n}"),
    "r11.overdue": ("Tuzatish muddati o'tgan: {n}", "Срок исправления истёк: {n}", "Past their fix date: {n}"),
    "r11.duplicates": ("Bir qurilmadagi bir xil nomli takror yozuvlar: {n}", "Повторные записи с одним названием на одном устройстве: {n}", "Duplicate records of one title on one device: {n}"),
    "r11.retest": ("Qayta tekshiruvni kutayotgan tuzatishlar: {n}", "Исправления, ожидающие повторной проверки: {n}", "Fixes waiting for a retest: {n}"),
    # ----- A04
    "a04.none": ("Davrda modelga so'rov bo'lmagan", "За период запросов к модели не было", "No model request was made in the period"),
    "a04.summary": ("Modelga so'rovlar: {n}, xato: {failed}", "Запросов к модели: {n}, с ошибкой: {failed}", "Model requests: {n}, failed: {failed}"),
    "a04.requests": ("{n} ta so'rov, shundan {failed} tasi xato ({percent}%)", "Запросов {n}, из них с ошибкой {failed} ({percent}%)", "{n} requests, {failed} of them failed ({percent}%)"),
    "a04.models": ("Modellar: {models}; jami {tokens} token", "Модели: {models}; всего токенов {tokens}", "Models: {models}; {tokens} tokens in total"),
    "a04.latency": ("Eng sekin modelning 95-protsentil javob vaqti: {ms} ms", "95-й перцентиль времени ответа самой медленной модели: {ms} мс", "95th percentile latency of the slowest model: {ms} ms"),
    # ----- A05 / A07 / ai
    "a05.none": ("AI himoya devori davrda prompt injection yoki jailbreak urinishini qayd etmagan", "Защитный экран ИИ за период не записал попыток prompt injection или jailbreak", "The AI firewall recorded no prompt injection or jailbreak attempt in the period"),
    "a05.summary": ("Prompt injection/jailbreak hodisalari: {n}, ko'rib chiqilmagan: {open}", "Событий prompt injection/jailbreak: {n}, не рассмотрено: {open}", "Prompt injection/jailbreak events: {n}, not reviewed: {open}"),
    "a05.events": ("{n} ta hodisa, ko'rilgan chora bo'yicha: {actions}", "Событий {n}, по принятому действию: {actions}", "{n} events by the action taken: {actions}"),
    "a05.passed": ("{n} ta urinish bloklanmagan: modelga yetib borgan bo'lishi mumkin", "Не заблокировано попыток: {n} — они могли дойти до модели", "{n} attempts were not blocked and may have reached the model"),
    "a07.none": ("AI himoya devori davrda sir yoki shaxsiy ma'lumot sizishini qayd etmagan", "Защитный экран ИИ за период не записал утечек секретов или персональных данных", "The AI firewall recorded no secret or personal data leak in the period"),
    "a07.summary": ("Sir/shaxsiy ma'lumot hodisalari: {n}, ko'rib chiqilmagan: {open}", "Событий с секретами/персональными данными: {n}, не рассмотрено: {open}", "Secret/personal data events: {n}, not reviewed: {open}"),
    "a07.events": ("{n} ta hodisa, ko'rilgan chora bo'yicha: {actions}", "Событий {n}, по принятому действию: {actions}", "{n} events by the action taken: {actions}"),
    "a07.passed": ("{n} ta holatda ma'lumot bloklanmagan yoki yashirilmagan: tashqariga chiqqan bo'lishi mumkin", "В {n} случаях данные не были заблокированы или скрыты: они могли уйти наружу", "In {n} cases the data was neither blocked nor redacted and may have left"),
    "ai.open": ("Ko'rib chiqilishini kutayotgan AI hodisalari: {n}", "События ИИ, ожидающие рассмотрения: {n}", "AI events waiting for review: {n}"),
    # ----- G01
    "g01.summary": ("Davrdagi vazifalar: {n}, muvaffaqiyatsiz: {failed}, osilib qolgan: {stuck}", "Задач за период: {n}, неуспешных: {failed}, зависших: {stuck}", "Tasks in the period: {n}, failed: {failed}, stuck: {stuck}"),
    "g01.states": ("{n} ta vazifa holat bo'yicha: {states}", "Задачи ({n}) по состояниям: {states}", "{n} tasks by state: {states}"),
    "g01.stuck": ("10 daqiqadan beri tugamagan vazifalar: {n}", "Задачи, не завершившиеся за 10 минут: {n}", "Tasks running for over 10 minutes: {n}"),
    "g01.failing": ("Xato bergan agentlar: {n}", "Агенты с ошибками: {n}", "Agents with failed runs: {n}"),
    # ----- G02
    "g02.summary": ("Tayyor agentlar: {ready} (ishlab chiqilgan {built} tadan; katalogda {total} ta)", "Готовых агентов: {ready} (из {built} реализованных; в каталоге {total})", "Agents ready: {ready} (of {built} built; {total} in the catalogue)"),
    "g02.counts": ("Katalogda {total} ta agent: ishlab chiqilgan {built}, rejada {planned}, hozir tayyor {ready}", "В каталоге агентов {total}: реализовано {built}, в плане {planned}, сейчас готово {ready}", "{total} agents in the catalogue: {built} built, {planned} planned, {ready} ready now"),
    "g02.unhealthy": ("Nosoz yoki manbasi jim agentlar: {n}", "Агенты с неисправностью или молчащим источником: {n}", "Agents degraded or with a silent source: {n}"),
    "g02.waiting_for_connector": ("Ma'lumot manbasi ulanishini kutayotgan agentlar: {n}", "Агенты, ожидающие подключения источника данных: {n}", "Agents waiting for a data source to be connected: {n}"),
    # ----- G03
    "g03.summary": ("Ulangan konnektorlar: {connected} ({built} ta tayyor adapterdan), muammoli: {weak}", "Подключено коннекторов: {connected} (из {built} готовых адаптеров), с проблемами: {weak}", "Connectors connected: {connected} (of {built} built adapters), in trouble: {weak}"),
    "g03.counts": ("Ulangan {connected}; adapteri tayyor {built}; adapteri hali yozilmagan {planned}", "Подключено {connected}; адаптер готов у {built}; адаптер ещё не написан у {planned}", "{connected} connected; {built} adapters built; {planned} adapters not written yet"),
    "g03.connected": ("Ma'lumot kelayotgan konnektorlar: {n}", "Коннекторы, по которым идут данные: {n}", "Connectors with data arriving: {n}"),
    "g03.weak": ("Jim yoki xato berayotgan konnektorlar: {n}", "Молчащие или сбоящие коннекторы: {n}", "Connectors silent or failing: {n}"),
    # ----- G04 / G08
    "g04.summary": ("Davrda taklif qilingan amallar: {n}, siyosat rad etgan: {denied}", "Предложено действий за период: {n}, отклонено политикой: {denied}", "Actions proposed in the period: {n}, refused by policy: {denied}"),
    "g04.counts": ("{n} ta taklif, shundan {denied} tasini siyosat rad etgan", "Предложений {n}, из них политика отклонила {denied}", "{n} proposals, {denied} of them refused by policy"),
    "g04.reasons": ("Rad etish sabablari: {reasons}", "Причины отказа: {reasons}", "Reasons for refusal: {reasons}"),
    "g04.nothing_executed": ("Hech qanday amal bajarilmagan: Nazar tashqi tizimlarda o'zgartirish kiritmaydi", "Ни одно действие не выполнено: Nazar не вносит изменений во внешние системы", "No action was executed: Nazar changes nothing in outside systems"),
    "g08.summary": ("Tasdiq kutayotgan takliflar: {waiting}, muddati o'tgan: {expired}", "Предложений, ожидающих утверждения: {waiting}, просрочено: {expired}", "Proposals waiting for approval: {waiting}, expired: {expired}"),
    "g08.decided": ("Davrda tasdiqlangan {approved}, rad etilgan {rejected}", "За период утверждено {approved}, отклонено {rejected}", "Approved in the period: {approved}, rejected: {rejected}"),
    "g08.waiting": ("Inson qarorini kutayotgan takliflar: {n}", "Предложения, ожидающие решения человека: {n}", "Proposals waiting for a person's decision: {n}"),
    "g08.expired": ("Qarorsiz muddati o'tgan takliflar: {n}", "Предложения, истёкшие без решения: {n}", "Proposals that expired undecided: {n}"),
    # ----- G05
    "g05.broken": ("Audit zanjiri {seq}-yozuvda buzilgan", "Цепочка аудита нарушена на записи {seq}", "The audit chain is broken at entry {seq}"),
    "g05.whole": ("Audit zanjiri butun: {n} ta yozuv tekshirildi", "Цепочка аудита цела: проверено записей {n}", "The audit chain is whole: {n} entries checked"),
    "g05.checked": ("Tekshirilgan yozuvlar: {n}", "Проверено записей: {n}", "Entries checked: {n}"),
    # ----- G06
    "g06.nothing": ("Davrda tekshiriladigan agent natijasi yo'q", "За период нет результатов агентов для проверки", "There is no agent output to review in the period"),
    "g06.summary": ("Ko'rib chiqilgan natijalar: {n}, jiddiy kamchilik: {problems}, zaif dalil: {weak}", "Проверено результатов: {n}, серьёзных замечаний: {problems}, слабых по доказательствам: {weak}", "Outputs reviewed: {n}, serious problems: {problems}, weak on evidence: {weak}"),
    "g06.reviewed": ("{n} ta agentning oxirgi natijasi mustaqil qoidalar bilan tekshirildi", "Последние результаты {n} агентов проверены независимыми правилами", "The latest output of {n} agents was checked by independent rules"),
    "g06.no_evidence": ("Jiddiy xulosa bor, lekin dalilga havola yo'q: {n} ta natija", "Серьёзный вывод без ссылки на доказательства: результатов {n}", "A serious conclusion without a reference to evidence: {n} outputs"),
    "g06.stale": ("Eskirgan ma'lumotga tayangan natijalar: {n}", "Результаты, основанные на устаревших данных: {n}", "Outputs standing on stale data: {n}"),
    "g06.insufficient": ("«Dalil yetarli emas» deb tugagan natijalar: {n}", "Результаты, завершившиеся как «недостаточно данных»: {n}", "Outputs that ended as “evidence insufficient”: {n}"),
    "g06.contradiction": ("Ziddiyat: {a} {x} ta, {b} esa {y} ta hujum hodisasini ko'rgan (bir xil davr)", "Противоречие: {a} видит событий атак {x}, а {b} — {y} (тот же период)", "Contradiction: {a} saw {x} attack events while {b} saw {y} (same period)"),
    "g06.contradiction_feed": ("Ziddiyat: {a} ma'lumotni yangi deydi, {b} esa tahlil xizmati to'xtaganini aytadi", "Противоречие: {a} считает данные свежими, а {b} сообщает, что служба анализа остановлена", "Contradiction: {a} calls the data fresh while {b} says the analyzer has stopped"),
    # ----- G11
    "g11.summary": ("Jiddiy holat bildirgan yo'nalishlar: {serious}, ma'lumoti yetarli bo'lmaganlar: {unknown} ({n} tadan)", "Направлений с серьёзной обстановкой: {serious}, без достаточных данных: {unknown} (из {n})", "Areas reporting a serious state: {serious}, without enough data: {unknown} (of {n})"),
    "g11.parts": ("Brifing {n} ta agentning hozirgi xulosasidan tuzildi", "Брифинг составлен из текущих выводов {n} агентов", "The briefing was built from the present answers of {n} agents"),
    "g11.serious": ("Jiddiy holat bildirgan agentlar: {n}", "Агенты, сообщившие о серьёзной обстановке: {n}", "Agents reporting a serious state: {n}"),
    "g11.unknown": ("Ma'lumot yetishmagani uchun xulosa bera olmagan agentlar: {n}", "Агенты, не давшие вывода из-за нехватки данных: {n}", "Agents that could not answer for lack of data: {n}"),
    # ----- what could not be seen
    "attack_events_silent": ("Hujum hodisalari bir soatdan beri kelmayapti", "События атак не поступают больше часа", "No attack event has arrived for over an hour"),
    "attack_events_stale": ("Oxirgi hujum hodisasi bir soatdan eski: manba jim bo'lishi mumkin", "Последнее событие атаки старше часа: источник мог замолчать", "The newest attack event is over an hour old: the source may have gone silent"),
    "syslog_not_configured": ("Syslog manbasi sozlanmagan", "Источник syslog не настроен", "No syslog source is configured"),
    "syslog_silent": ("Ba'zi syslog manbalari jim", "Часть источников syslog молчит", "Some syslog sources are silent"),
    "no_ngfw_events_in_period": ("Davrda NGFW/IPS hodisasi kelmagan", "За период события NGFW/IPS не поступали", "No NGFW/IPS event arrived in the period"),
    "action_unknown": ("Ba'zi hodisalarda ko'rilgan chora yozilmagan", "В части событий не указано принятое действие", "Some events do not say what action was taken"),
    "threat_feeds_not_loaded": ("Tahdid feedlari yuklanmagan", "Фиды угроз не загружены", "Threat feeds are not loaded"),
    "threat_feeds_stale": ("Ba'zi tahdid feedlari eskirgan", "Часть фидов угроз устарела", "Some threat feeds are stale"),
    "kev_not_loaded": ("KEV ro'yxati yuklanmagan: amalda ekspluatatsiya belgisi yo'q", "Список KEV не загружен: признака реальной эксплуатации нет", "The KEV list is not loaded: exploitation in the wild is unknown"),
    "epss_not_loaded": ("EPSS ballari yuklanmagan: ekspluatatsiya ehtimoli noma'lum", "Оценки EPSS не загружены: вероятность эксплуатации неизвестна", "EPSS scores are not loaded: exploitation probability is unknown"),
    "baseline_too_short": ("Taqqoslash uchun bir haftalik tarix bu davr uchun kamlik qiladi", "Недельной истории для сравнения с таким периодом недостаточно", "One week of history is too short a baseline for this period"),
    "inventory_empty": ("Inventar bo'sh", "Инвентарь пуст", "The inventory is empty"),
    "devices_never_observed": ("Ba'zi qurilmalar hech qachon kuzatilmagan", "Часть устройств ни разу не наблюдалась", "Some devices have never been observed"),
    "no_vpn_or_link_log": ("VPN yoki kanal haqida log yo'q", "Логов о VPN и каналах нет", "There is no VPN or link log"),
    "live_tunnel_state_needs_fortigate_rest": ("Tunnelning jonli holati uchun FortiGate REST konnektori kerak (hali yozilmagan)", "Для текущего состояния туннелей нужен коннектор FortiGate REST (ещё не написан)", "The live state of a tunnel needs the FortiGate REST connector (not built yet)"),
    "datacenter_not_connected": ("Data-markaz manbasi ulanmagan", "Источник данных ЦОД не подключён", "No data centre source is connected"),
    "datacenter_sources_failing": ("Data-markaz manbalarining bir qismi xato bermoqda", "Часть источников ЦОД работает с ошибками", "Some data centre sources are failing"),
    "collector_silent": ("Ba'zi kollektorlar aloqaga chiqmayapti", "Часть коллекторов не выходит на связь", "Some collectors are out of contact"),
    "syslog_receiver_stopped": ("Syslog qabul qiluvchi xizmat to'xtagan", "Служба приёма syslog остановлена", "The syslog receiver has stopped"),
    "analyzer_stopped": ("Tahlil xizmati to'xtagan", "Служба анализа остановлена", "The analyzer has stopped"),
    "no_telemetry_source": ("Hech qanday telemetriya manbasi ulanmagan", "Не подключён ни один источник телеметрии", "No telemetry source is connected"),
    "no_model_requests_in_period": ("Davrda modelga so'rov bo'lmagan", "За период запросов к модели не было", "No model request in the period"),
    "agents_without_data": ("Ba'zi agentlarning ma'lumot manbasi ulanmagan", "У части агентов не подключён источник данных", "Some agents have no data source connected"),
    "connector_silent": ("Ba'zi konnektorlar jim yoki xato bermoqda", "Часть коннекторов молчит или сбоит", "Some connectors are silent or failing"),
    "no_outside_anchor": ("Zanjirning tashqi nusxasi yo'q: ma'lumotlar bazasi egasidan himoya isbotlanmagan", "Внешней копии цепочки нет: защита от владельца базы данных не доказана", "No copy of the chain is kept outside: nothing proves it against the database's owner"),
    "no_agent_output_in_period": ("Davrda agent natijasi yo'q", "За период результатов агентов нет", "No agent output in the period"),
    # ----- advice (for people; Nazar does none of it itself)
    "check_syslog_sources": ("Syslog manbalarini va qurilmalardagi log yuborish sozlamasini tekshiring", "Проверьте источники syslog и настройку отправки логов на устройствах", "Check the syslog sources and the log forwarding on the devices"),
    "add_syslog_source": ("Syslog manbasini ulang", "Подключите источник syslog", "Connect a syslog source"),
    "assign_owner": ("Egasiz yozuvlarga mas'ul tayinlang", "Назначьте ответственных на записи без владельца", "Assign owners to the unowned items"),
    "review_passed_signatures": ("Bloklanmagan signaturalarning qoidasini mutaxassis ko'rib chiqsin", "Пусть специалист проверит правила для незаблокированных сигнатур", "Have an engineer review the rules of the signatures that were not blocked"),
    "start_intel_worker": ("Tahdid feedlarini yuklovchi xizmatni ishga tushiring", "Запустите службу загрузки фидов угроз", "Start the worker that loads threat feeds"),
    "review_listed_sources": ("Qora ro'yxatdagi manbalarni ko'rib chiqing; ro'yxatda bo'lishning o'zi bloklashga asos emas", "Проверьте источники из чёрных списков; само присутствие в списке — не основание для блокировки", "Review the listed sources; being listed is not by itself a reason to block"),
    "fix_kev_first": ("Avval KEV ro'yxatidagi zaifliklarni tuzating", "Сначала исправьте уязвимости из списка KEV", "Fix the KEV vulnerabilities first"),
    "check_rate_limits": ("DoS himoyasi va tezlik cheklovlarini tekshiring; o'zgartirish faqat inson tasdig'i bilan", "Проверьте защиту от DoS и ограничения скорости; изменения — только с утверждения человека", "Check DoS protection and rate limits; any change needs a person's approval"),
    "register_devices": ("Qurilmalarni inventarga kiriting", "Внесите устройства в инвентарь", "Register the devices in the inventory"),
    "assign_checks": ("Kuzatilmagan qurilmalarga monitoring tekshiruvini biriktiring", "Назначьте проверки мониторинга ненаблюдаемым устройствам", "Assign monitoring checks to the devices never observed"),
    "check_vpn_logging": ("Qurilmada VPN va kanal hodisalari logini yoqing", "Включите на устройстве журналирование событий VPN и каналов", "Enable VPN and link event logging on the device"),
    "diagnose_tunnel_read_only": ("Tunnelni faqat o'qish buyruqlari bilan diagnostika qiling (holat, SA, marshrut); qayta ishga tushirish — inson qarori", "Проведите диагностику туннеля командами только для чтения (статус, SA, маршрут); перезапуск — решение человека", "Diagnose the tunnel with read-only commands (status, SA, route); a restart is a person's decision"),
    "add_datacenter_source": ("Data-markaz manbasini ulang (UPS, PDU, datchiklar)", "Подключите источник данных ЦОД (ИБП, PDU, датчики)", "Connect a data centre source (UPS, PDU, sensors)"),
    "dispatch_on_call": ("Navbatchi muhandisga xabar bering va signalni tasdiqlang", "Сообщите дежурному инженеру и подтвердите сигнал", "Notify the on-call engineer and acknowledge the alarm"),
    "no_assessment_without_authorization": ("Tasdiqlangan ruxsatnomasiz hech qanday tekshiruv boshlamang", "Не начинайте никаких проверок без утверждённого разрешения", "Start no assessment without an approved authorization"),
    "renew_authorization": ("Tugayotgan ruxsatnomani oldindan yangilang", "Заранее продлите истекающее разрешение", "Renew the expiring authorization in time"),
    "retest_after_fix": ("Tuzatilgan zaifliklarni qayta tekshiring", "Перепроверьте исправленные уязвимости", "Retest the fixed vulnerabilities"),
    "check_model_endpoint": ("Model xizmati va uning manzilini tekshiring", "Проверьте службу модели и её адрес", "Check the model service and its endpoint"),
    "review_ai_events": ("Ochiq AI hodisalarini ko'rib chiqing", "Рассмотрите открытые события ИИ", "Review the open AI events"),
    "connect_sources": ("Ma'lumot manbalarini ulang: agentlar faqat haqiqiy ma'lumot bilan ishlaydi", "Подключите источники данных: агенты работают только с реальными данными", "Connect data sources: agents work on real data only"),
    "investigate_audit_chain": ("Audit jurnali buzilishini darhol tekshiring", "Немедленно расследуйте нарушение журнала аудита", "Investigate the break in the audit log at once"),
    "rerun_and_compare": ("Agentlarni qayta ishga tushirib, natijalarni solishtiring", "Перезапустите агентов и сравните результаты", "Run the agents again and compare the answers"),
    # ----- why an agent or a connector is in its state
    "reason.ok": ("Ishlamoqda: ma'lumot kelyapti", "Работает: данные поступают", "Working: data is arriving"),
    "reason.handler_not_built": ("Rejada: bu agentning ishlovchi kodi hali yozilmagan", "В плане: обработчик этого агента ещё не написан", "Planned: this agent's handler is not built yet"),
    "reason.disabled": ("Tashkilot tomonidan o'chirilgan", "Отключён организацией", "Switched off by the organization"),
    "reason.stopped": ("Favqulodda to'xtatish yoqilgan", "Включена аварийная остановка", "The emergency stop is on"),
    "reason.connector_missing": ("Kerakli ma'lumot manbasi ulanmagan", "Нужный источник данных не подключён", "The data source it needs is not connected"),
    "reason.connector_silent": ("Ma'lumot manbasi jim: ma'lumot kelmayapti", "Источник данных молчит: данные не поступают", "Its data source is silent: nothing is arriving"),
    "reason.connector_stale": ("Ma'lumot manbasidan kelayotgan ma'lumot eskirgan", "Данные источника устарели", "The data from its source is stale"),
    "reason.last_run_failed": ("Oxirgi ishga tushirish xato bilan tugagan", "Последний запуск завершился ошибкой", "Its last run failed"),
    "reason.no_access": ("Bu agent o'qiydigan bo'limni ko'rish huquqingiz yo'q", "У вас нет права видеть раздел, который читает этот агент", "You may not view the module this agent reads"),
    "reason.not_configured": ("Sozlanmagan", "Не настроен", "Not configured"),
    "reason.never_seen": ("Sozlangan, lekin hali ma'lumot kelmagan", "Настроен, но данные ещё не поступали", "Configured, but no data has arrived yet"),
    "reason.silent": ("Uzoq vaqtdan beri ma'lumot kelmayapti", "Данные давно не поступают", "No data has arrived for a long time"),
    "reason.stale": ("Oxirgi ma'lumot eskirgan", "Последние данные устарели", "The newest data is stale"),
    "reason.all_failing": ("Barcha manbalar xato bermoqda", "Все источники работают с ошибками", "Every one of its sources is failing"),
    "reason.all_disabled": ("Sozlangan, lekin hammasi o'chirib qo'yilgan", "Настроен, но все источники выключены", "Set up, but every source is switched off"),
    "reason.some_failing": ("Ba'zi manbalar xato bermoqda", "Часть источников работает с ошибками", "Some of its sources are failing"),
    "reason.adapter_not_built": ("Bu tizim uchun adapter hali yozilmagan", "Адаптер для этой системы ещё не написан", "The adapter for this system is not built yet"),
    # ----- the policy gate
    "policy.needs_approval": ("Ruxsat etiladi, lekin boshqa odamning tasdig'i kerak", "Допустимо, но требуется утверждение другим человеком", "Allowed, but another person must approve it"),
    "policy.unknown_action": ("Bunday amal ro'yxatda yo'q", "Такого действия нет в списке", "This action is not on the list"),
    "policy.stopped": ("Favqulodda to'xtatish yoqilgan", "Включена аварийная остановка", "The emergency stop is on"),
    "policy.observer_mode": ("Kuzatuvchi rejimida amal taklif qilib bo'lmaydi", "В режиме наблюдателя предлагать действия нельзя", "No action can be proposed in observer mode"),
    "policy.bad_target": ("Nishon noto'g'ri", "Некорректная цель", "The target is not valid"),
    "policy.protected_target": ("Bu manzil himoyalangan (ichki yoki maxsus diapazon): bloklab bo'lmaydi", "Этот адрес защищён (внутренний или служебный диапазон): блокировать нельзя", "This address is protected (private or reserved range) and cannot be blocked"),
    "policy.already_decided": ("Bu taklif bo'yicha qaror allaqachon qabul qilingan", "По этому предложению решение уже принято", "This proposal has already been decided"),
    "policy.permission_denied": ("Tasdiqlash huquqi yo'q", "Нет права утверждать", "No right to approve"),
    "policy.own_request": ("O'z taklifingizni o'zingiz tasdiqlay olmaysiz", "Своё предложение утвердить нельзя", "You cannot decide your own proposal"),
    "policy.expired": ("Taklif muddati o'tgan", "Срок предложения истёк", "The proposal has expired"),
    "policy.digest_mismatch": ("Taklif mazmuni o'zgargan: tasdiq bekor", "Содержание предложения изменилось: утверждение недействительно", "The proposal's content changed: the approval is void"),
    "execution.NOT_EXECUTED": ("Bajarilmagan: Nazarda o'zgartirish kirituvchi adapter yo'q", "Не выполнено: в Nazar нет адаптера, вносящего изменения", "Not executed: Nazar has no adapter that makes changes"),
    # ----- actions a person may propose
    "action.block_ip": ("IP manzilni bloklash", "Заблокировать IP-адрес", "Block an IP address"),
    "action.isolate_host": ("Xostni tarmoqdan ajratish", "Изолировать хост от сети", "Isolate a host from the network"),
    "action.disable_account": ("Hisobni o'chirib qo'yish", "Отключить учётную запись", "Disable an account"),
    "action.quarantine_file": ("Faylni karantinga olish", "Поместить файл в карантин", "Quarantine a file"),
    "action.restart_service": ("Xizmatni qayta ishga tushirish", "Перезапустить службу", "Restart a service"),
    "action.change_firewall_rule": ("Firewall qoidasini o'zgartirish", "Изменить правило межсетевого экрана", "Change a firewall rule"),
    "action.notify_owner": ("Egasiga xabar berish", "Уведомить владельца", "Notify the owner"),
    # ----- the Director
    "section.overall": ("Umumiy holat", "Общая обстановка", "Overall state"),
    "section.confirmed": ("Tasdiqlangan xavflar", "Подтверждённые риски", "Confirmed risks"),
    "section.hypotheses": ("Gipotezalar", "Гипотезы", "Hypotheses"),
    "section.actions": ("Bajarilgan ishlar", "Что сделано", "What was done"),
    "section.open": ("Ochiq vazifalar", "Открытые задачи", "Open tasks"),
    "section.blind": ("Ko'rinmayotgan ma'lumot", "Чего не видно", "What cannot be seen"),
    "section.approvals": ("Tasdiq talab qiladigan takliflar", "Предложения, требующие утверждения", "Proposals needing approval"),
    "section.sources": ("Manbalar va dalillar", "Источники и доказательства", "Sources and evidence"),
    "director.overall": ("{n} ta yo'nalish tekshirildi: jiddiy {serious}, e'tibor talab {warn}, ma'lumot yetarli emas {unknown}", "Проверено направлений: {n}; серьёзных {serious}, требующих внимания {warn}, без достаточных данных {unknown}", "{n} areas checked: {serious} serious, {warn} needing attention, {unknown} without enough data"),
    "director.nothing_visible": ("Sizga ko'rinadigan yo'nalishlar bo'yicha ma'lumot yo'q", "По доступным вам направлениям данных нет", "There is nothing in the areas you may see"),
    "director.stopped": ("Favqulodda to'xtatish yoqilgan: agentlar ishga tushmaydi ({by}, {at})", "Включена аварийная остановка: агенты не запускаются ({by}, {at})", "The emergency stop is on: no agent runs ({by}, {at})"),
    "director.mode": ("Rejim: {mode}. Nazar tashqi tizimlarda hech narsani o'zgartirmaydi", "Режим: {mode}. Nazar ничего не меняет во внешних системах", "Mode: {mode}. Nazar changes nothing in outside systems"),
    "director.part": ("{agent}: {text}", "{agent}: {text}", "{agent}: {text}"),
    "director.nothing_confirmed": ("Ko'rinayotgan manbalar bo'yicha tasdiqlangan xavf yo'q. Bu ko'rinmayotgan joylar haqida hech narsa demaydi", "По видимым источникам подтверждённых рисков нет. О невидимых участках это ничего не говорит", "No confirmed risk in the sources that are visible. That says nothing about what is not visible"),
    "director.no_hypotheses": ("Gipoteza yo'q", "Гипотез нет", "No hypotheses"),
    "director.runs": ("Davrda agentlar {n} marta ishga tushdi, {failed} tasi xato bilan tugadi", "За период агенты запускались {n} раз, с ошибкой завершилось {failed}", "Agents ran {n} times in the period; {failed} runs failed"),
    "director.nothing_open": ("Ochiq vazifa topilmadi", "Открытых задач не найдено", "No open task was found"),
    "director.nothing_blind": ("Tekshirilgan manbalarning hammasidan ma'lumot kelyapti", "Данные поступают от всех проверенных источников", "Data is arriving from every source that was checked"),
    "director.no_approvals": ("Tasdiq kutayotgan taklif yo'q", "Предложений, ожидающих утверждения, нет", "No proposal is waiting for approval"),
    "director.source": ("{agent}: eng yangi ma'lumot {at}", "{agent}: самые свежие данные {at}", "{agent}: newest data {at}"),
    "director.source_none": ("{agent}: ma'lumot vaqti noma'lum yoki ma'lumot yo'q", "{agent}: время данных неизвестно или данных нет", "{agent}: no data, or its time is unknown"),
    "director.hidden": ("{n} ta yo'nalish sizning huquqlaringiz doirasidan tashqarida va brifingga kiritilmadi", "Направлений вне ваших прав, не включённых в брифинг: {n}", "{n} areas are outside your rights and were left out of the briefing"),
    "ask.status": ("Hozir umumiy holat qanday?", "Какова сейчас общая обстановка?", "What is the overall state now?"),
    "ask.risks": ("Qanday tasdiqlangan xavflar bor?", "Какие есть подтверждённые риски?", "What risks are confirmed?"),
    "ask.blind": ("Qaysi ma'lumot ko'rinmayapti?", "Каких данных не видно?", "What can we not see?"),
    "ask.open": ("Qanday ochiq vazifalar bor?", "Какие задачи открыты?", "Which tasks are open?"),
    "ask.approvals": ("Nima tasdiq kutyapti?", "Что ждёт утверждения?", "What is waiting for approval?"),
    # ----- a task's history and the audit log
    "event.queued": ("Navbatga qo'yildi", "Поставлена в очередь", "Queued"),
    "event.started": ("Boshlandi", "Запущена", "Started"),
    "event.succeeded": ("Muvaffaqiyatli tugadi", "Завершена успешно", "Succeeded"),
    "event.failed": ("Xato bilan tugadi", "Завершена с ошибкой", "Failed"),
    "event.timed_out": ("Vaqt chegarasidan oshdi", "Превышено время", "Timed out"),
    "event.canceled": ("Bekor qilindi", "Отменена", "Canceled"),
    "event.blocked": ("Bloklandi: {code}", "Заблокирована: {code}", "Blocked: {code}"),
    "audit.task.run": ("{agent} agenti ishga tushirildi", "Запущен агент {agent}", "Agent {agent} was run"),
    "audit.task.cancel": ("{agent} vazifasi bekor qilindi", "Задача агента {agent} отменена", "A task of agent {agent} was canceled"),
    "audit.agent.enable": ("{agent} agenti yoqildi", "Агент {agent} включён", "Agent {agent} was switched on"),
    "audit.agent.disable": ("{agent} agenti o'chirildi", "Агент {agent} отключён", "Agent {agent} was switched off"),
    "audit.plan.propose": ("Amal taklif qilindi: {proposed} → {target}", "Предложено действие: {proposed} → {target}", "An action was proposed: {proposed} → {target}"),
    "audit.plan.deny": ("Taklifni siyosat rad etdi: {proposed} → {target} ({code})", "Политика отклонила предложение: {proposed} → {target} ({code})", "Policy refused a proposal: {proposed} → {target} ({code})"),
    "audit.plan.approve": ("Taklif tasdiqlandi (bajarilmagan): {proposed} → {target}", "Предложение утверждено (не выполнено): {proposed} → {target}", "A proposal was approved (not executed): {proposed} → {target}"),
    "audit.plan.reject": ("Taklif rad etildi: {proposed} → {target}", "Предложение отклонено: {proposed} → {target}", "A proposal was rejected: {proposed} → {target}"),
    "audit.control.stop": ("Favqulodda to'xtatish yoqildi", "Включена аварийная остановка", "The emergency stop was switched on"),
    "audit.control.resume": ("Favqulodda to'xtatish o'chirildi", "Аварийная остановка снята", "The emergency stop was lifted"),
    "audit.control.mode": ("Rejim o'zgartirildi: {mode}", "Режим изменён: {mode}", "The mode was changed: {mode}"),
}  # fmt: skip

# Where a reference leads in the interface. A kind without a page has no link, only its label.
PAGES = {
    "incident": "/incidents/{id}",
    "alert_group": "/alert-groups",
    "vulnerability": "/vulnerabilities",
    "authorization": "/scope",
    "syslog_source": "/syslog",
    "agent": "/command/agents/{id}",
    "task": "/command/tasks/{id}",
    "plan": "/command/approvals",
    "connector": "/command/connectors",
}
LEVEL = {
    "critical": "bad",
    "high": "bad",
    "medium": "warn",
    "low": "info",
    "information": "ok",
}


class _Kept(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def _shown(value):
    if isinstance(value, str) and (found := STAMP.match(value)):
        return f"{found[1]} {found[2]} UTC"
    return "—" if value is None else value


def say(code: str, lang: str, params: dict | None = None) -> str:
    """The sentence for a code. An unknown code is shown as it is, so a gap is visible instead of silent."""
    found = W.get(code)
    if not found:
        return code
    text = found[LANGS.index(lang) if lang in LANGS else 0]
    try:
        return text.format_map(_Kept({k: _shown(v) for k, v in (params or {}).items()}))
    except (ValueError, IndexError, KeyError):
        return text


def ref(found: dict) -> dict:
    page = PAGES.get(found["kind"])
    return {**found, "href": page.format(id=found["id"]) if page else None}


def line(found: dict, lang: str) -> dict:
    return {
        "text": say(found["code"], lang, found["params"]),
        "refs": [ref(r) for r in found["refs"]],
    }


def output(found: dict | None, lang: str) -> dict | None:
    """A stored answer as a person reads it."""
    if not found:
        return None
    return {
        **{k: found[k] for k in ("status", "severity", "confidence", "observed_from", "observed_to", "approval_needed", "freshness", "rule_version", "demo")},
        "summary": say(found["summary"]["code"], lang, found["summary"]["params"]),
        "facts": [line(f, lang) for f in found["facts"]],
        "hypotheses": [line(f, lang) for f in found["hypotheses"]],
        "missing_data": [say(code, lang) for code in found["missing_data"]],
        "recommendations": [say(code, lang) for code in found["recommendations"]],
        "proposed_actions": [say(code, lang) for code in found["proposed_actions"]],
    }  # fmt: skip


W.update(grc_words.GRC)
PAGES.update(grc_words.PAGES)
for _more in (agent_words_blue, agent_words_ops, agent_words_ai):
    assert not set(_more.W) & set(W), "one code, two wordings"
    W.update(_more.W)
    PAGES.update(_more.PAGES)
