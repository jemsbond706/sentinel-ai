"""Nazar Telegram bot: read-only status, lists and push notifications in three modes and three languages.

Runs as its own container (`--profile telegram`) with outbound access to api.telegram.org only through
long polling: no public webhook, no inbound port. It never changes anything in Nazar.

Security notes:
- The token is read from TELEGRAM_BOT_TOKEN and never logged (the request URL contains it).
- Only private chats are served; groups and channels get a refusal, so a status never lands in a group.
- A chat sees data only after it is linked with a one-time code from the web Profile, and only while the
  account is enabled, has a password of its own and belongs to an organization.
- Messages carry names, counts and times; IP addresses are never sent.
"""

import html
import json
import os
import signal
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import psycopg
from redis.exceptions import RedisError

from . import attacks, metrics, system_events, threat_intel
from .activity import write_event
from .credentials import digest
from .storage import connect_postgres, connect_redis
from .telegram import (
    bind_chat,
    chats_to_notify,
    linked_chat,
    news_since,
    normalize_code,
    redeem_code,
    snapshot,
)

POLL_SECONDS = 10
NOTIFY_EVERY = 30
LINK_ATTEMPTS = 5
MESSAGES_PER_MINUTE = 30
MODES = ("easy", "professional", "expert")
ATTACK_LEVELS = ("critical", "high", "all", "off")
SYSTEM_LEVELS = ("important", "all", "off")
SYSTEM_FLAP_SECONDS = 1800
SYSTEM_PROBLEM_MEMORY = 7 * 86400
ATTACK_MESSAGES_PER_ROUND = 10
ATTACK_REPEAT_SECONDS = 600
LOCALES = ("uz", "ru", "en")

# ---------- texts ----------

T = {
    "uz": {
        "welcome": "Assalomu alaykum! Men <b>Nazar</b> botiman: tarmoq, serverlar va kiberxavfsizlik holatini shu yerda ko‘rsataman.\n\nUlash uchun: Nazar → <b>Profil → Telegram</b> bo‘limida kod oling va shu yerga yuboring (masalan <code>/link ABCD2345</code>) yoki u yerdagi havolani bosing.",
        "linked": "✅ Ulandi: <b>{user}</b>. Endi holatni so‘rashingiz mumkin.",
        "bad_code": "❌ Kod noto‘g‘ri yoki muddati o‘tgan. Profil → Telegram bo‘limida yangi kod oling.",
        "too_many": "⏳ Juda ko‘p urinish. 10 daqiqadan keyin qayta urinib ko‘ring.",
        "slow_down": "⏳ Juda tez. Bir daqiqadan keyin yozing.",
        "not_linked": "Bu chat hali Nazar hisobiga ulanmagan. Profil → Telegram bo‘limida kod oling.",
        "private_only": "Xavfsizlik uchun Nazar faqat shaxsiy chatda ishlaydi.",
        "unavailable": "⚠️ Nazar hozir javob bera olmayapti. Birozdan keyin qayta urinib ko‘ring.",
        "unknown": "Buyruqni tushunmadim. Pastdagi tugmalardan foydalaning.",
        "menu": "Nima ko‘rsatay?",
        "b_status": "📊 Holat",
        "b_alerts": "🔔 Ogohlantirishlar",
        "b_incidents": "🛡 Hodisalar",
        "b_vulns": "🐞 Zaifliklar",
        "b_settings": "⚙️ Sozlamalar",
        "b_back": "⬅️ Menyu",
        "b_unlink": "🔌 Uzish",
        "b_yes": "Ha, uzish",
        "notify_on": "🔔 Xabarnoma: yoqilgan",
        "notify_off": "🔕 Xabarnoma: o‘chiq",
        "settings": "⚙️ <b>Sozlamalar</b>\nRejim: <b>{mode}</b> · Til: <b>{lang}</b>\nRejim javob batafsilligini o‘zgartiradi, ruxsatlarni emas.",
        "unlink_ask": "Bu chatni Nazar hisobidan uzaymi? Keyin qayta ulash uchun yangi kod kerak bo‘ladi.",
        "unlinked": "🔌 Chat uzildi. Qayta ulash uchun Profil → Telegram bo‘limida kod oling.",
        "saved": "✅ Saqlandi.",
        "modes": {"easy": "Oddiy", "professional": "Professional", "expert": "Ekspert"},
        "all_good": "✅ Hammasi joyida. {assets} ta qurilma kuzatilmoqda.",
        "down": "🔴 {n} ta qurilma javob bermayapti: {names}",
        "unreviewed": "🔔 {n} ta ogohlantirish ko‘rib chiqilmagan",
        "critical": "🛡 {n} ta kritik xavfsizlik hodisasi ochiq",
        "incidents_open": "🛡 {n} ta hodisa tekshirilmoqda",
        "overdue": "🐞 {n} ta zaiflikning tuzatish muddati o‘tgan",
        "status_title": "📊 <b>Nazar holati</b> · {org}",
        "k_assets": "Qurilmalar",
        "k_down": "Javob bermayapti",
        "k_alerts": "Ochiq ogohlantirishlar",
        "k_unreviewed": "ko‘rilmagan",
        "k_incidents": "Faol hodisalar",
        "k_critical": "kritik",
        "k_vulns": "Ochiq zaifliklar",
        "k_overdue": "muddati o‘tgan",
        "k_syslog": "Syslog xatolari (24 soat)",
        "demo": "Monitoring ma’lumoti simulyatsiya qilingan kollektordan (demo).",
        "siem": "SIEM/EDR ulanmagan: hujumlar haqida ma’lumot yetarli emas.",
        "alerts_title": "🔔 <b>Ochiq ogohlantirishlar</b> ({n})",
        "no_alerts": "✅ Ochiq ogohlantirish yo‘q.",
        "alert_line": "{mark} {name} — javob bermayapti, {when}",
        "incidents_title": "🛡 <b>Faol hodisalar</b> ({n})",
        "no_incidents": "✅ Faol hodisa yo‘q.",
        "vulns_title": "🐞 <b>Ochiq zaifliklar</b> ({n})",
        "no_vulns": "✅ Ochiq zaiflik yo‘q.",
        "due": "muddat {when}",
        "new_alert": "🔔 <b>Yangi ogohlantirish</b>\n{name} javob bermayapti ({when}).",
        "new_incident": "🛡 <b>Yangi hodisa {ref}</b> ({sev})\n{title}",
        "more": "… va yana {n} ta",
        "sev": {
            "critical": "kritik",
            "high": "yuqori",
            "medium": "o‘rta",
            "low": "past",
        },
        "st": {
            "open": "yangi",
            "triage": "baholanmoqda",
            "investigating": "tekshirilmoqda",
            "contained": "cheklangan",
            "in_progress": "jarayonda",
        },
        "reviewed": "ko‘rilgan",
        "atk_title": "{icon} {vendor} HUJUM OGOHLANTIRISHI",
        "atk_device": "🧱 Qurilma",
        "sys_title": "⚙️ {vendor}TIZIM HOLATI",
        "sys_event": "🏷 Hodisa",
        "sys_state": "Holat",
        "sys_tip": "💡 Tavsiya",
        "sys_states": {
            "problem": "Muammo",
            "recovered": "Tiklandi",
            "info": "Ma’lumot",
        },
        "sys_lasted": "{d} davom etdi",
        "sys_cats": {
            "ha": "HA / klaster almashuvi",
            "vpn": "VPN tunnel",
            "routing": "Marshrutlash qo‘shnisi (BGP/OSPF)",
            "power": "Quvvat bloki / UPS",
            "fan": "Ventilyator",
            "temperature": "Harorat",
            "disk": "Disk / saqlash",
            "memory": "Xotira",
            "cpu": "Protsessor (CPU)",
            "link": "Interfeys / aloqa",
            "reboot": "Qayta yuklanish",
            "license": "Litsenziya / sertifikat",
            "auth": "Administrator kirishi",
            "config": "Konfiguratsiya o‘zgarishi",
            "other": "Qurilmaning jiddiy xabari",
        },
        "sys_tips": {
            "ha": "Qaysi a’zo faol bo‘lganini va almashuv sababini (aloqa, monitoring) tekshiring.",
            "vpn": "Qarshi tomon manzili, internet kanali va IKE/IPsec sozlamalari mosligini tekshiring.",
            "routing": "Qo‘shni qurilma va oradagi kanalni tekshiring; marshrutlar boshqa yo‘lga o‘tganini kuzating.",
            "power": "Quvvat kabeli, rozetka va UPS holatini tekshiring; zaxira blok ishlayotganiga ishonch hosil qiling.",
            "fan": "Ventilyatorni almashtirishni rejalashtiring; harorat ko‘tarilishini kuzating.",
            "temperature": "Xona sovutilishi va havo oqimini tekshiring; qurilma o‘zini o‘chirishi mumkin.",
            "disk": "Disk holati va bo‘sh joyni tekshiring; zaxira nusxa borligiga ishonch hosil qiling.",
            "memory": "Yuklamani kamaytiring (sessiyalar, UTM profillari); muammo takrorlansa xotirani oshirish kerak.",
            "cpu": "Yuqori yuklama sababini toping (trafik, hujum, jarayon).",
            "link": "Kabel, kommutator porti va qarshi tomondagi qurilmani tekshiring.",
            "reboot": "Qayta yuklanish rejalashtirilganmi? Rejada bo‘lmasa, quvvat va jurnalni tekshiring.",
            "license": "Muddat tugashidan oldin litsenziya yoki sertifikatni yangilang.",
            "auth": "Kirishga urinish sizning xodimingizdanmi? Bo‘lmasa, manzilni bloklashni ko‘rib chiqing.",
            "config": "O‘zgarish rejalashtirilgan va tasdiqlanganmi, tekshiring.",
            "other": "Qurilma jurnalini ko‘rib chiqing; xabar qurilmaning o‘zi tomonidan jiddiy deb belgilangan.",
        },
        "sys_levels": {"important": "muhimlari", "all": "hammasi", "off": "o‘chiq"},
        "sys_button": "⚙️ Tizim xabarlari: {level}",
        "atk_time": "📅 Vaqt",
        "atk_kind": "🔖 Tur",
        "atk_level": "Daraja",
        "atk_net": "🌐 Tarmoq",
        "atk_src": "💀 Hujumchi IP",
        "atk_country": "🌍 Mamlakat",
        "atk_sport": "🔌 Src port",
        "atk_target": "🔥 Maqsad",
        "atk_dport": "🔌 Dst port",
        "atk_attack": "⚔️ Hujum",
        "atk_name": "🏷 Nomi",
        "atk_service": "🛠 Servis",
        "atk_proto": "📡 Proto",
        "atk_repeats": "🔢 Takror",
        "atk_times": "{n} marta",
        "atk_action": "🎬 Harakat",
        "atk_msg": "📝 Xabar",
        "atk_vpn": "🕵️ VPN/Proxy",
        "pv_kind": {
            "tor": "🧅 Tor tarmog‘i",
            "vpn": "🔴 VPN",
            "proxy": "🟠 Proxy",
            "hosting": "🟡 Hosting / data-markaz IP (VPN bo‘lishi mumkin)",
            "mobile": "📱 Mobil operator IP",
            "business": "🏢 Tashkilot tarmog‘i",
            "residential": "✅ Oddiy uy IP (VPN/Proxy emas)",
            "unknown": "❔ Turi aniqlanmadi",
        },
        "pv_operator": "🏷 Provayder",
        "pv_protocols": "🔐 Protokollar",
        "pv_anonymity": "anonimlik",
        "pv_org": "🏛 Tashkilot",
        "pv_net": "🌐 Tarmoq",
        "pv_host": "🖥 Host",
        "pv_loc": "📍 Joylashuv",
        "pv_risk": "📈 Xavf bali",
        "pv_abuse": "yaqinda suiiste’mol qilingan",
        "pv_by": "🔎 Aniqlagan",
        "ti_title": "🧠 Tahdid razvedkasi",
        "ti_verdict": {
            "malicious": "⛔ Xavfli manzil",
            "suspicious": "⚠️ Shubhali manzil",
            "benign": "✅ Ishonchli xizmat (bloklamang)",
            "unknown": "❔ Ma’lum xavf topilmadi",
        },
        "ti_lists": "Ro‘yxatlarda",
        "ti_reports": "{score}% · {n} ta shikoyat",
        "ti_scanner": "internet skaneri",
        "ti_riot": "ma’lum xizmat",
        "ti_engines": "{m}/{n} antivirus xavfli degan",
        "ti_pulses": "{n} ta tahdid hisoboti",
        "ti_more": "Ko‘proq manba: Nazar’da AbuseIPDB, GreyNoise, OTX, VirusTotal kalitlarini qo‘shing",
        "atk_isp": "🏢 ISP",
        "atk_firewall": "Firewall",
        "rep": {
            "residential": "✅ Oddiy IP (VPN/Proxy emas)",
            "hosting": "⚠️ VPN/Proxy yoki hosting IP",
            "mixed": "❔ Aralash/aniq emas",
        },
        "rep_off": "❔ Tekshirilmadi (VPN aniqlash xizmati ulanmagan: Nazar → Integratsiyalar)",
        "rep_private": "🏠 Ichki (xususiy) manzil",
        "rep_fail": "❔ IPHub hozir javob bermadi",
        "atk_more": "… yana {n} ta hujum yozuvi bor (Nazar → Kiberxavfsizlik).",
        "atk_levels": {
            "critical": "faqat kritik",
            "high": "kritik + yuqori",
            "all": "hammasi",
            "off": "o‘chiq",
        },
        "atk_button": "⚔️ Hujum xabarlari: {level}",
        "srv_title": "🖥 <b>Serverlar</b> (Prometheus, jonli)",
        "srv_counts": "Serverlar: <b>{n}</b> · sog‘lom {ok} · ogohlantirish {warn} · kritik/javobsiz {bad}",
        "srv_problem": "🖥 {name}: {state}",
        "srv_recovered": "✅ <b>Server tiklandi</b>\n{name} yana sog‘lom.",
        "dc_alarm": "🏢 <b>Data-markaz: {name}</b>\n{metric}: {sev}, {when}",
        "dc_cleared": "✅ <b>Data-markaz: {name}</b>\n{metric}: me’yorga qaytdi",
        "srv_alert": "🖥 <b>Server muammosi</b>\n{name}: {state}",
        "srv_states": {
            "healthy": "sog‘lom",
            "warning": "ogohlantirish",
            "critical": "kritik",
            "down": "javob bermayapti",
        },
        "srv_reasons": {
            "unreachable": "javob yo‘q",
            "cpu": "CPU yuqori",
            "memory": "xotira yuqori",
            "disk": "disk deyarli to‘la",
        },
    },
    "ru": {
        "welcome": "Здравствуйте! Я бот <b>Nazar</b>: показываю состояние сети, серверов и кибербезопасности.\n\nЧтобы подключить: в Nazar откройте <b>Профиль → Telegram</b>, получите код и отправьте его сюда (например <code>/link ABCD2345</code>) или нажмите ссылку оттуда.",
        "linked": "✅ Подключено: <b>{user}</b>. Теперь можно запрашивать состояние.",
        "bad_code": "❌ Код неверный или истёк. Получите новый в Профиль → Telegram.",
        "too_many": "⏳ Слишком много попыток. Попробуйте через 10 минут.",
        "slow_down": "⏳ Слишком часто. Напишите через минуту.",
        "not_linked": "Этот чат ещё не подключён к учётной записи Nazar. Получите код в Профиль → Telegram.",
        "private_only": "В целях безопасности Nazar работает только в личном чате.",
        "unavailable": "⚠️ Nazar сейчас не отвечает. Попробуйте чуть позже.",
        "unknown": "Не понял команду. Используйте кнопки ниже.",
        "menu": "Что показать?",
        "b_status": "📊 Состояние",
        "b_alerts": "🔔 Оповещения",
        "b_incidents": "🛡 Инциденты",
        "b_vulns": "🐞 Уязвимости",
        "b_settings": "⚙️ Настройки",
        "b_back": "⬅️ Меню",
        "b_unlink": "🔌 Отключить",
        "b_yes": "Да, отключить",
        "notify_on": "🔔 Уведомления: вкл.",
        "notify_off": "🔕 Уведомления: выкл.",
        "settings": "⚙️ <b>Настройки</b>\nРежим: <b>{mode}</b> · Язык: <b>{lang}</b>\nРежим меняет подробность ответов, а не права.",
        "unlink_ask": "Отключить этот чат от учётной записи Nazar? Для повторного подключения понадобится новый код.",
        "unlinked": "🔌 Чат отключён. Чтобы подключить снова, получите код в Профиль → Telegram.",
        "saved": "✅ Сохранено.",
        "modes": {
            "easy": "Простой",
            "professional": "Профессиональный",
            "expert": "Эксперт",
        },
        "all_good": "✅ Всё в порядке. Под наблюдением устройств: {assets}.",
        "down": "🔴 Не отвечают устройства ({n}): {names}",
        "unreviewed": "🔔 Непросмотренных оповещений: {n}",
        "critical": "🛡 Открытых критических инцидентов: {n}",
        "incidents_open": "🛡 Инцидентов в работе: {n}",
        "overdue": "🐞 Уязвимостей с просроченным сроком: {n}",
        "status_title": "📊 <b>Состояние Nazar</b> · {org}",
        "k_assets": "Устройства",
        "k_down": "Не отвечают",
        "k_alerts": "Открытые оповещения",
        "k_unreviewed": "не просмотрено",
        "k_incidents": "Активные инциденты",
        "k_critical": "критических",
        "k_vulns": "Открытые уязвимости",
        "k_overdue": "просрочено",
        "k_syslog": "Ошибки syslog (24 ч)",
        "demo": "Данные мониторинга — от смоделированного коллектора (демо).",
        "siem": "SIEM/EDR не подключены: данных об атаках недостаточно.",
        "alerts_title": "🔔 <b>Открытые оповещения</b> ({n})",
        "no_alerts": "✅ Открытых оповещений нет.",
        "alert_line": "{mark} {name} — не отвечает, {when}",
        "incidents_title": "🛡 <b>Активные инциденты</b> ({n})",
        "no_incidents": "✅ Активных инцидентов нет.",
        "vulns_title": "🐞 <b>Открытые уязвимости</b> ({n})",
        "no_vulns": "✅ Открытых уязвимостей нет.",
        "due": "срок {when}",
        "new_alert": "🔔 <b>Новое оповещение</b>\n{name} не отвечает ({when}).",
        "new_incident": "🛡 <b>Новый инцидент {ref}</b> ({sev})\n{title}",
        "more": "… и ещё {n}",
        "sev": {
            "critical": "критический",
            "high": "высокий",
            "medium": "средний",
            "low": "низкий",
        },
        "st": {
            "open": "новый",
            "triage": "оценка",
            "investigating": "расследование",
            "contained": "сдержан",
            "in_progress": "в работе",
        },
        "reviewed": "просмотрено",
        "atk_title": "{icon} ОПОВЕЩЕНИЕ ОБ АТАКЕ: {vendor}",
        "atk_device": "🧱 Устройство",
        "sys_title": "⚙️ СОСТОЯНИЕ СИСТЕМЫ{vendor_suffix}",
        "sys_event": "🏷 Событие",
        "sys_state": "Состояние",
        "sys_tip": "💡 Рекомендация",
        "sys_states": {
            "problem": "Проблема",
            "recovered": "Восстановлено",
            "info": "Информация",
        },
        "sys_lasted": "длилось {d}",
        "sys_cats": {
            "ha": "HA / переключение кластера",
            "vpn": "VPN-туннель",
            "routing": "Сосед маршрутизации (BGP/OSPF)",
            "power": "Блок питания / ИБП",
            "fan": "Вентилятор",
            "temperature": "Температура",
            "disk": "Диск / хранилище",
            "memory": "Память",
            "cpu": "Процессор (CPU)",
            "link": "Интерфейс / канал",
            "reboot": "Перезагрузка",
            "license": "Лицензия / сертификат",
            "auth": "Вход администратора",
            "config": "Изменение конфигурации",
            "other": "Серьёзное сообщение устройства",
        },
        "sys_tips": {
            "ha": "Проверьте, какой узел стал активным и причину переключения (канал, мониторинг).",
            "vpn": "Проверьте адрес удалённой стороны, интернет-канал и совпадение настроек IKE/IPsec.",
            "routing": "Проверьте соседнее устройство и канал; следите, ушли ли маршруты на другой путь.",
            "power": "Проверьте кабель питания, розетку и ИБП; убедитесь, что резервный блок работает.",
            "fan": "Запланируйте замену вентилятора; следите за температурой.",
            "temperature": "Проверьте охлаждение помещения и поток воздуха; устройство может отключиться.",
            "disk": "Проверьте состояние диска и свободное место; убедитесь, что есть резервная копия.",
            "memory": "Снизьте нагрузку (сессии, профили UTM); если повторяется — нужна память.",
            "cpu": "Найдите причину высокой нагрузки (трафик, атака, процесс).",
            "link": "Проверьте кабель, порт коммутатора и устройство на другой стороне.",
            "reboot": "Перезагрузка была запланирована? Если нет — проверьте питание и журнал.",
            "license": "Продлите лицензию или сертификат до окончания срока.",
            "auth": "Это ваш сотрудник? Если нет — рассмотрите блокировку адреса.",
            "config": "Проверьте, было ли изменение запланировано и согласовано.",
            "other": "Посмотрите журнал устройства; оно само пометило сообщение как серьёзное.",
        },
        "sys_levels": {"important": "важные", "all": "все", "off": "выкл."},
        "sys_button": "⚙️ Системные события: {level}",
        "atk_time": "📅 Время",
        "atk_kind": "🔖 Тип",
        "atk_level": "Уровень",
        "atk_net": "🌐 Сеть",
        "atk_src": "💀 IP атакующего",
        "atk_country": "🌍 Страна",
        "atk_sport": "🔌 Src порт",
        "atk_target": "🔥 Цель",
        "atk_dport": "🔌 Dst порт",
        "atk_attack": "⚔️ Атака",
        "atk_name": "🏷 Название",
        "atk_service": "🛠 Сервис",
        "atk_proto": "📡 Протокол",
        "atk_repeats": "🔢 Повторов",
        "atk_times": "{n} раз",
        "atk_action": "🎬 Действие",
        "atk_msg": "📝 Сообщение",
        "atk_vpn": "🕵️ VPN/Proxy",
        "pv_kind": {
            "tor": "🧅 Сеть Tor",
            "vpn": "🔴 VPN",
            "proxy": "🟠 Прокси",
            "hosting": "🟡 Хостинг / дата-центр (возможно VPN)",
            "mobile": "📱 Мобильный оператор",
            "business": "🏢 Сеть организации",
            "residential": "✅ Обычный домашний IP (не VPN/прокси)",
            "unknown": "❔ Тип не определён",
        },
        "pv_operator": "🏷 Провайдер",
        "pv_protocols": "🔐 Протоколы",
        "pv_anonymity": "анонимность",
        "pv_org": "🏛 Организация",
        "pv_net": "🌐 Сеть",
        "pv_host": "🖥 Хост",
        "pv_loc": "📍 Местоположение",
        "pv_risk": "📈 Оценка риска",
        "pv_abuse": "недавно замечен в злоупотреблениях",
        "pv_by": "🔎 Обнаружили",
        "ti_title": "🧠 Разведка угроз",
        "ti_verdict": {
            "malicious": "⛔ Вредоносный адрес",
            "suspicious": "⚠️ Подозрительный адрес",
            "benign": "✅ Известный сервис (не блокируйте)",
            "unknown": "❔ Известных угроз не найдено",
        },
        "ti_lists": "В списках",
        "ti_reports": "{score}% · жалоб: {n}",
        "ti_scanner": "интернет-сканер",
        "ti_riot": "известный сервис",
        "ti_engines": "{m}/{n} антивирусов считают опасным",
        "ti_pulses": "отчётов об угрозах: {n}",
        "ti_more": "Больше источников: добавьте в Nazar ключи AbuseIPDB, GreyNoise, OTX, VirusTotal",
        "atk_isp": "🏢 ISP",
        "atk_firewall": "Firewall",
        "rep": {
            "residential": "✅ Обычный IP (не VPN/Proxy)",
            "hosting": "⚠️ VPN/Proxy или хостинг",
            "mixed": "❔ Смешанный/неясно",
        },
        "rep_off": "❔ Не проверено (сервис определения VPN не подключён: Nazar → Интеграции)",
        "rep_private": "🏠 Внутренний (частный) адрес",
        "rep_fail": "❔ IPHub сейчас не ответил",
        "atk_more": "… и ещё записей об атаках: {n} (Nazar → Кибербезопасность).",
        "atk_levels": {
            "critical": "только критические",
            "high": "критические + высокие",
            "all": "все",
            "off": "выкл.",
        },
        "atk_button": "⚔️ Атаки: {level}",
        "srv_title": "🖥 <b>Серверы</b> (Prometheus, живые)",
        "srv_counts": "Серверы: <b>{n}</b> · норма {ok} · предупр. {warn} · критично/нет ответа {bad}",
        "srv_problem": "🖥 {name}: {state}",
        "srv_recovered": "✅ <b>Сервер восстановлен</b>\n{name} снова в норме.",
        "dc_alarm": "🏢 <b>Дата-центр: {name}</b>\n{metric}: {sev}, {when}",
        "dc_cleared": "✅ <b>Дата-центр: {name}</b>\n{metric}: снова в норме",
        "srv_alert": "🖥 <b>Проблема с сервером</b>\n{name}: {state}",
        "srv_states": {
            "healthy": "норма",
            "warning": "предупреждение",
            "critical": "критично",
            "down": "не отвечает",
        },
        "srv_reasons": {
            "unreachable": "нет ответа",
            "cpu": "высокая загрузка CPU",
            "memory": "мало памяти",
            "disk": "диск почти заполнен",
        },
    },
    "en": {
        "welcome": "Hello! I am the <b>Nazar</b> bot: I show the state of your network, servers and cybersecurity.\n\nTo connect: in Nazar open <b>Profile → Telegram</b>, get a code and send it here (for example <code>/link ABCD2345</code>), or tap the link there.",
        "linked": "✅ Connected: <b>{user}</b>. You can ask for the status now.",
        "bad_code": "❌ The code is wrong or has expired. Get a new one in Profile → Telegram.",
        "too_many": "⏳ Too many attempts. Try again in 10 minutes.",
        "slow_down": "⏳ Too fast. Write again in a minute.",
        "not_linked": "This chat is not connected to a Nazar account yet. Get a code in Profile → Telegram.",
        "private_only": "For security, Nazar works only in a private chat.",
        "unavailable": "⚠️ Nazar is not answering right now. Try again a little later.",
        "unknown": "I did not understand that. Use the buttons below.",
        "menu": "What should I show?",
        "b_status": "📊 Status",
        "b_alerts": "🔔 Alerts",
        "b_incidents": "🛡 Incidents",
        "b_vulns": "🐞 Vulnerabilities",
        "b_settings": "⚙️ Settings",
        "b_back": "⬅️ Menu",
        "b_unlink": "🔌 Disconnect",
        "b_yes": "Yes, disconnect",
        "notify_on": "🔔 Notifications: on",
        "notify_off": "🔕 Notifications: off",
        "settings": "⚙️ <b>Settings</b>\nMode: <b>{mode}</b> · Language: <b>{lang}</b>\nThe mode changes how detailed answers are, never permissions.",
        "unlink_ask": "Disconnect this chat from the Nazar account? Connecting again will need a new code.",
        "unlinked": "🔌 Chat disconnected. To connect again, get a code in Profile → Telegram.",
        "saved": "✅ Saved.",
        "modes": {"easy": "Easy", "professional": "Professional", "expert": "Expert"},
        "all_good": "✅ All good. {assets} devices are being watched.",
        "down": "🔴 {n} devices are not responding: {names}",
        "unreviewed": "🔔 {n} alerts are not reviewed yet",
        "critical": "🛡 {n} critical security incidents are open",
        "incidents_open": "🛡 {n} incidents are being worked on",
        "overdue": "🐞 {n} vulnerabilities are past their fix date",
        "status_title": "📊 <b>Nazar status</b> · {org}",
        "k_assets": "Devices",
        "k_down": "Not responding",
        "k_alerts": "Open alerts",
        "k_unreviewed": "unreviewed",
        "k_incidents": "Active incidents",
        "k_critical": "critical",
        "k_vulns": "Open vulnerabilities",
        "k_overdue": "overdue",
        "k_syslog": "Syslog errors (24 h)",
        "demo": "Monitoring data comes from the simulated collector (demo).",
        "siem": "No SIEM/EDR connected: not enough data about attacks.",
        "alerts_title": "🔔 <b>Open alerts</b> ({n})",
        "no_alerts": "✅ No open alerts.",
        "alert_line": "{mark} {name} — not responding, {when}",
        "incidents_title": "🛡 <b>Active incidents</b> ({n})",
        "no_incidents": "✅ No active incidents.",
        "vulns_title": "🐞 <b>Open vulnerabilities</b> ({n})",
        "no_vulns": "✅ No open vulnerabilities.",
        "due": "due {when}",
        "new_alert": "🔔 <b>New alert</b>\n{name} is not responding ({when}).",
        "new_incident": "🛡 <b>New incident {ref}</b> ({sev})\n{title}",
        "more": "… and {n} more",
        "sev": {
            "critical": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
        },
        "st": {
            "open": "new",
            "triage": "triage",
            "investigating": "investigating",
            "contained": "contained",
            "in_progress": "in progress",
        },
        "reviewed": "reviewed",
        "atk_title": "{icon} {vendor} ATTACK ALERT",
        "atk_device": "🧱 Device",
        "sys_title": "⚙️ {vendor}SYSTEM STATUS",
        "sys_event": "🏷 Event",
        "sys_state": "State",
        "sys_tip": "💡 Advice",
        "sys_states": {
            "problem": "Problem",
            "recovered": "Recovered",
            "info": "Info",
        },
        "sys_lasted": "lasted {d}",
        "sys_cats": {
            "ha": "HA / cluster failover",
            "vpn": "VPN tunnel",
            "routing": "Routing neighbour (BGP/OSPF)",
            "power": "Power supply / UPS",
            "fan": "Fan",
            "temperature": "Temperature",
            "disk": "Disk / storage",
            "memory": "Memory",
            "cpu": "Processor (CPU)",
            "link": "Interface / link",
            "reboot": "Restart",
            "license": "Licence / certificate",
            "auth": "Administrator login",
            "config": "Configuration change",
            "other": "Serious device message",
        },
        "sys_tips": {
            "ha": "Check which member became active and why it switched (link, monitoring).",
            "vpn": "Check the remote address, the internet link and that IKE/IPsec settings match.",
            "routing": "Check the neighbour and the link between; watch whether routes moved to another path.",
            "power": "Check the power cable, socket and UPS; make sure the redundant supply is working.",
            "fan": "Plan a fan replacement; watch the temperature.",
            "temperature": "Check room cooling and airflow; the device may shut itself down.",
            "disk": "Check disk health and free space; make sure a backup exists.",
            "memory": "Reduce load (sessions, UTM profiles); if it repeats, more memory is needed.",
            "cpu": "Find the cause of the high load (traffic, attack, a process).",
            "link": "Check the cable, the switch port and the device on the other side.",
            "reboot": "Was the restart planned? If not, check power and the device log.",
            "license": "Renew the licence or certificate before it expires.",
            "auth": "Was this one of your staff? If not, consider blocking the address.",
            "config": "Check that the change was planned and approved.",
            "other": "Read the device log; the device itself marked this message as serious.",
        },
        "sys_levels": {"important": "important", "all": "all", "off": "off"},
        "sys_button": "⚙️ System events: {level}",
        "atk_time": "📅 Time",
        "atk_kind": "🔖 Type",
        "atk_level": "Level",
        "atk_net": "🌐 Network",
        "atk_src": "💀 Attacker IP",
        "atk_country": "🌍 Country",
        "atk_sport": "🔌 Src port",
        "atk_target": "🔥 Target",
        "atk_dport": "🔌 Dst port",
        "atk_attack": "⚔️ Attack",
        "atk_name": "🏷 Name",
        "atk_service": "🛠 Service",
        "atk_proto": "📡 Proto",
        "atk_repeats": "🔢 Repeats",
        "atk_times": "{n} times",
        "atk_action": "🎬 Action",
        "atk_msg": "📝 Message",
        "atk_vpn": "🕵️ VPN/Proxy",
        "pv_kind": {
            "tor": "🧅 Tor network",
            "vpn": "🔴 VPN",
            "proxy": "🟠 Proxy",
            "hosting": "🟡 Hosting / data-centre IP (may be a VPN)",
            "mobile": "📱 Mobile carrier IP",
            "business": "🏢 Organization network",
            "residential": "✅ Ordinary home IP (not VPN/proxy)",
            "unknown": "❔ Type not determined",
        },
        "pv_operator": "🏷 Provider",
        "pv_protocols": "🔐 Protocols",
        "pv_anonymity": "anonymity",
        "pv_org": "🏛 Organization",
        "pv_net": "🌐 Network",
        "pv_host": "🖥 Host",
        "pv_loc": "📍 Location",
        "pv_risk": "📈 Risk score",
        "pv_abuse": "recently abused",
        "pv_by": "🔎 Detected by",
        "ti_title": "🧠 Threat intelligence",
        "ti_verdict": {
            "malicious": "⛔ Malicious address",
            "suspicious": "⚠️ Suspicious address",
            "benign": "✅ Known benign service (do not block)",
            "unknown": "❔ No known threat found",
        },
        "ti_lists": "Listed by",
        "ti_reports": "{score}% · {n} reports",
        "ti_scanner": "internet scanner",
        "ti_riot": "known service",
        "ti_engines": "{m}/{n} engines say malicious",
        "ti_pulses": "{n} threat reports",
        "ti_more": "More sources: add AbuseIPDB, GreyNoise, OTX, VirusTotal keys in Nazar",
        "atk_isp": "🏢 ISP",
        "atk_firewall": "Firewall",
        "rep": {
            "residential": "✅ Regular IP (not VPN/Proxy)",
            "hosting": "⚠️ VPN/Proxy or hosting IP",
            "mixed": "❔ Mixed/unclear",
        },
        "rep_off": "❔ Not checked (no VPN detection service connected: Nazar → Integrations)",
        "rep_private": "🏠 Internal (private) address",
        "rep_fail": "❔ IPHub did not answer",
        "atk_more": "… and {n} more attack records (Nazar → Cybersecurity).",
        "atk_levels": {
            "critical": "critical only",
            "high": "critical + high",
            "all": "all",
            "off": "off",
        },
        "atk_button": "⚔️ Attack alerts: {level}",
        "srv_title": "🖥 <b>Servers</b> (Prometheus, live)",
        "srv_counts": "Servers: <b>{n}</b> · healthy {ok} · warning {warn} · critical/down {bad}",
        "srv_problem": "🖥 {name}: {state}",
        "srv_recovered": "✅ <b>Server recovered</b>\n{name} is healthy again.",
        "dc_alarm": "🏢 <b>Data centre: {name}</b>\n{metric}: {sev}, {when}",
        "dc_cleared": "✅ <b>Data centre: {name}</b>\n{metric}: back to normal",
        "srv_alert": "🖥 <b>Server problem</b>\n{name}: {state}",
        "srv_states": {
            "healthy": "healthy",
            "warning": "warning",
            "critical": "critical",
            "down": "not responding",
        },
        "srv_reasons": {
            "unreachable": "no answer",
            "cpu": "CPU high",
            "memory": "memory high",
            "disk": "disk almost full",
        },
    },
}
LANGUAGE_NAMES = {"uz": "🇺🇿 O‘zbekcha", "ru": "🇷🇺 Русский", "en": "🇬🇧 English"}
SEV_MARK = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦"}


def zone() -> ZoneInfo | None:
    try:
        return ZoneInfo(os.getenv("TELEGRAM_TIMEZONE", "Asia/Tashkent"))
    except (ZoneInfoNotFoundError, ValueError):
        return None


def when(value: datetime, tz: ZoneInfo | None = None) -> str:
    local = value.astimezone(tz) if tz else value.astimezone(UTC)
    return local.strftime("%d.%m %H:%M") + ("" if tz else " UTC")


def esc(value) -> str:
    return html.escape(str(value), quote=False)


CHOOSE_LANGUAGE = "🌐 Tilni tanlang · Выберите язык · Choose a language"
COMMAND_TEXT = {
    "uz": {
        "status": "Holat",
        "alerts": "Ogohlantirishlar",
        "incidents": "Hodisalar",
        "vulns": "Zaifliklar",
        "settings": "Sozlamalar",
        "language": "Tilni o‘zgartirish",
        "help": "Yordam va menyu",
    },
    "ru": {
        "status": "Состояние",
        "alerts": "Оповещения",
        "incidents": "Инциденты",
        "vulns": "Уязвимости",
        "settings": "Настройки",
        "language": "Сменить язык",
        "help": "Помощь и меню",
    },
    "en": {
        "status": "Status",
        "alerts": "Alerts",
        "incidents": "Incidents",
        "vulns": "Vulnerabilities",
        "settings": "Settings",
        "language": "Change language",
        "help": "Help and menu",
    },
}


def language_keyboard(prefix: str, current: str | None = None) -> dict:
    """Three language buttons; prefix 'l' changes a linked chat, 'w' re-greets a chat that is not linked yet."""
    return {
        "inline_keyboard": [
            [
                {
                    "text": ("● " if code == current else "") + LANGUAGE_NAMES[code],
                    "callback_data": f"{prefix}:{code}",
                }
                for code in LOCALES
            ]
        ]
    }


def remembered_language(chat_id: int) -> str | None:
    try:
        with connect_redis() as client:
            value = client.get(f"nazar:tg-lang:{chat_id}")
    except RedisError:
        return None
    return value if value in LOCALES else None


def remember_language(chat_id: int, locale: str) -> None:
    try:
        with connect_redis() as client:
            client.set(f"nazar:tg-lang:{chat_id}", locale, ex=30 * 86400)
    except RedisError:
        pass


def language_of(code: str | None) -> str:
    code = (code or "").lower()
    return "ru" if code.startswith("ru") else "en" if code.startswith("en") else "uz"


# ---------- rendering (pure: unit-tested) ----------


def server_state(server: dict, locale: str) -> str:
    t = T[locale]
    words = t["srv_states"][server["state"]]
    reasons = ", ".join(
        t["srv_reasons"].get(r, r) for r in server["reasons"] if r != "unreachable"
    )
    return f"{words} ({reasons})" if reasons else words


def render_servers(servers: list[dict] | None, mode: str, locale: str) -> list[str]:
    """Lines about real servers; nothing at all when Prometheus is not connected for this organization."""
    if not servers:
        return []
    t = T[locale]
    bad = [s for s in servers if s["state"] in ("critical", "down")]
    warn = [s for s in servers if s["state"] == "warning"]
    if mode == "easy":
        return [
            t["srv_problem"].format(name=esc(s["name"]), state=server_state(s, locale))
            for s in (bad + warn)[:3]
        ]
    lines = [
        t["srv_counts"].format(
            n=len(servers),
            ok=len(servers) - len(bad) - len(warn),
            warn=len(warn),
            bad=len(bad),
        )
    ]
    shown = servers if mode == "expert" else bad + warn
    for s in shown[:10]:
        values = " · ".join(
            f"{label} {s[key]:.0f}%"
            for key, label in (("cpu", "CPU"), ("memory", "RAM"), ("disk", "Disk"))
            if s.get(key) is not None
        )
        lines.append(
            f"• {esc(s['name'])}: {server_state(s, locale)}"
            + (f" — {values}" if mode == "expert" and values else "")
        )
    return lines


def render_status(
    s: dict,
    mode: str,
    locale: str,
    org: str,
    tz=None,
    servers: list[dict] | None = None,
) -> str:
    t = T[locale]
    if mode == "easy":
        lines = render_servers(servers, mode, locale)
        down_names = [a["device_name"] for a in s["alert_rows"]][:3]
        if s["down"]:
            lines.append(
                t["down"].format(n=s["down"], names=esc(", ".join(down_names)))
            )
        if s["critical"]:
            lines.append(t["critical"].format(n=s["critical"]))
        elif s["incidents"]:
            lines.append(t["incidents_open"].format(n=s["incidents"]))
        if s["overdue"]:
            lines.append(t["overdue"].format(n=s["overdue"]))
        if not lines:
            lines.append(t["all_good"].format(assets=s["assets"] + len(servers or [])))
        return "\n".join(lines)
    rows = [
        t["status_title"].format(org=esc(org)),
        "",
        f"{t['k_assets']}: <b>{s['assets']}</b> · {t['k_down']}: <b>{s['down']}</b>",
        f"{t['k_alerts']}: <b>{s['alerts']}</b> ({t['k_unreviewed']}: {s['unreviewed']})",
        f"{t['k_incidents']}: <b>{s['incidents']}</b> ({t['k_critical']}: {s['critical']})",
        f"{t['k_vulns']}: <b>{s['vulns']}</b> ({t['k_overdue']}: {s['overdue']})",
        f"{t['k_syslog']}: <b>{s['syslog_errors']}</b>",
    ]
    if servers:
        rows += ["", t["srv_title"], *render_servers(servers, mode, locale)]
    if mode == "expert":
        if s["incident_rows"]:
            rows += ["", render_incidents(s, mode, locale, tz)]
        if s["alert_rows"]:
            rows += ["", render_alerts(s, mode, locale, tz, footer=False)]
    rows += ["", f"<i>{t['demo']}</i>", f"<i>{t['siem']}</i>"]
    return "\n".join(rows)


def limited(lines: list[str], total: int, mode: str, locale: str) -> list[str]:
    keep = 3 if mode == "easy" else 10
    shown = lines[:keep]
    if total > len(shown):
        shown.append(T[locale]["more"].format(n=total - len(shown)))
    return shown


def render_alerts(s: dict, mode: str, locale: str, tz=None, footer: bool = True) -> str:
    t = T[locale]
    if not s["alerts"]:
        return t["no_alerts"]
    lines = []
    for a in s["alert_rows"]:
        mark = "☑️" if a["acknowledged_at"] else "🔴"
        line = t["alert_line"].format(
            mark=mark, name=esc(a["device_name"]), when=when(a["opened_at"], tz)
        )
        if mode == "expert" and a["acknowledged_at"]:
            line += f" ({t['reviewed']})"
        lines.append(line)
    body = limited(lines, s["alerts"], mode, locale)
    footer = [] if mode == "easy" or not footer else ["", f"<i>{t['demo']}</i>"]
    return "\n".join([t["alerts_title"].format(n=s["alerts"]), *body, *footer])


def render_incidents(s: dict, mode: str, locale: str, tz=None) -> str:
    t = T[locale]
    if not s["incidents"]:
        return t["no_incidents"]
    lines = []
    for i in s["incident_rows"]:
        ref = f"INC-{i['seq']:04d}"
        if mode == "easy":
            lines.append(f"{SEV_MARK.get(i['severity'], '•')} {esc(i['title'])}")
        else:
            extra = (
                f" · {t['st'].get(i['status'], i['status'])} · {when(i['created_at'], tz)}"
                if mode == "expert"
                else ""
            )
            lines.append(
                f"{SEV_MARK.get(i['severity'], '•')} <b>{ref}</b> {esc(i['title'])} ({t['sev'][i['severity']]}){extra}"
            )
    return "\n".join(
        [
            t["incidents_title"].format(n=s["incidents"]),
            *limited(lines, s["incidents"], mode, locale),
        ]
    )


def render_vulns(s: dict, mode: str, locale: str, tz=None) -> str:
    t = T[locale]
    if not s["vulns"]:
        return t["no_vulns"]
    lines = []
    for v in s["vuln_rows"]:
        line = f"{SEV_MARK.get(v['severity'], '•')} {esc(v['title'])}"
        if mode != "easy":
            line += f" ({t['sev'][v['severity']]}, {t['due'].format(when=when(v['due_at'], tz))})"
        lines.append(line)
    return "\n".join(
        [
            t["vulns_title"].format(n=s["vulns"]),
            *limited(lines, s["vulns"], mode, locale),
        ]
    )


def render_news(news: dict, locale: str, tz=None) -> list[str]:
    t = T[locale]
    out = [
        t["new_alert"].format(name=esc(a["device_name"]), when=when(a["opened_at"], tz))
        for a in news["alerts"]
    ]
    out += [
        t["new_incident"].format(
            ref=f"INC-{i['seq']:04d}",
            sev=t["sev"][i["severity"]],
            title=esc(i["title"]),
        )
        for i in news["incidents"]
    ]
    for r in news.get("rooms", ()):
        facts = {"name": esc(r["name"]), "metric": esc(r["metric"].replace("_", " "))}
        out.append(
            t["dc_cleared"].format(**facts)
            if r["cleared_at"]
            else t["dc_alarm"].format(
                **facts,
                sev=t["sev"].get(r["severity"], r["severity"]),
                when=when(r["opened_at"], tz),
            )
        )
    if len(out) > 10:
        out = out[:9] + [t["more"].format(n=len(out) - 9)]
    return out


def menu(locale: str) -> dict:
    t = T[locale]
    button = lambda key, data: {"text": t[key], "callback_data": data}  # noqa: E731
    return {
        "inline_keyboard": [
            [button("b_status", "v:status"), button("b_alerts", "v:alerts")],
            [button("b_incidents", "v:incidents"), button("b_vulns", "v:vulns")],
            [
                button("b_settings", "v:settings"),
                {
                    "text": "🌐 O‘zbekcha · Русский · English",
                    "callback_data": "v:language",
                },
            ],
        ]
    }


def settings_keyboard(link: dict) -> dict:
    t = T[link["locale"]]
    mode_row = [
        {
            "text": ("● " if m == link["mode"] else "") + t["modes"][m],
            "callback_data": f"m:{m}",
        }
        for m in MODES
    ]
    lang_row = [
        {
            "text": ("● " if code == link["locale"] else "") + LANGUAGE_NAMES[code],
            "callback_data": f"l:{code}",
        }
        for code in LOCALES
    ]
    notify = {
        "text": t["notify_on"] if link["notify"] else t["notify_off"],
        "callback_data": "n:off" if link["notify"] else "n:on",
    }
    level = link.get("attacks", "high")
    following = ATTACK_LEVELS[(ATTACK_LEVELS.index(level) + 1) % len(ATTACK_LEVELS)]
    attacks = {
        "text": t["atk_button"].format(level=t["atk_levels"][level]),
        "callback_data": f"a:{following}",
    }
    system_level = link.get("system_events", "important")
    system_next = SYSTEM_LEVELS[
        (SYSTEM_LEVELS.index(system_level) + 1) % len(SYSTEM_LEVELS)
    ]
    system = {
        "text": t["sys_button"].format(level=t["sys_levels"][system_level]),
        "callback_data": f"y:{system_next}",
    }
    return {
        "inline_keyboard": [
            mode_row,
            lang_row,
            [notify],
            [attacks],
            [system],
            [
                {"text": t["b_unlink"], "callback_data": "u:ask"},
                {"text": t["b_back"], "callback_data": "v:menu"},
            ],
        ]
    }


def parse(text: str) -> tuple[str, str]:
    """'/link@NazarBot abc' → ('link', 'abc'). Plain text that looks like a code counts as /link."""
    text = (text or "").strip()
    if not text.startswith("/"):
        if normalize_code(text):
            return ("link", text)
        word = text.lower().strip(" .!?")
        return (WORDS[word], "") if word in WORDS else ("", text)
    head, _, rest = text.partition(" ")
    return head[1:].split("@", 1)[0].lower(), rest.strip()


# Plain words (no slash) in the three languages, as people actually type them.
WORDS = {
    **{w: "status" for w in ("holat", "status", "состояние", "статус", "holati")},
    **{
        w: "alerts"
        for w in (
            "ogohlantirishlar",
            "ogohlantirish",
            "alerts",
            "оповещения",
            "алерты",
            "тревоги",
        )
    },
    **{w: "incidents" for w in ("hodisalar", "insidentlar", "incidents", "инциденты")},
    **{w: "vulns" for w in ("zaifliklar", "vulns", "vulnerabilities", "уязвимости")},
    **{w: "settings" for w in ("sozlamalar", "settings", "настройки")},
    **{
        w: "language"
        for w in ("til", "language", "язык", "tilni o‘zgartirish", "tilni o'zgartirish")
    },
    **{
        w: "menu"
        for w in ("menu", "menyu", "меню", "yordam", "help", "помощь", "start", "старт")
    },
}

COMMANDS = {
    "status": "status",
    "holat": "status",
    "alerts": "alerts",
    "incidents": "incidents",
    "vulns": "vulns",
    "settings": "settings",
    "menu": "menu",
    "help": "menu",
    "language": "language",
    "lang": "language",
    "til": "language",
    "yazyk": "language",
}

# ---------- Telegram transport ----------


class TelegramError(Exception):
    def __init__(self, message: str, retry_after: int = 0):
        super().__init__(message)
        self.retry_after = retry_after


class TelegramApi:
    def __init__(self, token: str, base: str = "https://api.telegram.org"):
        self._url = f"{base}/bot{token}/"

    def call(self, method: str, payload: dict | None = None, timeout: float = 15):
        request = Request(
            self._url + method,
            data=json.dumps(payload or {}).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed https base
                body = json.loads(response.read())
        except HTTPError as error:
            # Never include the URL: it carries the token.
            try:
                body = json.loads(error.read())
            except ValueError:
                raise TelegramError(f"HTTP {error.code}") from None
        except (URLError, TimeoutError, OSError) as error:
            raise TelegramError(type(error).__name__) from None
        if not body.get("ok"):
            retry = int((body.get("parameters") or {}).get("retry_after", 0))
            raise TelegramError(
                f"{method}: {body.get('error_code')} {body.get('description', '')[:120]}",
                retry,
            )
        return body["result"]


# ---------- bot ----------


def log(message: str) -> None:
    print(
        f"{datetime.now(UTC).isoformat(timespec='seconds')} telegram-bot {message}",
        flush=True,
    )


def counted(key: str, limit: int, window: int) -> bool:
    """True while under the limit. Fails closed when Redis is down."""
    try:
        with connect_redis() as client:
            with client.pipeline() as transaction:
                transaction.incr(key)
                transaction.expire(key, window, nx=True)
                count, _ = transaction.execute()
    except RedisError:
        return False
    return count <= limit


def org_name(connection, org_id) -> str:
    row = connection.execute(
        "SELECT coalesce(display_name, slug, id::text) FROM organizations WHERE id = %s",
        (org_id,),
    ).fetchone()
    return row[0] if row else ""


class Bot:
    def __init__(self, api: TelegramApi):
        self.api = api
        self.tz = zone()

    def send(self, chat_id: int, text: str, keyboard: dict | None = None) -> None:
        payload = {
            "chat_id": chat_id,
            "text": text[:4000],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if keyboard:
            payload["reply_markup"] = keyboard
        for _ in range(3):
            try:
                self.api.call("sendMessage", payload)
                return
            except TelegramError as error:
                if not error.retry_after:
                    log(f"send failed: {error}")
                    return
                time.sleep(min(error.retry_after, 30))

    # -- updates --

    def handle(self, update: dict) -> None:
        if "callback_query" in update:
            query = update["callback_query"]
            try:
                self.api.call("answerCallbackQuery", {"callback_query_id": query["id"]})
            except TelegramError:
                pass
            message = query.get("message") or {}
            chat = message.get("chat") or {}
            self.dispatch(chat, query.get("from") or {}, None, query.get("data") or "")
        elif "message" in update:
            message = update["message"]
            self.dispatch(
                message.get("chat") or {},
                message.get("from") or {},
                message.get("text") or "",
                None,
            )

    def dispatch(
        self, chat: dict, sender: dict, text: str | None, data: str | None
    ) -> None:
        chat_id = chat.get("id")
        if not isinstance(chat_id, int):
            return
        fallback = remembered_language(chat_id) or language_of(
            sender.get("language_code")
        )
        if chat.get("type") != "private":
            self.send(chat_id, T[fallback]["private_only"])
            return
        if not counted(f"nazar:tg-rate:{chat_id}", MESSAGES_PER_MINUTE, 60):
            self.send(chat_id, T[fallback]["slow_down"])
            return
        try:
            with connect_postgres() as connection:
                link = linked_chat(connection, chat_id)
                if text is not None:
                    command, argument = parse(text)
                    if (
                        command in ("start", "language", "lang", "til", "yazyk")
                        and not argument
                        and not link
                    ):
                        self.send(
                            chat_id,
                            T[fallback]["welcome"] + "\n\n" + CHOOSE_LANGUAGE,
                            language_keyboard("w", fallback),
                        )
                    elif command in ("start", "link") and argument:
                        self.link(connection, chat_id, argument, fallback)
                    elif not link:
                        self.send(chat_id, T[fallback]["not_linked"])
                    else:
                        self.view(
                            connection,
                            link,
                            COMMANDS.get(
                                command, "menu" if command == "start" else "unknown"
                            ),
                        )
                    return
                kind, _, value = (data or "").partition(":")
                if not link and kind == "w" and value in LOCALES:
                    remember_language(chat_id, value)
                    self.send(
                        chat_id, T[value]["welcome"], language_keyboard("w", value)
                    )
                    return
                if not link:
                    self.send(chat_id, T[fallback]["not_linked"])
                    return
                if kind == "v":
                    self.view(connection, link, value)
                elif kind in ("m", "l", "n", "a", "y"):
                    self.change(connection, link, kind, value)
                elif kind == "u":
                    self.unlink(connection, link, confirmed=value == "yes")
        except psycopg.Error as error:
            log(f"database unavailable: {type(error).__name__}")
            self.send(chat_id, T[fallback]["unavailable"])

    def link(self, connection, chat_id: int, argument: str, locale: str) -> None:
        if not counted(f"nazar:tg-link-attempts:{chat_id}", LINK_ATTEMPTS, 600):
            self.send(chat_id, T[locale]["too_many"])
            return
        code = normalize_code(argument)
        try:
            redeemed = redeem_code(code) if code else None
        except RedisError:
            self.send(chat_id, T[locale]["unavailable"])
            return
        link = (
            bind_chat(connection, *(redeemed[0], chat_id, redeemed[1], redeemed[2]))
            if redeemed
            else None
        )
        if not link and (already := linked_chat(connection, chat_id)):
            # The code was already used to link this very chat: say so instead of "wrong code".
            self.send(
                chat_id,
                T[already["locale"]]["linked"].format(user=esc(already["username"])),
                menu(already["locale"]),
            )
            return
        if not link:
            self.send(chat_id, T[locale]["bad_code"])
            return
        write_event(
            link["org_id"],
            "auth",
            "telegram.linked",
            f"{link['username']} linked a Telegram chat",
            level="security",
            actor=link["username"],
        )
        log("chat linked")
        t = T[link["locale"]]
        self.send(
            chat_id,
            t["linked"].format(user=esc(link["username"])),
            menu(link["locale"]),
        )

    def view(self, connection, link: dict, what: str) -> None:
        locale, mode, chat_id = link["locale"], link["mode"], link["chat_id"]
        t = T[locale]
        if what == "language":
            self.send(chat_id, CHOOSE_LANGUAGE, language_keyboard("l", locale))
            return
        if what == "settings":
            self.send(
                chat_id,
                t["settings"].format(
                    mode=t["modes"][mode], lang=LANGUAGE_NAMES[locale]
                ),
                settings_keyboard(link),
            )
            return
        if what in ("menu", "unknown"):
            self.send(
                chat_id, t["menu"] if what == "menu" else t["unknown"], menu(locale)
            )
            return
        s = snapshot(connection, link["org_id"])
        render = {
            "status": lambda: render_status(
                s,
                mode,
                locale,
                org_name(connection, link["org_id"]),
                self.tz,
                servers_of(connection, link["org_id"]),
            ),
            "alerts": lambda: render_alerts(s, mode, locale, self.tz),
            "incidents": lambda: render_incidents(s, mode, locale, self.tz),
            "vulns": lambda: render_vulns(s, mode, locale, self.tz),
        }.get(what)
        if render:
            self.send(chat_id, render(), menu(locale))

    def change(self, connection, link: dict, kind: str, value: str) -> None:
        column, allowed = {
            "m": ("mode", MODES),
            "l": ("locale", LOCALES),
            "n": ("notify", ("on", "off")),
            "a": ("attacks", ATTACK_LEVELS),
            "y": ("system_events", SYSTEM_LEVELS),
        }[kind]
        if value not in allowed:
            return
        stored = value == "on" if kind == "n" else value
        connection.execute(
            f"UPDATE telegram_links SET {column} = %s WHERE account_id = %s",
            (stored, link["account_id"]),
        )
        updated = {**link, column: stored}
        t = T[updated["locale"]]
        self.send(
            link["chat_id"],
            t["saved"]
            + "\n"
            + t["settings"].format(
                mode=t["modes"][updated["mode"]], lang=LANGUAGE_NAMES[updated["locale"]]
            ),
            settings_keyboard(updated),
        )

    def unlink(self, connection, link: dict, confirmed: bool) -> None:
        t = T[link["locale"]]
        if not confirmed:
            keyboard = {
                "inline_keyboard": [
                    [
                        {"text": t["b_yes"], "callback_data": "u:yes"},
                        {"text": t["b_back"], "callback_data": "v:settings"},
                    ]
                ]
            }
            self.send(link["chat_id"], t["unlink_ask"], keyboard)
            return
        connection.execute(
            "DELETE FROM telegram_links WHERE account_id = %s", (link["account_id"],)
        )
        write_event(
            link["org_id"],
            "auth",
            "telegram.unlinked",
            f"{link['username']} unlinked their Telegram chat from the bot",
            level="security",
            actor=link["username"],
        )
        self.send(link["chat_id"], t["unlinked"])

    # -- push --

    def notify(self) -> None:
        with connect_postgres() as connection:
            for link in chats_to_notify(connection):
                now = datetime.now(UTC)
                messages = render_news(
                    news_since(connection, link["org_id"], link["notified_until"]),
                    link["locale"],
                    self.tz,
                )
                connection.execute(
                    "UPDATE telegram_links SET notified_until = %s WHERE account_id = %s",
                    (now, link["account_id"]),
                )
                connection.commit()
                messages += server_changes(connection, link)
                messages += syslog_notices(connection, link, self.tz)
                for text in messages:
                    self.send(link["chat_id"], text)


def servers_of(connection, org_id) -> list[dict] | None:
    """Real server metrics for this organization, or None when Prometheus is not connected or not shared."""
    url = metrics.configured_url()
    if not url:
        return None
    row = connection.execute(
        "SELECT slug FROM organizations WHERE id = %s", (org_id,)
    ).fetchone()
    if not row or row[0] not in metrics.allowed_orgs():
        return None
    try:
        return metrics.collect(url)
    except (OSError, ValueError, KeyError):
        return None


def server_changes(connection, link: dict) -> list[str]:
    """Tell a chat when a server becomes critical or stops answering, and when it is healthy again."""
    servers = servers_of(connection, link["org_id"])
    if not servers:
        return []
    t = T[link["locale"]]
    out = []
    try:
        with connect_redis() as client:
            for server in servers:
                key = f"nazar:tg-srv:{link['chat_id']}:{digest(server['instance'])}"
                before = client.get(key)
                now = "bad" if server["state"] in ("critical", "down") else "ok"
                client.set(key, now, ex=7 * 86400)
                if before == now or (before is None and now == "ok"):
                    continue
                if now == "bad":
                    out.append(
                        t["srv_alert"].format(
                            name=esc(server["name"]),
                            state=server_state(server, link["locale"]),
                        )
                    )
                else:
                    out.append(t["srv_recovered"].format(name=esc(server["name"])))
    except RedisError:
        return []
    return out


SEV_DOT = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "information": "⚪",
}
LINE = "━━━━━━━━━━━━━━━━━━━━━"


def render_attack(
    event: dict,
    locale: str,
    target: str,
    rep: dict | None,
    rep_state: str,
    source: str | None = None,
    intel: dict | None = None,
) -> str:
    """An attack from any supported firewall/IDS in the owner's layout. `rep_state`: ok | off | private | fail.

    The title names the vendor that sent it (FortiGate, Palo Alto, Cisco ASA, Sophos, Suricata, CEF vendor ...)
    and the device line names the syslog source as the organization called it."""
    t = T[locale]
    dash = "—"

    def v(value):
        return esc(value) if value not in (None, "") else dash

    lines = [
        "<b>"
        + t["atk_title"].format(
            icon=attack_icon(event), vendor=esc(event["vendor"].upper())
        )
        + "</b>",
        LINE,
        f"{t['atk_device']}: {v(' · '.join(dict.fromkeys(x for x in (source, event['device']) if x)))}",
        f"{t['atk_time']}: {v(event['time'])}",
        f"{t['atk_kind']}: {v(event['kind'].upper())}",
        f"{SEV_DOT.get(event['severity'], '⚪')} {t['atk_level']}: {v(event['severity'].upper())}",
        LINE,
        t["atk_net"],
        f"  {t['atk_src']}: <code>{v(event['src_ip'])}</code>",
        f"  {t['atk_country']}: {v(event['src_country'])}",
        f"  {t['atk_sport']}: {v(event['src_port'])}",
        f"  {t['atk_target']}: {v(target)}",
        f"  {t['atk_dport']}: {v(event['dst_port'])}",
        LINE,
        t["atk_attack"],
        f"  {t['atk_name']}: {v(event['attack'])}",
        f"  {t['atk_service']}: {v(event['service'])}",
        f"  {t['atk_proto']}: {v(event['proto'])}",
        f"  {t['atk_repeats']}: {t['atk_times'].format(n=event['repeats']) if event['repeats'] else dash}",
        f"  {t['atk_action']}: {v(event['action'])}",
        f"  {t['atk_msg']}: {v(event['message'][:300])}",
        *(
            [
                f'  🔗 <a href="{html.escape(event["link"], quote=True)}">{esc(event["link_name"] or "Info")}</a>'
            ]
            if event["link"]
            else []
        ),
        LINE,
        t["atk_vpn"],
    ]
    privacy = (intel or {}).get("profile")
    if privacy:
        lines += render_privacy(privacy, t)
    elif rep_state == "ok" and rep:
        lines += [
            f"  {t['rep'][rep['kind']]}",
            f"  {t['atk_isp']}: {v(rep['isp'])}",
            f"  {t['atk_country']}: {v(rep['country'])}",
        ]
    else:
        lines.append(f"  {t['rep_' + rep_state]}")
    public = attacks.public_ip(event["src_ip"])
    if public and not privacy:
        lines.append(f'  🔗 <a href="https://iphub.info/?ip={public}">IPHub</a>')
    if intel:
        lines += [LINE, t["ti_title"], f"  {t['ti_verdict'][intel['verdict']]}"]
        lines += render_intel(intel, t)
    return "\n".join(lines)


def render_privacy(p: dict, t: dict) -> list[str]:
    """The VPN/Proxy block: kind and operator (NordVPN, ProtonVPN, Tor ...), network, location and risk."""

    def v(value):
        return esc(value) if value else "—"

    head = t["pv_kind"][p["kind"]]
    if p.get("operator") and p["kind"] != "tor":
        head += f" · <b>{esc(p['operator'])}</b>"
    out = [f"  {head}"]
    if p.get("operator") and p["kind"] in ("vpn", "proxy", "hosting"):
        name = esc(p["operator"])
        if p.get("operator_url"):
            name = f'<a href="{html.escape(p["operator_url"], quote=True)}">{name}</a>'
        extra = (
            f" · {t['pv_anonymity']}: {esc(p['anonymity'])}"
            if p.get("anonymity")
            else ""
        )
        out.append(f"  {t['pv_operator']}: {name}{extra}")
    if p.get("protocols"):
        out.append(f"  {t['pv_protocols']}: {esc(', '.join(p['protocols']))}")
    out.append(f"  {t['atk_isp']}: {v(p.get('isp'))}")
    org = " · ".join(x for x in (p.get("organisation"), p.get("asn")) if x)
    if org:
        out.append(f"  {t['pv_org']}: {esc(org)}")
    net = " · ".join(x for x in (p.get("range"), p.get("usage")) if x)
    if net:
        out.append(f"  {t['pv_net']}: {esc(net)}")
    if p.get("hostname"):
        out.append(f"  {t['pv_host']}: <code>{esc(p['hostname'])}</code>")
    place = ", ".join(
        x for x in (p.get("city"), p.get("region"), p.get("country")) if x
    )
    if p.get("country_code"):
        place = f"{place} ({p['country_code']})" if place else p["country_code"]
    if place:
        out.append(
            f"  {t['pv_loc']}: {esc(place)}"
            + (f" · {esc(p['timezone'])}" if p.get("timezone") else "")
        )
    if p.get("risks"):
        risk = " · ".join(f"{name} {value}/100" for name, value in p["risks"].items())
        out.append(
            f"  {t['pv_risk']}: {esc(risk)}"
            + (f" · ⚠️ {t['pv_abuse']}" if p.get("recent_abuse") else "")
        )
    if p.get("detected_by"):
        out.append(f"  {t['pv_by']}: {esc(', '.join(p['detected_by']))}")
    if p.get("links"):
        out.append(
            "  🔗 "
            + " · ".join(
                f'<a href="{html.escape(url, quote=True)}">{esc(name)}</a>'
                for name, url in p["links"].items()
            )
        )
    return out


def render_intel(intel: dict, t: dict) -> list[str]:
    def link(url, name):
        return f'<a href="{html.escape(url, quote=True)}">{esc(name)}</a>'

    out = []
    if intel["feeds"]:
        out.append(
            f"  📋 {t['ti_lists']}: {esc(', '.join(f['label'] for f in intel['feeds']))}"
        )
    p = intel["providers"]
    if a := p.get("abuseipdb"):
        out.append(
            f"  📊 {link(a['link'], 'AbuseIPDB')}: {t['ti_reports'].format(score=a['score'], n=a['reports'])}"
        )
    if g := p.get("greynoise"):
        if g.get("seen"):
            kind = (
                t["ti_riot"]
                if g.get("riot")
                else t["ti_scanner"]
                if g.get("noise")
                else ""
            )
            text = " · ".join(
                x for x in (g.get("classification"), kind, g.get("name")) if x
            )
            out.append(f"  📡 {link(g['link'], 'GreyNoise')}: {esc(text or '—')}")
    if vt := p.get("virustotal"):
        out.append(
            f"  🧬 {link(vt['link'], 'VirusTotal')}: {t['ti_engines'].format(m=vt['malicious'], n=vt['engines'])}"
        )
    if (o := p.get("otx")) and o.get("pulses"):
        out.append(
            f"  👽 {link(o['link'], 'OTX')}: {t['ti_pulses'].format(n=o['pulses'])}"
        )
    if (tf := p.get("threatfox")) and tf.get("hits"):
        name = (
            " · ".join(x for x in (tf.get("malware"), tf.get("threat")) if x) or "IOC"
        )
        out.append(f"  🦠 {link(tf['link'], 'ThreatFox')}: {esc(name)}")
    if not p and not threat_intel.configured():
        out.append(f"  <i>{t['ti_more']}</i>")
    return out


def attack_icon(event: dict) -> str:
    text = f"{event['kind']} {event['attack']}".lower()
    return "🌊" if any(word in text for word in attacks.DOS_WORDS) else "🚨"


def wanted(level: str, severity: str) -> bool:
    if level == "off":
        return False
    if level == "critical":
        return severity == "critical"
    if level == "high":
        return severity in ("critical", "high")
    return True


def target_name(event: dict, assets: dict[str, str], locale: str) -> str:
    """Never an internal address: a known asset's name, else the firewall itself."""
    dst = event.get("dst_ip")
    if dst and dst in assets:
        return assets[dst]
    return event.get("device") or T[locale]["atk_firewall"]


def duration(seconds: float, locale: str) -> str:
    minutes = max(1, round(seconds / 60))
    units = {
        "uz": ("daqiqa", "soat", "kun"),
        "ru": ("мин", "ч", "дн"),
        "en": ("min", "h", "d"),
    }[locale]
    if minutes < 60:
        return f"{minutes} {units[0]}"
    if minutes < 48 * 60:
        return f"{minutes // 60} {units[1]} {minutes % 60} {units[0]}"
    return f"{minutes // 1440} {units[2]}"


def render_system(
    event: dict,
    locale: str,
    source: str | None,
    when: str | None,
    lasted: str | None = None,
) -> str:
    """A device health/operations event. Same frame as attack alerts; advice only for problems."""
    t = T[locale]
    dash = "—"

    def v(value):
        return esc(value) if value not in (None, "") else dash

    vendor = esc(event["vendor"].upper()) if event.get("vendor") else ""
    state = t["sys_states"][event["state"]]
    if lasted:
        state += f" ({t['sys_lasted'].format(d=lasted)})"
    subject = f" — {esc(event['subject'])}" if event.get("subject") else ""
    lines = [
        "<b>"
        + t["sys_title"].format(
            vendor=f"{vendor} " if vendor else "",
            vendor_suffix=f": {vendor}" if vendor else "",
        )
        + "</b>",
        LINE,
        f"{t['atk_device']}: {v(' · '.join(dict.fromkeys(x for x in (source, event.get('device')) if x)))}",
        f"{t['atk_time']}: {v(event.get('time') or when)}",
        f"{t['sys_event']}: {esc(t['sys_cats'][event['category']])}{subject}",
        (
            f"{SEV_DOT.get(event['severity'], '⚪')} {t['sys_state']}: {state} · {esc(event['severity'].upper())}"
            if event["state"] == "problem"
            else f"{'✅' if event['state'] == 'recovered' else 'ℹ️'} {t['sys_state']}: {state}"
        ),
        f"{t['atk_msg']}: {v(event['message'])}",
    ]
    if event["state"] == "problem":
        lines += [LINE, f"{t['sys_tip']}: {t['sys_tips'][event['category']]}"]
    return "\n".join(lines)


def system_wanted(level: str, event: dict) -> bool:
    if level == "off":
        return False
    if level == "all":
        return True
    # "important": problems that matter and their recoveries; a reboot is always worth knowing.
    return event["severity"] in ("critical", "high") or event["category"] == "reboot"


def system_notice(
    client, link: dict, source: str | None, event: dict, received, tz
) -> str | None:
    """Pair problems with recoveries per chat, device, kind and subject; drop flapping repeats."""
    subject = event.get("subject") or ""
    key = f"nazar:tg-sys:{link['chat_id']}:{digest(f'{source}|{event['category']}|{subject}')}"
    when = (
        (received.astimezone(tz) if tz else received).strftime("%Y-%m-%d %H:%M:%S")
        if received
        else None
    )
    stamp = received.timestamp() if received else time.time()
    if event["state"] == "problem":
        # One message per outage: a repeat while it is still open (or flapping) stays quiet.
        if not client.set(key, str(stamp), nx=True, ex=SYSTEM_PROBLEM_MEMORY):
            return None
        return render_system(event, link["locale"], source, when)
    if event["state"] == "recovered":
        began = client.getdel(key)
        if began is None:
            return None  # a recovery of something nobody was told about is noise
        try:
            lasted = duration(stamp - float(began), link["locale"])
        except ValueError:
            lasted = None
        return render_system(event, link["locale"], source, when, lasted)
    info_key = key + ":" + digest(event["message"])
    if not client.set(info_key, "1", nx=True, ex=SYSTEM_FLAP_SECONDS):
        return None
    return render_system(event, link["locale"], source, when)


def syslog_notices(connection, link: dict, tz=None) -> list[str]:
    """New syslog lines of the chat's organization since its cursor: attacks and device health events."""
    level = link.get("attacks") or "high"
    system_level = link.get("system_events") or "important"
    newest = connection.execute(
        "SELECT coalesce(max(id), 0) FROM syslog_messages WHERE org_id = %s",
        (link["org_id"],),
    ).fetchone()[0]
    cursor = link.get("syslog_cursor")
    if cursor is None or (level == "off" and system_level == "off"):
        connection.execute(
            "UPDATE telegram_links SET syslog_cursor = %s WHERE account_id = %s",
            (newest, link["account_id"]),
        )
        connection.commit()
        return []
    rows = connection.execute(
        """SELECT m.id, s.name, m.message, m.severity, m.received_at FROM syslog_messages m
           LEFT JOIN syslog_sources s ON s.org_id = m.org_id AND s.id = m.source_id
           WHERE m.org_id = %s AND m.id > %s AND m.id <= %s
             AND (m.message ILIKE ANY(%s) OR m.severity <= 2)
           ORDER BY m.id LIMIT 500""",
        (link["org_id"], cursor, newest, list(attacks.LIKE) + list(system_events.LIKE)),
    ).fetchall()
    last = rows[-1][0] if len(rows) == 500 else newest
    connection.execute(
        "UPDATE telegram_links SET syslog_cursor = %s WHERE account_id = %s",
        (last, link["account_id"]),
    )
    connection.commit()
    events, health = [], []
    for _, source, message, severity, received in rows:
        event = attacks.attack(message)
        if event:
            if wanted(level, event["severity"]):
                events.append((source, event))
            continue
        status = system_events.classify(message, severity)
        if status and system_wanted(system_level, status):
            health.append((source, status, received))
    if not events and not health:
        return []
    out, skipped = [], 0
    try:
        with connect_redis() as client:
            for source, status, received in health:
                text = system_notice(client, link, source, status, received, tz)
                if text is None:
                    continue
                if len(out) >= ATTACK_MESSAGES_PER_ROUND:
                    skipped += 1
                    continue
                out.append(text)
            out += attack_messages(client, connection, link, events)
    except RedisError:
        return []
    if skipped:
        out.append(T[link["locale"]]["atk_more"].format(n=skipped))
    return out


def attack_messages(client, connection, link: dict, events: list) -> list[str]:
    if not events:
        return []
    assets = dict(
        connection.execute(
            "SELECT host(address), name FROM assets WHERE org_id = %s",
            (link["org_id"],),
        ).fetchall()
    )
    out, skipped = [], 0
    for source, event in events:
        key = f"nazar:tg-atk:{link['chat_id']}:{digest(event['vendor'] + '|' + event['src_ip'] + '|' + event['attack'])}"
        if len(out) >= ATTACK_MESSAGES_PER_ROUND or not client.set(
            key, "1", nx=True, ex=ATTACK_REPEAT_SECONDS
        ):
            skipped += 1
            continue
        try:
            known = threat_intel.lookup(connection, event["src_ip"])
        except psycopg.Error:
            known = None
        rep_state, rep = "private", None
        if known and known.get("profile"):
            rep_state = "ok"
        elif attacks.public_ip(event["src_ip"]):
            if not os.getenv("IPHUB_API_KEY", "").strip():
                rep_state = "off"
            else:
                rep = attacks.reputation(event["src_ip"])
                rep_state = "ok" if rep else "fail"
        out.append(
            render_attack(
                event,
                link["locale"],
                target_name(event, assets, link["locale"]),
                rep,
                rep_state,
                source,
                known,
            )
        )
    if skipped and len(out) >= ATTACK_MESSAGES_PER_ROUND:
        out.append(T[link["locale"]]["atk_more"].format(n=skipped))
    return out


def register_commands(api) -> None:
    """The command menu in the user's own Telegram language (uz/ru/en), and a three-language default."""
    order = ("status", "alerts", "incidents", "vulns", "settings", "language", "help")
    for locale in LOCALES:
        commands = [
            {"command": c, "description": COMMAND_TEXT[locale][c]} for c in order
        ]
        try:
            api.call("setMyCommands", {"commands": commands, "language_code": locale})
        except TelegramError as error:
            log(f"setMyCommands {locale} failed ({error})")
    default = [
        {
            "command": c,
            "description": " · ".join(
                COMMAND_TEXT[loc][c] for loc in ("uz", "ru", "en")
            )[:256],
        }
        for c in order
    ]
    try:
        api.call("setMyCommands", {"commands": default})
    except TelegramError as error:
        log(f"setMyCommands failed ({error})")


def heartbeat(username: str | None) -> None:
    path = os.getenv("WORKER_HEARTBEAT_FILE")
    if path:
        Path(path).touch()
    try:
        with connect_postgres() as connection:
            connection.execute(
                """INSERT INTO telegram_bot_status (id, heartbeat_at, username) VALUES (1, now(), %s)
                   ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(), username = EXCLUDED.username""",
                (username,),
            )
    except psycopg.Error as error:
        log(f"heartbeat failed: {type(error).__name__}")


def main() -> None:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        log("TELEGRAM_BOT_TOKEN is not set; the bot stays off")
        sys.exit(2)
    api = TelegramApi(token)
    del token
    stop = False

    def halt(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, halt)
    signal.signal(signal.SIGINT, halt)
    username = None
    while not stop and username is None:
        try:
            username = api.call("getMe")["username"]
        except TelegramError as error:
            log(f"getMe failed ({error}); retrying in 15 s")
            heartbeat(None)
            time.sleep(15)
    log(f"started as @{username}")
    register_commands(api)
    bot = Bot(api)
    offset = None
    last_notify = 0.0
    while not stop:
        heartbeat(username)
        try:
            updates = api.call(
                "getUpdates",
                {
                    "timeout": POLL_SECONDS,
                    "offset": offset,
                    "allowed_updates": ["message", "callback_query"],
                },
                timeout=POLL_SECONDS + 10,
            )
        except TelegramError as error:
            log(f"getUpdates failed ({error})")
            time.sleep(max(error.retry_after, 5))
            continue
        for update in updates:
            offset = update["update_id"] + 1
            try:
                bot.handle(update)
            except Exception as error:  # one bad update must not stop the bot
                log(f"update failed: {type(error).__name__}")
        if time.monotonic() - last_notify >= NOTIFY_EVERY:
            last_notify = time.monotonic()
            try:
                bot.notify()
            except psycopg.Error as error:
                log(f"notify skipped: {type(error).__name__}")
    log("stopped")


if __name__ == "__main__":
    main()
