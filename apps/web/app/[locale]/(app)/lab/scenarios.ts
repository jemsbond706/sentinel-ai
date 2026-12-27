import type { IconName } from "../../../shell/Icon";
import type { Words3 } from "../../../workspaces";

type Event = {
  time: string;
  source: string;
  log: string;
  detail: Words3;
};

export type Scenario = {
  id: string;
  icon: IconName;
  title: Words3;
  events: Event[];
};

export const scenarios: Scenario[] = [
  {
    id: "power", icon: "bolt", title: ["Elektr va UPS", "Питание и ИБП", "Power and UPS"],
    events: [
      { time: "00:00", source: "UPS-A", log: "mains=lost battery=86%", detail: ["Elektr uzildi. UPS batareyaga o‘tdi.", "Питание пропало. ИБП перешёл на батарею.", "Mains power failed. The UPS switched to battery."] },
      { time: "00:08", source: "R2", log: "srv-backup unreachable checks=2", detail: ["R2 dagi zaxira serveri ketma-ket ikki marta javob bermadi.", "Сервер резервных копий в R2 дважды не ответил.", "The backup server in R2 missed two checks."] },
      { time: "00:15", source: "SOC", log: "group=P01 signals=2 common_feed=UPS-A", detail: ["Ikkala signal bitta elektr manbaiga bog‘liq. Sabab hali tasdiqlanmadi.", "Оба сигнала связаны с одним ИБП. Причина ещё не подтверждена.", "Both signals share a power feed. The cause is still unconfirmed."] },
      { time: "02:40", source: "UPS-A", log: "mains=restored battery=78%", detail: ["Elektr qaytdi. Server holatini tekshirish qoldi.", "Питание восстановлено. Осталось проверить сервер.", "Mains power is back. The server still needs verification."] },
      { time: "03:00", source: "R2", log: "srv-backup reachable latency=8ms", detail: ["Server 8 ms ichida javob berdi. Aloqa tiklandi.", "Сервер ответил за 8 мс. Связь восстановлена.", "The server responded in 8 ms. Connectivity is restored."] },
    ],
  },
  {
    id: "access", icon: "lock", title: ["Kirish nazorati", "Контроль входа", "Sign-in monitoring"],
    events: [
      { time: "00:00", source: "SSO", log: "login=denied user=lab-01", detail: ["Sinov hisobi tizimga kira olmadi.", "Тестовая учётная запись не смогла войти.", "The test account could not sign in."] },
      { time: "00:45", source: "SIEM", log: "denied=5 window=60s", detail: ["Bir daqiqada beshta rad javobi qayd etildi.", "За минуту зарегистрировано пять отказов.", "Five denials were recorded in one minute."] },
      { time: "00:46", source: "SOC", log: "case=A02 state=open", detail: ["Tahlilchi kirish tarixini tekshirish uchun incident ochdi.", "Аналитик открыл инцидент для проверки истории входов.", "An analyst opened an incident to review sign-in history."] },
      { time: "01:20", source: "SSO", log: "sessions_created=0", detail: ["Urinishlar natijasida yangi sessiya ochilmagan.", "Ни одна из попыток не создала сеанс.", "None of these attempts created a session."] },
      { time: "02:00", source: "SOC", log: "case=A02 state=closed owner_confirmed=true", detail: ["Hisob egasi urinishlarni tasdiqladi. Incident yopildi.", "Владелец подтвердил попытки. Инцидент закрыт.", "The owner confirmed the attempts. The incident was closed."] },
    ],
  },
  {
    id: "network", icon: "network", title: ["Filial aloqasi", "Связь с филиалом", "Branch connectivity"],
    events: [
      { time: "00:00", source: "VPN", log: "branch=Bukhara tunnel=down", detail: ["Buxoro filiali bilan VPN aloqasi uzildi.", "VPN до филиала в Бухаре отключился.", "The VPN to the Bukhara branch went down."] },
      { time: "00:20", source: "ICMP", log: "branch=Bukhara loss=100%", detail: ["Filialdagi uchta qurilmadan javob kelmadi.", "Три устройства филиала не ответили.", "Three branch devices stopped responding."] },
      { time: "00:30", source: "SOC", log: "group=N03 devices=3 path=VPN", detail: ["Uchala qurilma bitta tunnel orqali ulanadi. Signallar birlashtirildi.", "Все три устройства используют один туннель. Сигналы объединены.", "All three devices use the same tunnel. Their alerts were grouped."] },
      { time: "01:50", source: "VPN", log: "branch=Bukhara tunnel=up", detail: ["Tunnel qayta ulandi. Aloqa sifati tekshirilmoqda.", "Туннель восстановлен. Идёт проверка качества связи.", "The tunnel reconnected. Link quality is being checked."] },
      { time: "02:15", source: "ICMP", log: "reachable=3/3 loss=0%", detail: ["Uchala qurilma ham javob berdi. Paket yo‘qotilishi yo‘q.", "Все три устройства ответили. Потерь нет.", "All three devices responded with no packet loss."] },
    ],
  },
  {
    id: "backup", icon: "database", title: ["Zaxira nusxasi", "Резервная копия", "Backup recovery"],
    events: [
      { time: "00:00", source: "DB", log: "backup=B04 state=failed", detail: ["Rejadagi zaxiralash yakunlanmadi.", "Плановое копирование не завершилось.", "The scheduled backup did not finish."] },
      { time: "00:05", source: "Storage", log: "free=2GB required=5GB", detail: ["Diskda kerakli 5 GB o‘rniga 2 GB bo‘sh joy bor.", "Свободно 2 ГБ при необходимых 5 ГБ.", "Only 2 GB of the required 5 GB are free."] },
      { time: "00:25", source: "SOC", log: "case=B04 assigned=storage", detail: ["Vazifa saqlash tizimi mas’uliga biriktirildi.", "Задача передана администратору хранилища.", "The storage administrator received the case."] },
      { time: "04:15", source: "DB", log: "free=12GB backup=complete", detail: ["Joy kengaytirildi. Yangi nusxa tayyor, uni tiklab ko‘rish kerak.", "Хранилище расширено. Новая копия готова к проверке.", "Storage was expanded. The new backup needs a restore check."] },
      { time: "06:30", source: "Restore", log: "records=1200/1200 checksum=match", detail: ["Sinovda 1 200 ta yozuv tiklandi. Nazorat summasi mos keldi.", "Восстановлено 1 200 записей. Контрольная сумма совпала.", "The trial restore recovered all 1,200 records. The checksum matched."] },
    ],
  },
];
