# PR #74: mustaqil QA topilmalariga javob

Hammasi koddan tasdiqlandi va tuzatildi. Faqat sintetik, oflayn sinov ishlatildi: 127.0.0.1 dagi soxta Zabbix, InfluxDB va Prometheus javoblari. Hech qanday qurilmaga so‘rov yuborilmadi.

Commitlar: `4e7e358` (API, migratsiya 047, testlar), `8b8112a` (sahifalar, brauzer testlari), `3574c5c` (CI).
Testlar `apps/api/tests/test_origin_live.py` (20 ta) va `apps/web/scripts/soc-browser.mjs` (10 ta) ichida.

| # | Topilma | Sababi | Tuzatish | Test |
|---|---|---|---|---|
| P1-1 | AI dalili | Model faktning birinchi 3 dalilini olardi, tekshiruv esa hammasini qabul qilardi. 6000 belgidan keyin kesilgan qatorlar ham “yuborilgan” sanalardi | `second_look.offer()`: qator butunligicha kiradi yoki kirmaydi, faqat kirganining raqami tan olinadi. Matn model oynasiga ham sig‘diriladi | `test_the_model_may_only_name_evidence_it_was_given`, `test_evidence_of_a_line_that_did_not_fit_is_not_confirmed` |
| P1-2 | O‘lchov vaqti | Zabbix `lastclock` va InfluxDB `_time` tashlab yuborilib, so‘rov vaqti yozilardi | `Measured(value, at)`. O‘lchov vaqti `at`, olingan vaqt `received_at`. Prometheus’da ham `timestamp()` so‘raladi | `test_a_stored_measurement_keeps_its_own_time` va boshqalar |
| P1-3 | Sintetik va real | `synthetic` belgisi faqat manbada edi, o‘lchov va alarmga o‘tmasdi | Har yozuvda `origin`: `production`, `synthetic`, `unknown`. Faqat `production` real hisobga kiradi | pastda |

## So‘ralgan sinovlar

| Holat | Natija | Test |
|---|---|---|
| 60 soniyalik o‘lchov | Yangi | `test_a_stored_measurement_keeps_its_own_time` (Zabbix va InfluxDB) |
| 900 soniya | Yangi (chegara ichida) | ↑ |
| 901 soniya | Eskirgan, “noma’lum” | ↑ |
| 24 soatlik o‘lchov | Eskirgan. KPI’ga kirmaydi, alarm ochmaydi | ↑, `test_an_old_measurement_enters_no_figure_and_opens_no_alarm` |
| Bir xil o‘lchovni qayta o‘qish | Bitta yozuv, vaqti yangilanmaydi | `test_asking_again_does_not_make_it_new` |
| PUE: real / sintetik / aralash | 1.5 / alohida 1.5 / hisoblanmaydi, sababi yoziladi | `test_pue_of_real_simulated_and_mixed_meters` |
| Manba uzilishi va tiklanishi | Xato → eskirgan → ma’lumot kelmoqda. Uzilish alarmni yopmaydi | `test_a_source_that_goes_and_comes_back` |
| Eski telemetriyada AI ishonchi | 20 ballga pasayadi, sababi yoziladi | `test_old_telemetry_lowers_the_confidence_of_the_conclusion` |
| Modelga 3 ta dalil, u 4-sini qaytaradi | Qoidaviy natija, `unknown_evidence` | `test_the_model_may_only_name_evidence_it_was_given` |
| Mavjud bo‘lmagan dalil | Qoidaviy natija | ↑ |
| Haqiqatan yuborilgan dalil | Qabul qilinadi | ↑ |

Testlar tuzatishni haqiqatan ushlashi tekshirildi: vaqt va dalil tuzatishlari vaqtincha bekor qilinganda 20 testdan 7 tasi yiqildi.

## Sintetik ma’lumot qayerda ajratilgan

- **KPI, PUE, energiya, mavjudlik foizi:** real hisob alohida. Simulyatorniki `trial` ichida, sahifada “Sintetik sinov” yozuvi bilan. Aralash hisoblagichdan PUE chiqarilmaydi.
- **Alarm, alert guruhi, tergov:** bitta guruhda faqat bir turdagi signal. Simulyator real ishga qo‘shilmaydi. MTTD, MTTA, MTTR va sonlar faqat realdan.
- **Prognoz:** bitta chiziqda faqat bir tur. Datchik hozir jim bo‘lsa, prognoz yo‘q.
- **Copilot va hisobotlar:** faqat real. Nima hisobga kirmagani yoziladi. Real manba umuman bo‘lmasa, Copilot sintetigini ko‘rsatadi va shunday deb aytadi.
- **OCSF va IRIS eksporti:** sarlavhada `[SYNTHETIC TEST]`.
- **Demo qurilmalar** (`assets.simulated`): uzilishi va sekinlashishi real alert guruhiga, hisobotga va Copilot sonlariga kirmaydi.

Dashboard panellari va Ballar sahifasi demo qurilmalarni hali birga sanaydi, tepasida `DEMO` belgisi turadi.

## Eski yozuvlar (047-migratsiya)

Zabbix va InfluxDB’dan avval saqlangan o‘lchovlarning haqiqiy vaqtini tiklab bo‘lmaydi. Ular o‘chirilmadi, `unknown` deb belgilandi va real hisobga kirmaydi. Kelib chiqishi ko‘rsatilmagan yangi yozuv ham `unknown` bo‘ladi.

Sinov: bo‘sh baza va `d44b6b0` bazasi, ikki martadan. Qatorlar soni o‘zgarmadi, ikkinchi ishga tushirish hech narsani o‘zgartirmadi. Eski kod yangi bazada ishlaydi (43 va 101 test).

## Qo‘shilgani

- **To‘rtta bosh dashboard:** qamrov foizi va eng yangi yozuv yoshi bitta qatorda (`pulse.py`). 1366×768 va 1920×1080 da scrollsiz.
- **Filial xodimi:** Data Center, prognoz va alert guruhlarini o‘z filiali doirasida ko‘radi. Bir necha filialga tegishli guruhning o‘z qismini ko‘radi, lekin uni o‘zgartira olmaydi (`other_branch`). Rollarning huquqi kengaytirilmadi, sozlash bosh ofisda qoladi. Testlar: `test_a_branch_member_sees_and_does_only_what_is_theirs`, `test_a_group_across_branches_is_read_in_part_and_not_closed_from_one`.

## Cheklov

- SNMP, Modbus, Redfish, REST va NUT o‘lchov vaqtini bermaydi, shuning uchun so‘rov vaqti yoziladi. Orada eski qiymat qaytaradigan shlyuz bo‘lsa, Nazar buni bilmaydi.
- PromQL ifodasi (masalan `rate()`) uchun Prometheus hisoblash vaqtini qaytaradi, namuna vaqtini emas.
- Uzilishdan keyin webhook orqali kechikib kelgan 15 daqiqadan eski o‘lchovlar tarixga yoziladi, alarm ochmaydi.
- Tergov ishlari filial bo‘yicha ajratilmagan, filial xodimiga yopiq.
- Haqiqiy Zabbix va InfluxDB serverida data markaz o‘lchovlari bilan sinalmagan.
