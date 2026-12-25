# Ma’lum kamchiliklar

| # | Muammo | Ta’siri |
|---|---|---|
| 1 | Og‘ir sahifaning birinchi ochilishi 0,3–1,5 s, keyin 20 soniya davomida 10–20 ms. Collector yozgan ma’lumot ekranga 20 soniyagacha kechikib chiqadi | 10 000 qurilma, 1 mln hodisa |
| 2 | Filialga biriktirilgan xodimga Digital Twin, tergov, dalil, hisobot va integratsiyalar yopiq (403) | Filial administratorlari. Pasport, qamrov, ball, Purple, tavsiya va yordamchi ochiq |
| 3 | TAXII, MISP, NetBox, DefectDojo birinchi sahifani o‘qiydi (500–5000 yozuv) | Katta bazalarda qolgani kelmaydi |
| 4 | Replay eng ko‘pi 3000 hodisa: oshsa eng jiddiylari qoladi va soni yoziladi | Uzun davrda |
| 5 | Dalil fayli 200 KB gacha | Katta dump va diskni saqlab bo‘lmaydi |
| 6 | Integratsiyadan kelgan topilma qurilmaga bog‘lanmaydi | Purple’da “qurilma noma’lum” |
| 7 | Yordamchi 15 mavzu bo‘yicha javob beradi. Model ulanmasa, faqat tanish so‘zlarni taniydi | Boshqa savolga “javob yo‘q” deydi |
| 10 | Sinalgan modellar (qwen3:4b, qwen2.5:7b) o‘zbekcha erkin matnni yomon yozadi va ba’zan ma’lumotda yo‘q narsani aytadi | `AI_ASSISTANT_TEXT` standart holatda `false` |
| 11 | Tashqi bazaga administrator hisobi bilan ulanish xavfli: Nazar yozish va fayl funksiyalarini rad etadi, lekin asosiy himoya cheklangan hisob | `DATA_SOURCES.md` dagi o‘qish hisobidan foydalaning |
| 8 | Telefon yo‘qolsa, ikki bosqichli kirishni faqat server orqali o‘chirish mumkin: `python -m sentinel_api.accounts reset-mfa LOGIN` | Administratorga serverga kirish kerak |
| 9 | `pillow` kutubxonasida tuzatilmagan CVE bor (`SECURITY_REVIEW.md`) | Nazar zaif qismni ishlatmaydi; yangi versiya chiqsa, yangilang |
| 12 | Data Center manbalari haqiqiy UPS, generator, PDU va konditsionerda sinalmagan | Ulashda OID yoki registrni moslash kerak bo‘lishi mumkin |
| 13 | Guruhlash bog‘liqlik kiritilgan bo‘lsagina elektr va xizmat zanjirini birlashtiradi | Digital Twin yoki rack ma’lumoti to‘ldirilmasa, alohida guruhlar chiqadi |
| 14 | Birinchi ishga tushishda juda katta hodisa oqimi bir necha 5 daqiqalik navbatda ishlanadi | 75 ming mos hodisa: 142 soniya sof ish |
| 15 | Dashboard panellari va Ballar sahifasi demo qurilmalarni real bilan birga sanaydi | `DEMO` belgisi turadi. Alert, hisobot, Copilot va Data Center’da ajratilgan |
| 16 | `/topology` va `/monitoring` kabi uzun ro‘yxatli sahifalar 1366×768 da scroll qiladi | Dashboardlar va yangi sahifalar sig‘adi |
