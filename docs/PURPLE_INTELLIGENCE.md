# Purple Intelligence

Har bir audit topilmasi bo‘yicha 10 savolga saqlangan faktlardan javob beradi: qurilma, monitoring, log, himoya, qoida, oxirgi test, oldingi hodisalar, tuzatilgani, qayta tekshiruv, mas’ul.

- **Qoida bor** va **qoida ishlaydi** ikki xil javob. “Aniqlanadi” faqat joriy versiyasi o‘z musbat va manfiy namunalarida testdan o‘tgan qoidada chiqadi.
- Qoida topilmaga ikki yo‘l bilan bog‘lanadi: matnida shu CVE bor yoki shu qurilmaning incidentida qayd etilgan ATT&CK usuli mos. Sarlavhaga qarab taxmin qilinmaydi.
- Red Team topilmalarni ko‘radi. Blue Team’da topilmaga ruxsati yo‘q odam faqat umumiy raqamlarni ko‘radi.
- Qolgan risk: ochiq va qabul qilingan topilmalar vazni / hammasi (kritik 10, yuqori 6, o‘rta 3, past 1).

## Aniqlash qoidalari

Sigma formati, o‘zimiz yozgan tekshirgich (`sigma.py`). Ishlaydi: contains, startswith, endswith, all, re, cidr, exists, gt, gte, lt, lte, cased, `1 of`, `all of`, and/or/not, qavslar. Ishlamaydi: korrelyatsiya, timeframe, base64. Bunday qoida jim o‘tkazib yuborilmaydi, xato bilan rad etiladi.
