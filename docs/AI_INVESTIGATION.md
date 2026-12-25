# Avtomatik tergov

Kod: `autopilot.py`, `schedule.py`, `investigate.py`, `second_look.py`, `case_report.py`, `forecast.py`, `044_autopilot.sql`. Sahifalar: Alert guruhlari, Tergov, Vazifalar jadvali.

## Qanday ishlaydi

1. Har 5 daqiqada yangi signallar olinadi: hujum hodisalari, qurilma uzilishi, xizmat sekinlashishi, data markaz signali, AI hodisasi.
2. Bir xil signal bitta qatorga yig‘iladi. Bog‘liqlari bitta guruhga tushadi.
3. Guruhga 0–100 ball beriladi, har bir omil hissasi ko‘rinadi.
4. Ball 60 dan yuqori yoki daraja kritik bo‘lsa, bitta tergov ochiladi.
5. Yangi dalil kelsa, xulosaning yangi versiyasi yoziladi. Eskisi tarixda qoladi.

## Guruhlash qoidasi

Birlashtiradi: bir xil qurilma va hujum turi, inventardagi bog‘liqlik (elektr → UPS → PDU → rack → qurilma → xizmat), umumiy nosoz sabab.
**Birlashtirmaydi:** faqat bir xil IP yoki faqat vaqt yaqinligi. Bunday ishlar “aloqador” deb yonida ko‘rsatiladi.

## Xulosa

Tasdiqlangan faktlar (har birida dalil raqami, manba, vaqt), ehtimoliy sabablar, qarshi dalillar, noma’lum holatlar, ta’sirlangan xizmatlar (“o‘lchangan” yoki “taxmin”), keyingi uchta tekshiruv. Ishonch 75% dan oshmaydi. Hech kim aybdor deb ko‘rsatilmaydi.

## Model va qoidalar

Xulosani **qoidalar** yozadi, shuning uchun model o‘chiq bo‘lsa ham hammasi ishlaydi. “Ikkinchi fikr” tugmasi lokal modeldan so‘raydi. Uning javobi alohida ko‘rsatiladi. Model xato JSON, begona dalil raqami yoki vaqt tugashi bilan qaytsa, qoidaviy natija va sababi (`fallback_reason`) chiqadi. Modelda buyruq, SQL yoki tarmoqqa chiqish vositasi yo‘q.

## Odamga qoladigan ishlar

Yopish, noto‘g‘ri signal deb belgilash, muddat va mas’ul, qayta ochish. Nazar o‘zi yopmaydi, original hodisani o‘chirmaydi. Rejali ish oynasi hujumni hech qachon yashirmaydi.

## Ishonchlilik

- Har bir hodisa raqami bazada bir marta olinadi. 1000 ta hodisa ikki marta, aralash tartibda va ikki worker bilan yuborilganda takroriy ish: 0.
- Uzilgan ish qaytadan boshlanadi, dalil yo‘qolmaydi. Xato bergan signal 5, 25 va 125 daqiqadan keyin qayta uriniladi, keyin qo‘lda ko‘rish navbatiga tushadi.
- Katta oqim 10 mingtalik bo‘laklarda ishlanadi (`PERFORMANCE_REPORT.md`).

## Cheklov

- Guruhlash sintetik ma’lumotda sinalgan. Haqiqiy SOC oqimida vaznlar va chegaralar moslanishi kerak.
- Bog‘liqlik kiritilmagan bo‘lsa, elektr va xizmat zanjiri birlashmaydi. Xulosada “bog‘liqlik kiritilmagan” deyiladi.
