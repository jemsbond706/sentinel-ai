# AI arxitekturasi

Yangi modullardagi tergov, tavsiya, yordamchi va hisobotlar **qoidalar asosida** ishlaydi. Ular til modelini chaqirmaydi va ma’lumotni tashqariga yubormaydi. Interfeys buni ochiq yozadi.

| Qism | Qanday ishlaydi |
|---|---|
| Savol berish (`insight.py`) | Savol 15 ta tayyor javobdan biriga moslanadi. SQL yoki buyruq yozilmaydi. Mos kelmasa, “tayyor javob yo‘q” deydi |
| Tergov (`investigate.py`) | Fakt, taxmin, yetishmayotgan dalil va savol alohida. Har fakt asl yozuvga havola beradi. IP manzil shaxsga bog‘lanmaydi |
| Tavsiyalar (`insight.py`) | 11 ta qoida, dalil va ishonchlilik bilan. Bir xil tavsiya bir marta chiqadi |
| AI Copilot (avvaldan) | Lokal gateway va bilimlar bazasi (`AI_INTEGRATION.md`) |
| AI Defense (avvaldan) | Aktivlar, tahdidlar, firewall, DLP (`AI_DEFENSE.md`). Savol matni saqlanmaydi |

Loglar va hujjatlar ishonchsiz ma’lumot deb olinadi: ulardagi matn qoida yoki so‘rovga aylana olmaydi.

## Lokal model (`assistant.py`)

| Vazifa | Model nima qiladi | Model bo‘lmasa |
|---|---|---|
| Savolni tanish | Ruxsat etilgan mavzulardan birini tanlaydi | So‘zlar bo‘yicha qoida |
| Matndan dashboard | Ruxsat etilgan tayyor panellardan tanlaydi, saqlashni odam bosadi | Panel nomidagi so‘zlar |
| Erkin izoh (`AI_ASSISTANT_TEXT=true`) | 2–3 gap. Boshqa til, ma’lumotda yo‘q raqam, havola bo‘lsa ko‘rsatilmaydi | O‘chiq |

Raqam va “Nimaga e’tibor berish kerak” har doim qoidadan. Model SQL yozmaydi va hech narsani o‘zgartirmaydi.

Haqiqiy model sinovi (GitHub Actions, protsessorda, 19 savol, uch til): `qwen3:4b` 16–17 ta, `qwen2.5:7b` 16 ta savolni to‘g‘ri tanidi. Panel tanlashda 7b aniqroq. O‘zbekcha erkin matn ikkalasida ham sifatsiz, ruscha va inglizchada ba’zan asossiz da’vo bor, shu sabab u standart holatda o‘chiq.
