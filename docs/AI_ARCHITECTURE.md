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

Til modelini yordamchiga ulash keyingi qadam: model faqat shu 15 ta javobdan birini tanlaydi, raqamni esa baza beradi.
