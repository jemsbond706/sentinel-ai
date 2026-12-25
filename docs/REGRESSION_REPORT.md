# Regressiya

Asos: `87a2f60` (GitHub #66).

- API endpointlar: 167 → 319, yo‘qolgani **0**.
- Sahifalar: 56 → 85, yo‘qolgani **0**.
- Eski 19 ta test to‘plami yangi kodda o‘tdi (`TEST_REPORT.md`).
- Migratsiya 041 faqat yangi jadval va bo‘sh qoldirish mumkin bo‘lgan ustun qo‘shadi. Ustun yoki jadval o‘chirilmaydi.

Ataylab o‘zgargani:

- `security_events.syslog_id` endi bo‘sh bo‘lishi mumkin: integratsiyadan kelgan hodisada syslog qatori yo‘q.
- `/topics/shifts` o‘rniga menyuda `/handover`, “Detection Rules” endi `/detections`. Eski `/defense` “Himoya qamrovi” nomi bilan qoldi.
- `/hunting` nomi “Log qidiruvi” bo‘ldi, “Tergov” yangi sahifa.
