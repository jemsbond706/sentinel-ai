# Plugin yozish

Plugin kod emas, JSON manifest. Shuning uchun uni o‘rnatish hech narsani ishga tushirmaydi. Namuna: `apps/api/sentinel_api/plugins/`.

```json
{
  "id": "kompaniya.nomi", "name": "Mening manbam", "version": "1.0.0", "publisher": "Kompaniya", "nazar": 1,
  "type": "data-source", "category": "siem", "docs": "Qanday ulanadi", "mode": "webhook", "format": "json", "items": "alerts[]",
  "target": "events", "permissions": ["events.write"],
  "map": { "time": {"path": "at"}, "name": {"path": "title"}, "severity": {"path": "level", "map": {"5": "critical"}, "default": "low"}, "src_ip": {"path": "src"} },
  "test": { "sample": {"alerts": [{"at": "2026-01-02T03:04:05Z", "title": "X", "level": 5, "src": "203.0.113.1"}]}, "expect": {"severity": "critical"} }
}
```

- `mode`: `webhook` (manba yuboradi), `pull` (Nazar o‘qiydi, `request` va `settings` kerak), `file`.
- `target`: `events`, `assets`, `indicators`, `findings`. `permissions` shu bilan bir xil bo‘lishi shart.
- `map` qoidalari: `path`, `first`, `join`, `value`, `map`, `ranges`, `cut`, `default`.
- O‘rnatishdan oldin `test.sample` o‘qiladi va `expect` bilan solishtiriladi. Farq bo‘lsa, plugin o‘rnatilmaydi.
- `nazar.` bilan boshlanadigan nom ichki pluginlar uchun. Yangilash faqat yuqoriroq versiya bilan, bitta oldingi versiyaga qaytish mumkin.

Hozircha faqat ma’lumot manbasi turi bor. Vizualizatsiya, hisobot, bildirishnoma va AI provayder pluginlari yo‘q: ular kod ishlatadi, buning uchun avval izolyatsiya va imzo tekshiruvi kerak.
