# Ekspertiza: Release Candidate 1 (2026-12-27)

Branch `release/nazar-rc1`, draft PR [#89](https://github.com/jemsbond706/sentinel-ai/pull/89), asos `claude/hardening` (2f8cd1a).

## Pull Request’lar

2026-12-27 holatida `main` dan boshqa 30 ta ochiq draft PR bor edi. `main` (7b1bcfc) o‘zgarmagan.

| PR | Holati |
|---|---|
| #57–#63, #65, #66, #71, #74, #88 | `claude/hardening` ichida bor, RC asosi |
| #83 → #84 → #85 → #86 → #87 | Zanjir bo‘lib birlashtirildi. To‘qnashuv: `ci.yml`, `.gitignore`, `main.py`, `nz/route.ts`, CHANGELOG. Ikkala tomon ham saqlandi |
| #73, #75, #76, #77, #78, #79, #80, #81, #82 | To‘qnashuvsiz birlashtirildi |
| #67, #69 | **Birlashtirilmadi, eskirgan.** Yo‘nalish ichidagi qidiruv va navigatsiya `hardening` da qayta yozilgan (`shell/search-state.ts`, `shell/Sidebar.tsx`) |
| #68 | **Birlashtirilmadi, eskirgan.** Signallar ro‘yxati `hardening` da sahifalarga bo‘lingan (`pageOf`, `feedRows`). Alertlar ro‘yxatida “yana ko‘rsatish” tugmasi qoldi |
| #70 | **Birlashtirilmadi, eskirgan.** U o‘zgartirgan `dashboard-studio.tsx` o‘chirilgan, o‘rnida `app/boards` ishlaydi |

`codex/nazar-enterprise-workspace-access` branchi (PR’siz) alohida o‘zgarish bermaydi: mazmuni asosda bor.

Eskirgan 4 ta PR’ni yopish egasining qarori. Branchlar va tarix o‘chirilmadi, force-push qilinmadi.

## Migratsiyalar

`048_purple_lab` va `049_hardening` turli branchlardan kelgan, raqamlari to‘qnashmaydi. `050_release_candidate` qo‘shildi. Barcha fayllar har ishga tushishda qayta bajariladi va takrorga chidamli. Rollar va row-level security migratsiyadan keyin barcha jadvallarga qayta qo‘llanadi, shuning uchun 048 jadvallari ham devor ichida (`test_every_table_of_an_organization_is_behind_the_wall`).

## Ko‘rilmagan narsa

- Egasining kompyuteridagi GitHub’ga yuborilmagan o‘zgarishlar: kompyuter ulanmagan edi. **Merge’dan oldin `git status` va `git stash list` ni tekshiring.**
- ChatGPT ekspertizasining to‘liq matni berilmagan. Vazifada sanab o‘tilgan 9 ta topilma bo‘yicha ishlandi: `SECURITY_FINDINGS.md`.
