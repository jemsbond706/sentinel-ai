# Foydalanuvchilar

Sozlamalar › Foydalanuvchilar va ruxsatlar. 24 ta tayyor rol bor (`ROLE_MATRIX.md`), tashkilot o‘z rolini ham yaratadi.

- Administrator rol, interfeys rejimi, filial, ochiq yo‘nalishlar, modullar, eksport, AI, muddat va sessiya vaqtini belgilaydi. Rejimni foydalanuvchining o‘zi almashtirmaydi.
- Bir martalik parol faqat bir marta ko‘rsatiladi va birinchi kirishda almashtiriladi.
- Hech kim o‘zida yo‘q huquqni bera olmaydi, o‘z rolini o‘zgartira olmaydi. Oxirgi administratorni o‘chirib bo‘lmaydi.
- Rol o‘zgarsa, sessiyalar darhol tugaydi.
- Ulanishni o‘chirish va administrator qilish ikkinchi odam tasdig‘ini talab qilishi mumkin.

- Ikki bosqichli kirish: Sozlamalar › Parol va ikki bosqichli kirish. Telefon yo‘qolsa: `python -m sentinel_api.accounts reset-mfa LOGIN`.

Yo‘q: SSO, LDAP, SAML, profil rasmi, ish jadvali.
