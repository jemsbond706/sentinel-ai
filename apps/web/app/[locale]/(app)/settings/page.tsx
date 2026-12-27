import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { currentWorkspace, loadMe } from "../../../boards/load";
import { isLocale } from "../../../messages";
import { ResetPreferences } from "../../../settings/ResetPreferences";
import { currentSession } from "../../../session";
import { Icon, type IconName } from "../../../shell/Icon";
import { say, workspaces, wsHref, type Words3 } from "../../../workspaces";

type Entry = { href: string; icon: IconName; label: Words3; text: Words3; module?: string; operator?: boolean; plain?: boolean };
const entries: Entry[] = [
  { href: "/settings/access", icon: "user", module: "iam", label: ["Foydalanuvchilar va ruxsatlar", "Пользователи и права", "Users and access"], text: ["Hisoblar, rollar, yo‘nalishlar, tasdiqlar va audit", "Учётные записи, роли, направления, подтверждения и аудит", "Accounts, roles, workspaces, approvals and audit"] },
  { href: "/connections", icon: "network", module: "datasources", label: ["Ulanishlar", "Подключения", "Connections"], text: ["Ma’lumotlar bazalari va monitoring tizimlari", "Базы данных и системы мониторинга", "Databases and monitoring systems"] },
  { href: "/features", icon: "layers", module: "settings", label: ["Modullar", "Модули", "Modules"], text: ["Keraksiz bo‘limlarni menyudan yashirish", "Скрыть ненужные разделы из меню", "Hide sections you do not use"] },
  { href: "/platform", icon: "server", operator: true, label: ["Platforma", "Платформа", "Platform"], text: ["Tashkilotlar va platforma holati", "Организации и состояние платформы", "Organizations and platform state"] },
  { href: "/account/password", icon: "lock", label: ["Parol va ikki bosqichli kirish", "Пароль и двухэтапный вход", "Password and two-step sign-in"], text: ["Parolni almashtirish, autentifikator ilovasini ulash", "Сменить пароль, подключить приложение-аутентификатор", "Change your password, connect an authenticator app"] },
  { href: "/account/telegram", icon: "chat", label: ["Telegram", "Telegram", "Telegram"], text: ["Ogohlantirishlarni Telegramga ulash", "Подключить оповещения Telegram", "Connect alerts to Telegram"] },
  { href: "/settings/mail", icon: "bell", module: "settings", label: ["Email orqali ogohlantirish", "Оповещения по почте", "Alert mail"], text: ["Kimga, qaysi darajadan yuborish", "Кому и с какого уровня отправлять", "Who gets them and from which level"] },
  { href: "?view=zones", icon: "grid", plain: true, label: ["Bo‘limlar xaritasi", "Карта разделов", "Map of sections"], text: ["Avvalgi bosh sahifa: barcha bo‘limlar bir joyda", "Прежняя главная: все разделы в одном месте", "The earlier home page with every section"] },
];
const title: Words3 = ["Sozlamalar", "Настройки", "Settings"];

export default async function SettingsPage({ params, searchParams }: { params: Promise<{ locale: string }>; searchParams: Promise<{ ws?: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  const account = await currentSession();
  if (!account?.username) redirect(`/${locale}/sign-in`);
  const [me, ws] = await Promise.all([loadMe(), currentWorkspace((await searchParams).ws)]);
  const open = entries.filter((e) => (!e.operator || account.platform_operator) && (!e.module || me?.permissions[e.module]?.includes("view")));
  return <div className="nz-admin nz-setup"><h1 className="nz-title">{say(workspaces[ws].name, locale)} / {say(title, locale)}</h1>
    <ul role="list">{open.map((e) => <li key={e.href}><Link href={e.plain ? `/${locale}${e.href}` : wsHref(locale, ws, e.href)}><Icon name={e.icon} size={20} /><strong>{say(e.label, locale)}</strong><span>{say(e.text, locale)}</span></Link></li>)}</ul>
    <ResetPreferences locale={locale} user={account.username} id={ws} /></div>;
}
