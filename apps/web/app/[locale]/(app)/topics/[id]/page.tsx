import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { isLocale, type Locale } from "../../../../messages";
import { currentSession } from "../../../../session";
import { topics } from "../../../../topics";
import { say, wsHref } from "../../../../workspaces";

const states: Record<Locale, Record<"source" | "elsewhere" | "planned" | "need" | "now", string>> = {
  uz: { source: "Manba ulanmagan", elsewhere: "Boshqa sahifada", planned: "Hali ishlab chiqilmagan", need: "Nima kerak", now: "Hozir nimadan foydalanish mumkin" },
  ru: { source: "Источник не подключён", elsewhere: "На другой странице", planned: "Ещё не разработано", need: "Что нужно", now: "Чем пользоваться сейчас" },
  en: { source: "Source not connected", elsewhere: "On another page", planned: "Not built yet", need: "What is needed", now: "What you can use now" },
};

/** A subject without its own data: says so plainly instead of showing empty or invented figures. */
export default async function TopicPage({ params }: { params: Promise<{ locale: string; id: string }> }) {
  const { locale, id } = await params;
  if (!isLocale(locale) || !Object.hasOwn(topics, id)) notFound();
  if (!(await currentSession())?.username) redirect(`/${locale}/sign-in`);
  const topic = topics[id], t = states[locale];
  return <div className="nz-topic">
    <h1 className="nz-title">{say(topic.title, locale)}</h1>
    <p className="nz-topic-state"><i aria-hidden="true" />{t[topic.state]}</p>
    <p>{say(topic.text, locale)}</p>
    {topic.need && <><h2>{t.need}</h2><p>{say(topic.need, locale)}</p></>}
    <h2>{t.now}</h2>
    <ul>{topic.links.map((link) => <li key={link.href}><Link href={wsHref(locale, topic.ws, link.href)}>{say(link.label, locale)}</Link></li>)}</ul>
  </div>;
}
