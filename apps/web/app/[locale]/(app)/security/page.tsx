import { notFound, redirect } from "next/navigation";
import { isLocale } from "../../../messages";

/** The security overview now lives on the Blue Team page; old links keep working. */
export default async function Security({ params }: { params: Promise<{ locale: string }> }) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  redirect(`/${locale}/blue`);
}
