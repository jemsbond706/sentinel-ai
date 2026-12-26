"use client";

import { nz } from "../nz";
import { Act, At, Box, Form, Mark, Page, Pairs, useLoad, useWords } from "./kit";

type Mail = { enabled: boolean; recipients: string[]; locale: string; level: string; last_sent_at: string | null; last_error: string | null; test_requested_at: string | null; server: "ready" | "missing" };

/** Who gets the letters about new alerts. The mail server itself is set on the server, never here. */
export function AlertMail() {
  const { t } = useWords();
  const load = useLoad<Mail>("/mail"), m = load.data;
  return <Page title={t("mail")} note={t("mail_note")} load={load}>{m && <>
    <Box title={t("state")}><Pairs items={[
      [t("mail_server"), <Mark key="s" value="" tone={m.server === "ready" ? "good" : "warn"} label={t(`mail_${m.server}`)} />],
      [t("mail_last"), m.last_sent_at && <At value={m.last_sent_at} />],
      [t("mail_error"), m.last_error && <Mark key="e" value="" tone="bad" label={t(`mail_${m.last_error}`)} />],
    ]} />{m.server === "missing" && <p className="muted">{t("mail_how")}</p>}
      {m.recipients.length > 0 && m.server === "ready" && <p><Act path="/mail/test" done={load.reload}>{t("mail_test")}</Act> {m.test_requested_at && <span role="status">{t("mail_wait")}</span>}</p>}</Box>
    <Box title={t("mail_who")}><Form key={m.recipients.join()} submit={t("save")} fields={[
      { name: "enabled", label: t("mail_on"), type: "check", value: m.enabled ? "1" : "" },
      { name: "recipients", label: t("mail_addresses"), type: "area", value: m.recipients.join("\n"), hint: t("mail_hint"), most: 4000 },
      { name: "level", label: t("mail_level"), type: "select", value: m.level, options: [["critical", t("critical")], ["high", t("mail_high")], ["medium", t("mail_medium")]] },
      { name: "locale", label: t("mail_language"), type: "select", value: m.locale, options: [["uz", "O‘zbekcha"], ["ru", "Русский"], ["en", "English"]] },
    ]} onSubmit={async (v, form) => { await nz("/mail", { method: "PUT", body: { enabled: form.get("enabled") === "1", recipients: v.recipients.split(/[\s,;]+/).filter(Boolean), level: v.level, locale: v.locale } }); load.reload(); }} /></Box>
  </>}</Page>;
}
