import type { Locale } from "../messages";
import { sayPurple } from "./words-purple";

/** The File Intelligence part of a malware report. Rendered on the server; every value is shown as text. */
export type Intel = {
  true_type: string; mime: string;
  signature: { present: boolean; verified: boolean | null; status: string };
  elf?: { valid: boolean; class?: string; machine?: string; type?: string; interpreter?: string | null; upx?: boolean } | null;
  email?: { from: string; to: string; subject: string; reply_to: string; return_path: string; received_hops: number; authentication: Record<string, string | null>; attachments: { name: string; size: number; sha256: string; type: string }[]; links: string[] };
  data_transfer: { capabilities: Record<string, string[]>; collection: Record<string, string[]>; statement: string };
  system_impact: Record<string, string[]>;
  network: { urls: string[]; domains: string[]; ips: string[] };
  conclusion?: { verdict: string; risk_score: number; confidence: string; techniques: string[]; statements: { text: string; evidence: string[]; kind: string }[]; advice: string[]; note: string };
};
export type Yara = { rule: string; origin: string; matched: boolean | null; status: string; strings?: string[] };

const Hits = ({ items }: { items: Record<string, string[]> }) => <ul className="small">{Object.entries(items).map(([k, v]) => <li key={k}><b>{k}</b>: <code>{v.join(" · ")}</code></li>)}</ul>;

export function FileIntel({ intel, yara, locale }: { intel?: Intel; yara?: Yara[]; locale: Locale }) {
  if (!intel) return null;
  const p = (k: string) => sayPurple(locale, k);
  const c = intel.conclusion;
  return <section className="panel inventory-panel" aria-labelledby="fi-title">
    <h2 id="fi-title">{p("file_intel")}</h2>
    <p className="muted small">{p("static_only_note")}</p>
    <dl className="mw-iocs">
      <div><dt>{p("true_type")}</dt><dd><code>{intel.true_type}</code> · <code>{intel.mime}</code></dd></div>
      <div><dt>{p("signature")}</dt><dd>{p(`sig_${intel.signature.status}`)}</dd></div>
      {c && <div><dt>{p("risk")}</dt><dd>{c.risk_score}/100 · {p("confidence")}: {p(`conf_${c.confidence}`)} · {c.techniques.join(", ") || "—"}</dd></div>}
      {intel.elf?.valid && <div><dt>ELF</dt><dd>{intel.elf.class} {intel.elf.machine} · {intel.elf.type}{intel.elf.interpreter ? ` · ${intel.elf.interpreter}` : ""}{intel.elf.upx ? " · UPX" : ""}</dd></div>}
    </dl>
    {c && c.statements.length > 0 && <><h3>{p("conclusion")}</h3><ul>{c.statements.map((s) => <li key={s.text}>{s.text} <span className="muted small">[{p(`kind_${s.kind}`)} · {s.evidence.join(", ")}]</span></li>)}</ul>
      <p className="muted small">{p("by_rules")} · {c.note}</p></>}
    {intel.email && <><h3>{p("email_info")}</h3><dl className="mw-iocs">
      {([["From", intel.email.from], ["Reply-To", intel.email.reply_to], ["Return-Path", intel.email.return_path], ["To", intel.email.to], ["Subject", intel.email.subject], ["Received", String(intel.email.received_hops)],
        ["SPF / DKIM / DMARC", ["spf", "dkim", "dmarc"].map((k) => `${k}=${intel.email?.authentication[k] ?? "?"}`).join(" · ")]] as [string, string][]).map(([k, v]) => <div key={k}><dt>{k}</dt><dd><code>{v || "—"}</code></dd></div>)}
    </dl>
      {intel.email.attachments.length > 0 && <ul className="small">{intel.email.attachments.map((a) => <li key={a.sha256}><code>{a.name}</code> · {a.type} · {a.size} B · <code>{a.sha256}</code></li>)}</ul>}
      {intel.email.links.length > 0 && <details><summary>URL ({intel.email.links.length})</summary><ul className="small">{intel.email.links.map((l) => <li key={l}><code>{l}</code></li>)}</ul></details>}</>}
    {(Object.keys(intel.data_transfer.capabilities).length > 0 || Object.keys(intel.data_transfer.collection).length > 0) && <><h3>{p("data_transfer")}</h3>
      <Hits items={intel.data_transfer.capabilities} /><Hits items={intel.data_transfer.collection} /><p className="muted small">{intel.data_transfer.statement}</p></>}
    {Object.keys(intel.system_impact).length > 0 && <><h3>{p("system_impact")}</h3><Hits items={intel.system_impact} /></>}
    {yara && yara.length > 0 && <><h3>{p("yara")}</h3><ul className="small">{yara.map((y) => <li key={`${y.origin}${y.rule}`}><code>{y.rule}</code> ({y.origin}): {y.matched === null ? p(`yara_${y.status}`) : y.matched ? `${p("matched")} ${y.strings?.join(", ") ?? ""}` : "—"}</li>)}</ul></>}
    {c && <><h3>{p("advice")}</h3><ul>{c.advice.map((a) => <li key={a}>{a}</li>)}</ul></>}
  </section>;
}
