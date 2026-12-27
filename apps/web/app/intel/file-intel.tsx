import type { Locale } from "../messages";
import { reviewAnalysis } from "../malware-actions";
import { sayPurple } from "./words-purple";
import { conclusiveModelReview } from "./review-presentation";

/** The File Intelligence part of a malware report. Rendered on the server; every value is shown as text. */
export type Intel = {
  true_type: string; mime: string;
  signature: { present: boolean; verified: boolean | null; status: string };
  elf?: { valid: boolean; class?: string; machine?: string; type?: string; interpreter?: string | null; upx?: boolean } | null;
  email?: { from: string; to: string; subject: string; reply_to: string; return_path: string; received_hops: number; authentication: Record<string, string | null>; attachments: { name: string; size: number; sha256: string; type: string }[]; links: string[] };
  data_transfer: { capabilities: Record<string, string[]>; collection: Record<string, string[]>; statement: string };
  system_impact: Record<string, string[]>;
  network: { urls: string[]; domains: string[]; ips: string[] };
  deep?: Deep;
  conclusion?: { verdict: string; risk_score: number; confidence: string; techniques: string[]; statements: { text: string; evidence: string[]; kind: string }[]; advice: string[]; note: string };
};
type Tree = { path?: string; format: string; status: string; count?: number; inner?: string; entries: { name: string; size: number; encrypted?: boolean }[]; children?: Tree[]; truncated?: boolean };
export type Deep = {
  limits: { text_chars: number; archive_depth: number; archive_entries: number; seconds: number };
  script?: { language: string | null; imports: string[]; lines: number; longest_line: number; minified_or_packed: boolean };
  obfuscation?: Record<string, string[]>; encryption: Record<string, string[]>;
  libraries: { source: string | null; names: string[] }; archive_tree: Tree | null; budget_exceeded: boolean;
};
export type ClamAV = { status: "not_configured" | "unavailable" | "clean" | "found" | "error"; signature: string | null; detail?: string };
export type IocMatch = { id: string; type: string; value: string; confidence: string; incident_id: string | null; synthetic: boolean };
type Picked = { id: string; code: string; item: string };
export type AiReview = {
  engine: "model" | "rules"; model: string | null; rules_verdict?: string | null; fallback_reason: string | null; evidence_sent: number; at: string;
  risk: string | null; priority?: string; confidence: string | null; enough?: boolean; purposes?: string[]; risky?: string[]; data_kinds?: string[];
  external_communication?: boolean; network_evidence?: Picked[]; unknowns?: string[]; advice?: { code: string; text: string | null }[];
  evidence: Picked[]; transfer: { status: string; statement: string };
};
export type Yara = { rule: string; origin: string; matched: boolean | null; status: string; strings?: string[] };

const Hits = ({ items }: { items: Record<string, string[]> }) => <ul className="small">{Object.entries(items).map(([k, v]) => <li key={k}><b>{k}</b>: <code>{v.join(" · ")}</code></li>)}</ul>;

function TreeView({ node, p }: { node: Tree; p: (k: string) => string }) {
  return <li><code>{node.path || "/"}</code> · {node.format} · {p(`arch_${node.status}`)}{node.inner ? ` · ${node.inner}` : ""}{node.count !== undefined ? ` · ${node.count}` : ""}{node.truncated ? " …" : ""}
    {node.entries.length > 0 && <ul>{node.entries.slice(0, 30).map((e) => <li key={e.name}><code>{e.name}</code> · {e.size} B{e.encrypted ? ` · ${p("encrypted")}` : ""}</li>)}</ul>}
    {node.children && node.children.length > 0 && <ul>{node.children.map((c) => <TreeView key={c.path} node={c} p={p} />)}</ul>}</li>;
}

export function FileIntel({ intel, yara, locale, id, clamav, matches, review }: { intel?: Intel; yara?: Yara[]; locale: Locale; id?: string; clamav?: ClamAV; matches?: IocMatch[]; review?: AiReview }) {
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
    <h3>{p("scanners")}</h3>
    <dl className="mw-iocs">
      <div><dt>ClamAV</dt><dd>{clamav ? (clamav.status === "found" ? <><b>{p("clam_found")}</b>: <code>{clamav.signature}</code></> : p(`clam_${clamav.status}`)) : p("clam_not_tested")}</dd></div>
      <div><dt>{p("ioc_catalog")}</dt><dd>{!matches ? p("clam_not_tested") : matches.length === 0 ? p("no_matches") : <ul className="small">{matches.map((m) => <li key={m.id}><code>{m.type}: {m.value}</code> · {p(`conf_${m.confidence}`)}{m.synthetic ? ` · ${p("synthetic")}` : ""}</li>)}</ul>}</dd></div>
    </dl>
    {intel.deep && <DeepView deep={intel.deep} p={p} />}
    {id && <ReviewView review={review} p={p} action={reviewAnalysis.bind(null, locale, id)} />}
  </section>;
}

function DeepView({ deep, p }: { deep: Deep; p: (k: string) => string }) {
  return <>
    <h3>{p("deep_reading")}</h3>
    <dl className="mw-iocs">
      {deep.script && <div><dt>{p("language")}</dt><dd>{deep.script.language ?? p("unknown")} · {deep.script.lines} {p("lines")}{deep.script.minified_or_packed ? ` · ${p("packed_lines")}` : ""}</dd></div>}
      {deep.script && deep.script.imports.length > 0 && <div><dt>{p("code_imports")}</dt><dd><code>{deep.script.imports.join(", ")}</code></dd></div>}
      {deep.libraries.names.length > 0 && <div><dt>{p("libraries")}</dt><dd><code>{deep.libraries.names.join(", ")}</code> <span className="muted small">({p(`lib_${deep.libraries.source}`)})</span></dd></div>}
    </dl>
    {deep.obfuscation && Object.keys(deep.obfuscation).length > 0 && <><h4>{p("obfuscation")}</h4><Hits items={deep.obfuscation} /></>}
    {Object.keys(deep.encryption).length > 0 && <><h4>{p("encryption")}</h4><Hits items={deep.encryption} /></>}
    {deep.archive_tree && <><h4>{p("archive_tree")}</h4><ul className="small"><TreeView node={deep.archive_tree} p={p} /></ul></>}
    <p className="muted small">{p("limits")}: {deep.limits.archive_depth} · {deep.limits.archive_entries} · {deep.limits.seconds} s{deep.budget_exceeded ? ` · ${p("budget_exceeded")}` : ""}</p>
  </>;
}

function ReviewView({ review, p, action }: { review?: AiReview; p: (k: string) => string; action: () => Promise<void> }) {
  const r = review;
  const conclusive = conclusiveModelReview(r);
  const legacyInsufficient = r?.engine === "model" && !conclusive;
  return <div id="fi-review">
    <h3>{p("ai_review")}</h3>
    <p className="muted small">{p("ai_review_note")}</p>
    <form action={action}><button className="btn small" type="submit">{r ? p("ai_review_again") : p("ai_review_run")}</button></form>
    {r && <>
      <p><span className={`chip ${conclusive ? "is-info" : ""}`}>{conclusive ? `${p("by_model")}: ${r.model ?? "—"}` : p("by_rules_only")}</span>
        {(r.fallback_reason || legacyInsufficient) && <span className="muted small"> · {p("fallback")}: {p(legacyInsufficient ? "why_insufficient_evidence" : `why_${r.fallback_reason}`)}</span>}
        <span className="muted small"> · {p("evidence_sent")}: {r.evidence_sent}</span></p>
      {(legacyInsufficient || r.fallback_reason === "insufficient_evidence") && <p className="muted">{p("model_not_enough")}</p>}
      {conclusive && <dl className="mw-iocs">
        <div><dt>{p("risk")}</dt><dd>{p(`risk_${r.risk}`)} <span className="muted small">({p("model_opinion")}; {p("rules_verdict")}: {r.rules_verdict ?? "—"})</span> · {p("priority")}: {r.priority?.toUpperCase()} · {p("confidence")}: {p(`conf_${r.confidence}`)}</dd></div>
        <div><dt>{p("purpose")}</dt><dd>{(r.purposes ?? []).map((x) => p(`purpose_${x}`)).join(", ") || "—"}</dd></div>
        <div><dt>{p("risky_indicators")}</dt><dd><code>{(r.risky ?? []).join(", ") || "—"}</code></dd></div>
        <div><dt>{p("data_kinds")}</dt><dd>{(r.data_kinds ?? []).map((x) => p(`data_${x}`)).join(", ") || "—"}</dd></div>
        <div><dt>{p("external_comm")}</dt><dd>{r.external_communication ? `${p("ok")} — ${(r.network_evidence ?? []).map((e) => e.id).join(", ")}` : p("comm_not_established")}</dd></div>
        <div><dt>{p("unknowns")}</dt><dd>{(r.unknowns ?? []).map((x) => p(`unknown_${x}`)).join(", ") || "—"}</dd></div>
      </dl>}
      {conclusive && r.evidence.length > 0 && <ul className="small">{r.evidence.map((e) => <li key={e.id}><code>{e.id}</code> · {e.code}: <code>{e.item}</code></li>)}</ul>}
      {conclusive && r.advice && r.advice.length > 0 && <ul>{r.advice.map((a) => <li key={a.code}>{a.text ?? p(`advice_${a.code}`)}</li>)}</ul>}
      <p className="muted small"><b>{p(`transfer_${r.transfer.status}`)}</b> — {p("transfer_note")}</p>
    </>}
  </div>;
}
