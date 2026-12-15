import { notFound, redirect } from "next/navigation";
import { reindexKnowledge, saveModels } from "../../knowledge-actions";
import { modelsCopy } from "../../knowledge-copy";
import { isLocale } from "../../messages";
import { currentSession, inventoryRequest } from "../../session";
import { AppShell } from "../../shell/AppShell";
import { Submit } from "../../submit";

type CheckState = "ready" | "missing" | "incompatible" | "unreachable" | "disabled";
type Status = {
  provider: "ollama" | "mock" | "disabled"; role: "admin" | "viewer"; reachable: boolean; error: string | null;
  version: string | null; selected: { chat: string; embedding: string };
  limits: { timeout_seconds: number; max_concurrent: number; context_tokens: number; max_answer_tokens: number };
  models: { name: string; size_bytes: number | null; family: string | null; parameter_size: string | null;
    quantization: string | null; loaded: boolean; gpu_share: number | null }[];
  checks: { chat: CheckState; embedding: CheckState };
};
type Usage = {
  totals: { operation: "chat" | "embed"; model: string; requests: number; errors: number; prompt_tokens: number;
    completion_tokens: number; avg_ms: number }[];
  chunks_without_current_embedding: number;
};

const results = ["saved", "reindex", "error"] as const;
const SETUP = `docker compose --env-file .env -f infra/docker/compose.yaml --profile ollama up -d --build --wait
docker compose --env-file .env -f infra/docker/compose.yaml exec ollama ollama pull qwen3:4b
docker compose --env-file .env -f infra/docker/compose.yaml exec ollama ollama pull bge-m3
# .env: AI_PROVIDER=ollama, then recreate the api service`;

export default async function AiModels({ params, searchParams }: {
  params: Promise<{ locale: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { locale } = await params;
  if (!isLocale(locale)) notFound();
  if (!(await currentSession())) redirect(`/${locale}/sign-in`);
  const t = modelsCopy[locale];
  const requested = (await searchParams).result;
  const result = results.find((r) => r === requested);
  const [statusResponse, usageResponse] = await Promise.all([inventoryRequest("/ai/status"), inventoryRequest("/ai/usage")]);
  const status: Status | null = statusResponse?.ok ? await statusResponse.json() : null;
  const usage: Usage | null = usageResponse?.ok ? await usageResponse.json() : null;
  const admin = status?.role === "admin";
  const gb = (bytes: number | null) => bytes ? `${(bytes / 1e9).toFixed(1)} GB` : "—";
  const state = (value: CheckState) => <span className={`pill ${value === "ready" ? "res" : "open"}`}>{t.checks.states[value]}</span>;
  const canSelect = status?.provider === "ollama" && status.reachable;

  return (
    <AppShell locale={locale}>
      <div className="inventory">
        <header className="page-head">
          <div><h1>{t.title}</h1><p className="muted">{t.intro}</p></div>
        </header>
        {result && <p className={result === "error" ? "error" : "panel"} role={result === "error" ? "alert" : "status"}>{t.results[result]}</p>}
        {!status && <p className="error" role="alert">{t.results.error}</p>}
        {status && <>
          <section className="panel inventory-panel" aria-labelledby="provider-title">
            <h2 id="provider-title">{t.provider}</h2>
            <dl className="model-checks">
              <div><dt>{t.provider}</dt><dd>{t.providers[status.provider]}</dd></div>
              <div><dt>{t.reachable}</dt><dd>
                <span className={`chip ${status.reachable && status.provider === "ollama" ? "live" : status.provider === "mock" ? "synthetic" : "unavailable"}`}>
                  {status.provider === "disabled" ? t.disabled : status.reachable ? t.reachable : t.unreachable}
                </span>
                {status.error && status.provider !== "disabled" && <> <code>{status.error}</code></>}
              </dd></div>
              <div><dt>{t.version}</dt><dd>{status.version ?? "—"}</dd></div>
              <div><dt>{t.external}</dt><dd><span className="chip planned">{t.disabled}</span><br /><small className="muted">{t.externalNote}</small></dd></div>
            </dl>
          </section>

          <section className="panel inventory-panel" aria-labelledby="checks-title">
            <h2 id="checks-title">{t.checks.title}</h2>
            <dl className="model-checks">
              <div><dt>{t.checks.chat}</dt><dd><code>{status.selected.chat}</code> {state(status.checks.chat)}</dd></div>
              <div><dt>{t.checks.embedding}</dt><dd><code>{status.selected.embedding}</code> {state(status.checks.embedding)}</dd></div>
            </dl>
            {(status.checks.chat !== "ready" || status.checks.embedding !== "ready") && status.provider !== "mock" && <>
              <h3>{t.setup.title}</h3>
              <p className="muted">{t.setup.body}</p>
              <pre className="setup-commands">{SETUP}</pre>
            </>}
          </section>

          <section className="panel inventory-panel" aria-labelledby="installed-title">
            <h2 id="installed-title">{t.installed}</h2>
            {!status.models.length ? <p>{t.empty}</p> : <div className="table-wrap"><table className="data">
              <thead><tr><th>{t.name}</th><th>{t.family}</th><th>{t.params}</th><th>{t.quant}</th><th>{t.size}</th><th>{t.loaded}</th><th>{t.gpu}</th></tr></thead>
              <tbody>{status.models.map((m) => <tr key={m.name}>
                <td><code>{m.name}</code></td><td>{m.family ?? "—"}</td><td>{m.parameter_size ?? "—"}</td><td>{m.quantization ?? "—"}</td>
                <td className="num">{gb(m.size_bytes)}</td><td>{m.loaded ? "✓" : t.no}</td>
                <td className="num">{m.gpu_share === null ? "—" : m.gpu_share > 0 ? `${Math.round(m.gpu_share * 100)}%` : t.cpu}</td>
              </tr>)}</tbody>
            </table></div>}
          </section>

          <section className="panel inventory-panel" aria-labelledby="select-title">
            <h2 id="select-title">{t.select.title}</h2>
            {!admin ? <p className="muted">{t.select.viewer}</p> : !canSelect ? <p className="muted">{t.select.unavailable}</p> :
              <form className="inventory-form" action={saveModels.bind(null, locale)}>
                <label>{t.select.chat}<select name="chat_model" defaultValue={status.selected.chat}>
                  {status.models.map((m) => <option key={m.name} value={m.name}>{m.name}</option>)}
                </select></label>
                <label>{t.select.embedding}<select name="embedding_model" defaultValue={status.selected.embedding}>
                  {status.models.map((m) => <option key={m.name} value={m.name}>{m.name}</option>)}
                </select></label>
                <Submit label={t.select.save} pending={t.select.pending} />
              </form>}
            <p className="muted">{t.select.note}</p>
            {admin && !!usage?.chunks_without_current_embedding && status.provider !== "disabled" &&
              <form className="inventory-form" action={reindexKnowledge.bind(null, locale, "ai-models")}>
                <p>{t.reindex.label.replace("{n}", String(usage.chunks_without_current_embedding))}</p>
                <Submit label={t.reindex.submit} pending={t.reindex.pending} />
              </form>}
          </section>

          <section className="panel inventory-panel" aria-labelledby="limits-title">
            <h2 id="limits-title">{t.limits.title}</h2>
            <dl className="model-checks">
              <div><dt>{t.limits.timeout}</dt><dd>{status.limits.timeout_seconds} {t.limits.s}</dd></div>
              <div><dt>{t.limits.concurrency}</dt><dd>{status.limits.max_concurrent}</dd></div>
              <div><dt>{t.limits.context}</dt><dd>{status.limits.context_tokens} {t.limits.tokens}</dd></div>
              <div><dt>{t.limits.answer}</dt><dd>{status.limits.max_answer_tokens} {t.limits.tokens}</dd></div>
            </dl>
          </section>
        </>}

        {usage && <section className="panel inventory-panel" aria-labelledby="usage-title">
          <h2 id="usage-title">{t.usage.title}</h2>
          {!usage.totals.length ? <p>{t.usage.empty}</p> : <div className="table-wrap"><table className="data">
            <thead><tr><th>{t.usage.operation}</th><th>{t.name}</th><th>{t.usage.requests}</th><th>{t.usage.errors}</th>
              <th>{t.usage.prompt}</th><th>{t.usage.completion}</th><th>{t.usage.latency}</th></tr></thead>
            <tbody>{usage.totals.map((row) => <tr key={row.operation + row.model}>
              <td>{t.usage.ops[row.operation]}</td><td><code>{row.model}</code></td><td className="num">{row.requests}</td>
              <td className="num">{row.errors}</td><td className="num">{row.prompt_tokens}</td>
              <td className="num">{row.completion_tokens}</td><td className="num">{row.avg_ms} ms</td>
            </tr>)}</tbody>
          </table></div>}
        </section>}
      </div>
    </AppShell>
  );
}
