import type { ReactNode } from "react";
import type { Locale } from "../messages";
import type { Mode } from "../preferences";
import { RefreshControls } from "../shell/RefreshControls";
import { copy } from "../ui-copy";

export function Frame({ locale, mode, title, intro, synthetic, help, children, id = "overview" }: {
  locale: Locale; mode: Mode; title: string; intro: string; synthetic: boolean; help: string[]; children: ReactNode; id?: string;
}) {
  const t = copy[locale];
  return (
    <div className={`dash dash-${mode}`}>
      <header className="page-head dash-head" id={id}>
        <div>
          <p className="eyebrow">{t.modes[mode].name}</p>
          <h2 className="dash-title">{title}</h2>
          <p className="muted">{intro}</p>
        </div>
        <RefreshControls label={t.dash.refresh} pending={t.dash.refreshing} autoLabel={t.dash.auto} offLabel={t.dash.off} secondsLabel="s" />
      </header>
      {synthetic && (
        <p className="banner synthetic" role="note"><strong>{t.states.kind.synthetic}</strong>{t.dash.syntheticNote}</p>
      )}
      <details className="help">
        <summary>{t.dash.help}</summary>
        <ul>{help.map((line) => <li key={line}>{line}</li>)}</ul>
      </details>
      {children}
    </div>
  );
}
