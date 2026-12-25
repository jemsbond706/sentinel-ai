"use client";

import Link from "next/link";
import { useState, useTransition } from "react";
import { WidgetView } from "./widget-view";
import { deleteDashboard, saveLayout } from "./dashboard-studio-actions";
import { studioCopy, type Dashboard, type Metrics, type Placed, type Size, type Viz, type WidgetSpec } from "./dashboard-studio-copy";
import type { Locale } from "./messages";

const SIZES: Size[] = ["sm", "md", "lg"];
const newId = () =>
  (globalThis.crypto?.randomUUID?.() ?? `${Date.now()}${Math.random()}`).replace(/\D/g, "").slice(0, 10) || `w${Date.now()}`;

export function DashboardStudio({ canEdit, locale, dashboard, metrics, catalog }: {
  canEdit: boolean; locale: Locale; dashboard: Dashboard; metrics: Metrics; catalog: WidgetSpec[];
}) {
  const t = studioCopy[locale];
  const [name, setName] = useState(dashboard.name);
  const [layout, setLayout] = useState<Placed[]>(dashboard.layout);
  const [dirty, setDirty] = useState(false);
  const [saved, setSaved] = useState(false);
  const [pending, start] = useTransition();
  const specOf = (key: string) => catalog.find((c) => c.key === key);

  const change = (next: Placed[]) => { setLayout(next); setDirty(true); setSaved(false); };
  const add = (key: string) => {
    if (layout.length >= 24) return;
    const spec = specOf(key);
    change([...layout, { id: newId(), widget: key, viz: (spec?.default ?? "stat") as Viz, size: "md" }]);
  };
  const remove = (id: string) => change(layout.filter((w) => w.id !== id));
  const setViz = (id: string, viz: Viz) => change(layout.map((w) => (w.id === id ? { ...w, viz } : w)));
  const cycleSize = (id: string) =>
    change(layout.map((w) => (w.id === id ? { ...w, size: SIZES[(SIZES.indexOf(w.size) + 1) % SIZES.length] } : w)));
  const move = (index: number, dir: -1 | 1) => {
    const to = index + dir;
    if (to < 0 || to >= layout.length) return;
    const next = [...layout];
    [next[index], next[to]] = [next[to], next[index]];
    change(next);
  };
  const save = () => start(async () => {
    const result = await saveLayout(locale, dashboard.id, name, layout);
    if (result.ok) { setDirty(false); setSaved(true); }
  });

  return (
    <div className="studio">
      <p><Link href={`/${locale}/dashboards`} className="muted">{t.back}</Link></p>
      {canEdit ? (
        <div className="studio-bar">
          <input className="studio-name" value={name} maxLength={120}
            onChange={(e) => { setName(e.target.value); setDirty(true); setSaved(false); }} aria-label={t.nameLabel} />
          <div className="studio-bar-actions">
            {saved && <span className="chip live">✓</span>}
            <button className="button" onClick={save} disabled={pending || (!dirty && !saved)}>
              {pending ? t.saving : t.save}
            </button>
            <form action={deleteDashboard.bind(null, locale, dashboard.id)}>
              <button className="button ghost danger" onClick={(e) => { if (!confirm(t.confirmDel)) e.preventDefault(); }}>
                {t.del}
              </button>
            </form>
          </div>
        </div>
      ) : <h2>{dashboard.name}</h2>}

      {layout.length === 0 ? (
        <p className="studio-empty muted">{canEdit ? t.emptyBoard : t.empty}</p>
      ) : (
        <div className="studio-grid">
          {layout.map((w, i) => {
            const spec = specOf(w.widget);
            return (
              <section key={w.id} className={`studio-widget size-${w.size}`}>
                <header className="studio-widget-head">
                  <h3>{t.widgets[w.widget as keyof typeof t.widgets] ?? w.widget}</h3>
                  {canEdit && (
                    <div className="studio-widget-tools">
                      {spec && spec.viz.length > 1 && (
                        <select aria-label={t.vizLabel} value={w.viz} onChange={(e) => setViz(w.id, e.target.value as Viz)}>
                          {spec.viz.map((v) => <option key={v} value={v}>{t.vizNames[v]}</option>)}
                        </select>
                      )}
                      <button className="icon-btn" title={t.sizeLabel} onClick={() => cycleSize(w.id)}>{t.sizes[w.size][0]}</button>
                      <button className="icon-btn" title={t.moveUp} onClick={() => move(i, -1)} disabled={i === 0}>↑</button>
                      <button className="icon-btn" title={t.moveDown} onClick={() => move(i, 1)} disabled={i === layout.length - 1}>↓</button>
                      <button className="icon-btn danger" title={t.remove} onClick={() => remove(w.id)}>×</button>
                    </div>
                  )}
                </header>
                <div className="studio-widget-body widget-anim">
                  <WidgetView locale={locale} widget={w.widget} viz={w.viz} metrics={metrics} />
                </div>
              </section>
            );
          })}
        </div>
      )}

      {canEdit && (
        <section className="studio-catalog">
          <h2>{t.add}</h2>
          <p className="muted small">{t.addHint}</p>
          <div className="studio-catalog-list">
            {catalog.map((c) => (
              <button key={c.key} className="studio-chip" onClick={() => add(c.key)} disabled={layout.length >= 24}>
                + {t.widgets[c.key as keyof typeof t.widgets] ?? c.key}
              </button>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
