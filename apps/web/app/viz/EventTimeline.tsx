import Link from "next/link";

/** "What happened lately", newest first, as a vertical timeline: time, a severity mark with a word, what, where to look. */
export type TimelineItem = { at: string; tone: "critical" | "high" | "medium" | "info" | "healthy" | "muted"; tag: string; text: string; href?: string };

export function EventTimeline({ items, empty, when }: { items: TimelineItem[]; empty: string; when: (iso: string) => string }) {
  if (!items.length) return <p className="muted small">{empty}</p>;
  return (
    <ol className="event-timeline">
      {items.map((item, i) => (
        <li key={`${item.at}-${i}`} className={`tone-${item.tone}`}>
          <time dateTime={item.at}>{when(item.at)}</time>
          <span className={`chip et-tag tone-${item.tone}`}>{item.tag}</span>
          {item.href ? <Link href={item.href}>{item.text}</Link> : <span>{item.text}</span>}
        </li>
      ))}
    </ol>
  );
}
