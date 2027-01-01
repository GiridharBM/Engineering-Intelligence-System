import type { ReactNode } from "react";
import { text, tone, when, words, type Item } from "./format";

const MARKS = 48;

/** The gate. Every mark on the ring is one recent event, newest at the top; nothing is invented. */
export function Guard({ events, waiting }: { events: Item[]; waiting: number }) {
  return (
    <svg className={waiting > 0 ? "guard is-waiting" : "guard"} viewBox="0 0 320 320" aria-hidden="true">
      <circle className="guard-field" cx="160" cy="160" r="116" />
      <circle className="guard-line" cx="160" cy="160" r="88" />
      <path className="guard-sweep" d="M160 160V44a116 116 0 0 1 82 34z" />
      {Array.from({ length: MARKS }, (_, index) => (
        <path
          key={index}
          className={index < events.length ? `mark mark-${tone(events[index].status)}` : "mark"}
          d="M160 8v22"
          transform={`rotate(${(index * 360) / MARKS} 160 160)`}
        />
      ))}
      <path className="guard-shield" d="M160 98l50 18v40c0 34-21 56-50 68-29-12-50-34-50-68v-40z" />
      <path className="guard-lock" d="M146 156v-10a14 14 0 0 1 28 0v10" />
      <rect className="guard-body" x="138" y="155" width="44" height="34" rx="6" />
    </svg>
  );
}

const ICONS: Record<string, string> = {
  Overview: "M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z",
  Projects: "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  Sessions: "M4 5h16v11H10l-5 4v-4H4z",
  Approvals: "M12 3l8 3v5c0 5-3 8-8 10-5-2-8-5-8-10V6zM8.5 12l2.5 2.5 4.5-5",
  Findings: "M10.5 4a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13zM15.5 15.5L21 21",
  Knowledge: "M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3zM5 17a3 3 0 0 1 3-3h11",
  Skills: "M12 3v5M12 16v5M3 12h5M16 12h5M12 8a4 4 0 1 1 0 8 4 4 0 0 1 0-8z",
  Runs: "M3 12h4l3-7 4 14 3-7h4",
  Settings: "M4 7h10M18 7h2M4 17h2M10 17h10M14 4.5v5M6 14.5v5",
};

export function Icon({ name }: { name: string }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
      <path d={ICONS[name]} />
    </svg>
  );
}

/** What the audit log has been recording, counted from the same events as the list. */
export function EventBars({ items }: { items: Item[] }) {
  const counts = new Map<string, number>();
  for (const item of items) counts.set(words(item.label), (counts.get(words(item.label)) ?? 0) + 1);
  const rows = [...counts].sort((a, b) => b[1] - a[1]).slice(0, 6);
  const most = rows[0]?.[1] ?? 1;
  return (
    <ul className="bars">
      {rows.map(([label, count]) => (
        <li key={label}>
          <span>{label}</span>
          <strong>{count}</strong>
          <progress value={count} max={most} aria-label={`${label}: ${count}`} />
        </li>
      ))}
    </ul>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty panel">
      <p className="empty-title">{title}</p>
      {children && <p>{children}</p>}
    </div>
  );
}

export function State({ value }: { value: unknown }) {
  return <span className={`state state-${tone(value)}`}>{words(value)}</span>;
}

export function Facts({ rows, className = "" }: { rows: [string, ReactNode][]; className?: string }) {
  return (
    <dl className={`facts ${className}`.trim()}>
      {rows.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Timeline({ items }: { items: Item[] }) {
  return (
    <ol className="timeline">
      {items.map((item) => (
        <li key={`${text(item.kind)}-${text(item.id)}`} className={`kind-${tone(item.status)}`}>
          <time>{when(item.at_ms)}</time>
          <p>{words(item.label)}</p>
          <p className="quiet">
            {item.kind === "audit" ? `Written to the audit log by ${text(item.actor)}` : words(item.status)}
            {item.reason_code ? `: ${words(item.reason_code).toLowerCase()}` : ""}
          </p>
        </li>
      ))}
    </ol>
  );
}
