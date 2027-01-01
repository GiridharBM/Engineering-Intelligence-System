import type { ReactNode } from "react";
import { text, tone, when, words, type Item } from "./format";

/** A railway signal. The arm is level at stop and drops only when the state is clear. */
export function Signal({ clear = false }: { clear?: boolean }) {
  return (
    <svg className={clear ? "signal is-clear" : "signal"} viewBox="0 0 220 300" aria-hidden="true">
      <path className="post" d="M150 300V26" />
      <path className="post-cap" d="M138 26h24l-12-20z" />
      <path className="ladder" d="M172 300V92M150 120h22M150 152h22M150 184h22M150 216h22M150 248h22M150 280h22" />
      <g className="arm">
        <path className="arm-board" d="M150 48H14v34h136z" />
        <path className="arm-band" d="M34 48h18v34H34z" />
        <circle className="lamp-case" cx="166" cy="65" r="19" />
        <circle className="lamp" cx="166" cy="65" r="11" />
      </g>
    </svg>
  );
}

/** The line outside the signal box. Day or night follows the computer's own setting. */
export function Scene() {
  return (
    <svg className="scene" viewBox="0 0 1440 560" preserveAspectRatio="xMidYMax slice" aria-hidden="true">
      <circle className="sun" cx="985" cy="226" r="62" />
      <g className="stars">
        <circle cx="120" cy="90" r="2" /><circle cx="330" cy="150" r="1.5" /><circle cx="540" cy="60" r="2" />
        <circle cx="700" cy="130" r="1.5" /><circle cx="860" cy="70" r="2" /><circle cx="1180" cy="60" r="1.5" />
        <circle cx="1290" cy="150" r="2" /><circle cx="1390" cy="80" r="1.5" />
      </g>
      <path className="hill-far" d="M0 360C180 290 330 330 520 300S860 230 1060 290s270 20 380-20v290H0z" />
      <path className="hill-mid" d="M0 420c210-60 420-20 640-40s420-70 800-10v190H0z" />
      <path className="field" d="M0 470c360-34 1080-34 1440 0v90H0z" />
      <path className="sleepers" d="M0 522h1440" />
      <path className="rail" d="M0 512h1440M0 532h1440" />
    </svg>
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
