import { useState, type ReactNode } from "react";
import type { Band, Severity } from "./types";

export function ScoreRing({ value, band, size = 120, label }: { value: number; band: Band | string; size?: number; label?: string }) {
  const stroke = Math.max(6, size / 12);
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  return (
    <div className="ring" style={{ width: size, height: size }} aria-label={`Score ${value} of 100, ${band}`} role="img">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={size / 2} cy={size / 2} r={r} className="ring-track" strokeWidth={stroke} fill="none" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          className={`ring-fill band-${band}`}
          strokeWidth={stroke}
          fill="none"
          strokeLinecap="round"
          strokeDasharray={`${(value / 100) * c} ${c}`}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      <div className="ring-label">
        <span className="ring-value" style={{ fontSize: size / 3.4 }}>{value}</span>
        {label !== undefined ? <span className="ring-sub">{label}</span> : <span className={`ring-sub fg-${band}`}>{band}</span>}
      </div>
    </div>
  );
}

export function SevBadge({ s }: { s: Severity }) {
  return <span className={`sev sev-${s}`}>{s}</span>;
}

export function BandPill({ band }: { band: Band | string }) {
  return <span className={`pill pill-${band}`}>{band}</span>;
}

export function Card({ title, children, className = "", action }: { title?: ReactNode; children: ReactNode; className?: string; action?: ReactNode }) {
  return (
    <section className={`card ${className}`}>
      {(title || action) && (
        <header className="card-head">
          {title && <h2>{title}</h2>}
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: ReactNode; tone?: string }) {
  return (
    <div className="stat">
      <div className="stat-label">{label}</div>
      <div className={`stat-value ${tone ? "fg-" + tone : ""}`}>{value}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

export function CopyBlock({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="copy">
      <p>{text}</p>
      <button
        className="btn btn-ghost"
        onClick={() => {
          navigator.clipboard?.writeText(text).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          });
        }}
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

export function SevCounts({ counts }: { counts: Record<Severity, number> }) {
  return (
    <span className="counts">
      {(["high", "medium", "low"] as Severity[]).map((s) => (
        <span key={s} className={`count count-${s} ${counts[s] ? "" : "zero"}`} title={`${counts[s]} ${s}`}>
          {counts[s]}
        </span>
      ))}
    </span>
  );
}

export function BandBar({ bands }: { bands: Record<string, number> }) {
  const total = Object.values(bands).reduce((a, b) => a + b, 0) || 1;
  return (
    <div className="bandbar" role="img" aria-label={Object.entries(bands).map(([k, v]) => `${v} ${k}`).join(", ")}>
      {(["Exposed", "Partial", "Ready"] as const).map((b) =>
        bands[b] ? <div key={b} className={`bandbar-seg bg-${b}`} style={{ flexGrow: bands[b] / total }} title={`${bands[b]} ${b}`} /> : null,
      )}
    </div>
  );
}

export function Sparkline({ values }: { values: number[] }) {
  if (values.length < 2) return null;
  const w = 120, h = 32;
  const pts = values.map((v, i) => `${(i / (values.length - 1)) * w},${h - (v / 100) * h}`).join(" ");
  return (
    <svg className="spark" width={w} height={h} viewBox={`0 0 ${w} ${h}`} role="img" aria-label={`Score trend: ${values.join(", ")}`}>
      <polyline points={pts} fill="none" strokeWidth="2" />
    </svg>
  );
}
