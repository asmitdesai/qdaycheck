import { useMemo, useState } from "react";
import { BandBar, Card, CopyBlock, ScoreRing, SevBadge, SevCounts, Sparkline, Stat } from "./components";
import { fleetStats, history, rollup, sevRank, timeAgo } from "./fleet";
import type { Finding, Report } from "./types";

export type Route =
  | { view: "overview" }
  | { view: "host"; host: string }
  | { view: "finding"; id: string; host?: string };

export const href = (r: Route) =>
  r.view === "overview" ? "#/" : r.view === "host" ? `#/host/${encodeURIComponent(r.host)}` : `#/finding/${encodeURIComponent(r.id)}${r.host ? "/" + encodeURIComponent(r.host) : ""}`;

const osLabel = (r: Report) => r.host.os + (r.host.mode === "filesystem" ? " · image" : "");

// ---------------------------------------------------------------- overview
export function Overview({ hosts }: { hosts: Report[] }) {
  const stats = useMemo(() => fleetStats(hosts), [hosts]);
  const rules = useMemo(() => rollup(hosts).filter((r) => r.severity !== "info"), [hosts]);
  const [q, setQ] = useState("");
  const shown = hosts.filter((h) => (h.host.hostname + " " + h.host.os).toLowerCase().includes(q.toLowerCase()));

  return (
    <div className="stack">
      <div className="hero">
        <ScoreRing value={stats.avg} band={stats.band} size={148} />
        <div className="hero-text">
          <div className="eyebrow">Fleet readiness</div>
          <h1>
            {stats.n} host{stats.n === 1 ? "" : "s"}, average score {stats.avg}
          </h1>
          <p className="muted">
            Worst host:{" "}
            {stats.worst && (
              <a href={href({ view: "host", host: stats.worst.host.hostname })}>
                {stats.worst.host.hostname} ({stats.worst.score.value})
              </a>
            )}
            . An average can hide one bad server, so the worst host is always shown.
          </p>
          <BandBar bands={stats.bands} />
          <div className="legend">
            <span><i className="dot bg-Exposed" />{stats.bands.Exposed} Exposed</span>
            <span><i className="dot bg-Partial" />{stats.bands.Partial} Partial</span>
            <span><i className="dot bg-Ready" />{stats.bands.Ready} Ready</span>
          </div>
        </div>
        <div className="hero-stats">
          <Stat label="Hosts with post-quantum key exchange" value={`${stats.pqKex}/${stats.n}`} hint="No high key exchange finding" />
          <Stat label="Keys to rotate once PQ signatures land" value={stats.exposure} hint="Counted once per host in the score" />
        </div>
      </div>

      <div className="grid-2">
        <Card title="Top risks across the fleet">
          {rules.length === 0 ? (
            <p className="muted">Nothing to fix. Every host is as ready as SSH allows today.</p>
          ) : (
            <ul className="rules">
              {rules.map((r) => (
                <li key={r.id}>
                  <a className="rule-row" href={href({ view: "finding", id: r.id })}>
                    <SevBadge s={r.severity} />
                    <span className="rule-title">
                      <span className="mono dim">{r.id}</span> {r.title}
                    </span>
                    <span className="rule-hosts">
                      {r.hosts.length} host{r.hosts.length === 1 ? "" : "s"}
                    </span>
                  </a>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card
          title="Hosts"
          action={<input className="search" placeholder="Filter hosts" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter hosts" />}
        >
          <table className="table">
            <thead>
              <tr>
                <th>Host</th>
                <th className="hide-sm">OpenSSH</th>
                <th>H / M / L</th>
                <th className="num">Score</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.host.hostname} onClick={() => (location.hash = href({ view: "host", host: r.host.hostname }))} className="clickable">
                  <td>
                    <a href={href({ view: "host", host: r.host.hostname })}>{r.host.hostname}</a>
                    <div className="dim small">{osLabel(r)}</div>
                  </td>
                  <td className="mono hide-sm">{r.host.versions.openssh_server || r.host.versions.openssh || "–"}</td>
                  <td><SevCounts counts={r.score.counts} /></td>
                  <td className="num">
                    <span className={`score fg-${r.score.band}`}>{r.score.value}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- host
export function HostView({ report, all }: { report: Report; all: Report[] }) {
  const h = report.host;
  const trend = history(all, h.hostname).map((r) => r.score.value);
  const findings = [...report.findings].sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  const keys = report.inventory.filter((i) => i.fingerprint);
  const kex = report.inventory.filter((i) => i.kind === "ssh_kex");
  const tlsGroups = report.inventory.find((i) => i.kind === "tls_groups");
  const services = report.inventory.filter((i) => i.kind === "tls_service");
  const certs = report.inventory.filter((i) => i.kind === "certificate");
  const trust = report.inventory.find((i) => i.kind === "trust_store");

  return (
    <div className="stack">
      <a className="back" href="#/">← Fleet</a>
      <div className="hero">
        <ScoreRing value={report.score.value} band={report.score.band} size={132} />
        <div className="hero-text">
          <div className="eyebrow">{osLabel(report)}</div>
          <h1>{h.hostname}</h1>
          <p className="muted">
            Scanned {timeAgo(h.scanned_at)} {h.mode === "live" ? (h.ran_as_root ? "as root" : "without root, so sshd settings come from config files") : "from the filesystem, without running anything"}.
          </p>
          <div className="facts">
            <span>OpenSSH client <b className="mono">{h.versions.openssh || "–"}</b></span>
            <span>server <b className="mono">{h.versions.openssh_server || "–"}</b></span>
            <span>{h.versions.openssl_flavor || "OpenSSL"} <b className="mono">{h.versions.openssl || "–"}</b></span>
          </div>
        </div>
        <div className="hero-stats">
          <Stat label="Keys to rotate once PQ signatures land" value={report.signature_exposure} />
          {trend.length > 1 && <Stat label="Score over time" value={<Sparkline values={trend} />} hint={`${trend.join(" → ")} over ${trend.length} scans`} />}
        </div>
      </div>

      <Card title={`Findings (${findings.filter((f) => f.severity !== "info").length})`}>
        <ul className="findings">
          {findings.map((f) => (
            <FindingRow key={f.id} f={f} host={h.hostname} />
          ))}
        </ul>
      </Card>

      <div className="grid-2">
        <Card title="Key exchange in effect">
          {kex.length === 0 && <p className="muted">No OpenSSH found.</p>}
          {kex.map((k) => (
            <div key={k.role} className="kex">
              <div className="kex-head">
                <b>{k.role === "server" ? "sshd (inbound)" : "ssh client (outbound)"}</b>
                <span className="dim small">{k.source}{k.confidence !== "exact" ? " · config-derived" : ""}</span>
              </div>
              <div className="chips">
                {k.algorithms?.map((a, i) => (
                  <span key={a} className={`chip ${/mlkem|sntrup/.test(a) ? "chip-pq" : ""}`} title={i === 0 ? "Preferred" : undefined}>
                    {i === 0 && "★ "}
                    {a}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </Card>
        <Card title={`SSH keys (${keys.length})`}>
          <table className="table small">
            <thead>
              <tr>
                <th>Key</th>
                <th>Type</th>
                <th className="hide-sm">Fingerprint</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={`${k.path}:${k.line}:${k.fingerprint}`}>
                  <td className="mono break">{k.path}{k.line && k.line > 1 ? `:${k.line}` : ""}<div className="dim">{k.kind.replace("ssh_", "").replace("_", " ")}</div></td>
                  <td>
                    <span className={(k.algorithm === "dsa" || (k.algorithm === "rsa" && (k.bits || 0) < 3072)) ? "fg-Exposed" : ""}>
                      {k.algorithm}-{k.bits}
                    </span>
                  </td>
                  <td className="mono dim hide-sm break">{k.fingerprint}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>

      <div className="grid-2">
        <Card title="TLS key exchange">
          {tlsGroups ? (
            <div className="kex">
              <div className="kex-head">
                <b>System default groups (OpenSSL)</b>
                <span className="dim small">{tlsGroups.confidence === "default" ? "built-in default" : tlsGroups.source}</span>
              </div>
              <Chips items={tlsGroups.groups || []} />
            </div>
          ) : (
            <p className="muted small">{h.platform === "macos" ? "macOS apps use Apple's TLS stack; see the findings above." : "No OpenSSL configuration found."}</p>
          )}
          <div className="kex">
            <div className="kex-head">
              <b>Local TLS services</b>
              <span className="dim small">handshake probe</span>
            </div>
            {services.length === 0 ? (
              <p className="muted small">Not probed. Run <span className="mono">qdaycheck scan --probe-tls</span> to test each listening service.</p>
            ) : (
              <table className="table small">
                <tbody>
                  {services.map((s) => (
                    <tr key={`${s.host}:${s.port}`}>
                      <td className="mono">:{s.port}</td>
                      <td>TLS {s.version || "?"}</td>
                      <td className={s.pq_supported ? "fg-Ready" : "fg-Exposed"}>
                        {s.pq_supported ? `ML-KEM ✓ (${s.pq_group})` : s.version === "1.2" ? "No TLS 1.3" : "Refuses ML-KEM"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>
        <Card title={`Certificates (${certs.length})`}>
          {certs.length === 0 && <p className="muted small">No service or keychain certificates found.</p>}
          {certs.length > 0 && (
            <table className="table small">
              <thead>
                <tr>
                  <th>Certificate</th>
                  <th>Key</th>
                  <th className="hide-sm">Expires</th>
                </tr>
              </thead>
              <tbody>
                {certs.map((c) => (
                  <tr key={c.fingerprint}>
                    <td className="break">
                      {(c.subject || "").replace(/^CN=/, "")}
                      <div className="dim mono">{c.path}</div>
                    </td>
                    <td className={c.key_algorithm === "rsa" && (c.key_bits || 0) < 2048 ? "fg-Exposed" : ""}>
                      {c.key_algorithm}-{c.curve || c.key_bits}
                    </td>
                    <td className={`hide-sm ${(c.not_after || "") > "2030-12-31" ? "fg-Partial" : ""}`}>{(c.not_after || "").slice(0, 10)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {trust && (
            <div className="trust">
              <div className="kex-head">
                <b>Trust store: {trust.count} roots</b>
                <span className="dim small mono">{trust.source}</span>
              </div>
              <Chips ranked={false} items={Object.entries(trust.by_key || {}).map(([k, n]) => `${n} × ${k}`)} />
              <p className="dim small">{trust.quantum_vulnerable} of {trust.count} use quantum-vulnerable keys{trust.quantum_vulnerable === trust.count ? ", so none are post-quantum yet" : ""}.</p>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}

function Chips({ items, ranked = true }: { items: string[]; ranked?: boolean }) {
  return (
    <div className="chips">
      {items.map((a, i) => (
        <span key={a} className={`chip ${/mlkem|sntrup|kyber/i.test(a) ? "chip-pq" : ""}`} title={ranked && i === 0 ? "Preferred" : undefined}>
          {ranked && i === 0 && "★ "}
          {a}
        </span>
      ))}
    </div>
  );
}

function FindingRow({ f, host }: { f: Finding; host: string }) {
  return (
    <li>
      <a className="finding-row" href={href({ view: "finding", id: f.id, host })}>
        <SevBadge s={f.severity} />
        <div className="finding-main">
          <div className="finding-title">{f.title}</div>
          <div className="dim small mono break">{f.evidence.value}</div>
        </div>
        <span className="mono dim small hide-sm">{f.id}</span>
      </a>
    </li>
  );
}

// ---------------------------------------------------------------- finding
export function FindingView({ id, host, hosts }: { id: string; host?: string; hosts: Report[] }) {
  const affected = hosts.filter((r) => r.findings.some((f) => f.id === id));
  const focus = (host && affected.find((r) => r.host.hostname === host)) || affected[0];
  const f = focus?.findings.find((x) => x.id === id);
  if (!f || !focus) return <EmptyFinding id={id} />;

  return (
    <div className="stack narrow">
      <a className="back" href={host ? href({ view: "host", host }) : "#/"}>← {host || "Fleet"}</a>
      <div>
        <div className="eyebrow">
          <SevBadge s={f.severity} /> <span className="mono">{f.id}</span> · {f.category}
        </div>
        <h1 className="finding-h1">{f.title}</h1>
      </div>

      <Card title="Why it matters">
        <p>{f.why}</p>
      </Card>

      <Card title="Fix">
        <CopyBlock text={f.fix} />
      </Card>

      <Card title={`Evidence on ${focus.host.hostname}`}>
        <dl className="evidence">
          <dt>Source</dt>
          <dd className="mono break">{f.evidence.source}</dd>
          <dt>Value</dt>
          <dd className="mono break">{f.evidence.value}</dd>
          <dt>Confidence</dt>
          <dd>
            {f.confidence === "exact" ? "Exact: read from live state" : "Config-derived: parsed from config files (run as root for exact results)"}
          </dd>
        </dl>
      </Card>

      {affected.length > 1 && (
        <Card title={`Affected hosts (${affected.length})`}>
          <ul className="chips">
            {affected.map((r) => (
              <li key={r.host.hostname}>
                <a className={`chip ${r === focus ? "chip-on" : ""}`} href={href({ view: "finding", id, host: r.host.hostname })}>
                  {r.host.hostname}
                </a>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {!!f.references?.length && (
        <Card title="References">
          <ul className="refs">
            {f.references.map((u) => (
              <li key={u}>
                <a href={u} target="_blank" rel="noreferrer noopener">{u}</a>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}

function EmptyFinding({ id }: { id: string }) {
  return (
    <div className="stack narrow">
      <a className="back" href="#/">← Fleet</a>
      <p className="muted">No loaded host has finding {id}.</p>
    </div>
  );
}

