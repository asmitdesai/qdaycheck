import type { Finding, Report, Severity } from "./types";

export const SEVERITIES: Severity[] = ["high", "medium", "low", "info"];
export const sevRank = (s: Severity) => SEVERITIES.indexOf(s);

export function isReport(x: unknown): x is Report {
  const r = x as Report;
  return !!r && typeof r === "object" && !!r.schema && Array.isArray(r.findings) && !!r.host;
}

export function hostKey(r: Report): string {
  return `${r.host.hostname}|${r.host.scanned_at}`;
}

/** Keep the newest scan per hostname; older scans of the same host feed the trend. */
export function latestPerHost(reports: Report[]): Report[] {
  const byHost = new Map<string, Report>();
  for (const r of reports) {
    const cur = byHost.get(r.host.hostname);
    if (!cur || cur.host.scanned_at < r.host.scanned_at) byHost.set(r.host.hostname, r);
  }
  return [...byHost.values()].sort((a, b) => a.score.value - b.score.value);
}

export function history(reports: Report[], hostname: string): Report[] {
  return reports
    .filter((r) => r.host.hostname === hostname)
    .sort((a, b) => a.host.scanned_at.localeCompare(b.host.scanned_at));
}

export interface RuleRollup {
  id: string;
  severity: Severity;
  title: string;
  sample: Finding;
  hosts: { report: Report; finding: Finding }[];
}

export function rollup(hosts: Report[]): RuleRollup[] {
  const map = new Map<string, RuleRollup>();
  for (const report of hosts) {
    for (const finding of report.findings) {
      let r = map.get(finding.id);
      if (!r) {
        r = { id: finding.id, severity: finding.severity, title: finding.title, sample: finding, hosts: [] };
        map.set(finding.id, r);
      }
      r.hosts.push({ report, finding });
    }
  }
  return [...map.values()].sort(
    (a, b) => sevRank(a.severity) - sevRank(b.severity) || b.hosts.length - a.hosts.length,
  );
}

export function fleetStats(hosts: Report[]) {
  const n = hosts.length;
  const avg = n ? Math.round(hosts.reduce((s, r) => s + r.score.value, 0) / n) : 0;
  const worst = hosts[0];
  const bands = { Ready: 0, Partial: 0, Exposed: 0 };
  for (const r of hosts) bands[r.score.band] += 1;
  const exposure = hosts.reduce((s, r) => s + (r.signature_exposure || 0), 0);
  const pqKex = hosts.filter((r) => !r.findings.some((f) => f.category === "key-exchange" && f.severity === "high")).length;
  return { n, avg, worst, bands, exposure, pqKex, band: bandFor(avg) };
}

export function bandFor(score: number) {
  return score >= 90 ? "Ready" : score >= 60 ? "Partial" : "Exposed";
}

export function timeAgo(iso: string): string {
  const s = (Date.now() - Date.parse(iso)) / 1000;
  if (!isFinite(s)) return iso;
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400 * 2) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}
