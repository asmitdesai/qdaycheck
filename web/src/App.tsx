import { useCallback, useEffect, useMemo, useState } from "react";
import { isReport, latestPerHost } from "./fleet";
import type { Report } from "./types";
import { FindingView, HostView, Overview, type Route } from "./views";

function parseHash(): Route {
  const parts = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent);
  if (parts[0] === "host" && parts[1]) return { view: "host", host: parts[1] };
  if (parts[0] === "finding" && parts[1]) return { view: "finding", id: parts[1], host: parts[2] };
  return { view: "overview" };
}

async function readFiles(files: FileList | File[]): Promise<Report[]> {
  const out: Report[] = [];
  for (const f of Array.from(files)) {
    try {
      const data = JSON.parse(await f.text());
      for (const r of Array.isArray(data) ? data : [data]) if (isReport(r)) out.push({ ...r, _file: f.name });
    } catch {
      /* not a scan file; skip */
    }
  }
  return out;
}

export default function App() {
  const [reports, setReports] = useState<Report[]>([]);
  const [status, setStatus] = useState<"loading" | "ready" | "empty">("loading");
  const [route, setRoute] = useState<Route>(parseHash);
  const [dragging, setDragging] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  useEffect(() => {
    const onHash = () => {
      setRoute(parseHash());
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    fetch("api/scans")
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((data: unknown[]) => {
        const valid = data.filter(isReport);
        setReports(valid);
        setStatus(valid.length ? "ready" : "empty");
      })
      .catch(() => setStatus("empty"));
  }, []);

  const addReports = useCallback((incoming: Report[]) => {
    if (!incoming.length) {
      setNote("Those files aren't qdaycheck scan reports. Create one with: qdaycheck scan -o host.json");
      return;
    }
    setNote(null);
    setReports((prev) => {
      const seen = new Set(prev.map((r) => r.host.hostname + r.host.scanned_at));
      return [...prev, ...incoming.filter((r) => !seen.has(r.host.hostname + r.host.scanned_at))];
    });
    setStatus("ready");
  }, []);

  const loadDemo = () =>
    fetch("demo.json")
      .then((r) => r.json())
      .then((d: unknown[]) => addReports(d.filter(isReport)));

  const hosts = useMemo(() => latestPerHost(reports), [reports]);

  const onDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    addReports(await readFiles(e.dataTransfer.files));
  };

  let body: React.ReactNode;
  if (status === "loading") body = <p className="muted center">Loading scans…</p>;
  else if (!hosts.length) body = <Empty onDemo={loadDemo} onFiles={async (f) => addReports(await readFiles(f))} />;
  else if (route.view === "host") {
    const r = hosts.find((h) => h.host.hostname === route.host);
    body = r ? <HostView report={r} all={reports} /> : <p className="muted">Host {route.host} isn't loaded.</p>;
  } else if (route.view === "finding") body = <FindingView id={route.id} host={route.host} hosts={hosts} />;
  else body = <Overview hosts={hosts} />;

  return (
    <div
      className={`app ${dragging ? "dragging" : ""}`}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(e) => e.currentTarget === e.target && setDragging(false)}
      onDrop={onDrop}
    >
      <header className="topbar">
        <a href="#/" className="brand">
          <svg width="22" height="22" viewBox="0 0 32 32" aria-hidden>
            <circle cx="16" cy="16" r="12" fill="none" stroke="currentColor" strokeWidth="4" />
            <path d="M22 22l6 6" stroke="currentColor" strokeWidth="4" strokeLinecap="round" />
          </svg>
          qdaycheck
        </a>
        <span className="dim small hide-sm">Post-quantum readiness for Linux and macOS</span>
        <label className="btn">
          Add scan files
          <input type="file" accept=".json,application/json" multiple hidden onChange={async (e) => e.target.files && addReports(await readFiles(e.target.files))} />
        </label>
      </header>
      {note && <div className="note" role="status">{note}</div>}
      <main className="main">{body}</main>
      <footer className="footer dim small">
        Score = 100 − 30 per high − 10 per medium − 3 per low finding. 90+ Ready, 60–89 Partial, below 60 Exposed. Nothing leaves this machine.
      </footer>
      {dragging && <div className="dropzone">Drop scan JSON files to add them</div>}
    </div>
  );
}

function Empty({ onDemo, onFiles }: { onDemo: () => void; onFiles: (f: FileList) => void }) {
  return (
    <div className="empty">
      <h1>How quantum-ready are your machines?</h1>
      <p className="muted">Scan a host, then drop the JSON file here. You can add as many hosts as you like for a fleet view.</p>
      <pre className="cmd">pipx install qdaycheck{"\n"}sudo qdaycheck scan -o $(hostname).json{"\n"}qdaycheck serve .</pre>
      <div className="row">
        <label className="btn btn-primary">
          Choose scan files
          <input type="file" accept=".json,application/json" multiple hidden onChange={(e) => e.target.files && onFiles(e.target.files)} />
        </label>
        <button className="btn" onClick={onDemo}>Load demo fleet</button>
      </div>
    </div>
  );
}
