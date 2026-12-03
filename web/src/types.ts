export type Severity = "high" | "medium" | "low" | "info";
export type Band = "Ready" | "Partial" | "Exposed";

export interface Finding {
  id: string;
  severity: Severity;
  category?: string;
  title: string;
  evidence: { source?: string; value?: string; count?: number };
  why: string;
  fix: string;
  confidence: "exact" | "config-derived" | string;
  references?: string[];
}

export interface InventoryItem {
  kind: string;
  name?: string;
  version?: string | null;
  path?: string;
  line?: number;
  algorithm?: string;
  key_type?: string;
  bits?: number | null;
  fingerprint?: string;
  quantum_vulnerable?: boolean;
  role?: string;
  algorithms?: string[];
  source?: string;
  confidence?: string;
}

export interface Report {
  schema: string;
  tool: { name: string; version: string };
  host: {
    hostname: string;
    os: string;
    os_id?: string | null;
    os_version?: string | null;
    platform: string;
    scanned_at: string;
    mode: "live" | "filesystem";
    ran_as_root: boolean;
    image?: { ref: string } | null;
    versions: {
      openssh?: string | null;
      openssh_server?: string | null;
      openssl?: string | null;
      openssl_flavor?: string | null;
    };
  };
  score: { value: number; band: Band; counts: Record<Severity, number> };
  signature_exposure: number;
  inventory: InventoryItem[];
  findings: Finding[];
  _file?: string;
}
