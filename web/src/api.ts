import { useEffect, useState } from "react";

export const applications = [
  ["git_ssh", "Git over SSH"],
  ["email", "Email"],
  ["video_call", "Zoom"],
  ["exam_portal", "Exam portals"],
  ["web", "Web browsing"],
] as const;

export type AppId = (typeof applications)[number][0];
export type Verdict = "ok" | "risky" | "blocked";
export type CheckStatus = "ok" | "warn" | "fail" | "skip";
export type Module = "M1" | "M2" | "M3" | "M4" | "M5";
export type Metric = string | boolean | number | null | Metric[] | { [key: string]: Metric };

export interface NetworkInfo {
  id: string;
  label: string | null;
  asn: number | "unknown";
}

export interface NetworkResult extends NetworkInfo {
  scans: number;
}

export interface AppStats {
  app: AppId;
  status: Verdict;
  ok: number;
  risky: number;
  blocked: number;
  scans: number;
}

export interface NetworkSummary extends NetworkResult {
  apps: AppStats[];
}

export interface AppNetwork {
  network: NetworkInfo;
  stats: AppStats;
}

export interface AppVerdict {
  app: AppId;
  label: string;
  status: Verdict;
  reason: string;
}

export interface Check {
  name: string;
  module: Module;
  status: CheckStatus;
  value: Record<string, Metric>;
  error: string | null;
}

export interface Report {
  slug: string;
  scan_id: string;
  status: "pending" | "ready" | "failed";
  network: NetworkInfo;
  created_at: string;
  duration_ms: number;
  score: number | null;
  checks: Check[];
  verdicts: AppVerdict[];
}

export type Resource<T> =
  | { status: "loading" }
  | { status: "error"; code: number | null }
  | { status: "ready"; data: T };

export function useResource<T>(url: string | null, poll?: (data: T) => boolean): Resource<T> {
  const [state, setState] = useState<Resource<T>>({ status: "loading" });
  useEffect(() => {
    if (url === null) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;

    async function load(path: string) {
      try {
        const response = await fetch(path, { signal: controller.signal });
        if (controller.signal.aborted) return;
        if (!response.ok) {
          setState({ status: "error", code: response.status });
          return;
        }
        const data = (await response.json()) as T;
        if (controller.signal.aborted) return;
        setState({ status: "ready", data });
        if (poll?.(data)) timer = setTimeout(() => { void load(path); }, 1500);
      } catch {
        if (!controller.signal.aborted) setState({ status: "error", code: null });
      }
    }

    void load(url);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [url, poll]);
  return state;
}

export function appName(id: AppId): string {
  return applications.find(([app]) => app === id)?.[1] ?? id;
}

export function networkName(network: NetworkInfo): string {
  if (network.label) return network.label;
  if (network.asn !== "unknown") return `Network AS${network.asn}`;
  return "Unnamed network";
}

export function searchUrl(query: string): string {
  return `/v1/networks/search?${new URLSearchParams({ q: query })}`;
}
