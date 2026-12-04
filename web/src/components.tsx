import type { ReactNode } from "react";
import { appName, networkName } from "./api";
import type { AppStats, AppVerdict, Check, CheckStatus, Metric, Module, NetworkInfo, Verdict } from "./api";

export const verdictLabels: Record<Verdict, string> = { ok: "OK", risky: "Risky", blocked: "Blocked" };
const checkLabels: Record<CheckStatus, string> = { ok: "OK", warn: "Warning", fail: "Failed", skip: "Skipped" };
const symbols = { ok: "✓", risky: "!", blocked: "×", warn: "!", fail: "×", skip: "–" };

export function StatusBadge({ status, check = false }: { status: Verdict | CheckStatus; check?: boolean }) {
  const label = check ? checkLabels[status as CheckStatus] : verdictLabels[status as Verdict];
  return (
    <span className={`badge badge-${status}`}>
      <span aria-hidden="true" className="badge-icon">{symbols[status]}</span>
      <span>{label}</span>
    </span>
  );
}

export function VerdictCard({ verdict }: { verdict: AppVerdict }) {
  return (
    <article className={`verdict-card verdict-${verdict.status}`}>
      <h3>{verdict.label}</h3>
      <StatusBadge status={verdict.status} />
      <p>{verdict.reason}</p>
    </article>
  );
}

type FeedbackProps = {
  title: string;
  detail?: string;
  kind?: "empty" | "error" | "loading";
  action?: ReactNode;
};

export function Feedback({ title, detail, kind = "empty", action }: FeedbackProps) {
  return (
    <section className={`feedback feedback-${kind}`} role={kind === "error" ? "alert" : "status"}>
      <h2>{title}</h2>
      {detail && <p>{detail}</p>}
      {action}
    </section>
  );
}

export function Loading({ title }: { title: string }) {
  return <Feedback title={title} kind="loading" />;
}

export function LoadError({ title }: { title: string }) {
  return (
    <Feedback title={title} kind="error" detail="The server didn’t return the requested data."
      action={<button className="button secondary" onClick={() => window.location.reload()}>Try again</button>} />
  );
}

export function SampleCount({ count }: { count: number }) {
  return <span className="sample-count">{count.toLocaleString()} {count === 1 ? "scan" : "scans"}</span>;
}

export function NetworkIdentity({ network }: { network: NetworkInfo }) {
  return <span className="network-identity">
    <strong>{networkName(network)}</strong>
    <small>{network.asn === "unknown" ? "ASN unavailable" : `AS${network.asn}`}</small>
  </span>;
}

export function Distribution({ stats }: { stats: AppStats }) {
  return (
    <div className="distribution" aria-label={`${stats.ok} OK, ${stats.risky} risky, ${stats.blocked} blocked`} role="img">
      {(["ok", "risky", "blocked"] as const).map((status) => (
        <span key={status} className={`segment segment-${status}`} style={{ flexGrow: stats[status] }} />
      ))}
    </div>
  );
}

export function CrowdRow({ stats, network }: { stats: AppStats; network: NetworkInfo }) {
  const query = new URLSearchParams({ app: stats.app, network: network.id, q: networkName(network) });
  return (
    <li className="crowd-row">
      <a href={`/does-it-work?${query}`}>{appName(stats.app)}</a>
      <Distribution stats={stats} />
      <StatusBadge status={stats.status} />
    </li>
  );
}

const moduleTitles: Record<Module, string> = {
  M1: "Network quality", M2: "Local connection", M3: "Network path", M4: "Transport", M5: "Applications",
};
const checkNames: Record<string, string> = {
  udp_quality: "Latency, jitter, and loss", upload_throughput: "Upload throughput",
  gateway_reachability: "Default gateway", captive_portal: "Captive portal",
  wifi: "Wi-Fi", ipv4_reachability: "IPv4 reachability", ipv6_reachability: "IPv6 reachability",
  path_mtu: "Path MTU", traceroute: "Traceroute", asn: "Autonomous system",
  quic: "QUIC version negotiation", stun: "STUN binding", dns: "Probe DNS",
  dns_system: "System DNS", tls_interception: "TLS certificate",
};

function checkName(name: string): string {
  return checkNames[name] ?? name.replace(/^(tcp|udp)_(\d+)$/, (_, protocol: string, port: string) =>
    `${protocol.toUpperCase()} ${port}`);
}

function metricText(value: Metric): string {
  if (value === null) return "Unavailable";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value !== "object") return String(value);
  return JSON.stringify(value);
}

export function CheckDetails({ checks }: { checks: Check[] }) {
  return (
    <section aria-labelledby="check-details">
      <h2 id="check-details">Check details</h2>
      <div className="checks">
        {(Object.keys(moduleTitles) as Module[]).map((module) => {
          const entries = checks.filter((check) => check.module === module);
          return (
            <details key={module} open={module === "M1"}>
              <summary>
                <span className="module-code">{module}</span>
                <strong>{moduleTitles[module]}</strong>
                <small>{entries.length} {entries.length === 1 ? "check" : "checks"}</small>
              </summary>
              {entries.length === 0 ? <p className="missing-checks">No checks recorded for this module.</p> : (
                <ul className="check-list">
                  {entries.map((entry) => (
                    <li className="check-row" key={entry.name}>
                      <div>
                        <h3>{checkName(entry.name)}</h3>
                        {entry.error && <p>{entry.error}</p>}
                        {Object.keys(entry.value).length > 0 && (
                          <dl className="metrics">
                            {Object.entries(entry.value).map(([key, value]) => (
                              <div key={key}><dt>{key.replaceAll("_", " ")}</dt><dd>{metricText(value)}</dd></div>
                            ))}
                          </dl>
                        )}
                      </div>
                      <StatusBadge status={entry.status} check />
                    </li>
                  ))}
                </ul>
              )}
            </details>
          );
        })}
      </div>
    </section>
  );
}
