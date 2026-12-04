import { useState } from "react";
import { applications, appName, networkName, searchUrl, useResource } from "./api";
import type { AppId, AppNetwork, NetworkResult, NetworkSummary, Report, Verdict } from "./api";
import {
  CheckDetails, CrowdRow, Distribution, Feedback, LoadError, Loading, NetworkIdentity,
  SampleCount, StatusBadge, VerdictCard,
} from "./components";

const answerLabels: Record<Verdict, string> = {
  ok: "Likely to work",
  risky: "May be unreliable",
  blocked: "Likely blocked",
};

function SearchLink() {
  return <a className="button secondary" href="/networks">Search networks</a>;
}

export function MissingPage({ title }: { title: string }) {
  return <Feedback title={title} detail="Check the link or find a network with a shared report."
    kind="error" action={<SearchLink />} />;
}

export function NetworkSearch({ query }: { query: string }) {
  const networks = useResource<NetworkResult[]>(searchUrl(query));
  return (
    <>
      <header className="page-heading search-heading">
        <h1>Find a network</h1>
        <p>Look up shared scan results by network name or ASN.</p>
        <form action="/networks" className="search-form">
          <label htmlFor="network-query">Network name or ASN</label>
          <div className="input-line">
            <input id="network-query" name="q" defaultValue={query} maxLength={80}
              placeholder="Enter a name or AS number" />
            <button className="button" type="submit">Search networks</button>
          </div>
        </form>
      </header>
      {networks.status === "loading" ? <Loading title="Loading networks…" /> :
        networks.status === "error" ? <LoadError title="Couldn’t load networks" /> :
        networks.data.length === 0 ? (
          <Feedback title={query ? "No matching networks" : "No shared networks yet"}
            detail={query ? "Try a different network name or ASN." : "Shared scans will appear here after upload."} />
        ) : (
          <section aria-labelledby="network-results">
            <h2 id="network-results">{query ? "Matching networks" : "Shared networks"}</h2>
            <ul className="network-list">
              {networks.data.map((network) => (
                <li key={network.id}>
                  <a className="network-row" href={`/networks/${encodeURIComponent(network.id)}`}>
                    <NetworkIdentity network={network} />
                    <SampleCount count={network.scans} />
                    <span className="row-arrow" aria-hidden="true">›</span>
                  </a>
                </li>
              ))}
            </ul>
          </section>
        )}
    </>
  );
}

export function NetworkDetails({ id }: { id: string }) {
  const summary = useResource<NetworkSummary>(`/v1/networks/${encodeURIComponent(id)}/summary`);
  if (summary.status === "loading") return <Loading title="Loading this network…" />;
  if (summary.status === "error") {
    return summary.code === 404 ? <MissingPage title="Network not found" /> :
      <LoadError title="Couldn’t load this network" />;
  }
  const network = summary.data;
  const rows = applications.flatMap(([app]) => network.apps.filter((stats) => stats.app === app));
  return (
    <>
      <header className="page-heading">
        <a className="back-link" href="/networks">‹ All networks</a>
        <div className="heading-line">
          <h1>{networkName(network)}</h1>
          <SampleCount count={network.scans} />
        </div>
        {network.asn !== "unknown" && <p>AS{network.asn}</p>}
      </header>
      <section aria-labelledby="crowd-heading">
        <h2 id="crowd-heading">Crowd verdicts</h2>
        {rows.length === 0 ? (
          <Feedback title="No completed scans yet" detail="Crowd verdicts appear when scans finish processing." />
        ) : (
          <ul className="crowd-list">
            {rows.map((stats) => <CrowdRow key={stats.app} stats={stats} network={network} />)}
          </ul>
        )}
      </section>
    </>
  );
}

const reportPending = (report: Report) => report.status === "pending";
const scanDate = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

function ShareButton() {
  const [status, setStatus] = useState<"ready" | "copied" | "manual">("ready");
  async function copy() {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setStatus("copied");
    } catch {
      setStatus("manual");
    }
  }
  return (
    <div className="share">
      <button className="button secondary" onClick={() => { void copy(); }}>
        {status === "copied" ? "Link copied" : "Copy report link"}
      </button>
      {status === "manual" && (
        <label className="manual-share">
          Report link
          <input readOnly value={window.location.href} onFocus={(event) => event.currentTarget.select()} />
        </label>
      )}
    </div>
  );
}

export function ReportPage({ slug }: { slug: string }) {
  const resource = useResource<Report>(`/v1/reports/${encodeURIComponent(slug)}`, reportPending);
  if (resource.status === "loading") return <Loading title="Loading report…" />;
  if (resource.status === "error") {
    return resource.code === 404 ? <MissingPage title="Report not found" /> :
      <LoadError title="Couldn’t load this report" />;
  }
  const report = resource.data;
  const verdicts = applications.flatMap(([app]) => report.verdicts.filter((entry) => entry.app === app));
  return (
    <>
      <header className="page-heading report-heading">
        <div>
          <p className="heading-context">Network report</p>
          <h1>{networkName(report.network)}</h1>
          <div className="report-meta">
            <time dateTime={report.created_at}>{scanDate.format(new Date(report.created_at))}</time>
            <a href={`/networks/${encodeURIComponent(report.network.id)}`}>View network summary</a>
          </div>
        </div>
        <ShareButton />
      </header>
      {report.status === "pending" ? (
        <Feedback title="Processing scan…" detail="This report will update when the checks are ready." kind="loading" />
      ) : report.status === "failed" ? (
        <Feedback title="Scan processing failed" detail="Run a fresh scan and try uploading again." kind="error" />
      ) : (
        <>
          {report.score !== null && (
            <section className="score-panel" aria-labelledby="score-heading">
              <div>
                <h2 id="score-heading">Network score</h2>
                <p className="score-number">{report.score}<span> / 100</span></p>
              </div>
              <div className="score-scale">
                <meter aria-label="Network score" min={0} max={100} value={report.score}>
                  {report.score} out of 100
                </meter>
                <div className="score-range" aria-hidden="true"><span>0</span><span>100</span></div>
              </div>
            </section>
          )}
          <section aria-labelledby="app-verdicts">
            <h2 id="app-verdicts">Application verdicts</h2>
            {verdicts.length ? <div className="verdict-grid">
              {verdicts.map((verdict) => <VerdictCard key={verdict.app} verdict={verdict} />)}
            </div> : <Feedback title="No application verdicts available" />}
          </section>
          <CheckDetails checks={report.checks} />
        </>
      )}
    </>
  );
}

function LookupResult({ network, stats }: AppNetwork) {
  return (
    <article className="lookup-result">
      <div className="lookup-answer">
        <h3>{appName(stats.app)} on {networkName(network)}</h3>
        <StatusBadge status={stats.status} />
      </div>
      <p className="answer-label">{answerLabels[stats.status]}</p>
      <Distribution stats={stats} />
      <div className="lookup-footer">
        <SampleCount count={stats.scans} />
        <a href={`/networks/${encodeURIComponent(network.id)}`}>View network summary</a>
      </div>
    </article>
  );
}

export function AppLookup({ app, query, networkId }: { app: AppId; query: string; networkId: string | null }) {
  const url = networkId ? `/v1/networks/${encodeURIComponent(networkId)}/summary` :
    query ? `/v1/apps/${app}/networks?${new URLSearchParams({ q: query })}` : null;
  const lookup = useResource<AppNetwork[] | NetworkSummary>(url);
  let results: AppNetwork[] = [];
  if (lookup.status === "ready") {
    const data = lookup.data;
    results = Array.isArray(data) ? data :
      data.apps.filter((stats) => stats.app === app).map((stats) => ({ network: data, stats }));
  }
  return (
    <>
      <header className="page-heading search-heading">
        <h1>Does it work on this network?</h1>
        <p>Check how an app has worked in shared scans.</p>
        <form action="/does-it-work" className="lookup-form">
          <div className="field">
            <label htmlFor="app">App</label>
            <div className="select-wrap">
              <select id="app" name="app" defaultValue={app}>
                {applications.map(([id, name]) => <option value={id} key={id}>{name}</option>)}
              </select>
            </div>
          </div>
          <div className="field">
            <label htmlFor="lookup-network">Network name or ASN</label>
            <input id="lookup-network" name="q" defaultValue={query} maxLength={80} required
              placeholder="Enter a name or AS number" />
          </div>
          <button className="button" type="submit">Check app</button>
        </form>
      </header>
      {url !== null && (lookup.status === "loading" ? <Loading title="Looking up app results…" /> :
        lookup.status === "error" ? lookup.code === 404 ? <MissingPage title="Network not found" /> :
          <LoadError title="Couldn’t load app results" /> :
        results.length === 0 ? (
          <Feedback title="No matching app results" detail="Try another network name or ASN." />
        ) : (
          <section aria-labelledby="lookup-results">
            <h2 id="lookup-results">Crowd results</h2>
            <div className="lookup-results">
              {results.map((entry) => <LookupResult key={entry.network.id} {...entry} />)}
            </div>
          </section>
        ))}
    </>
  );
}
