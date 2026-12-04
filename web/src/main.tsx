import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { applications } from "./api";
import { AppLookup, MissingPage, NetworkDetails, NetworkSearch, ReportPage } from "./pages";
import "./theme.css";

function decode(segment: string): string | null {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

function App() {
  const path = window.location.pathname.replace(/\/+$/, "") || "/";
  const params = new URLSearchParams(window.location.search);
  const query = (params.get("q") ?? "").slice(0, 80);
  const report = path.match(/^\/reports\/([^/]+)$/)?.[1];
  const network = path.match(/^\/networks\/([^/]+)$/)?.[1];
  const search = path === "/" || path === "/networks";
  const lookup = path === "/does-it-work";
  const app = applications.find(([id]) => id === params.get("app"))?.[0] ?? "video_call";
  const slug = report ? decode(report) : null;
  const id = network ? decode(network) : null;

  return (
    <>
      <a href="#main-content" className="skip-link">Skip to content</a>
      <header className="site-header">
        <div className="header-inner">
          <a className="brand" href="/" aria-label="NetPassport home">
            <span className="brand-mark" aria-hidden="true"><i></i><i></i><i></i></span>
            NetPassport
          </a>
          <nav aria-label="Main navigation">
            <a href="/networks" aria-current={search || id ? "page" : undefined}>Networks</a>
            <a href="/does-it-work" aria-current={lookup ? "page" : undefined}>Does it work?</a>
          </nav>
        </div>
      </header>
      <main id="main-content" className="content">
        {search ? <NetworkSearch query={query} /> :
          lookup ? <AppLookup app={app} query={query} networkId={params.get("network")} /> :
          report ? slug ? <ReportPage slug={slug} /> : <MissingPage title="Report not found" /> :
          network ? id ? <NetworkDetails id={id} /> : <MissingPage title="Network not found" /> :
          <MissingPage title="Page not found" />}
      </main>
    </>
  );
}

const root = document.getElementById("root");
if (!root) throw new Error("NetPassport container is missing");
createRoot(root).render(<StrictMode><App /></StrictMode>);
