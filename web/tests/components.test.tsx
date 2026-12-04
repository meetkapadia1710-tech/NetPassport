import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Verdict } from "../src/api";
import { Feedback, VerdictCard } from "../src/components";

describe("VerdictCard", () => {
  const cases: Array<[Verdict, string]> = [
    ["ok", "OK"], ["risky", "Risky"], ["blocked", "Blocked"],
  ];

  it.each(cases)("renders the %s status and reason", (status, label) => {
    const html = renderToStaticMarkup(
      <VerdictCard verdict={{ app: "web", label: "Web browsing", status, reason: "Shared checks gave this verdict." }} />,
    );
    expect(html).toContain("<h3>Web browsing</h3>");
    expect(html).toMatch(new RegExp(
      `<span class="badge badge-${status}"><span aria-hidden="true" class="badge-icon">[^<]+</span>` +
      `<span>${label}</span></span>`,
    ));
    expect(html).toContain("Shared checks gave this verdict.");
  });
});

describe("Feedback", () => {
  it("shows an empty state with a search action", () => {
    const html = renderToStaticMarkup(
      <Feedback title="No matching networks" detail="Try a different network name or ASN."
        action={<a href="/networks">Search networks</a>} />,
    );
    expect(html).toContain('role="status"');
    expect(html).toContain("No matching networks");
    expect(html).toContain('href="/networks"');
  });

  it("announces an error", () => {
    const html = renderToStaticMarkup(
      <Feedback title="Report not found" detail="Check the report link." kind="error" />,
    );
    expect(html).toContain('role="alert"');
    expect(html).toContain("Report not found");
    expect(html).toContain("Check the report link.");
  });

  it("shows a loading state without creating an error alert", () => {
    const html = renderToStaticMarkup(<Feedback title="Loading report…" kind="loading" />);
    expect(html).toContain('role="status"');
    expect(html).toContain("Loading report…");
  });
});
