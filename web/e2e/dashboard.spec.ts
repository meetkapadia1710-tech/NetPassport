import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import type { APIRequestContext } from "@playwright/test";

const root = fileURLToPath(new URL("../../", import.meta.url));
const tag = randomUUID().slice(0, 8);
const seed = [
  { name: `Home Studio ${tag}`, asn: 64496, ssh: "fail", video: "ok" },
  { name: `Campus Hall ${tag}`, asn: 64497, ssh: "ok", video: "risky" },
  { name: `Guest Lounge ${tag}`, asn: 64498, ssh: "ok", video: "blocked" },
] as const;
const networkKeys: string[] = [];
let homeReport = "";

async function addScan(api: APIRequestContext, entry: (typeof seed)[number]): Promise<string> {
  const scanId = randomUUID();
  const key = createHash("sha256").update(`netpassport-playwright:${entry.name}`).digest("hex");
  networkKeys.push(key);
  const quality = entry.video === "risky" ? "fail" : "ok";
  const response = await api.post("/v1/scans", {
    data: {
      scan_id: scanId,
      created_at: new Date().toISOString(),
      duration_ms: 2100,
      network_key: key,
      asn: entry.asn,
      label: entry.name,
      checks: [
        { name: "tcp_22", module: "M4", status: entry.ssh },
        { name: "tcp_587", module: "M4", status: "ok" },
        { name: "tcp_993", module: "M4", status: "ok" },
        { name: "tcp_443", module: "M4", status: "ok" },
        { name: "dns", module: "M5", status: "ok" },
        { name: "tls_interception", module: "M5", status: "ok" },
        { name: "path_mtu", module: "M3", status: "ok", value: { likely_mtu_bytes: 1500 } },
        { name: "stun", module: "M5", status: "ok" },
        { name: "udp_3478", module: "M4", status: entry.video === "blocked" ? "fail" : "ok" },
        { name: "udp_quality", module: "M1", status: quality,
          value: { packets_sent: 50, jitter_status: "ok", loss_status: quality } },
      ],
    },
  });
  expect(response.status()).toBe(202);
  const { slug } = await response.json() as { slug: string };
  await expect.poll(async () => {
    const report = await api.get(`/v1/reports/${slug}`);
    return (await report.json() as { status: string }).status;
  }, { timeout: 12_000 }).toBe("ready");
  return slug;
}

test.beforeAll(async ({ playwright }, testInfo) => {
  const api = await playwright.request.newContext({ baseURL: testInfo.project.use.baseURL });
  try {
    for (const entry of seed) {
      const slug = await addScan(api, entry);
      if (entry === seed[0]) homeReport = slug;
    }
  } finally {
    await api.dispose();
  }
});

test.afterAll(() => {
  if (!networkKeys.length) return;
  if (!networkKeys.every((key) => /^[a-f0-9]{64}$/.test(key))) throw new Error("Invalid fixture key");
  const fixtures = networkKeys.map((key) => `'${key}'`).join(", ");
  const query = `
    BEGIN;
    DELETE FROM scans WHERE network_id IN (
      SELECT id FROM networks WHERE network_key IN (${fixtures})
    );
    DELETE FROM networks WHERE network_key IN (${fixtures});
    COMMIT;
  `;
  const result = spawnSync("docker",
    ["compose", "exec", "-T", "postgres", "psql", "-U", "netpassport",
      "-d", "netpassport", "-v", "ON_ERROR_STOP=1", "-q"],
    { cwd: root, input: query, encoding: "utf8", timeout: 15_000 },
  );
  if (result.status !== 0) {
    throw new Error(`Failed to clean up dashboard fixtures: ${result.error ?? result.stderr}`);
  }
});

test("a shared report shows its verdict, score, and check details", async ({ page }) => {
  await page.goto(`/reports/${homeReport}`);
  await expect(page.getByRole("heading", { name: seed[0].name })).toBeVisible();
  const git = page.getByRole("article").filter({ hasText: "Git push over SSH" });
  await expect(git.getByText("Blocked", { exact: true })).toBeVisible();
  await expect(page.getByRole("meter", { name: "Network score" })).toHaveAttribute("value", "88");
  await page.locator("summary").filter({ hasText: "Transport" }).click();
  await expect(page.getByRole("heading", { name: "TCP 22" })).toBeVisible();
});

test("search opens the matching network and its crowd verdicts", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Network name or ASN").fill(seed[1].name);
  await page.getByRole("button", { name: "Search networks" }).click();
  await page.getByRole("link", { name: new RegExp(seed[1].name) }).click();
  await expect(page.getByRole("heading", { name: "Crowd verdicts" })).toBeVisible();
  const zoom = page.getByRole("listitem").filter({ has: page.getByRole("link", { name: "Zoom" }) });
  await expect(zoom.getByText("Risky", { exact: true })).toBeVisible();
});

test("the Zoom lookup shows the correct crowd result", async ({ page }) => {
  await page.goto("/does-it-work");
  await page.getByLabel("App", { exact: true }).selectOption("video_call");
  await page.getByLabel("Network name or ASN").fill(seed[0].name);
  await page.getByRole("button", { name: "Check app" }).click();
  const zoom = page.getByRole("article").filter({ hasText: `Zoom on ${seed[0].name}` });
  await expect(zoom.getByText("Likely to work")).toBeVisible();
  await expect(zoom.getByText("1 scan", { exact: true })).toBeVisible();
});

test("a bad report slug shows a friendly not-found page", async ({ page }) => {
  await page.goto("/reports/invalid-report");
  await expect(page.getByRole("heading", { name: "Report not found" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Search networks" })).toBeVisible();
});

test("the report fits a phone viewport", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`/reports/${homeReport}`);
  await expect(page.getByRole("heading", { name: seed[0].name })).toBeVisible();
  const fits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
  expect(fits).toBe(true);
});
