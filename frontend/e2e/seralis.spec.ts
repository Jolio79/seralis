import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import path from "node:path";

const SHOTS = path.resolve(process.cwd(), "..", "docs", "screenshots");

async function checkAndShoot(page: Page, name: string): Promise<void> {
  const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag22aa"]).analyze();
  const severe = violations.filter((v) => v.impact === "critical" || v.impact === "serious");
  expect(severe, `${name}: ${JSON.stringify(severe)}`).toEqual([]);
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
}

test("the public demo, page by page, accessible and without console error", async ({ page }) => {
  const errors: string[] = [];
  page.on("console", (msg) => msg.type() === "error" && errors.push(msg.text()));
  page.on("pageerror", (err) => errors.push(err.message));
  const open = (name: string) => page.getByRole("button", { name, exact: true }).click();

  await page.goto("/");
  await expect(page.getByTestId("home-screen")).toBeVisible();
  await checkAndShoot(page, "home");

  await open("Open the sample audit");
  await page.getByText("Cleartext Telnet management enabled").first().click();
  await expect(page.getByText(/DRY-RUN ONLY \[SG-04\]/)).toBeVisible();
  await checkAndShoot(page, "dashboard");

  await page.getByRole("tab", { name: /topology/i }).first().click();
  await checkAndShoot(page, "topology");

  await open("Network map");
  await expect(page.getByTestId("e2e-preset-select")).toBeVisible();
  await checkAndShoot(page, "network-map");

  await open("Post-quantum");
  await expect(page.getByRole("button", { name: /Export CycloneDX 1.7/i })).toBeVisible();
  await checkAndShoot(page, "pqc");

  await open("Report & purge");
  await expect(page.getByText(/seralis verify signed_report.pdf/)).toBeVisible();
  await checkAndShoot(page, "report");

  await page.getByTestId("door-telecom").click();
  await expect(page.getByTestId("case-study-screen")).toContainText("113 min");
  await checkAndShoot(page, "case-study");

  await open("Link budget");
  await expect(page.getByTestId("link-budget-screen")).toContainText("25.55 dB");
  await checkAndShoot(page, "link-budget");

  await open("Core network");
  await expect(page.getByTestId("corenet-screen")).toBeVisible();
  await checkAndShoot(page, "core-network");

  await open("Monitoring & SLA");
  await expect(page.getByTestId("agent-sg04-verdict")).toBeVisible();
  await checkAndShoot(page, "monitoring");

  await page.getByTestId("door-security").click();
  await expect(page.getByText("Hardening Index (CIS + PQC)")).toBeVisible();
  await checkAndShoot(page, "host-hardening");

  await open("Authorised testing");
  await expect(page.getByTestId("method-screen")).toBeVisible();
  await checkAndShoot(page, "authorised-testing");

  expect(errors).toEqual([]);
});
