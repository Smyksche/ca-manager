import { expect, test, type Page } from "@playwright/test";
import { login, openTab, unique } from "./helpers";

// One continuous everyday workflow: create a CA, turn on the CRL, issue and
// revoke a certificate, archive and delete the CA.
test.describe.configure({ mode: "serial" });

const caName = unique("E2E CA");
let page: Page;

test.beforeAll(async ({ browser }) => {
  page = await browser.newPage();
  await login(page);
});

test.afterAll(async () => {
  await page.close();
});

test("create and start a CA through the form", async () => {
  await page.getByRole("link", { name: "Certificate authorities" }).click();
  await page.getByRole("button", { name: "Create CA" }).click();
  await expect(page.getByRole("heading", { name: "Create CA" })).toBeVisible();

  await page.getByLabel("Name", { exact: true }).fill(caName);
  await page.getByLabel("DNS names and IP addresses").fill("localhost, 127.0.0.1");
  await page.getByLabel("Start immediately").check();
  await page.getByRole("button", { name: "Create CA" }).click();

  await expect(page).toHaveURL(/\/cas\/ca-/, { timeout: 30_000 });
  await expect(page.getByRole("heading", { name: caName })).toBeVisible();
  await expect(page.getByText("The CA was created.")).toBeVisible();
  await expect(page.getByText("Running", { exact: true })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(/^https:\/\/localhost:\d+$/).first()).toBeVisible();
});

test("enable the CRL in the configuration and restart", async () => {
  await openTab(page, "Configuration");
  await page.getByLabel("Enable CRL").check();
  await page.getByLabel("Regenerate on every revocation").check();
  await page.getByLabel("Restart after saving").check();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Saved and restarted.")).toBeVisible({ timeout: 30_000 });
});

test("issue a certificate with a generated key", async () => {
  await openTab(page, "Certificates");
  await page.getByRole("button", { name: "Issue certificate" }).click();
  const dialog = page.getByRole("dialog", { name: "Issue certificate" });
  await dialog.getByLabel("Common name").fill("app.e2e.test");
  await dialog.getByLabel("Subject alternative names").fill("app.e2e.test\nwww.e2e.test\n10.20.30.40");
  await dialog.getByLabel("Lifetime", { exact: true }).fill("7");
  await dialog.getByRole("button", { name: "Issue", exact: true }).click();

  const done = page.getByRole("dialog", { name: "Certificate issued" });
  await expect(done.getByText("Issued for")).toBeVisible();
  await expect(done.getByText("only once")).toBeVisible();

  // Download the private key.
  const keyTile = done.getByRole("group", { name: "Private key" });
  const [download] = await Promise.all([page.waitForEvent("download"), keyTile.getByRole("button", { name: "Download" }).click()]);
  expect(download.suggestedFilename()).toBe("app.e2e.test.key");
  await done.getByRole("button", { name: "Done" }).click();

  const row = page.getByRole("row", { name: /app\.e2e\.test/ });
  await expect(row).toBeVisible();
  await expect(row.getByText("Valid", { exact: true }).filter({ visible: true })).toBeVisible();
  await expect(row.getByText(/[67] days left/)).toBeVisible();
});

test("search and details", async () => {
  await page.getByLabel("Search").fill("10.20.30.40");
  await expect(page.getByRole("row", { name: /app\.e2e\.test/ })).toBeVisible();
  await page.getByLabel("Search").fill("does-not-exist");
  await expect(page.getByText("No matches")).toBeVisible();
  await page.getByLabel("Search").fill("");

  await page.getByRole("button", { name: "app.e2e.test" }).click();
  const detail = page.getByRole("dialog", { name: "Certificate", exact: true });
  await expect(detail.getByText("app.e2e.test, www.e2e.test")).toBeVisible();
  await expect(detail.getByText("10.20.30.40")).toBeVisible();
  await expect(detail.getByText("-----BEGIN CERTIFICATE-----", { exact: false })).toBeVisible();
});

test("revoke a certificate, CRL contains the entry", async () => {
  const detail = page.getByRole("dialog", { name: "Certificate", exact: true });
  await detail.getByRole("button", { name: "Revoke" }).click();
  const revoke = page.getByRole("dialog", { name: "Revoke certificate" });
  await revoke.getByLabel("Reason").selectOption({ label: "Key compromised" });
  await revoke.getByLabel("Note (optional)").fill("E2E test");
  await revoke.getByRole("button", { name: "Revoke permanently" }).click();

  await expect(page.getByText("was revoked")).toBeVisible();
  const row = page.getByRole("row", { name: /app\.e2e\.test/ });
  await expect(row.getByText("Revoked", { exact: true }).filter({ visible: true })).toBeVisible();

  const crl = page.getByRole("region", { name: "Revocation list (CRL)" });
  await expect(crl.locator("dt", { hasText: "Entries" }).locator("xpath=following-sibling::dd")).toHaveText("1");
});

test("audit log shows issuance and revocation", async () => {
  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByText("Certificate issued").first()).toBeVisible();
  await expect(page.getByText("Certificate revoked").first()).toBeVisible();
  await page.goBack();
});

test("archive a CA and delete it permanently", async () => {
  await openTab(page, "Administration");
  await page.getByRole("button", { name: "Archive" }).click();
  await page.getByRole("dialog", { name: "Archive CA" }).getByRole("button", { name: "Archive" }).click();
  await expect(page.getByText("Archived", { exact: true }).first()).toBeVisible();

  await page.getByRole("button", { name: "Delete permanently" }).click();
  const del = page.getByRole("dialog", { name: "Delete CA permanently" });
  const confirm = del.getByRole("button", { name: "Delete permanently" });
  await expect(confirm).toBeDisabled();
  await del.getByRole("textbox").fill(caName);
  await confirm.click();

  await expect(page).toHaveURL(/\/cas$/);
  await expect(page.getByText(caName)).toHaveCount(0);
});
