import { expect, test } from "@playwright/test";
import { apiPost, createRunningCA, deleteCA, login, openTab, unique } from "./helpers";

// Viewers see everything but must not change anything.
test("viewer: can read, cannot change", async ({ browser }) => {
  const adminPage = await browser.newPage();
  await login(adminPage);
  const caName = unique("E2E Roles");
  const caId = await createRunningCA(adminPage.request, caName);
  await apiPost(adminPage.request, `/cas/${caId}/certificates`, { commonName: "viewer.e2e.test", sans: ["viewer.e2e.test"] });

  // Create a viewer through the UI.
  const viewerName = `reader${Date.now().toString(36)}`;
  const viewerPassword = `pw-${crypto.randomUUID()}`;
  await adminPage.getByRole("link", { name: "Users", exact: true }).click();
  await adminPage.getByRole("button", { name: "Create user" }).click();
  const dialog = adminPage.getByRole("dialog", { name: "Create user" });
  await dialog.getByLabel("Username").fill(viewerName);
  await dialog.getByLabel("Password").fill(viewerPassword);
  await dialog.getByLabel("Role").selectOption("viewer");
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(adminPage.getByText(viewerName)).toBeVisible();

  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await login(page, viewerName, viewerPassword);
  await expect(page.getByRole("link", { name: "Users", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Audit log" })).toHaveCount(0);

  await page.getByRole("link", { name: "Certificate authorities" }).click();
  await expect(page.getByRole("button", { name: "Create CA" })).toHaveCount(0);
  await page.getByRole("link", { name: caName }).click();
  await expect(page.getByRole("button", { name: "Stop" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Administration" })).toHaveCount(0);

  await openTab(page, "Certificates");
  await expect(page.getByRole("row", { name: /viewer\.e2e\.test/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "Issue certificate" })).toHaveCount(0);
  await page.getByRole("button", { name: "viewer.e2e.test" }).click();
  const detail = page.getByRole("dialog", { name: "Certificate", exact: true });
  await expect(detail.getByText("-----BEGIN CERTIFICATE-----", { exact: false })).toBeVisible();
  await expect(detail.getByRole("button", { name: "Revoke" })).toHaveCount(0);

  // The API rejects changes as well.
  const res = await page.request.post(`/api/cas/${caId}/certificates`, {
    headers: { "X-Requested-With": "ca-manager" },
    data: { sans: ["x.e2e.test"] },
  });
  expect(res.status()).toBe(403);

  await ctx.close();
  await deleteCA(adminPage.request, caId, caName);
  await adminPage.close();
});
