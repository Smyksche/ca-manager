import { expect, test } from "@playwright/test";
import { admin, login } from "./helpers";

test("without signing in, every page leads to the login page", async ({ page }) => {
  await page.goto("/cas");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
});

test("wrong password is rejected", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Username").fill(admin.username);
  await page.getByLabel("Password", { exact: true }).fill("definitely-wrong");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
});

test("sign in and sign out", async ({ page }) => {
  await login(page);
  await expect(page.getByRole("link", { name: "Certificate authorities" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  // After signing out, the session is invalid.
  const me = await page.request.get("/api/auth/me");
  expect(me.status()).toBe(401);
});
