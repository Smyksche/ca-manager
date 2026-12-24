import { expect, type APIRequestContext, type Page } from "@playwright/test";

export const admin = {
  username: process.env.E2E_ADMIN_USER!,
  password: process.env.E2E_ADMIN_PASSWORD!,
};

/** Unique name per test run so that repeated runs against the same instance do not collide. */
export function unique(prefix: string): string {
  return `${prefix} ${Date.now().toString(36)}`;
}

export async function login(page: Page, username = admin.username, password = admin.password): Promise<void> {
  await page.goto("/");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
}

const headers = { "X-Requested-With": "ca-manager" };

/** API call with the page's session (for quick setup). */
export async function apiPost<T = unknown>(req: APIRequestContext, path: string, data?: unknown): Promise<T> {
  const res = await req.post(`/api${path}`, { headers, data });
  expect(res.ok(), `${path}: ${res.status()} ${await res.text()}`).toBeTruthy();
  return (res.status() === 204 ? undefined : await res.json()) as T;
}

/** Creates a running CA through the API and returns its ID. */
export async function createRunningCA(req: APIRequestContext, name: string): Promise<string> {
  const res = await apiPost<{ ca: { id: string } }>(req, "/cas", {
    name,
    description: "E2E",
    organization: "E2E",
    country: "DE",
    dnsNames: ["localhost", "127.0.0.1"],
    port: 0,
    keyType: "EC-P256",
    rootValidityDays: 3650,
    intermediateValidityDays: 1825,
    defaultCertHours: 24,
    maxCertHours: 2160,
    rootMode: "generate",
    acme: true,
    autostart: false,
    startNow: true,
  });
  return res.ca.id;
}

/** Archives and deletes a CA (cleanup). */
export async function deleteCA(req: APIRequestContext, id: string, name: string): Promise<void> {
  await req.post(`/api/cas/${id}/archive`, { headers });
  await req.delete(`/api/cas/${id}?confirm=${encodeURIComponent(name)}`, { headers });
}

export async function openTab(page: Page, name: string): Promise<void> {
  await page.getByRole("button", { name, exact: true }).click();
}
