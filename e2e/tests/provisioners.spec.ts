import { expect, test, type Page } from "@playwright/test";
import { createRunningCA, deleteCA, login, openTab, unique } from "./helpers";

// Provisioners, webhooks and policy through the UI.
test.describe.configure({ mode: "serial" });

const caName = unique("E2E Provisioner");
let page: Page;
let caId: string;

const row = (name: string) => page.getByRole("listitem").filter({ hasText: name });

test.beforeAll(async ({ browser }) => {
  page = await browser.newPage();
  await login(page);
  caId = await createRunningCA(page.request, caName);
  await page.goto(`/cas/${caId}`);
});

test.afterAll(async () => {
  await deleteCA(page.request, caId, caName);
  await page.close();
});

test("create and edit a JWK provisioner", async () => {
  await expect(page.getByRole("button", { name: "Policy", exact: true })).toBeVisible();
  await openTab(page, "Provisioners");
  await expect(row("acme").first()).toBeVisible();

  await page.getByRole("button", { name: "Create provisioner" }).click();
  const create = page.getByRole("dialog", { name: "Create provisioner" });
  await create.getByLabel("Name", { exact: true }).fill("team ops");
  await create.getByLabel("Default", { exact: true }).fill("12h");
  await create.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByText("Provisioner “team ops” created.")).toBeVisible();
  await expect(page.getByText("shown only once")).toBeVisible();
  await expect(row("team ops").getByText("Lifetime: default 12h")).toBeVisible();

  await row("team ops").getByRole("button", { name: "Edit" }).click();
  const edit = page.getByRole("dialog", { name: "Edit provisioner “team ops”" });
  await edit.getByLabel("Maximum", { exact: true }).fill("nonsense");
  await edit.getByRole("button", { name: "Save" }).click();
  await expect(edit.getByRole("alert")).toBeVisible();
  await edit.getByLabel("Maximum", { exact: true }).fill("24h");
  await edit.getByLabel("Disable renewal").check();
  await edit.getByRole("button", { name: "Save" }).click();
  await expect(edit).toBeHidden();
  await expect(row("team ops").getByText("Lifetime: default 12h, max. 24h")).toBeVisible();
});

test("ACME provisioner with custom challenges", async () => {
  await page.getByRole("button", { name: "Create provisioner" }).click();
  const create = page.getByRole("dialog", { name: "Create provisioner" });
  await create.getByLabel("Type").selectOption("ACME");
  await create.getByLabel("Name", { exact: true }).fill("internal");
  await create.getByLabel("http-01").uncheck();
  await create.getByLabel("tls-alpn-01").uncheck();
  await create.getByRole("button", { name: "Create", exact: true }).click();
  await expect(row("internal").getByText("Challenges: dns-01")).toBeVisible();
  // Every ACME provisioner shows its address.
  for (const name of ["acme", "internal"]) {
    const address = row(name).getByText(new RegExp(`^https://.+/acme/${name}/directory$`)).first();
    await expect(address).toBeVisible();
    await expect(row(name).first().getByRole("button", { name: "Copy" })).toBeVisible();
  }
});

test("create and delete a webhook", async () => {
  await row("team ops").getByRole("button", { name: "Webhooks" }).click();
  const dialog = page.getByRole("dialog", { name: "Webhooks for “team ops”" });
  await dialog.getByLabel("Name", { exact: true }).fill("check");
  await dialog.getByLabel("URL").fill("https://localhost:1/check");
  await dialog.getByLabel("Authentication").selectOption("bearer");
  await dialog.getByLabel("Token").fill("e2e-token");
  await dialog.getByRole("button", { name: "Add" }).click();
  await expect(dialog.getByText("shown only once")).toBeVisible();
  await expect(dialog.getByRole("listitem").getByText("Authorizing", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Delete" }).click();
  await expect(dialog.getByText("No webhooks yet.")).toBeVisible();
  await dialog.getByRole("button", { name: "Close" }).last().click();
});

test("policy restricts issuance", async () => {
  await openTab(page, "Policy");
  await expect(page.getByText("No policy is currently set")).toBeVisible();
  await page.getByLabel("DNS names").last().fill("*.denied.test");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Policy saved.")).toBeVisible();

  const issue = (name: string) =>
    page.request.post(`/api/cas/${caId}/certificates`, {
      headers: { "X-Requested-With": "ca-manager" },
      data: { commonName: name, sans: [name] },
    });
  expect((await issue("a.denied.test")).ok()).toBe(false);
  expect((await issue("a.allowed.test")).status()).toBe(201);

  await page.getByRole("button", { name: "Remove policy" }).click();
  await expect(page.getByText("Policy removed.")).toBeVisible();
  expect((await issue("a.denied.test")).status()).toBe(201);
});

test("SSHPOP and policy for SSH", async () => {
  await openTab(page, "Policy");
  await expect(page.getByRole("heading", { name: "SSH users" })).toHaveCount(0);
  const headers = { "X-Requested-With": "ca-manager" };
  expect((await page.request.post(`/api/cas/${caId}/ssh/enable`, { headers })).ok()).toBe(true);
  await page.reload();

  // The provisioner is created with the SSH CA; it can be deleted and created again.
  await openTab(page, "Provisioners");
  await row("sshpop").getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog", { name: "Delete provisioner" }).getByRole("button", { name: "Delete" }).click();
  await expect(row("sshpop")).toHaveCount(0);
  await page.getByRole("button", { name: "Create provisioner" }).click();
  const create = page.getByRole("dialog", { name: "Create provisioner" });
  await create.getByLabel("Type").selectOption("SSHPOP");
  await create.getByLabel("Name", { exact: true }).fill("hosts");
  await create.getByRole("button", { name: "Create", exact: true }).click();
  await expect(row("hosts").getByText("SSHPOP").first()).toBeVisible();

  await openTab(page, "Policy");
  await page.getByLabel("Allowed: Principals (usernames)").fill("alice");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Policy saved.")).toBeVisible();
  await expect(page.getByLabel("Allowed: Principals (usernames)")).toHaveValue("alice");
  const issue = async (type: string, name: string) =>
    (await page.request.post(`/api/cas/${caId}/ssh/certificates`, { headers, data: { type, principals: [name] } })).status();
  expect(await issue("user", "alice")).toBe(201);
  expect(await issue("user", "bob")).toBe(400);
  expect(await issue("host", "web1.test")).toBe(400);
  await page.getByRole("button", { name: "Remove policy" }).click();
  await expect(page.getByText("Policy removed.")).toBeVisible();
  expect(await issue("user", "bob")).toBe(201);
});

test("delete a provisioner, even while the CA is stopped", async () => {
  await page.getByRole("button", { name: "Stop" }).click();
  await expect(page.getByText("Stopped", { exact: true })).toBeVisible();
  await openTab(page, "Provisioners");
  await row("team ops").getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog", { name: "Delete provisioner" }).getByRole("button", { name: "Delete" }).click();
  await expect(row("team ops")).toHaveCount(0);
  await expect(row("internal").first()).toBeVisible();
});
