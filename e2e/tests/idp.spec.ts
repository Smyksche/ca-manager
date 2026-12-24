import { expect, test, type Page } from "@playwright/test";
import { apiPost, createRunningCA, deleteCA, login, unique } from "./helpers";

// Sign-in through real identity providers (Keycloak, OpenLDAP). Only runs with
// E2E_IDP=1 and the containers from e2e/idp/docker-compose.yml started.
test.skip(!process.env.E2E_IDP, "E2E_IDP not set (Keycloak/OpenLDAP missing)");

const keycloak = process.env.E2E_KEYCLOAK_URL ?? "http://localhost:18081";
const ldapsUrl = process.env.E2E_LDAPS_URL ?? "ldaps://localhost:18636";

async function logout(page: Page) {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
}

async function openNewProvider(page: Page, type: string) {
  await page.getByRole("link", { name: "Identity providers" }).click();
  await page.getByRole("button", { name: "Add provider" }).click();
  await page.getByRole("dialog", { name: "Add provider" }).getByRole("button", { name: new RegExp(`^${type}`) }).click();
}

test.describe.serial("identity providers", () => {
  test("OIDC with Keycloak: create, test, sign-in, no access without a group", async ({ page }) => {
    await login(page);
    await openNewProvider(page, "OpenID Connect");
    await page.getByLabel("Name", { exact: true }).fill("Keycloak");
    await page.getByLabel("Issuer URL").fill(`${keycloak}/realms/ca`);
    await page.getByLabel("Client ID").fill("ca-manager");
    await page.getByLabel("Client secret").fill("e2e-client-secret");
    await page.getByLabel("Administrators").fill("ca-admins");
    await page.getByRole("button", { name: "Run test" }).click();
    await expect(page.getByText("Discovery succeeded.")).toBeVisible();
    await page.getByRole("button", { name: "Create provider" }).click();
    await expect(page.getByText("Redirect URI", { exact: true })).toBeVisible();
    await expect(page.getByText(/\/api\/auth\/idp\/idp-[a-z0-9]+\/callback/)).toBeVisible();
    await logout(page);

    // alice is in ca-admins → administrator.
    await page.getByRole("link", { name: "Sign in with Keycloak" }).click();
    await page.locator("#username").fill("alice");
    await page.locator("#password").fill("alice-pass");
    await page.locator("#kc-login").click();
    await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Identity providers" })).toBeVisible();
    await page.getByRole("link", { name: /alice/ }).click();
    await expect(page.getByText("Keycloak (OpenID Connect)")).toBeVisible();
    await expect(page.getByText(/Your password, role and groups are managed by Keycloak/)).toBeVisible();
    await logout(page);

    // bob has no matching group → no access, error message on the login page.
    await page.context().clearCookies({ domain: "localhost" });
    await page.getByRole("link", { name: "Sign in with Keycloak" }).click();
    await page.locator("#username").fill("bob");
    await page.locator("#password").fill("bob-pass");
    await page.locator("#kc-login").click();
    await expect(page.getByText("Your account does not have access to CA Manager.")).toBeVisible();
    await expect(page).toHaveURL(/\/$/);
  });

  test("My SSH access: the User role gets a certificate", async ({ page, browser }) => {
    const adminPage = await browser.newPage();
    await login(adminPage);
    const caName = unique("E2E Access");
    const caId = await createRunningCA(adminPage.request, caName);
    await apiPost(adminPage.request, `/cas/${caId}/ssh/enable`);
    await apiPost(adminPage.request, `/cas/${caId}/provisioners`, {
      provisioner: {
        type: "OIDC",
        name: "keycloak",
        claims: { ssh: { enabled: true } },
        details: {
          OIDC: { clientId: "step", configurationEndpoint: `${keycloak}/realms/ca`, groups: ["ssh-users"], usernameClaim: "preferred_username" },
        },
      },
    });
    await adminPage.getByRole("link", { name: "Identity providers" }).click();
    await adminPage.getByRole("link", { name: "Keycloak" }).click();
    await adminPage.getByLabel("Users", { exact: true }).fill("ssh-users");
    const saved = adminPage.waitForResponse((r) => r.request().method() === "PUT" && r.url().includes("/api/idps/"));
    await adminPage.getByRole("button", { name: "Save" }).click();
    expect((await saved).ok()).toBeTruthy();

    // frank is only in ssh-users → “User” role, only sees his own access.
    await page.goto("/");
    await page.getByRole("link", { name: "Sign in with Keycloak" }).click();
    await page.locator("#username").fill("frank");
    await page.locator("#password").fill("frank-pass");
    await page.locator("#kc-login").click();
    await expect(page.getByRole("heading", { name: "My SSH access" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Certificate authorities" })).toHaveCount(0);
    await page.goto(`/cas/${caId}`);
    await expect(page).toHaveURL(/\/ssh$/);
    const card = page.getByRole("region", { name: caName });
    await expect(card.getByText("Signs in to the server as frank")).toBeVisible();

    // Own key from a file: the certificate is named to match.
    const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f frank@laptop";
    await card.getByRole("button", { name: "Get certificate" }).click();
    const dialog = page.getByRole("dialog", { name: "Get SSH certificate" });
    const upload = (name: string, text: string) =>
      dialog.locator("input[type=file]").setInputFiles({ name, mimeType: "text/plain", buffer: Buffer.from(text) });
    await upload("id_work", "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret");
    await expect(dialog.getByText("This is a private key.", { exact: false })).toBeVisible();
    await upload("id_work.pub", key);
    await expect(dialog.getByLabel("Public key")).toHaveValue(key);
    await dialog.getByRole("button", { name: "Get certificate" }).click();
    const done = page.getByRole("dialog", { name: "Your SSH certificate" });
    await expect(done.getByText("id_work-cert.pub", { exact: true })).toBeVisible();
    const download = page.waitForEvent("download");
    await done.getByRole("button", { name: "Download" }).click();
    expect((await download).suggestedFilename()).toBe("id_work-cert.pub");
    await done.getByRole("button", { name: "Done" }).click();
    await expect(card.getByRole("row", { name: /Valid/ }).getByRole("button", { name: "Revoke" })).toHaveCount(1);

    // New key: the private key is shown once.
    await card.getByRole("button", { name: "Get certificate" }).click();
    await expect(dialog.getByLabel("Public key")).toHaveValue(/^ssh-ed25519 AAAA/);
    await dialog.getByRole("radio", { name: "Generate new key" }).click();
    await dialog.getByRole("button", { name: "Get certificate" }).click();
    await expect(done.getByText("only once")).toBeVisible();
    await expect(done.getByRole("group", { name: "Private key" }).getByText("id_frank")).toBeVisible();
    await done.getByRole("button", { name: "Done" }).click();

    // Old sign-in: no new certificate, one click signs in again.
    await page.route("**/api/me/ssh", async (route) => {
      const res = await route.fetch();
      await route.fulfill({ response: res, json: { ...(await res.json()), fresh: false } });
    });
    await page.reload();
    await expect(card.getByRole("button", { name: "Get certificate" })).toBeDisabled();
    await page.unroute("**/api/me/ssh");
    await page.getByRole("button", { name: "Sign in again" }).click();
    await expect(card.getByRole("button", { name: "Get certificate" })).toBeEnabled();
    await expect(page).toHaveURL(/\/ssh$/);

    // Revoke.
    const revoke = card.getByRole("button", { name: "Revoke" });
    await expect(revoke).toHaveCount(2);
    await revoke.first().click();
    await page.getByRole("dialog", { name: "Revoke SSH certificate" }).getByRole("button", { name: "Revoke permanently" }).click();
    await expect(revoke).toHaveCount(1);
    await expect(card.getByText("Revoked", { exact: true })).toHaveCount(1);

    // The user administration shows the person and role.
    await adminPage.getByRole("link", { name: "Users", exact: true }).click();
    await expect(adminPage.getByLabel("Role of frank")).toHaveValue("user");
    await deleteCA(adminPage.request, caId, caName);
    await adminPage.close();
  });

  test("LDAPS with OpenLDAP: test with groups, sign-in as admin and viewer", async ({ page }) => {
    await login(page);
    await openNewProvider(page, "LDAP");
    await page.getByLabel("Name", { exact: true }).fill("Directory");
    await page.getByRole("button", { name: "OpenLDAP / FreeIPA" }).click();
    await page.getByLabel("Server URL").fill(ldapsUrl);
    await page.getByLabel("Service account bind DN").fill("cn=readonly,dc=example,dc=com");
    await page.getByLabel("Service account password").fill("readonly-pass");
    await page.getByLabel("Base DN", { exact: true }).fill("ou=people,dc=example,dc=com");
    await page.getByRole("radio", { name: "memberOf attribute" }).click();
    await page.getByLabel("Do not verify certificate").check(); // self-signed test certificate
    await page.getByLabel("Administrators").fill("ca-admins");
    await page.getByLabel("Viewers", { exact: true }).fill("cn=ca-viewers,ou=groups,dc=example,dc=com");

    await page.getByLabel("Username (optional)").fill("carol");
    await page.getByRole("button", { name: "Run test" }).click();
    await expect(page.getByText("User found.")).toBeVisible();
    await expect(page.getByText("cn=ca-admins,ou=groups,dc=example,dc=com")).toBeVisible();
    await page.getByRole("button", { name: "Create provider" }).click();
    await expect(page.getByText("Saved (encrypted).")).toBeVisible();
    await logout(page);

    await login(page, "carol", "carol-pass");
    await expect(page.getByRole("link", { name: "Identity providers" })).toBeVisible();
    await logout(page);

    await login(page, "dave", "dave-pass");
    await expect(page.getByText("Viewer · read-only")).toBeVisible();
    await logout(page);

    // Wrong password and user without a group.
    await page.getByLabel("Username").fill("carol");
    await page.getByLabel("Password", { exact: true }).fill("wrong");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByText("Incorrect username or password.")).toBeVisible();
    await page.getByLabel("Username").fill("erin");
    await page.getByLabel("Password", { exact: true }).fill("erin-pass");
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByText("Your account does not have access to CA Manager.")).toBeVisible();

    // The user list shows the source.
    await login(page);
    await page.getByRole("link", { name: "Users", exact: true }).click();
    await expect(page.getByRole("row", { name: /carol.*Directory/ })).toBeVisible();
    await expect(page.getByRole("row", { name: /alice.*Keycloak/ })).toBeVisible();
  });
});
