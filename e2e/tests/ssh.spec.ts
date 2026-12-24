import { generateKeyPairSync } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { createRunningCA, deleteCA, login, openTab, unique } from "./helpers";

// SSH CA: enable it for an existing CA, issue and revoke user and host
// certificates and download the revocation list (KRL).
test.describe.configure({ mode: "serial" });

const caName = unique("E2E SSH");
let page: Page;
let caId: string;

/** Public Ed25519 key in OpenSSH format. */
function sshPublicKey(): string {
  const { publicKey } = generateKeyPairSync("ed25519");
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url");
  const str = (b: Buffer) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length);
    return Buffer.concat([len, b]);
  };
  const blob = Buffer.concat([str(Buffer.from("ssh-ed25519")), str(raw)]);
  return `ssh-ed25519 ${blob.toString("base64")} host@e2e`;
}

test.beforeAll(async ({ browser }) => {
  page = await browser.newPage();
  await login(page);
  caId = await createRunningCA(page.request, caName);
});

test.afterAll(async () => {
  await deleteCA(page.request, caId, caName);
  await page.close();
});

test("enable SSH for an existing CA", async () => {
  await page.goto(`/cas/${caId}`);
  await openTab(page, "SSH");
  await expect(page.getByText("SSH is not enabled for this CA")).toBeVisible();
  await page.getByRole("button", { name: "Enable SSH" }).click();
  await page.getByRole("dialog", { name: "Enable SSH" }).getByRole("button", { name: "Enable and restart" }).click();

  await expect(page.getByRole("heading", { name: "User CA" })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(/^ssh-ed25519 AAAA/).first()).toBeVisible();
  await expect(page.getByText(/^@cert-authority /)).toBeVisible();
  await expect(page.getByText("TrustedUserCAKeys /etc/ssh/ssh_user_ca.pub", { exact: false })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No SSH certificates yet" })).toBeVisible();

  // Call of the setup script with the Keycloak details.
  await page.getByRole("radio", { name: "Keycloak users" }).click();
  await page.getByLabel("Keycloak address").fill("https://kc.e2e.test");
  await page.getByLabel("Realm").fill("company");
  await page.getByLabel("Group with sudo (optional)").fill("server-admins");
  const command = page.getByText("sudo bash setup.sh", { exact: false });
  await expect(command).toContainText("--keycloak https://kc.e2e.test");
  await expect(command).toContainText("--group ssh-users");
  await expect(command).toContainText("--sudo-group server-admins");
  await expect(command).toContainText(/--ca-key 'ssh-ed25519 [A-Za-z0-9+/=]+'/);
  const script = await page.request.get(`/api/public/cas/${caId}/ssh/setup.sh`, { headers: { Cookie: "" } });
  expect(script.status()).toBe(200);
  expect(await script.text()).toMatch(/^#!\/usr\/bin\/env bash\n/);
  await page.getByRole("radio", { name: "Existing accounts" }).click();

  // The public key is available without signing in.
  const res = await page.request.get(`/api/public/cas/${caId}/ssh/user_ca.pub`, { headers: { Cookie: "" } });
  expect(res.status()).toBe(200);
  expect(await res.text()).toMatch(/^ssh-ed25519 AAAA/);
});

test("issue a user certificate with a generated key", async () => {
  await page.getByRole("button", { name: "Issue SSH certificate" }).click();
  const dialog = page.getByRole("dialog", { name: "Issue SSH certificate" });
  await dialog.getByLabel("Usernames (principals)").fill("alice\nroot");
  await dialog.getByLabel("Key ID").fill("alice@e2e.test");
  await dialog.getByLabel("Passphrase (optional)").fill("e2e-passphrase");
  await dialog.getByLabel("Lifetime", { exact: true }).fill("8");
  await dialog.getByRole("button", { name: "Issue", exact: true }).click();

  const done = page.getByRole("dialog", { name: "SSH certificate issued" });
  await expect(done.getByText("User certificate for")).toBeVisible();
  await expect(done.getByText("encrypted with the passphrase you entered")).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    done.getByRole("group", { name: "Certificate" }).getByRole("button", { name: "Download" }).click(),
  ]);
  expect(download.suggestedFilename()).toBe("id_alice_e2e.test-cert.pub");
  await expect(done.getByText("ssh -i ~/.ssh/id_alice_e2e.test alice@server")).toBeVisible();
  await done.getByRole("button", { name: "Done" }).click();

  const row = page.getByRole("row", { name: /alice@e2e\.test/ });
  await expect(row).toBeVisible();
  await expect(row.getByText("alice, root")).toBeVisible();
  await expect(row.getByText(/[78] h left/)).toBeVisible();
});

test("issue a host certificate for an existing key", async () => {
  await page.getByRole("button", { name: "Issue SSH certificate" }).click();
  const dialog = page.getByRole("dialog", { name: "Issue SSH certificate" });
  await dialog.getByRole("radio", { name: "Host" }).click();
  await dialog.getByLabel("Hostnames (principals)").fill("web1.e2e.test\n10.0.0.7");
  await expect(dialog.getByRole("radio", { name: "Own public key" })).toHaveAttribute("aria-checked", "true");
  await dialog.getByLabel("Public key").fill(sshPublicKey());
  await dialog.getByRole("button", { name: "Issue", exact: true }).click();

  const done = page.getByRole("dialog", { name: "SSH certificate issued" });
  await expect(done.getByText("Host certificate for")).toBeVisible();
  await expect(done.getByText("Private key")).toHaveCount(0);
  await done.getByRole("button", { name: "Done" }).click();

  await page.getByLabel("Type").selectOption("host");
  await expect(page.getByRole("row", { name: /web1\.e2e\.test/ })).toBeVisible();
  await expect(page.getByRole("row", { name: /alice@e2e\.test/ })).toHaveCount(0);
  await page.getByLabel("Type").selectOption("");
});

test("revoke a user certificate, revocation list contains it", async () => {
  const before = await page.request.get(`/api/public/cas/${caId}/ssh/revoked_keys.krl`);
  expect(before.status()).toBe(200);
  const empty = await before.body();
  expect(empty.subarray(0, 6).toString()).toBe("SSHKRL");

  await page.getByRole("button", { name: "alice@e2e.test" }).click();
  const detail = page.getByRole("dialog", { name: "SSH certificate", exact: true });
  await expect(detail.getByText("User CA (ssh-ed25519)")).toBeVisible();
  await expect(detail.getByText(/^ssh-ed25519-cert-v01@openssh\.com /)).toBeVisible();
  await detail.getByRole("button", { name: "Revoke" }).click();
  const revoke = page.getByRole("dialog", { name: "Revoke SSH certificate" });
  await revoke.getByLabel("Reason").selectOption({ label: "Key compromised" });
  await revoke.getByRole("button", { name: "Revoke permanently" }).click();

  await expect(page.getByText("was revoked")).toBeVisible();
  const row = page.getByRole("row", { name: /alice@e2e\.test/ });
  await expect(row.getByText("Revoked", { exact: true }).filter({ visible: true })).toBeVisible();

  const after = await page.request.get(`/api/public/cas/${caId}/ssh/revoked_keys.krl`);
  expect((await after.body()).length).toBeGreaterThan(empty.length);
});

test("audit log shows the SSH actions", async () => {
  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByText("SSH enabled").first()).toBeVisible();
  await expect(page.getByText("SSH certificate issued").first()).toBeVisible();
  await expect(page.getByText("SSH certificate revoked").first()).toBeVisible();
});
