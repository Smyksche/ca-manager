import { execFileSync, spawn } from "node:child_process";
import { expect, test } from "@playwright/test";
import { login, unique } from "./helpers";

// Remote CA server (ca-node). Two modes:
// - E2E_NODE_BIN: start the binary. E2E_NODE_PREFIX prepends a command, e.g.
//   "wsl.exe -d Ubuntu-24.04 --" if the binary is in WSL.
// - E2E_NODE_CONTAINER: running container that the manager reaches at
//   E2E_NODE_ADDRESS (see scripts/e2e-docker.ps1).
const bin = process.env.E2E_NODE_BIN;
const container = process.env.E2E_NODE_CONTAINER;
const prefix = (process.env.E2E_NODE_PREFIX ?? "").split(" ").filter(Boolean);
const port = Number(process.env.E2E_NODE_PORT ?? 19443);
const address = process.env.E2E_NODE_ADDRESS ?? `127.0.0.1:${port}`;
const dataDir = `/tmp/ca-node-e2e-${process.pid}`;

function run(...cmd: string[]): string {
  const [file, ...args] = [...prefix, ...cmd];
  return execFileSync(file, args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
}

const server = {
  start() {
    if (container) {
      run("docker", "start", container);
      return;
    }
    const args = ["serve", "--addr", `127.0.0.1:${port}`, "--data-dir", dataDir, "--ca-ports", "19200-19210", "--ca-bind-host", "127.0.0.1"];
    const [file, ...rest] = [...prefix, bin!, ...args];
    spawn(file, rest, { stdio: "ignore" }).unref();
  },
  stop() {
    if (container) run("docker", "stop", container);
    else run("pkill", "-f", `serve .*${dataDir} `);
  },
  code(): string {
    return (container ? run("docker", "exec", container, "ca-node", "pair") : run(bin!, "pair", "--data-dir", dataDir)).trim();
  },
};

test.describe("remote CA server", () => {
  test.skip(!bin && !container, "E2E_NODE_BIN or E2E_NODE_CONTAINER is not set");

  test.beforeAll(() => {
    if (!container) server.start();
  });
  test.afterAll(() => {
    if (container) return;
    try {
      server.stop();
    } catch {
      // no longer running
    }
    run("rm", "-rf", dataDir);
  });

  test("pair, run a CA, outage, remove", async ({ page }) => {
    test.setTimeout(150_000);
    const nodeName = unique("Site");
    const caName = unique("Remote CA");
    await login(page);

    await test.step("wrong code is rejected", async () => {
      await page.getByRole("link", { name: "CA servers" }).click();
      await expect(page.getByRole("row", { name: /Local/ })).toContainText("Connected");
      await page.getByRole("button", { name: "Pair CA server" }).click();
      await page.getByLabel("Name", { exact: true }).fill(nodeName);
      await page.getByLabel("Address").fill(address);
      await page.getByLabel("Pairing code").fill("abcd-efgh");
      await page.getByRole("button", { name: "Pair", exact: true }).click();
      await expect(page.getByRole("alert")).toContainText("pairing code is incomplete");
    });

    const row = page.getByRole("row", { name: new RegExp(nodeName) });
    await test.step("pair", async () => {
      await page.getByLabel("Pairing code").fill(server.code());
      await page.getByRole("button", { name: "Pair", exact: true }).click();
      await expect(row).toContainText("Connected");
      await expect(row).toContainText(address);
    });

    await test.step("create a CA on the remote server", async () => {
      await page.goto("/cas/new");
      await page.getByLabel("CA server").selectOption({ label: `${nodeName} (${address})` });
      await expect(page.getByLabel("DNS names and IP addresses")).toHaveValue(new RegExp(`^${address.split(":")[0]}`));
      await page.getByLabel("Name", { exact: true }).fill(caName);
      await page.getByRole("button", { name: "Create CA" }).click();
      await expect(page.getByText("The CA was created.")).toBeVisible();
      await expect(page.getByText("Running", { exact: true })).toBeVisible();
      await expect(page.getByText(`CA server ${nodeName}`)).toBeVisible();
    });
    const caUrl = page.url();

    await test.step("issue a certificate", async () => {
      const res = await page.request.post(`/api${new URL(caUrl).pathname}/certificates`, {
        headers: { "X-Requested-With": "ca-manager" },
        data: { commonName: "app.example.internal", sans: ["app.example.internal"], keyType: "EC-P256" },
      });
      expect(res.status(), await res.text()).toBe(201);
      await page.getByRole("button", { name: "Certificates", exact: true }).click();
      await expect(page.getByText("app.example.internal").first()).toBeVisible();
    });

    await test.step("move to CA Manager and back", async () => {
      const move = async (target: string | RegExp, label: string) => {
        await page.getByRole("button", { name: "Administration", exact: true }).click();
        await page.getByRole("button", { name: "Move", exact: true }).click();
        const dialog = page.getByRole("dialog");
        const option = dialog.getByLabel("Target").locator("option", { hasText: target });
        await dialog.getByLabel("Target").selectOption(await option.getAttribute("value"));
        await expect(dialog.getByLabel("Port")).toHaveValue(/^\d+$/);
        await dialog.getByRole("button", { name: "Move", exact: true }).click();
        await expect(page.getByText(`The CA has moved: ${label}`)).toBeVisible({ timeout: 30_000 });
        await expect(page.getByText("Running", { exact: true })).toBeVisible();
        await page.getByRole("button", { name: "Certificates", exact: true }).click();
        await expect(page.getByText("app.example.internal").first()).toBeVisible();
      };
      await move(/^Local/, "Local");
      await expect(page.getByText(`CA server ${nodeName}`)).toHaveCount(0);
      await move(new RegExp(`^${nodeName}`), nodeName);
      await expect(page.getByText(`CA server ${nodeName}`)).toBeVisible();
    });

    await test.step("interrupted move: offer to continue and cancel", async () => {
      const api = `**/api${new URL(caUrl).pathname}`;
      await page.route(api, async (route) => {
        const res = await route.fetch();
        const body = await res.json();
        body.ca.move = {
          phase: "copy",
          running: false,
          error: "connection lost",
          source: { id: "x", name: nodeName },
          target: { id: "local", name: "Local" },
        };
        await route.fulfill({ response: res, json: body });
      });
      await page.goto(caUrl);
      await expect(page.getByText(`Move interrupted: ${nodeName} → Local`)).toBeVisible();
      await expect(page.getByText("connection lost")).toBeVisible();
      await expect(page.getByRole("button", { name: "Stop" })).toHaveCount(0);
      await page.getByRole("button", { name: "Continue move" }).click();
      await expect(page.getByText("There is no unfinished move for this CA.")).toBeVisible();
      await expect(page.getByRole("button", { name: "Cancel move" })).toBeEnabled();
      await page.unroute(api);
    });

    await test.step("outage: the last known state stays visible", async () => {
      server.stop();
      await page.goto("/cas");
      const ca = page.getByRole("row", { name: new RegExp(caName) });
      await expect(ca).toContainText("CA server unreachable");
      await expect(ca).toContainText(nodeName);
      await expect(ca.getByRole("button", { name: "Start" })).toBeDisabled();
      await page.goto(caUrl);
      await expect(page.getByText(/is unreachable .*last known/)).toBeVisible();
    });

    await test.step("return with autostart", async () => {
      server.start();
      await page.goto("/cas");
      await expect(page.getByRole("row", { name: new RegExp(caName) }).getByText("Running", { exact: true })).toBeVisible({ timeout: 45_000 });
    });

    await test.step("remove the CA server", async () => {
      await page.goto("/nodes");
      await row.getByRole("button", { name: "Remove" }).click();
      const remove = page.getByRole("dialog").getByRole("button", { name: "Remove" });
      await expect(remove).toBeDisabled();
      await page.getByLabel(/to confirm/).fill(nodeName);
      await remove.click();
      await expect(page.getByText(`“${nodeName}” was removed.`)).toBeVisible();
      await expect(row).toHaveCount(0);
      await page.goto("/cas");
      await expect(page.getByRole("heading", { name: "Certificate authorities" })).toBeVisible();
      await expect(page.getByRole("row", { name: new RegExp(caName) })).toHaveCount(0);
    });

    await test.step("audit log", async () => {
      await page.goto("/audit");
      await page.getByLabel("Action").selectOption({ label: "CA servers" });
      await expect(page.getByRole("cell", { name: "CA server paired" }).first()).toBeVisible();
      await expect(page.getByRole("cell", { name: "CA server removed" }).first()).toBeVisible();
      await page.getByLabel("Action").selectOption({ label: "Certificate authorities" });
      await expect(page.getByRole("cell", { name: "CA moved" }).first()).toBeVisible();
    });
  });
});
