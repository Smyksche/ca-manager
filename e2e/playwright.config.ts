import { randomBytes } from "node:crypto";
import { rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { defineConfig, devices } from "@playwright/test";

// Two modes:
// - E2E_MANAGER_BIN: starts this program with a fresh data directory and
//   creates the admin through bootstrap variables (Linux only, used by CI).
// - against a running instance (e.g. Docker): set E2E_BASE_URL, E2E_ADMIN_USER
//   and E2E_ADMIN_PASSWORD; no server is started in that case.
//
// The values end up in process.env so that worker processes see the same ones.
const external = !!process.env.E2E_BASE_URL;
process.env.E2E_ADMIN_USER ??= "admin";
process.env.E2E_ADMIN_PASSWORD ??= "e2e-" + randomBytes(12).toString("hex");
const port = Number(process.env.E2E_PORT ?? 18080);
process.env.E2E_BASE_URL ??= `http://127.0.0.1:${port}`;

// Fresh data directory per run; leftovers of earlier runs are only removed in
// the main process (before the variable is set).
if (!process.env.E2E_DATA_DIR) {
  const base = join(import.meta.dirname, ".data");
  rmSync(base, { recursive: true, force: true, maxRetries: 3 });
  process.env.E2E_DATA_DIR = join(base, String(Date.now()));
}
const manager = process.env.E2E_MANAGER_BIN;
if (!external && !manager) {
  throw new Error("Set E2E_BASE_URL (running instance) or E2E_MANAGER_BIN (program), see AGENTS.md.");
}

export default defineConfig({
  testDir: "./tests",
  // The tests share one server; each file creates its own CAs.
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  timeout: 60_000,
  expect: { timeout: 15_000 },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : [["list"]],
  use: {
    baseURL: process.env.E2E_BASE_URL,
    locale: "en-US",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: external
    ? undefined
    : {
        command: `"${resolve(manager!)}" serve --addr 127.0.0.1:${port} --data-dir "${process.env.E2E_DATA_DIR}"`,
        url: `${process.env.E2E_BASE_URL}/api/health`,
        reuseExistingServer: false,
        timeout: 30_000,
        stdout: "ignore",
        stderr: "pipe",
        env: {
          CA_MANAGER_BOOTSTRAP_ADMIN_USER: process.env.E2E_ADMIN_USER,
          CA_MANAGER_BOOTSTRAP_ADMIN_PASSWORD: process.env.E2E_ADMIN_PASSWORD,
          CA_MANAGER_CA_PORTS: "19100-19199",
          CA_MANAGER_CA_BIND_HOST: "127.0.0.1",
          CA_MANAGER_LOG_LEVEL: "warn",
          CA_MANAGER_PUBLIC_URL: process.env.E2E_BASE_URL,
        },
      },
});
