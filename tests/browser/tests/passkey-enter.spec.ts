import { test, expect } from "@playwright/test";
import {
  startServer, stopServer, getAdminToken, updateSettings,
  BASE_URL, ADMIN_USERNAME, ADMIN_PASSWORD, TIMEOUT,
} from "../server-manager";

let adminToken: string;

test.beforeAll(async () => {
  await startServer();
  adminToken = await getAdminToken();
});
test.afterAll(() => stopServer());

for (const mode of ["username_first", "discoverable", "conditional", "passkey_only"]) {
  test(`passkey-only Enter completes ${mode} login without a password POST`, async ({ page }) => {
    await updateSettings(adminToken, {
      auth_mode: "passkey_only", passkey_login_mode: "username_first",
      allow_self_signup: "true",
    });
    // Exercise explicit Enter, rather than letting autofill authenticate on page load.
    await page.addInitScript(() => {
      PublicKeyCredential.isConditionalMediationAvailable = async () => false;
    });
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", transport: "internal", hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true,
      },
    });
    const username = `enter_${mode}`;
    await page.goto(`${BASE_URL}/account/`);
    await page.getByText("Create account", { exact: true }).click();
    await page.locator("#username").fill(username);
    await page.locator('button[type="submit"]').click();
    await expect(page.getByTestId("account-dashboard")).toBeVisible({ timeout: TIMEOUT });
    await page.getByTestId("sign-out").click();
    await page.waitForURL("**/oauth2/logout**");

    await updateSettings(adminToken, { passkey_login_mode: mode });
    const passwordPosts: string[] = [];
    page.on("request", request => {
      if (request.method() === "POST" && new URL(request.url()).pathname === "/oauth2/login") {
        passwordPosts.push(request.url());
      }
    });
    await page.goto(`${BASE_URL}/account/`);
    await expect(page.locator("#passkey-login-btn")).toBeVisible();
    await expect(page.locator("#password")).toHaveCount(0);
    const beginPath = mode === "username_first" ? "/passkey/login/begin" : "/passkey/discoverable/begin";
    const begin = page.waitForRequest(request => new URL(request.url()).pathname.endsWith(beginPath));
    if (mode === "passkey_only") {
      await page.locator("#passkey-login-btn").press("Enter");
    } else {
      await page.locator("#username").fill(username);
      await page.locator("#username").press("Enter");
    }
    await begin;
    await expect(page.getByTestId("account-dashboard")).toBeVisible({ timeout: TIMEOUT });
    expect(passwordPosts).toEqual([]);
    await cdp.detach();
  });
}

for (const mode of ["discoverable", "conditional"]) {
  test(`passkey-only ${mode} Enter reports cancellation without falling back to password login`, async ({ page }) => {
    await updateSettings(adminToken, { auth_mode: "passkey_only", passkey_login_mode: mode });
    await page.addInitScript(() => {
      PublicKeyCredential.isConditionalMediationAvailable = async () => true;
      navigator.credentials.get = async (options) => {
        if (options?.mediation === "conditional") {
          document.documentElement.dataset.conditionalPending = "true";
          return new Promise((_, reject) => {
            options.signal?.addEventListener("abort", () => {
              document.documentElement.dataset.conditionalAborted = "true";
              reject(new DOMException("Aborted", "AbortError"));
            });
          });
        }
        throw new DOMException("Cancelled", "NotAllowedError");
      };
    });
    const passwordPosts: string[] = [];
    page.on("request", request => {
      if (request.method() === "POST" && new URL(request.url()).pathname === "/oauth2/login") passwordPosts.push(request.url());
    });
    await page.goto(`${BASE_URL}/account/`);
    if (mode === "conditional") {
      await expect(page.locator("html")).toHaveAttribute("data-conditional-pending", "true");
    }
    await page.locator("#username").fill("cancelled_user");
    await page.locator("#username").press("Enter");
    await expect(page.locator("#login-error")).toHaveText("Passkey cancelled or not available.");
    expect(passwordPosts).toEqual([]);
    if (mode === "conditional") {
      await expect(page.locator("html")).toHaveAttribute("data-conditional-aborted", "true");
    }
  });
}

for (const authMode of ["password", "password_and_passkey"]) {
  test(`Enter still submits password login in ${authMode} mode`, async ({ page }) => {
    await updateSettings(adminToken, { auth_mode: authMode, passkey_login_mode: "username_first" });
    await page.goto(`${BASE_URL}/account/`);
    await page.locator("#username").fill(ADMIN_USERNAME);
    await page.locator("#password").fill(ADMIN_PASSWORD);
    const submitted = page.waitForRequest(request => request.method() === "POST" && new URL(request.url()).pathname === "/oauth2/login");
    await page.locator("#password").press("Enter");
    await submitted;
    await expect(page.getByTestId("account-dashboard")).toBeVisible({ timeout: TIMEOUT });
  });
}
