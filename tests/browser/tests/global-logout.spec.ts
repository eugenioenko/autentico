import { test, expect } from "@playwright/test";
import { startServer, stopServer, ADMIN_USERNAME, ADMIN_PASSWORD } from "../server-manager";

test.beforeAll(() => startServer());
test.afterAll(() => stopServer());

test("an admin can opt into global logout and the user can cancel or confirm", async ({ page }) => {
  await page.goto("/admin/settings");
  await page.fill("#username", ADMIN_USERNAME);
  await page.fill("#password", ADMIN_PASSWORD);
  await page.click('button[type="submit"]');
  await page.getByText("Sessions & Tokens", { exact: true }).click();
  const setting = page.locator('input[name="logout_all_sessions"]');
  await expect(setting).not.toBeChecked();
  await page.getByText("Sign out on all devices at logout", { exact: true }).click();
  await expect(setting).toBeChecked();
  const saved = page.waitForResponse(r => r.url().endsWith("/admin/api/settings") && r.request().method() === "PUT");
  await page.getByRole("button", { name: "Save All Settings" }).click();
  expect((await saved).status()).toBe(204);

  // Keep both choices reachable on a small phone.
  await page.setViewportSize({ width: 320, height: 568 });
  await page.goto("/oauth2/logout");
  await expect(page.getByRole("heading", { name: "Sign out on all devices?" })).toBeVisible();
  const cancel = page.getByRole("link", { name: "Cancel" });
  await expect(cancel).toBeInViewport({ ratio: 1 });
  await cancel.click();
  await page.setViewportSize({ width: 1280, height: 720 });
  await expect(page.getByTestId("account-dashboard")).toBeVisible();
  await page.getByTestId("sign-out").click();
  await page.getByRole("button", { name: "Sign out everywhere" }).click();
  await expect(page.getByText("You have been signed out on all devices.")).toBeVisible();
  await page.goto("/account/");
  await expect(page.locator("#username")).toBeVisible();
});
