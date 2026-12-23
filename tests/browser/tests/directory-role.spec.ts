import { expect, test } from '@playwright/test';
import { ADMIN_PASSWORD, ADMIN_USERNAME, startServer, stopServer } from '../server-manager';

test.beforeAll(() => startServer());
test.afterAll(() => stopServer());

test('admins can assign and filter Directory, while directory users cannot open the Admin UI', async ({ page, browser }) => {
  await page.goto('/admin/users');
  await page.fill('#username', ADMIN_USERNAME);
  await page.fill('#password', ADMIN_PASSWORD);
  await page.click('button[type=submit]');
  await page.getByRole('button', { name: 'Create User' }).click();
  const drawer = page.getByRole('dialog');
  await drawer.getByLabel('Username').fill('directory-reader');
  await drawer.locator('input[type=password]').fill('Password123!');
  await drawer.getByLabel('Email', { exact: true }).fill('reader@example.com');
  await drawer.getByLabel('Role', { exact: true }).click();
  await page.getByRole('option', { name: 'Directory' }).click();
  await expect(drawer.getByText(/cannot access the Admin UI/)).toBeVisible();
  await drawer.getByRole('button', { name: 'Create', exact: true }).click();

  const row = page.getByRole('row').filter({ hasText: 'reader@example.com' });
  await expect(row.getByText('directory', { exact: true })).toBeVisible();
  await page.getByLabel('Role', { exact: true }).click();
  await page.getByRole('option', { name: 'Directory' }).click();
  await expect(page.getByRole('row').filter({ hasText: 'admin@test.com' })).toHaveCount(0);
  await expect(row).toBeVisible();

  const context = await browser.newContext();
  const reader = await context.newPage();
  await reader.goto(page.url());
  await reader.fill('#username', 'directory-reader');
  await reader.fill('#password', 'Password123!');
  await reader.click('button[type=submit]');
  await expect(reader).toHaveURL(/\/admin\/access-denied/);
  await expect(reader.getByText('Your account does not have administrator privileges.')).toBeVisible();
  await context.close();

  await row.getByRole('button', { name: 'Edit user' }).click();
  await expect(drawer.getByText(/cannot access the Admin UI/)).toBeVisible();
  await drawer.getByLabel('Role', { exact: true }).click();
  await page.getByRole('option', { name: 'User', exact: true }).click();
  await drawer.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(row).toHaveCount(0);
  await page.getByLabel('Role', { exact: true }).click();
  await page.getByRole('option', { name: 'User', exact: true }).click();
  await expect(row.getByText('user', { exact: true })).toBeVisible();
});
