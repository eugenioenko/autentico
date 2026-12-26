import { expect, test } from '@playwright/test';
import { ADMIN_PASSWORD, ADMIN_USERNAME, getAdminToken, startServer, stopServer } from '../server-manager';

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
  await expect(drawer.getByText(/phone numbers, birthdates and postal addresses.*cannot access the Admin UI/)).toBeVisible();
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
  await expect(drawer.getByText(/phone numbers, birthdates and postal addresses.*cannot access the Admin UI/)).toBeVisible();
  await drawer.getByLabel('Role', { exact: true }).click();
  await page.getByRole('option', { name: 'User', exact: true }).click();
  await drawer.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(row).toHaveCount(0);
  await page.getByLabel('Role', { exact: true }).click();
  await page.getByRole('option', { name: 'User', exact: true }).click();
  await expect(row.getByText('user', { exact: true })).toBeVisible();
});

test('demotion blocks Groups on navigation and reload without revoking directory reads', async ({ page, request }) => {
  const headers = { Authorization: 'Bearer ' + await getAdminToken() };
  const created = await request.post('/admin/api/users', {
    headers, data: { username: 'former-admin', password: 'Password123!', role: 'admin' },
  });
  expect(created.status()).toBe(201);
  const { data: user } = await created.json();

  await page.goto('/admin/groups');
  await page.fill('#username', user.username);
  await page.fill('#password', 'Password123!');
  const groups = page.waitForRequest(req => new URL(req.url()).pathname === '/admin/api/groups');
  await page.click('button[type=submit]');
  const authorization = await (await groups).headerValue('authorization');
  expect(authorization).toBeTruthy();
  await expect(page.getByRole('button', { name: 'Create Group' })).toBeVisible();
  // Finish admin-only requests before demotion so none can trigger a stray 403 redirect.
  const deletions = page.waitForResponse(res => new URL(res.url()).pathname === '/admin/api/deletion-requests');
  await page.getByRole('link', { name: 'Users', exact: true }).click();
  expect((await deletions).status()).toBe(200);
  await expect(page.getByRole('button', { name: 'Create User' })).toBeVisible();

  const demoted = await request.put('/admin/api/users/' + user.id, { headers, data: { role: 'directory' } });
  expect(demoted.status()).toBe(200);
  // A late 403 from the settings drawer must not be the reason access is denied.
  const groupRequests: string[] = [];
  page.on('request', req => {
    if (new URL(req.url()).pathname === '/admin/api/groups') groupRequests.push(req.url());
  });
  await page.getByRole('link', { name: 'Groups', exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/access-denied/);
  await page.goto('/admin/groups');
  await expect(page).toHaveURL(/\/admin\/access-denied/);

  expect(groupRequests).toEqual([]);
  const reader = { headers: { Authorization: authorization! } };
  expect((await request.get('/admin/api/groups', reader)).status()).toBe(200);
  expect((await request.get('/admin/api/settings', reader)).status()).toBe(403);
});

test('failed admin checks block the page and allow retry at the original URL', async ({ page }) => {
  let unavailable = true;
  await page.route('**/account/api/profile', route =>
    unavailable ? route.fulfill({ status: 503 }) : route.continue()
  );

  await page.goto('/admin/groups');
  await page.fill('#username', ADMIN_USERNAME);
  await page.fill('#password', ADMIN_PASSWORD);
  await page.click('button[type=submit]');

  const create = page.getByRole('button', { name: 'Create Group' });
  const retry = page.getByRole('button', { name: 'Try again' });
  async function recover() {
    await expect(retry).toBeVisible();
    await expect(page).toHaveURL(/\/admin\/groups$/);
    await expect(create).toHaveCount(0);
    unavailable = false;
    await retry.click();
    await expect(create).toBeVisible();
  }
  await recover();

  // A failed background check must also hide the previously authorized view.
  unavailable = true;
  await page.evaluate(() => window.dispatchEvent(new Event('visibilitychange')));
  await recover();
});
