import { test, expect } from '@playwright/test';
import { startServer, stopServer, getAdminToken, BASE_URL, ADMIN_USERNAME, ADMIN_PASSWORD } from '../server-manager';

test.beforeAll(() => startServer());
test.afterAll(() => stopServer());

test('only inactive custom clients can be deleted after confirming their exact ID', async ({ page, request }) => {
  const headers = { Authorization: `Bearer ${await getAdminToken()}` };
  const api = `${BASE_URL}/admin/api/clients`;
  const id = 'client-to-remove';
  const created = await request.post(api, { headers, data: {
    client_id: id, client_name: 'Sample App', client_type: 'public', redirect_uris: [`${BASE_URL}/callback`],
  } });
  expect(created.status()).toBe(201);
  const disable = (client: string) => request.put(`${api}/${client}`, { headers, data: { is_active: false } });
  expect((await disable('autentico-account')).status()).toBe(200);

  await page.goto(`${BASE_URL}/admin/clients`);
  await page.waitForURL('**/oauth2/authorize**');
  await page.fill('#username', ADMIN_USERNAME);
  await page.fill('#password', ADMIN_PASSWORD);
  await page.click('button[type="submit"]');
  await page.waitForURL(`${BASE_URL}/admin/clients`);

  const menu = (client: string) => page.getByRole('button', { name: `More actions for ${client}`, exact: true });
  for (const client of ['autentico-admin', 'autentico-account', id]) {
    await menu(client).click();
    await expect(page.getByRole('menuitem')).toHaveText(['View details']);
    await page.keyboard.press('Escape');
  }

  const row = page.getByRole('row').filter({ hasText: id });
  await row.getByRole('button', { name: 'Edit client', exact: true }).click();
  const editor = page.getByRole('dialog', { name: 'Edit Client: Sample App' });
  await editor.getByText('Active', { exact: true }).click();
  await editor.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(row).toContainText('Inactive');

  const openDelete = async () => {
    await menu(id).click();
    await page.getByRole('menuitem', { name: 'Delete permanently' }).click();
  };
  await openDelete();
  const dialog = page.getByRole('dialog', { name: /Permanently delete .*Sample App/ });
  const input = dialog.getByRole('textbox', { name: `Type ${id} to confirm` });
  const confirm = dialog.getByRole('button', { name: 'Delete permanently' });
  await expect(confirm).toBeDisabled();
  await input.fill('Sample App');
  await expect(confirm).toBeDisabled();
  await input.fill(id);
  await expect(confirm).toBeEnabled();
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  expect((await request.get(`${api}/${id}`, { headers })).status()).toBe(200);

  await openDelete();
  await expect(input).toHaveValue('');
  await input.fill(id);
  await confirm.click();
  await expect(row).toHaveCount(0);
  expect((await request.get(`${api}/${id}`, { headers })).status()).toBe(404);
});
