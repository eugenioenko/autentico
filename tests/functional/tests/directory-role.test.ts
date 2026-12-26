import { readFileSync } from 'node:fs';
import { beforeAll, expect, it } from 'vitest';
import {
  BASE_URL, OAUTH_URL, getAdminToken, getResponse, obtainAuthCodeSession,
  obtainTokenViaAuthCode, postForm, postFormBasic, postJSON, putJSON,
} from '../helpers';

const api = BASE_URL + '/admin/api';
const password = 'Password123!';
let admin: string;
let directory: string;
let regular: string;
let memberID: string;
let groupID: string;

beforeAll(async () => {
  admin = await getAdminToken();
  for (const [username, role] of [['reader', 'directory'], ['alice', 'user'], ['bobby', 'user']]) {
    const created = await postJSON(api + '/users', { username, password, role, email: username + '@example.com' }, admin);
    expect(created.status).toBe(201);
    const { data } = await created.json();
    expect(data.role).toBe(role);
    if (username === 'alice') memberID = data.id;
  }
  expect((await putJSON(api + '/users/' + memberID, {
    given_name: 'Alice', family_name: 'Lovelace', is_email_verified: true,
  }, admin)).status).toBe(200);
  const group = await postJSON(api + '/groups', { name: 'app_users', description: 'Invitees' }, admin);
  expect(group.status).toBe(201);
  groupID = (await group.json()).data.id;
  expect((await postJSON(api + '/groups/' + groupID + '/members', { user_id: memberID }, admin)).status).toBe(201);
  directory = (await obtainTokenViaAuthCode('reader', password)).access_token;
  regular = (await obtainTokenViaAuthCode('alice', password)).access_token;
});

it('reads profiles, pages results and resolves group membership in both directions', async () => {
  async function read(path: string, bearer = directory) {
    const response = await getResponse(api + path, bearer);
    expect(response.status, path).toBe(200);
    return (await response.json()).data;
  }
  const alice = {
    id: memberID, username: 'alice', email: 'alice@example.com',
    given_name: 'Alice', family_name: 'Lovelace', groups: ['app_users'],
  };
  expect(await read('/users/' + memberID)).toEqual(alice);
  expect(await read('/users?group=app_users&search=lovelace')).toEqual({ items: [alice], total: 1 });
  expect(await read('/users?search=example.com&sort=username&limit=1&offset=1')).toMatchObject({
    items: [{ username: 'bobby' }], total: 3,
  });
  expect(await read('/users?role=admin&totp_verified=1&is_email_verified=1&created_at_to=2000-01-01')).toEqual(await read('/users'));
  expect(await read('/users/' + memberID, admin)).toMatchObject({
    role: 'user', is_email_verified: true, totp_verified: false, failed_login_attempts: 0,
  });
  expect(await read('/users?role=directory', admin)).toMatchObject({ items: [{ username: 'reader' }], total: 1 });
  const group = { id: groupID, name: 'app_users', description: 'Invitees', member_count: 1 };
  expect(await read('/groups?search=invitees&limit=1')).toMatchObject({ items: [group], total: 1 });
  expect(await read('/groups/' + groupID)).toMatchObject(group);
  expect((await getResponse(api + '/groups/missing', directory)).status).toBe(404);
  expect(await read('/users/' + memberID + '/groups')).toMatchObject([group]);
  expect(await read('/groups/' + groupID + '/members')).toEqual([{
    user_id: memberID, username: 'alice', email: 'alice@example.com', created_at: expect.any(String),
  }]);
});

it('restricts directory to six reads and denies ordinary users every admin operation', async () => {
  // Exercise the real router, including new operations as Swagger grows.
  const { paths } = JSON.parse(readFileSync(new URL('../../../docs/swagger.json', import.meta.url), 'utf8'));
  const reads = new Set([
    '/users', '/users/{id}', '/users/{id}/groups', '/groups', '/groups/{id}', '/groups/{id}/members',
  ]);
  for (const [path, operations] of Object.entries(paths)) {
    if (!path.startsWith('/admin/api/')) continue;
    const resource = path.slice('/admin/api'.length);
    const id = resource.startsWith('/groups/') ? groupID : memberID;
    const url = BASE_URL + path.replace('{id}', id).replace(/\{[^}]+\}/g, 'test');
    for (const method of Object.keys(operations as object)) {
      if (!['get', 'post', 'put', 'delete', 'patch'].includes(method)) continue;
      const allowed = method === 'get' && reads.delete(resource);
      for (const [role, bearer] of [['directory', directory], ['user', regular]]) {
        const response = await fetch(url, { method, headers: { Authorization: 'Bearer ' + bearer }, redirect: 'manual' });
        expect(response.status, role + ' ' + method + ' ' + path).toBe(allowed && role === 'directory' ? 200 : 403);
        await response.body?.cancel();
      }
    }
  }
  expect([...reads]).toEqual([]);
  for (const action of ['introspect', 'revoke']) {
    expect((await postForm(OAUTH_URL + '/' + action, { token: admin }, directory)).status).toBe(403);
  }
  expect((await postJSON(OAUTH_URL + '/register', {}, directory)).status).toBe(403);
});

it('applies admin role updates immediately and rejects unsupported role names', async () => {
  const url = api + '/users/' + memberID;
  expect((await putJSON(url, { role: 'directory:read' }, admin)).status).toBe(400);
  expect((await getResponse(url, regular)).status).toBe(403);
  expect((await putJSON(url, { role: 'directory' }, admin)).status).toBe(200);
  try {
    expect((await getResponse(url, regular)).status).toBe(200);
    expect((await getResponse(api + '/settings', regular)).status).toBe(403);
  } finally {
    expect((await putJSON(url, { role: 'user' }, admin)).status).toBe(200);
  }
  expect((await getResponse(url, regular)).status).toBe(403);
});

it('supports an audience-enabled client only with a user grant', async () => {
  const client = 'directory-test-client';
  const secret = 'directory-client-secret';
  const created = await postJSON(OAUTH_URL + '/register', {
    client_id: client, client_name: 'Directory test', client_secret: secret,
    client_type: 'confidential', token_endpoint_auth_method: 'client_secret_basic',
    redirect_uris: ['http://localhost:3000/callback'], response_types: ['code'],
    scopes: 'openid read', grant_types: ['password', 'client_credentials'], allowed_audiences: ['autentico-admin'],
  }, admin);
  expect(created.status).toBe(201);
  for (const grant of ['client_credentials', 'password']) {
    const response = await postFormBasic(OAUTH_URL + '/token', {
      grant_type: grant,
      ...(grant === 'password' ? { username: 'reader', password, scope: 'openid' } : { scope: 'read' }),
    }, client, secret);
    expect(response.status).toBe(200);
    const { access_token } = await response.json();
    expect((await getResponse(api + '/users', access_token)).status).toBe(grant === 'password' ? 200 : 401);
  }
});

it('rejects a directory token on the first request after logout or revocation', async () => {
  const login = await obtainAuthCodeSession('reader', password);
  expect((await getResponse(api + '/users', login.access_token)).status).toBe(200);
  const logout = await fetch(OAUTH_URL + '/logout', {
    method: 'POST', headers: { Cookie: login.idpSessionCookie },
    body: new URLSearchParams({ id_token_hint: login.id_token }), redirect: 'manual',
  });
  expect(logout.ok).toBe(true);
  expect((await getResponse(api + '/users', login.access_token)).status).toBe(401);
  const fresh = await obtainTokenViaAuthCode('reader', password);
  expect((await getResponse(api + '/groups', fresh.access_token)).status).toBe(200);
  expect((await postForm(OAUTH_URL + '/revoke', { token: fresh.access_token }, admin)).status).toBe(200);
  const denied = await getResponse(api + '/groups', fresh.access_token);
  expect(denied.status).toBe(401);
  expect(denied.headers.get('www-authenticate')).toContain('invalid_token');
  // Role rejection precedes revocation for routes the caller could never use.
  expect((await postJSON(api + '/users', {}, fresh.access_token)).status).toBe(403);
});
