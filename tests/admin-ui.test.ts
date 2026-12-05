import { randomBytes } from 'node:crypto';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createAdminApp } from '../src/admin/app.js';
import { fieldNamesInMetadata } from '../src/admin/metadata.js';
import { hashPassword } from '../src/authz/password.js';
import { AuthzStore } from '../src/authz/store.js';

const origin = 'http://127.0.0.1:8787';
const password = `Admin-${randomBytes(18).toString('base64url')}`;
let passwordHash: string;

beforeAll(async () => {
  passwordHash = await hashPassword(password);
});

function boot() {
  const store = new AuthzStore(':memory:');
  store.upsertAdmin('root', passwordHash);
  const app = createAdminApp(store, { secureCookie: false });
  return { store, app };
}

function cookie(response: Response, name: string) {
  return (
    response.headers
      .getSetCookie()
      .find((value) => value.startsWith(`${name}=`))
      ?.split(';')[0] ?? ''
  );
}

function hidden(html: string, name: string) {
  const value = html.match(new RegExp(`name="${name}" value="([^"]+)"`))?.[1];
  if (!value) throw new Error(`Missing ${name}`);
  return value;
}

describe('metadata field names', () => {
  it('collects uppercase field names from a metadata document', () => {
    expect(
      fieldNamesInMetadata({
        fields: [
          { Name: 'PARTNAME', Type: 'Edm.String' },
          { Name: 'PRICE', Type: 'Edm.Decimal' },
          { Name: 'notAField' },
        ],
      }),
    ).toEqual(['PARTNAME', 'PRICE']);
  });
});

describe('admin UI', () => {
  const open: AuthzStore[] = [];
  afterEach(() => {
    for (const store of open.splice(0)) store.close();
  });

  it('requires a login, then issues a token that the MCP store will accept', async () => {
    const { store, app } = boot();
    open.push(store);
    expect((await app.request(`${origin}/users`)).status).toBe(303);
    const health = await app.request(`${origin}/health`);
    expect(health.status).toBe(200);

    const loginPage = await app.request(`${origin}/login`);
    const loginHtml = await loginPage.text();
    const loginCookie = cookie(loginPage, 'priority_admin_login_csrf');
    const bad = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: {
        origin,
        'content-type': 'application/x-www-form-urlencoded',
        cookie: loginCookie,
      },
      body: new URLSearchParams({
        csrf: hidden(loginHtml, 'csrf'),
        username: 'root',
        password: 'not-the-password-ok',
      }),
    });
    expect(bad.status).toBe(401);

    const good = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: {
        origin,
        'content-type': 'application/x-www-form-urlencoded',
        cookie: loginCookie,
      },
      body: new URLSearchParams({
        csrf: hidden(loginHtml, 'csrf'),
        username: 'root',
        password,
      }),
    });
    expect(good.status).toBe(303);
    const session = cookie(good, 'priority_admin_session');
    expect(session).toContain('priority_admin_session=');

    const users = await app.request(`${origin}/users`, { headers: { cookie: session } });
    const usersHtml = await users.text();
    expect(users.status).toBe(200);
    const created = await app.request(`${origin}/users`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: hidden(usersHtml, 'csrf'),
        username: 'ada',
        displayName: 'Ada',
      }),
    });
    expect(created.status).toBe(303);
    const userUrl = new URL(created.headers.get('location') ?? '', origin);
    const userPage = await app.request(userUrl, { headers: { cookie: session } });
    const userHtml = await userPage.text();
    const issued = await app.request(`${origin}${userUrl.pathname}/tokens`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: hidden(userHtml, 'csrf'),
        label: 'laptop',
        days: '',
      }),
    });
    const issuedHtml = await issued.text();
    const token = issuedHtml.match(/pmcp_[A-Za-z0-9_-]+/)?.[0];
    expect(token).toBeTruthy();
    expect(store.authenticateToken(token ?? '')?.username).toBe('ada');

    const again = await app.request(userUrl, { headers: { cookie: session } });
    const againHtml = await again.text();
    expect(againHtml).not.toContain(token);
    expect(againHtml).toContain('pmcp_');

    const audit = await app.request(`${origin}/audit`, { headers: { cookie: session } });
    expect(await audit.text()).toContain('token_issued');

    const tokenId = store.listTokens(store.userByUsername('ada')?.id ?? '')[0]?.id ?? '';
    const revoked = await app.request(`${origin}/tokens/${tokenId}/revoke`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf: hidden(againHtml, 'csrf') }),
    });
    expect(revoked.status).toBe(303);
    expect(store.authenticateToken(token ?? '')).toBeUndefined();
  });

  it('accepts a same-origin browser login that sends Origin null', async () => {
    const { store, app } = boot();
    open.push(store);
    const loginPage = await app.request(`${origin}/login`);
    const html = await loginPage.text();
    expect(html).toContain('name="referrer" content="strict-origin"');
    expect(loginPage.headers.get('referrer-policy')).toBe('strict-origin');
    const response = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: {
        origin: 'null',
        'sec-fetch-site': 'same-origin',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-dest': 'document',
        'content-type': 'application/x-www-form-urlencoded',
        cookie: cookie(loginPage, 'priority_admin_login_csrf'),
      },
      body: new URLSearchParams({
        csrf: hidden(html, 'csrf'),
        username: 'root',
        password,
      }),
    });
    expect(response.status).toBe(303);
    expect(await response.text()).not.toContain('Cross-site');
    expect(cookie(response, 'priority_admin_session')).toContain('priority_admin_session=');
  });

  it('rejects Origin null on a cross-site fetch', async () => {
    const { store, app } = boot();
    open.push(store);
    const loginPage = await app.request(`${origin}/login`);
    const response = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: {
        origin: 'null',
        'sec-fetch-site': 'cross-site',
        'content-type': 'application/x-www-form-urlencoded',
        cookie: cookie(loginPage, 'priority_admin_login_csrf'),
      },
      body: new URLSearchParams({
        csrf: hidden(await loginPage.text(), 'csrf'),
        username: 'root',
        password,
      }),
    });
    expect(response.status).toBe(403);
    expect(await response.text()).toContain('Cross-site submission blocked');
  });

  it('rejects a cross-site post', async () => {
    const { store, app } = boot();
    open.push(store);
    const loginPage = await app.request(`${origin}/login`);
    const response = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: {
        origin: 'https://evil.example',
        'content-type': 'application/x-www-form-urlencoded',
        cookie: cookie(loginPage, 'priority_admin_login_csrf'),
      },
      body: new URLSearchParams({
        csrf: hidden(await loginPage.text(), 'csrf'),
        username: 'root',
        password,
      }),
    });
    expect(response.status).toBe(403);
  });
});
