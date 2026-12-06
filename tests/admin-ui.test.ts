import { randomBytes } from 'node:crypto';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createAdminApp } from '../src/admin/app.js';
import { describeOutcome } from '../src/admin/copy.js';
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

  it('rejects a browser login that sends Origin null', async () => {
    const { store, app } = boot();
    open.push(store);
    const loginPage = await app.request(`${origin}/login`);
    const html = await loginPage.text();
    expect(html).toContain('name="referrer" content="same-origin"');
    expect(loginPage.headers.get('referrer-policy')).toBe('same-origin');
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
    expect(response.status).toBe(403);
    expect(await response.text()).toContain('Cross-site submission blocked');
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

  it('serves English left-to-right pages and keeps a same-origin script', async () => {
    const { store, app } = boot();
    open.push(store);
    const login = await app.request(`${origin}/login`);
    const loginHtml = await login.text();
    assertEnglish(loginHtml);
    expect(loginHtml).toContain('name="csrf" value="');
    expect(loginHtml).toContain('Sign in');
    expect(loginHtml).toContain('src="/assets/app.js"');
    const csp = login.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain('unsafe-inline');
    expect(csp).not.toMatch(/https?:/);
    const script = await app.request(`${origin}/assets/app.js`);
    expect(script.status).toBe(200);
    expect(script.headers.get('content-type')).toContain('javascript');
    expect(await script.text()).not.toMatch(/https?:\/\//);

    const session = await signIn(app);
    for (const path of ['/', '/users', '/roles', '/audit']) {
      const response = await app.request(`${origin}${path}`, { headers: { cookie: session } });
      const html = await response.text();
      expect(response.status).toBe(200);
      assertEnglish(html);
      assertPostCsrf(html);
    }
    const roles = await app.request(`${origin}/roles`, { headers: { cookie: session } });
    expect(await roles.text()).toContain('No roles yet');
  });

  it('shows Hebrew names in an LTR page and escapes user-supplied text', async () => {
    const { store, app } = boot();
    open.push(store);
    const role = store.createRole('מחסן', '<script>alert(1)</script>');
    store.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    store.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'entity',
      value: 'LOGPART',
    });
    store.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    store.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'deny',
      scope: 'field',
      value: 'sensitive-cost-price',
    });
    const person = store.createUser({
      username: 'dana',
      displayName: 'דנה כהן',
      isAdmin: false,
      passwordHash: null,
    });
    store.setUserRole(person.id, role.id, true);
    store.grant({
      subjectType: 'user',
      subjectId: person.id,
      effect: 'allow',
      scope: 'field',
      value: 'sensitive-cost-price',
    });
    store.issueToken(person.id, '<img src=x onerror=alert(1)>', null);

    const session = await signIn(app);
    const roles = await app.request(`${origin}/roles`, { headers: { cookie: session } });
    const rolesHtml = await roles.text();
    assertEnglish(rolesHtml);
    expect(rolesHtml).toContain('מחסן');
    expect(rolesHtml).toContain('dir="auto"');
    expect(rolesHtml).toContain('&lt;script&gt;');
    expect(rolesHtml).not.toContain('<script>alert');

    const rolePage = await app.request(`${origin}/roles/${role.id}`, {
      headers: { cookie: session },
    });
    const roleHtml = await rolePage.text();
    assertEnglish(roleHtml);
    assertPostCsrf(roleHtml);
    expect(roleHtml).toContain('Parts / Items (LOGPART)');
    expect(roleHtml).toContain('Customers (CUSTOMERS)');
    expect(roleHtml).toContain('All price and cost columns');
    expect(roleHtml).toContain('Cannot print a form that includes a hidden field');
    expect(roleHtml).toContain('Use this setup');

    const userPage = await app.request(`${origin}/users/${person.id}`, {
      headers: { cookie: session },
    });
    const userHtml = await userPage.text();
    assertEnglish(userHtml);
    assertPostCsrf(userHtml);
    expect(userHtml).toContain('דנה כהן');
    expect(userHtml).toContain('&lt;img');
    expect(userHtml).not.toContain('<img src=x');
    expect(userHtml).toContain('replaces a block');
    expect(userHtml).not.toContain('Cannot see All price and cost columns');
    expect(userHtml).toContain('confirm=token');
    expect(userHtml).toContain('confirm=disable');
    expect(userHtml).toContain(`confirm=role&amp;id=${role.id}`);

    const confirm = await app.request(
      `${origin}/users/${person.id}?confirm=token&id=${store.listTokens(person.id)[0]?.id}`,
      { headers: { cookie: session } },
    );
    const confirmHtml = await confirm.text();
    expect(confirmHtml).toContain('Revoke this token?');
    expect(confirmHtml).toContain('/revoke');
    expect(confirmHtml).toContain('name="csrf" value="');
  });

  it('applies a suggested setup as ordinary grants', async () => {
    const { store, app } = boot();
    open.push(store);
    const role = store.createRole('Warehouse', 'Looks up stock');
    const session = await signIn(app);
    const page = await app.request(`${origin}/roles/${role.id}`, { headers: { cookie: session } });
    const html = await page.text();
    const apply = await app.request(`${origin}/roles/${role.id}/permissions`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf: hidden(html, 'csrf'), starter: 'warehouse-reader' }),
    });
    expect(apply.status).toBe(303);
    const grants = store.permissionsFor('role', role.id);
    expect(grants.map((grant) => `${grant.effect}:${grant.scope}:${grant.value}`).sort()).toEqual([
      'allow:access:read',
      'allow:entity:LOGPART',
      'allow:entity:PARTBALANCE_SUBFORM',
      'allow:entity:WAREHOUSES',
      'deny:field:sensitive-cost-price',
    ]);
    const again = await app.request(`${origin}/roles/${role.id}/permissions`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf: hidden(html, 'csrf'), starter: 'warehouse-reader' }),
    });
    expect(again.status).toBe(303);
    expect(store.permissionsFor('role', role.id)).toHaveLength(5);
  });
});

describe('permission summary', () => {
  it('describes a warehouse reader without inventing extra access', () => {
    const outcome = describeOutcome([
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'entity', value: 'LOGPART' },
      { effect: 'allow', scope: 'entity', value: 'CUSTOMERS' },
      { effect: 'deny', scope: 'field', value: 'sensitive-cost-price' },
    ]);
    expect(outcome.headline).toContain('Parts / Items');
    expect(outcome.headline).toContain('Customers');
    expect(outcome.can.join(' ')).toContain('Look up records');
    expect(outcome.cannot.join(' ')).toContain('All price and cost columns');
    expect(outcome.cannot.join(' ')).toContain('Cannot print');
    expect(outcome.can.join(' ')).not.toContain('accounting');
  });

  it('says nothing is allowed when a role has no grants', () => {
    expect(describeOutcome([]).headline).toBe('Nothing is allowed yet.');
  });
});

function assertEnglish(html: string) {
  expect(html).toContain('lang="en" dir="ltr"');
  expect(html).not.toContain('dir="rtl"');
  expect(html).not.toContain('ניהול');
  expect(html).not.toContain('lang="he"');
}

function assertPostCsrf(html: string) {
  const posts = html.match(/<form\b[^>]*method="post"/g) ?? [];
  const csrfs = html.match(/name="csrf" value="/g) ?? [];
  expect(posts.length).toBeGreaterThan(0);
  expect(csrfs.length).toBe(posts.length);
}

async function signIn(app: ReturnType<typeof createAdminApp>) {
  const loginPage = await app.request(`${origin}/login`);
  const html = await loginPage.text();
  const good = await app.request(`${origin}/login`, {
    method: 'POST',
    headers: {
      origin,
      'content-type': 'application/x-www-form-urlencoded',
      cookie: cookie(loginPage, 'priority_admin_login_csrf'),
    },
    body: new URLSearchParams({
      csrf: hidden(html, 'csrf'),
      username: 'root',
      password,
    }),
  });
  expect(good.status).toBe(303);
  return cookie(good, 'priority_admin_session');
}
