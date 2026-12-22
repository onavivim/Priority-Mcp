import { randomBytes } from 'node:crypto';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createAdminApp } from '../src/admin/app.js';
import { STARTERS, describeOutcome } from '../src/admin/copy.js';
import { fieldNamesInMetadata } from '../src/admin/metadata.js';
import { catalogSummary } from '../src/authz/catalog.js';
import { decide } from '../src/authz/evaluate.js';
import { hashPassword } from '../src/authz/password.js';
import { AuthzStore } from '../src/authz/store.js';
import type { Grant, Principal } from '../src/authz/types.js';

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
    store.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'Ada',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: false,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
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
    expect(await audit.text()).toContain('הונפק מפתח');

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
    expect(await response.text()).toContain('לא הגיעה מהדף הזה');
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
    expect(await response.text()).toContain('לא הגיעה מהדף הזה');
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

  it('serves Hebrew right-to-left pages and keeps a same-origin script', async () => {
    const { store, app } = boot();
    open.push(store);
    const login = await app.request(`${origin}/login`);
    const loginHtml = await login.text();
    assertHebrew(loginHtml);
    expect(loginHtml).toContain('name="csrf" value="');
    expect(loginHtml).toContain('כניסה');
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
      assertHebrew(html);
      assertPostCsrf(html);
    }
    const roles = await app.request(`${origin}/roles`, { headers: { cookie: session } });
    expect(await roles.text()).toContain('אין עדיין תבניות');
  });

  it('shows Hebrew names in the RTL page and escapes user-supplied text', async () => {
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
    store.importPriorityUser({
      login: 'dana',
      priorityUserId: '2',
      displayName: 'דנה כהן',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: false,
      forms: [
        { form: 'LOGPART', access: 'read' },
        { form: 'CUSTOMERS', access: 'read' },
      ],
      fields: [],
    });
    store.issueToken(person.id, '<img src=x onerror=alert(1)>', null);

    const session = await signIn(app);
    const roles = await app.request(`${origin}/roles`, { headers: { cookie: session } });
    const rolesHtml = await roles.text();
    assertHebrew(rolesHtml);
    expect(rolesHtml).toContain('מחסן');
    expect(rolesHtml).toContain('dir="auto"');
    expect(rolesHtml).toContain('&lt;script&gt;');
    expect(rolesHtml).not.toContain('<script>alert');

    const rolePage = await app.request(`${origin}/roles/${role.id}`, {
      headers: { cookie: session },
    });
    const roleHtml = await rolePage.text();
    assertHebrew(roleHtml);
    assertPostCsrf(roleHtml);
    expect(roleHtml).toContain('פריטים (LOGPART)');
    expect(roleHtml).toContain('לקוחות (CUSTOMERS)');
    expect(roleHtml).toContain('עמודות המחיר והעלות');
    expect(roleHtml).toContain('אי אפשר להדפיס');
    expect(roleHtml).not.toContain('includes a hidden field');
    expect(roleHtml).toContain('השתמשו בהגדרה הזו');

    const userPage = await app.request(`${origin}/users/${person.id}`, {
      headers: { cookie: session },
    });
    const userHtml = await userPage.text();
    assertHebrew(userHtml);
    assertPostCsrf(userHtml);
    expect(userHtml).toContain('דנה כהן');
    expect(userHtml).toContain('&lt;img');
    expect(userHtml).not.toContain('<img src=x');
    expect(userHtml).toContain('החריג האישי מחליף את כלל התבנית');
    expect(userHtml).not.toContain('Cannot see All price and cost columns');
    expect(userHtml).toContain('confirm=token');
    expect(userHtml).toContain('confirm=disable');
    expect(userHtml).toContain(`confirm=role&amp;id=${role.id}`);

    const confirm = await app.request(
      `${origin}/users/${person.id}?confirm=token&id=${store.listTokens(person.id)[0]?.id}`,
      { headers: { cookie: session } },
    );
    const confirmHtml = await confirm.text();
    expect(confirmHtml).toContain('לבטל את המפתח?');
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

  it('rejects a suggested setup on a person and shows a disabled person as unable to use tools', async () => {
    const { store, app } = boot();
    open.push(store);
    const role = store.createRole('Warehouse', 'Looks up stock, cannot see prices');
    expect(() => store.createRole('Hidden', 'left\u202Eright')).toThrow(
      /control, format, or hidden/i,
    );
    expect(() => store.createRole('Zero', 'wide\u200Bname')).toThrow(/control, format, or hidden/i);
    expect(() => store.createRole('Soft', 'hy\u00ADphen')).toThrow(/control, format, or hidden/i);
    expect(() => store.createRole('Line', 'line\u2028break')).toThrow(
      /control, format, or hidden/i,
    );
    expect(() => store.createRole('Nul', 'nu\u0000l')).toThrow(/control, format, or hidden/i);
    expect(() => store.createRole('Join', 'gra\u034Fpheme')).toThrow(/control, format, or hidden/i);
    expect(() => store.createRole('Tag', 'ta\u{E0001}g')).toThrow(/control, format, or hidden/i);
    expect(() =>
      store.createUser({
        username: 'marked',
        displayName: 'Dana\u061C',
        isAdmin: false,
        passwordHash: null,
      }),
    ).toThrow(/control, format, or hidden/i);
    const hebrewName = 'דָּנָה כהן־לוי ג׳ מנכ״ל O’Brien';
    const hebrew = store.createUser({
      username: 'hebrew',
      displayName: hebrewName,
      isAdmin: false,
      passwordHash: null,
    });
    expect(hebrew.displayName).toBe(hebrewName.normalize('NFC'));
    expect(hebrew.displayName).toContain('\u05BE');
    expect(hebrew.displayName).toContain('\u05F3');
    expect(hebrew.displayName).toContain('\u05F4');
    expect([...hebrew.displayName].some((char) => /\p{M}/u.test(char))).toBe(true);
    const pointed = `ד${'\u05B0'.repeat(4)}`;
    expect(
      store.createUser({
        username: 'points',
        displayName: pointed,
        isAdmin: false,
        passwordHash: null,
      }).displayName,
    ).toBe(pointed);
    expect(() =>
      store.createUser({
        username: 'too-many-points',
        displayName: `ד${'\u05B0'.repeat(5)}`,
        isAdmin: false,
        passwordHash: null,
      }),
    ).toThrow(/Hebrew points|1–64/);
    expect(() =>
      store.createUser({
        username: 'latin-point',
        displayName: 'A\u05B8',
        isAdmin: false,
        passwordHash: null,
      }),
    ).toThrow(/Hebrew points|1–64/);
    expect(() =>
      store.createUser({
        username: 'digit-point',
        displayName: '1\u05B8',
        isAdmin: false,
        passwordHash: null,
      }),
    ).toThrow(/Hebrew points|1–64/);
    const otherScripts = store.createUser({
      username: 'other-scripts',
      displayName: 'José محمد',
      isAdmin: false,
      passwordHash: null,
    });
    expect(otherScripts.displayName).toBe('José محمد');
    const rejectQuickly = (username: string, displayName: string) => {
      const started = performance.now();
      expect(() =>
        store.createUser({
          username,
          displayName,
          isAdmin: false,
          passwordHash: null,
        }),
      ).toThrow(/1–64|Hebrew points/);
      expect(performance.now() - started).toBeLessThan(50);
    };
    rejectQuickly('slow-40', `${'ש'.repeat(40)}!`);
    rejectQuickly('slow-200', `${'ש'.repeat(200)}!`);
    const spaced = store.createUser({
      username: 'spaced',
      displayName: 'דנה\u00A0כהן',
      isAdmin: false,
      passwordHash: null,
    });
    expect(spaced.displayName).toBe('דנה כהן');
    expect(() => store.createRole('Filler', 'a\u3164b')).toThrow(/control, format, or hidden/i);
    expect(() => store.createRole('Blank', 'a\u2800b')).toThrow(/control, format, or hidden/i);
    expect(() => store.createRole('Object', 'a\uFFFCb')).toThrow(/control, format, or hidden/i);
    expect(() => store.createRole('Khmer', 'a\u17B4b')).toThrow(/control, format, or hidden/i);
    const person = store.createUser({
      username: 'dana',
      displayName: 'Dana',
      isAdmin: false,
      passwordHash: null,
    });
    const session = await signIn(app);
    const page = await app.request(`${origin}/users/${person.id}`, {
      headers: { cookie: session },
    });
    const html = await page.text();
    const posted = await app.request(`${origin}/users/${person.id}/permissions`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf: hidden(html, 'csrf'), starter: 'warehouse-reader' }),
    });
    expect(posted.status).toBe(400);
    expect(await posted.text()).toContain('רק על תבנית');
    expect(store.permissionsFor('user', person.id)).toHaveLength(0);
    expect(store.permissionsFor('role', role.id)).toHaveLength(0);

    store.setDisabled(person.id, true);
    const disabled = await app.request(`${origin}/users/${person.id}`, {
      headers: { cookie: session },
    });
    const disabledHtml = await disabled.text();
    expect(disabledHtml).toContain('החשבון כבוי');
    expect(disabledHtml).not.toContain('What this person can do');
  });

  it('marks screen and column toggles, and still saves them with a normal POST', async () => {
    const { store, app } = boot();
    open.push(store);
    const role = store.createRole('מחסן', 'בדיקת מסכים');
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
      value: 'CUSTOMERS.PHONE',
    });
    const session = await signIn(app);
    const page = await app.request(`${origin}/roles/${role.id}`, { headers: { cookie: session } });
    const html = await page.text();
    expect(page.status).toBe(200);
    assertHebrew(html);
    assertPostCsrf(html);
    expect(html).toContain('data-toggle="screen"');
    expect(html).toContain('data-toggle="field"');
    expect(html).toContain('class="toggle on"');
    expect(html).toContain('class="toggle off"');
    expect(html).toContain('class="toggle shown"');
    expect(html).toContain('class="toggle hidden"');
    expect(html).toContain('>פתוח<');
    expect(html).toContain('>סגור<');
    expect(html).toContain('>גלוי<');
    expect(html).toContain('>מוסתר<');
    expect(html).toContain('תפריט ראשי');
    expect(html).toContain('data-priv-tree');
    expect(html).toContain('data-label="קשרי לקוחות"');
    expect(html).toContain('priv-mark');
    expect(html).toContain('<summary>עמודות</summary>');
    const customers = screenForm(html, 'CUSTOMERS');
    expect(customers).toContain('class="toggle on"');
    expect(customers).toContain('name="allowed" value="0"');
    const phone = fieldForm(html, 'CUSTOMERS', 'PHONE');
    expect(phone).toContain('class="toggle hidden"');
    expect(phone).toContain('method="post"');

    const closed = await app.request(`${origin}/roles/${role.id}/screens`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: hidden(html, 'csrf'),
        form: 'LOGPART',
        allowed: '1',
      }),
    });
    expect(closed.status).toBe(303);
    const again = await app.request(`${origin}/roles/${role.id}`, { headers: { cookie: session } });
    const opened = screenForm(await again.text(), 'LOGPART');
    expect(opened).toContain('class="toggle on"');
    expect(opened).toContain('>פתוח<');
    expect(opened).toContain('method="post"');
  });

  it('filters the people list in markup and separates the person actions', async () => {
    const { store, app } = boot();
    open.push(store);
    const linked = store.importPriorityUser({
      login: 'dana',
      priorityUserId: '9',
      displayName: 'דנה כהן',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
    if (linked.status !== 'saved') throw new Error('expected the Priority user to link');
    store.issueToken(linked.id, 'laptop', null);
    const noam = store.createUser({
      username: 'noam',
      displayName: 'נועם לוי',
      isAdmin: false,
      passwordHash: null,
    });
    store.setDisabled(noam.id, true);

    const session = await signIn(app);
    const list = await app.request(`${origin}/users`, { headers: { cookie: session } });
    const listHtml = await list.text();
    expect(list.status).toBe(200);
    assertHebrew(listHtml);
    expect(listHtml).toContain('data-people-search');
    expect(listHtml).toContain('חיפוש');
    expect(listHtml).toContain('>הכול<');
    expect(listHtml).toContain('>פעילים בלבד<');
    expect(listHtml).toContain('>יש מפתח<');
    expect(listHtml).toContain('מציג 3 מתוך 3');
    expect(listHtml).toContain('אין אנשים שתואמים לחיפוש');
    const dana = personRow(listHtml, 'dana');
    expect(dana).toContain('data-name="דנה כהן"');
    expect(dana).toContain('data-login="dana"');
    expect(dana).toContain('data-active="1"');
    expect(dana).toContain('data-key="1"');
    const disabled = personRow(listHtml, 'noam');
    expect(disabled).toContain('data-name="נועם לוי"');
    expect(disabled).toContain('data-login=""');
    expect(disabled).toContain('data-active="0"');
    expect(disabled).toContain('data-key="0"');

    const person = await app.request(`${origin}/users/${linked.id}`, {
      headers: { cookie: session },
    });
    const personHtml = await person.text();
    assertPostCsrf(personHtml);
    expect(personHtml).toContain('data-toggle="screen"');
    expect(personHtml).toContain('data-toggle="field"');
    expect(personHtml).toContain('class="settings-footer"');
    expect(personHtml).toContain('class="row token-issue"');
    const access = personHtml.split('class="access-form"')[1]?.split('class="account-switch"')[0];
    expect(access).toContain('שמירת גישה לדף');
    expect(access).not.toContain('כיבוי האדם');
    const zone = personHtml.split('class="account-switch"')[1]?.split('class="row token-issue"')[0];
    expect(zone).toContain('כיבוי האדם');
    expect(zone).not.toContain('שמירת גישה לדף');
    const tokenForm = personHtml.split('class="row token-issue"')[1]?.split('</form>')[0] ?? '';
    expect(tokenForm).toContain('שם למפתח');
    expect(tokenForm).toContain('תוקף בימים');
    expect(tokenForm).toContain('הנפקה עם שם אחר');
    expect(tokenForm).toContain('name="csrf"');
    expect(tokenForm.indexOf('שם למפתח')).toBeLessThan(tokenForm.indexOf('תוקף בימים'));
    expect(tokenForm.indexOf('תוקף בימים')).toBeLessThan(tokenForm.indexOf('הנפקה עם שם אחר'));

    const css = await (await app.request(`${origin}/assets/app.css`)).text();
    expect(css).toMatch(
      /button\.toggle\.on,\s*button\.toggle\.shown\s*\{[^}]*background:\s*var\(--accent\)/,
    );
    expect(css).toMatch(/button\.toggle\.off\s*\{[^}]*background:\s*#fff/);
    expect(css).toMatch(/button\.toggle\.hidden\s*\{[^}]*background:\s*var\(--warn-soft\)/);
    expect(css).toContain('align-items: flex-end');
    expect(css).toContain('form.token-issue');
    expect(css).toContain('align-items: end');
    expect(css).toContain('grid-template-columns: repeat(3, minmax(0, 1fr))');

    const script = await (await app.request(`${origin}/assets/app.js`)).text();
    expect(script).toContain('data-people-search');
    expect(script).toContain('נשמר');
    expect(script).toContain("credentials: 'same-origin'");
    expect(script).not.toMatch(/scrollTo|scrollTop|location\s*=/);
    expect(script).not.toMatch(/https?:\/\//);
    const csp = person.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("form-action 'self'");
    expect(csp).not.toMatch(/https?:/);
  });

  it('shows every MCP screen, filters the markup, and toggles DOCUMENTS_D', async () => {
    const { store, app } = boot();
    open.push(store);
    store.setManualPermissions(true);
    store.replaceApiForms(['DOCUMENTS_D', 'CUSTOMERS']);
    const imported = store.importPriorityUser({
      login: 'dana',
      priorityUserId: '4',
      displayName: 'דנה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown: false,
      fieldsKnown: false,
      forms: [],
      fields: [],
    });
    if (imported.status !== 'saved') throw new Error('expected the person to link');
    store.grant({
      subjectType: 'user',
      subjectId: imported.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    const session = await signIn(app);
    const page = await app.request(`${origin}/users/${imported.id}`, {
      headers: { cookie: session },
    });
    const html = await page.text();
    expect(page.status).toBe(200);
    expect(page.headers.get('content-security-policy')).toContain("script-src 'self'");
    assertHebrew(html);
    assertPostCsrf(html);
    expect(html).toContain('data-screen-search');
    expect(html).toContain('חיפוש מסך');
    expect(html).toContain('data-code="DOCUMENTS_D"');
    expect(html).toContain('data-label="תעודות משלוח (DOCUMENTS_D)"');
    expect(html).toContain('data-code="TRANSORDER_D_SUBFORM"');
    expect(html).toContain('שורות תעודת משלוח');
    expect(html).toContain('name="field" value="DISPRICE"');
    expect(screenForm(html, 'DOCUMENTS_D')).not.toContain('disabled');
    expect(screenForm(html, 'FNCTRANS')).toContain('disabled');
    expect(screenForm(html, 'TRANSORDER_D_SUBFORM')).not.toContain('disabled');
    expect(html.indexOf('לקוחות (CUSTOMERS)')).toBeLessThan(
      html.indexOf('תעודות משלוח (DOCUMENTS_D)'),
    );
    expect(html.indexOf('תעודות משלוח (DOCUMENTS_D)')).toBeLessThan(
      html.indexOf('הזמנות רכש (PORDERS)'),
    );

    const openDelivery = await app.request(`${origin}/users/${imported.id}/screens`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: hidden(html, 'csrf'),
        form: 'DOCUMENTS_D',
        allowed: '1',
      }),
    });
    expect(openDelivery.status).toBe(303);
    const openLines = await app.request(`${origin}/users/${imported.id}/screens`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: hidden(html, 'csrf'),
        form: 'TRANSORDER_D_SUBFORM',
        allowed: '1',
      }),
    });
    expect(openLines.status).toBe(303);
    const who = store.principalById(imported.id);
    if (!who) throw new Error('missing person');
    expect(decide(who, 'priority_query', { form: 'DOCUMENTS_D' }).allow).toBe(true);
    expect(decide(who, 'priority_query', { form: 'FNCTRANS' }).allow).toBe(false);
    const audit = store.listAudit({ name: 'screen_set' })[0];
    expect(audit?.argumentsJson).toContain('TRANSORDER_D_SUBFORM');
    const again = await app.request(`${origin}/users/${imported.id}`, {
      headers: { cookie: session },
    });
    expect(screenForm(await again.text(), 'DOCUMENTS_D')).toContain('>פתוח<');

    const role = store.createRole('משלוחים', 'תעודות');
    const rolePage = await app.request(`${origin}/roles/${role.id}`, {
      headers: { cookie: session },
    });
    const roleHtml = await rolePage.text();
    expect(rolePage.status).toBe(200);
    assertPostCsrf(roleHtml);
    expect(roleHtml).toContain('data-screen-search');
    expect(roleHtml).toContain('data-code="DOCUMENTS_D"');
    expect(roleHtml).toContain('data-code="AINVOICES"');
    expect(roleHtml).toContain('data-code="OBLIGO"');
    expect(screenForm(roleHtml, 'DOCUMENTS_D')).toContain('>סגור<');
    const opened = await app.request(`${origin}/roles/${role.id}/screens`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: hidden(roleHtml, 'csrf'),
        form: 'DOCUMENTS_D',
        allowed: '1',
      }),
    });
    expect(opened.status).toBe(303);
    const roleAgain = await app.request(`${origin}/roles/${role.id}`, {
      headers: { cookie: session },
    });
    const roleAgainHtml = await roleAgain.text();
    expect(screenForm(roleAgainHtml, 'DOCUMENTS_D')).toContain('class="toggle on"');
    expect(roleAgainHtml).toContain('תפריט ראשי');
    expect(
      store
        .permissionsFor('role', role.id)
        .some((grant) => grant.scope === 'entity' && grant.value === 'DOCUMENTS_D'),
    ).toBe(true);
    const templateAudit = store.listAudit({ name: 'template_screen' })[0];
    expect(templateAudit?.argumentsJson).toContain('DOCUMENTS_D');

    const script = await (await app.request(`${origin}/assets/app.js`)).text();
    expect(script).toContain('data-screen-search');
    expect(script).not.toMatch(
      /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(/,
    );
  });

  it('renders the privilege tree with ceiling locks, read-only marks, and mixed branches', async () => {
    const { store, app } = boot();
    open.push(store);
    const imported = store.importPriorityUser({
      login: 'liron',
      priorityUserId: '7',
      displayName: 'לירון גיל',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [
        { form: 'CUSTOMERS', access: 'write' },
        { form: 'CUSTPERSONNEL_SUBFORM', access: 'read' },
        { form: 'LOGPART', access: 'read' },
      ],
      fields: [],
    });
    if (imported.status !== 'saved') throw new Error('expected the person to link');
    store.replaceApiForms(['CUSTOMERS', 'LOGPART']);
    store.grant({
      subjectType: 'user',
      subjectId: imported.id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    store.setScreen(imported.id, 'CUSTOMERS', true);
    const session = await signIn(app);
    const page = await app.request(`${origin}/users/${imported.id}`, {
      headers: { cookie: session },
    });
    const html = await page.text();
    expect(page.status).toBe(200);
    assertHebrew(html);
    expect(html).toContain('תפריט ראשי');
    expect(html).toContain('data-label="קשרי לקוחות"');
    expect(html).toContain('data-label="ניהול מלאי"');
    expect(html).toContain('פתיחת הכול');
    expect(html).toContain('סגירת הכול');
    expect(html).toContain('פתוחים בלבד');
    expect(html).toContain('data-screen-search');
    expect(html).toContain('>W</span>');
    expect(html).toContain('>R</span>');
    expect(html).toContain('>X</span>');
    expect(html).toContain('>!</span>');
    const customers = html.match(/data-code="CUSTOMERS"[\s\S]*?<\/(?:details|div)>/)?.[0] ?? html;
    expect(html).toContain('data-code="CUSTOMERS"');
    expect(html).toContain('data-own-mark="R"');
    expect(html).toContain('תקרת פריוריטי: אפשר גם לשנות');
    expect(html).toContain('נעול לפי פריוריטי: אין גישה');
    expect(screenForm(html, 'ORDERS')).toContain('disabled');
    expect(screenForm(html, 'CUSTOMERS')).not.toContain('disabled');
    expect(screenForm(html, 'CUSTOMERS')).toContain('>פתוח<');
    expect(customers.length).toBeGreaterThan(0);

    const blocked = await app.request(`${origin}/users/${imported.id}/screens`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: hidden(html, 'csrf'),
        form: 'ORDERS',
        allowed: '1',
      }),
    });
    expect(blocked.status).toBe(400);
    expect(await blocked.text()).toContain('סגור לאדם הזה בפריוריטי');
    expect(
      store
        .permissionsFor('user', imported.id)
        .some(
          (grant) =>
            grant.scope === 'entity' && grant.value === 'ORDERS' && grant.effect === 'allow',
        ),
    ).toBe(false);
  });

  it('shows W on an open writable screen when the server is not read-only', async () => {
    const store = new AuthzStore(':memory:');
    store.upsertAdmin('root', passwordHash);
    const app = createAdminApp(store, { secureCookie: false, readOnly: false });
    open.push(store);
    const imported = store.importPriorityUser({
      login: 'liron',
      priorityUserId: '8',
      displayName: 'לירון גיל',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'write' }],
      fields: [],
    });
    if (imported.status !== 'saved') throw new Error('expected the person to link');
    store.replaceApiForms(['CUSTOMERS']);
    store.grant({
      subjectType: 'user',
      subjectId: imported.id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    store.setScreen(imported.id, 'CUSTOMERS', true);
    const session = await signIn(app);
    const html = await (
      await app.request(`${origin}/users/${imported.id}`, { headers: { cookie: session } })
    ).text();
    expect(html).toContain('data-code="CUSTOMERS"');
    expect(html).toContain('data-own-mark="W"');
    expect(html).toContain('data-read-only="0"');
    expect(html).toContain('פתוח לקריאה ולשינוי');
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
    expect(outcome.cannot.join(' ')).toContain('All price and cost columns');
    expect(outcome.cannot.join(' ')).toContain('Cannot print any form');
    expect(outcome.can.join(' ')).not.toContain('accounting');
    expect(outcome.allowedTools).toContain('priority_list_customers');
    expect(outcome.allowedTools).not.toContain('priority_print_document');
  });

  it('says nothing is allowed when a role has no grants', () => {
    expect(describeOutcome([]).headline).toBe('Nothing is allowed yet.');
    expect(describeOutcome([]).allowedTools).toEqual([]);
  });

  it('matches decide() for accounting and import without requiring look up', () => {
    const grants: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'write' },
      { effect: 'allow', scope: 'access', value: 'accounting' },
      { effect: 'allow', scope: 'access', value: 'import' },
      { effect: 'allow', scope: 'entity', value: '*' },
    ];
    const outcome = describeOutcome(grants);
    expect(outcome.allowedTools).toEqual(toolsDecideAllows(grants));
    for (const name of [
      'acct_je_draft',
      'acct_ap_payment_draft',
      'pinvoice_create',
      'impfile_update',
    ]) {
      expect(outcome.allowedTools).toContain(name);
      expect(outcome.can.join('\n')).toContain(name);
    }
    const text = [...outcome.can, ...outcome.cannot, ...outcome.notes].join('\n');
    expect(text).not.toMatch(/need Look up records/i);
    expect(text).not.toMatch(/Accounting tools are refused/);
    expect(text).not.toMatch(/Import-file tools are refused/);
    expect(text).not.toContain('Use accounting tools');
  });

  it('matches decide() for irreversible accounting tools and does not invent irreversible access', () => {
    const withForms: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'irreversible' },
      { effect: 'allow', scope: 'access', value: 'accounting' },
      { effect: 'allow', scope: 'entity', value: '*' },
    ];
    const posted = describeOutcome(withForms);
    expect(posted.allowedTools).toEqual(toolsDecideAllows(withForms));
    for (const name of ['acct_je_post', 'acct_je_reverse', 'acct_vat_export']) {
      expect(posted.allowedTools).toContain(name);
      expect(posted.can.join('\n')).toContain(name);
    }
    expect(posted.allowedTools).not.toContain('acct_je_draft');

    const alone = describeOutcome([{ effect: 'allow', scope: 'access', value: 'irreversible' }]);
    expect(alone.allowedTools).toEqual([]);
    expect(alone.allowedTools).toEqual(toolsDecideAllows(aloneGrants()));
    const text = [...alone.can, ...alone.cannot, ...alone.notes, alone.headline].join('\n');
    expect(text).not.toContain('post, approve, close');
    expect(text).toContain('Cannot open a Priority form yet');
    expect(decide(principalOf(aloneGrants()), 'acct_je_post', undefined).allow).toBe(false);
  });

  it('does not say accounting tools can run when decide() denies them for missing forms', () => {
    const grants: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'access', value: 'accounting' },
    ];
    const outcome = describeOutcome(grants);
    expect(outcome.allowedTools).toEqual(toolsDecideAllows(grants));
    expect(outcome.allowedTools).not.toContain('acct_ledger');
    const text = [...outcome.can, ...outcome.cannot].join('\n');
    expect(text).not.toContain('Use accounting tools');
    expect(text).toContain('None of these Accounting tools can run yet');
    expect(text).toContain('acct_ledger');
    expect(text).not.toMatch(/Accounting tools are refused/);
    expect(decide(principalOf(grants), 'acct_ledger', undefined, { listOnly: true }).allow).toBe(
      false,
    );
  });

  it('notes that sales orders need order lines when decide() denies priority_get_order', () => {
    const grants: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'entity', value: 'ORDERS' },
    ];
    const outcome = describeOutcome(grants);
    expect(outcome.allowedTools).toEqual(toolsDecideAllows(grants));
    expect(outcome.allowedTools).not.toContain('priority_get_order');
    expect(outcome.notes.join(' ')).toContain('ORDERITEMS_SUBFORM');
    expect(
      decide(principalOf(grants), 'priority_get_order', undefined, { listOnly: true }),
    ).toEqual({ allow: false, reason: 'entity_denied', detail: 'ORDERITEMS_SUBFORM' });
  });

  it('says a global field hide blocks printing on every form', () => {
    const grants: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'entity', value: 'LOGPART' },
      { effect: 'allow', scope: 'entity', value: 'CUSTOMERS' },
      { effect: 'deny', scope: 'field', value: 'sensitive-cost-price' },
    ];
    const outcome = describeOutcome(grants);
    const text = [...outcome.can, ...outcome.cannot, ...outcome.notes].join('\n');
    expect(text).toContain('Cannot print any form');
    expect(text).toContain('every form');
    expect(text).not.toContain('includes a hidden field');
    const person = principalOf(grants);
    expect(decide(person, 'priority_print_document', { form: 'CUSTOMERS' }).reason).toBe(
      'print_blocked',
    );
    expect(decide(person, 'priority_print_document', { form: 'LOGPART' }).reason).toBe(
      'print_blocked',
    );
  });

  it('lists customer ledger data separately from a blocked PDF', () => {
    const grants: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'entity', value: 'CUSTOMERS' },
      { effect: 'allow', scope: 'entity', value: 'ACCOUNTS_RECEIVABLE' },
      { effect: 'deny', scope: 'field', value: 'sensitive-cost-price' },
    ];
    const outcome = describeOutcome(grants);
    expect(outcome.allowedTools).toEqual(toolsDecideAllows(grants));
    expect(outcome.allowedTools).toContain('priority_customer_ledger');
    expect(outcome.notes.join(' ')).toContain('pdf: false');
    expect(outcome.can.join('\n')).toContain('priority_customer_ledger');
    const person = principalOf(grants);
    expect(decide(person, 'priority_customer_ledger', { pdf: false }).allow).toBe(true);
    expect(decide(person, 'priority_customer_ledger', { pdf: true }).reason).toBe('print_blocked');
  });

  it('notes attachment subforms and checks every form for print', () => {
    const grants: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'entity', value: 'LOGPART' },
    ];
    const outcome = describeOutcome(grants);
    const text = outcome.notes.join('\n');
    expect(text).toContain('PARTEXTFILE_SUBFORM');
    expect(text).toContain('EXTFILES_SUBFORM');
    expect(
      decide(principalOf(grants), 'priority_list_attachments', { entityType: 'LOGPART' }).detail,
    ).toBe('PARTEXTFILE_SUBFORM');
    const everyForm: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'entity', value: '*' },
      { effect: 'deny', scope: 'field', value: 'LOGPART.PRICE' },
    ];
    const broad = describeOutcome(everyForm);
    const printText = [...broad.can, ...broad.cannot].join('\n');
    expect(printText).toContain('LOGPART');
    expect(printText).toMatch(/Can print \d+ of \d+ forms, except/);
    expect(broad.notes.join('\n')).not.toContain('Print was checked');
    const upload: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'write' },
      { effect: 'allow', scope: 'entity', value: 'ORDERS' },
    ];
    expect(describeOutcome(upload).notes.join('\n')).toContain('EXTFILES_SUBFORM');
    expect(
      decide(principalOf(upload), 'priority_upload_attachment', { entityType: 'ORDERS' }).detail,
    ).toBe('EXTFILES_SUBFORM');
  });

  it('uses the singular when one tool can run', () => {
    const grants: Grant[] = [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'deny', scope: 'tool', value: 'priority_get_capabilities' },
      { effect: 'deny', scope: 'tool', value: 'priority_get_current_user' },
      { effect: 'deny', scope: 'tool', value: 'priority_list_entities' },
      { effect: 'deny', scope: 'tool', value: 'priority_list_forms' },
    ];
    const outcome = describeOutcome(grants);
    expect(outcome.allowedTools).toEqual(['priority_healthcheck']);
    expect(outcome.can.join(' ')).toContain('1 tool');
    expect(outcome.can.join(' ')).not.toContain('1 tools');
  });

  it('lets the accounting reader preset run the ledger and not posting', () => {
    const pack = STARTERS.find((starter) => starter.id === 'accounting-reader');
    const grants = [...(pack?.grants ?? [])];
    const outcome = describeOutcome(grants);
    expect(outcome.allowedTools).toEqual(toolsDecideAllows(grants));
    expect(outcome.allowedTools).toContain('acct_ledger');
    expect(outcome.allowedTools).toContain('acct_je_find');
    expect(outcome.allowedTools).not.toContain('acct_je_post');
  });
});

function aloneGrants(): Grant[] {
  return [{ effect: 'allow', scope: 'access', value: 'irreversible' }];
}

function principalOf(grants: Grant[]): Principal {
  return {
    id: 'summary',
    username: 'summary',
    displayName: '',
    isAdmin: false,
    disabled: false,
    roleGrants: grants,
    userGrants: [],
  };
}

function toolsDecideAllows(grants: Grant[]): string[] {
  const person = principalOf(grants);
  const names = catalogSummary()
    .map((tool) => tool.name)
    .filter((name) => {
      if (name === 'priority_print_document' || name === 'priority_customer_ledger') return false;
      return decide(person, name, undefined, { listOnly: true }).allow;
    });
  const data = decide(person, 'priority_customer_ledger', { pdf: false });
  const pdf = decide(person, 'priority_customer_ledger', { pdf: true });
  if (data.allow || pdf.allow) names.push('priority_customer_ledger');
  return names.sort();
}

function screenForm(html: string, form: string): string {
  const forms = html.match(/<form\b[\s\S]*?<\/form>/g) ?? [];
  return (
    forms.find(
      (item) =>
        item.includes('data-toggle="screen"') && item.includes(`name="form" value="${form}"`),
    ) ?? ''
  );
}

function fieldForm(html: string, form: string, field: string): string {
  const forms = html.match(/<form\b[\s\S]*?<\/form>/g) ?? [];
  return (
    forms.find(
      (item) =>
        item.includes('data-toggle="field"') &&
        item.includes(`name="form" value="${form}"`) &&
        item.includes(`name="field" value="${field}"`),
    ) ?? ''
  );
}

function personRow(html: string, username: string): string {
  const rows = html.match(/<tr data-person[\s\S]*?<\/tr>/g) ?? [];
  return rows.find((row) => row.includes(`data-user="${username}"`)) ?? '';
}

function assertHebrew(html: string) {
  expect(html).toContain('lang="he"');
  expect(html).toContain('dir="rtl"');
  expect(html).not.toContain('lang="en"');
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
