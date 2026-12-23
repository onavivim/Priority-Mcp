import { randomBytes } from 'node:crypto';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createAdminApp } from '../src/admin/app.js';
import { hashPassword } from '../src/authz/password.js';
import {
  type ODataSource,
  PRIVUSERS_FORM,
  readPriorityDirectory,
} from '../src/authz/priority-directory.js';
import { applyPriorityDirectory } from '../src/authz/priority-sync.js';
import { AuthzStore } from '../src/authz/store.js';

const origin = 'http://127.0.0.1:8787';
const password = `Admin-${randomBytes(18).toString('base64url')}`;
let passwordHash: string;
const open: AuthzStore[] = [];

beforeAll(async () => {
  passwordHash = await hashPassword(password);
});

afterEach(() => {
  for (const store of open.splice(0)) store.close();
});

interface PrivRow {
  USERLOGIN: string;
  ACTIVE: string | null;
}

const users = {
  value: [
    { USERLOGIN: 'noa', SNAME: 'נועה', USERID: 7 },
    { USERLOGIN: 'amir', SNAME: 'אמיר', USERID: 8 },
    { USERLOGIN: 'dana', SNAME: 'דנה', USERID: 9, EMPINACTIVE: 'Y' },
  ],
};

function listedService(extra: string[] = []) {
  return {
    value: [
      { name: 'USERS', url: 'USERS' },
      { name: 'USERSB', url: 'USERSB' },
      { name: PRIVUSERS_FORM, url: PRIVUSERS_FORM },
      { name: 'CUSTOMERS', url: 'CUSTOMERS' },
      ...extra.map((name) => ({ name, url: name })),
    ],
  };
}

function activeSource(options: {
  privRows?: PrivRow[];
  pageSize?: number;
  privStatus?: number;
  expandStatus?: number;
  expandRows?: unknown[];
  usersBody?: unknown;
  requests?: string[];
  listed?: unknown;
}): ODataSource {
  const privRows = options.privRows ?? [
    { USERLOGIN: 'noa', ACTIVE: 'Y' },
    { USERLOGIN: 'amir', ACTIVE: null },
    { USERLOGIN: 'dana', ACTIVE: 'Y' },
  ];
  return {
    async get(path: string) {
      options.requests?.push(path);
      const key = path.split('?')[0] ?? path;
      if (path === '' || key === '') {
        return { status: 200, body: options.listed ?? listedService() };
      }
      if (key === 'USERS' || key === 'USERSB') {
        if (path.includes('$expand=USERPRIV_SUBFORM')) {
          if (options.expandStatus && options.expandStatus !== 200) {
            return { status: options.expandStatus, body: null };
          }
          if (options.expandRows) return { status: 200, body: { value: options.expandRows } };
          return { status: 404, body: null };
        }
        return { status: 200, body: options.usersBody ?? users };
      }
      if (key === PRIVUSERS_FORM) {
        if (options.privStatus && options.privStatus !== 200) {
          return { status: options.privStatus, body: null };
        }
        const filter = new URLSearchParams(path.split('?')[1] ?? '').get('$filter') ?? '';
        let matched = privRows;
        if (filter.includes("ACTIVE eq 'Y'")) {
          matched = privRows.filter((row) => row.ACTIVE === 'Y');
        }
        const skipToken = new URLSearchParams(path.split('?')[1] ?? '').get('$skiptoken') ?? '0';
        const skip = Number.parseInt(skipToken, 10) || 0;
        const size = options.pageSize ?? matched.length;
        const page = matched.slice(skip, skip + size);
        const next = skip + size < matched.length ? skip + size : undefined;
        return {
          status: 200,
          body: {
            value: page,
            ...(next === undefined
              ? {}
              : {
                  '@odata.nextLink': `${PRIVUSERS_FORM}?$select=USERLOGIN,ACTIVE&$filter=${encodeURIComponent("ACTIVE eq 'Y'")}&$skiptoken=${next}`,
                }),
          },
        };
      }
      return { status: 404, body: null };
    },
  };
}

function store(): AuthzStore {
  const next = new AuthzStore(':memory:');
  open.push(next);
  return next;
}

async function signIn(app: ReturnType<typeof createAdminApp>) {
  const loginPage = await app.request(`${origin}/login`);
  const html = await loginPage.text();
  const cookie =
    loginPage.headers
      .getSetCookie()
      .find((value) => value.startsWith('priority_admin_login_csrf='))
      ?.split(';')[0] ?? '';
  const login = await app.request(`${origin}/login`, {
    method: 'POST',
    headers: {
      origin,
      'content-type': 'application/x-www-form-urlencoded',
      cookie,
    },
    body: new URLSearchParams({
      csrf: html.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '',
      username: 'root',
      password,
    }),
  });
  return (
    login.headers
      .getSetCookie()
      .find((value) => value.startsWith('priority_admin_session='))
      ?.split(';')[0] ?? ''
  );
}

async function sync(app: ReturnType<typeof createAdminApp>, session: string) {
  const home = await app.request(`${origin}/?confirm=sync`, { headers: { cookie: session } });
  const html = await home.text();
  return app.request(`${origin}/sync`, {
    method: 'POST',
    headers: {
      origin,
      cookie: session,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({
      csrf: html.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '',
    }),
  });
}

describe('Priority active system users', () => {
  it('marks a user active only when PRIVUSERS.ACTIVE is Y', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(activeSource({ requests }));
    expect(report.coverage.users).toBe('imported');
    expect(report.users.find((user) => user.login === 'noa')?.inactive).toBe(false);
    expect(report.users.find((user) => user.login === 'amir')?.inactive).toBe(true);
    expect(report.users.find((user) => user.login === 'dana')?.inactive).toBe(false);
    expect(requests.some((path) => path.startsWith(`${PRIVUSERS_FORM}?`))).toBe(true);
    expect(
      requests.some((path) => path.includes("ACTIVE eq 'Y'") || path.includes('ACTIVE%20eq%20')),
    ).toBe(true);
    expect(requests.every((path) => !path.includes('EMPINACTIVE'))).toBe(true);
  });

  it('does not treat USERSB.EMPINACTIVE as the system-user active flag', async () => {
    const report = await readPriorityDirectory(
      activeSource({
        listed: {
          value: [
            { name: 'USERSB', url: 'USERSB' },
            { name: PRIVUSERS_FORM, url: PRIVUSERS_FORM },
          ],
        },
        usersBody: {
          value: [{ USERLOGIN: 'dana', SNAME: 'דנה', USERID: 9, EMPINACTIVE: 'Y' }],
        },
        privRows: [{ USERLOGIN: 'dana', ACTIVE: 'Y' }],
      }),
    );
    expect(report.users).toHaveLength(1);
    expect(report.users[0]?.inactive).toBe(false);
  });

  it('falls back to USERPRIV_SUBFORM when PRIVUSERS cannot be read', async () => {
    const report = await readPriorityDirectory(
      activeSource({
        privStatus: 404,
        expandRows: [
          { USERLOGIN: 'noa', SNAME: 'נועה', USERPRIV_SUBFORM: [{ ACTIVE: 'Y' }] },
          { USERLOGIN: 'amir', SNAME: 'אמיר', USERPRIV_SUBFORM: [{ ACTIVE: null }] },
        ],
        usersBody: {
          value: [
            { USERLOGIN: 'noa', SNAME: 'נועה', USERID: 7 },
            { USERLOGIN: 'amir', SNAME: 'אמיר', USERID: 8 },
          ],
        },
      }),
    );
    expect(report.coverage.users).toBe('imported');
    expect(report.users.find((user) => user.login === 'noa')?.inactive).toBe(false);
    expect(report.users.find((user) => user.login === 'amir')?.inactive).toBe(true);
  });

  it('fetches every PRIVUSERS page and does not drop an active user', async () => {
    const report = await readPriorityDirectory(
      activeSource({
        pageSize: 1,
        privRows: [
          { USERLOGIN: 'noa', ACTIVE: 'Y' },
          { USERLOGIN: 'dana', ACTIVE: 'Y' },
          { USERLOGIN: 'amir', ACTIVE: null },
        ],
      }),
    );
    expect(
      report.users
        .filter((user) => !user.inactive)
        .map((user) => user.login)
        .sort(),
    ).toEqual(['dana', 'noa']);
  });

  it('fails closed when the active flag cannot be read, and keeps local users', async () => {
    const db = store();
    applyPriorityDirectory(db, await readPriorityDirectory(activeSource({})));
    const before = db.userByUsername('noa');
    expect(before?.priorityActive).toBe(true);
    const failed = await readPriorityDirectory(
      activeSource({ privStatus: 403, expandStatus: 403 }),
    );
    expect(failed.coverage.users).toBe('unavailable');
    const applied = applyPriorityDirectory(db, failed);
    expect(applied.status).toBe('failed');
    expect(applied.detail).toContain('לא הצלחנו לקרוא מי פעיל בפריוריטי');
    expect(db.userByUsername('noa')?.priorityLogin).toBe('noa');
    expect(db.userByUsername('amir')?.id).toBeTruthy();
    expect(
      db
        .listSelectableUsers()
        .map((user) => user.username)
        .sort(),
    ).toEqual(expect.arrayContaining(['dana', 'noa']));
    expect(db.listUsers().some((user) => user.username === 'amir')).toBe(true);
  });

  it('shows active users in selection lists and hides inactive ones after sync', async () => {
    const db = store();
    db.upsertAdmin('root', passwordHash);
    const pending = db.createUser({
      username: 'local',
      displayName: 'מקומי',
      isAdmin: false,
      passwordHash,
    });
    const app = createAdminApp(db, {
      secureCookie: false,
      directory: activeSource({
        privRows: [
          { USERLOGIN: 'noa', ACTIVE: 'Y' },
          { USERLOGIN: 'amir', ACTIVE: null },
          { USERLOGIN: 'dana', ACTIVE: 'Y' },
          { USERLOGIN: 'local', ACTIVE: 'Y' },
        ],
        usersBody: {
          value: [...users.value, { USERLOGIN: 'local', SNAME: 'מקומי', USERID: 10 }],
        },
      }),
    });
    const session = await signIn(app);
    expect((await sync(app, session)).status).toBe(303);

    const list = await (
      await app.request(`${origin}/users`, { headers: { cookie: session } })
    ).text();
    expect(list).toContain('נועה');
    expect(list).toContain('דנה');
    expect(list).not.toContain('אמיר');

    const noa = db.userByUsername('noa');
    const person = await (
      await app.request(`${origin}/users/${noa?.id}`, { headers: { cookie: session } })
    ).text();
    expect(person).toContain('דנה');
    expect(person).not.toContain('אמיר');
    expect(person).toContain('local');
    expect(db.listPendingLinks().map((item) => item.login)).toContain('local');
    expect(db.listPendingLinks().map((item) => item.login)).not.toContain('amir');
    expect(pending.id).toBeTruthy();

    const role = db.createRole('מחסן', '');
    const rolePage = await (
      await app.request(`${origin}/roles/${role.id}`, { headers: { cookie: session } })
    ).text();
    expect(rolePage).toContain('נועה');
    expect(rolePage).not.toContain('אמיר');
  });

  it('hides a user who becomes inactive and shows them again when ACTIVE returns to Y', async () => {
    const db = store();
    db.upsertAdmin('root', passwordHash);
    let privRows: PrivRow[] = [
      { USERLOGIN: 'noa', ACTIVE: 'Y' },
      { USERLOGIN: 'amir', ACTIVE: 'Y' },
    ];
    const directory: ODataSource = {
      async get(path: string) {
        return activeSource({
          privRows,
          usersBody: {
            value: [
              { USERLOGIN: 'noa', SNAME: 'נועה', USERID: 7 },
              { USERLOGIN: 'amir', SNAME: 'אמיר', USERID: 8 },
            ],
          },
        }).get(path);
      },
    };
    const app = createAdminApp(db, { secureCookie: false, directory });
    const session = await signIn(app);
    expect((await sync(app, session)).status).toBe(303);
    const amir = db.userByUsername('amir');
    expect(amir?.priorityActive).toBe(true);

    privRows = [
      { USERLOGIN: 'noa', ACTIVE: 'Y' },
      { USERLOGIN: 'amir', ACTIVE: null },
    ];
    expect((await sync(app, session)).status).toBe(303);
    expect(db.userByUsername('amir')?.id).toBe(amir?.id);
    expect(db.userByUsername('amir')?.priorityActive).toBe(false);
    expect(db.userByUsername('amir')?.displayName).toBe('אמיר');
    expect(db.listSelectableUsers().map((user) => user.username)).not.toContain('amir');
    const hidden = await (
      await app.request(`${origin}/users`, { headers: { cookie: session } })
    ).text();
    expect(hidden).not.toContain('אמיר');
    const history = await app.request(`${origin}/users/${amir?.id}`, {
      headers: { cookie: session },
    });
    expect(history.status).toBe(200);
    expect(await history.text()).toContain('אמיר');

    privRows = [
      { USERLOGIN: 'noa', ACTIVE: 'Y' },
      { USERLOGIN: 'amir', ACTIVE: 'Y' },
    ];
    expect((await sync(app, session)).status).toBe(303);
    expect(db.userByUsername('amir')?.priorityActive).toBe(true);
    expect(db.userByUsername('amir')?.disabled).toBe(false);
    expect(db.listSelectableUsers().map((user) => user.username)).toContain('amir');
    const shown = await (
      await app.request(`${origin}/users`, { headers: { cookie: session } })
    ).text();
    expect(shown).toContain('אמיר');
    expect(shown).toMatch(/data-login="amir"[\s\S]*?data-active="1"/);
  });

  it('leaves disabled unchanged when a sync sees ACTIVE null', async () => {
    const db = store();
    applyPriorityDirectory(
      db,
      await readPriorityDirectory(
        activeSource({
          privRows: [
            { USERLOGIN: 'noa', ACTIVE: 'Y' },
            { USERLOGIN: 'amir', ACTIVE: 'Y' },
          ],
          usersBody: {
            value: [
              { USERLOGIN: 'noa', SNAME: 'נועה', USERID: 7 },
              { USERLOGIN: 'amir', SNAME: 'אמיר', USERID: 8 },
            ],
          },
        }),
      ),
    );
    expect(db.userByUsername('amir')?.disabled).toBe(false);
    applyPriorityDirectory(
      db,
      await readPriorityDirectory(
        activeSource({
          privRows: [
            { USERLOGIN: 'noa', ACTIVE: 'Y' },
            { USERLOGIN: 'amir', ACTIVE: null },
          ],
          usersBody: {
            value: [
              { USERLOGIN: 'noa', SNAME: 'נועה', USERID: 7 },
              { USERLOGIN: 'amir', SNAME: 'אמיר', USERID: 8 },
            ],
          },
        }),
      ),
    );
    expect(db.userByUsername('amir')?.disabled).toBe(false);
    expect(db.userByUsername('amir')?.priorityActive).toBe(false);
    expect(db.listUsers().some((user) => user.username === 'amir')).toBe(true);
    expect(db.listSelectableUsers().map((user) => user.username)).not.toContain('amir');
  });
});
