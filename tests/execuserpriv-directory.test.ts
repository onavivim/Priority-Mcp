import { randomBytes } from 'node:crypto';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createAdminApp } from '../src/admin/app.js';
import { knownForms } from '../src/authz/entities.js';
import { hashPassword } from '../src/authz/password.js';
import {
  EXECUSERPRIV_FORM,
  type ODataSource,
  execUserPrivFilter,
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

interface ExecRow {
  ENAME: string;
  TYPE: string;
  TITLE?: string;
  USERLOGIN: string;
  PRIV: string | null;
  EXEC?: number;
  USER?: number;
}

const users = {
  value: [
    { USERLOGIN: 'liron', SNAME: 'לירון', USERID: 7, INACTIVE: 'N' },
    { USERLOGIN: 'noa', SNAME: 'נועה', USERID: 8, INACTIVE: 'N' },
    { USERLOGIN: 'closed', SNAME: 'סגור', USERID: 9, INACTIVE: 'N' },
  ],
};

const liveRows: ExecRow[] = [
  {
    ENAME: 'AINVOICES',
    TYPE: 'F',
    TITLE: 'חשבוניות מס',
    USERLOGIN: 'liron',
    PRIV: 'W',
    EXEC: 4062,
    USER: 7,
  },
  {
    ENAME: 'ABSENTCHART',
    TYPE: 'F',
    TITLE: 'העדרויות לעובד',
    USERLOGIN: 'liron',
    PRIV: 'X',
    EXEC: 6135,
    USER: 7,
  },
  { ENAME: 'CUSTOMERS', TYPE: 'F', USERLOGIN: 'liron', PRIV: 'W', EXEC: 12, USER: 7 },
  { ENAME: 'CUSTOMERS', TYPE: 'M', USERLOGIN: 'liron', PRIV: 'W', EXEC: 11, USER: 7 },
  { ENAME: 'CUSTOMERS', TYPE: 'R', USERLOGIN: 'liron', PRIV: 'V', EXEC: 13, USER: 7 },
  { ENAME: 'ORDERS', TYPE: 'F', USERLOGIN: 'liron', PRIV: 'R', EXEC: 21, USER: 7 },
  { ENAME: 'LOGPART', TYPE: 'F', USERLOGIN: 'liron', PRIV: 'Q', EXEC: 31, USER: 7 },
  { ENAME: 'SUPPLIERS', TYPE: 'F', USERLOGIN: 'liron', PRIV: 'V', EXEC: 41, USER: 7 },
  { ENAME: 'PORDERS', TYPE: 'F', USERLOGIN: 'liron', PRIV: 'N', EXEC: 51, USER: 7 },
  { ENAME: 'WAREHOUSES', TYPE: 'F', USERLOGIN: 'liron', PRIV: 'D', EXEC: 61, USER: 7 },
  { ENAME: 'CUSTOMERS', TYPE: 'F', USERLOGIN: 'noa', PRIV: 'R', EXEC: 12, USER: 8 },
  { ENAME: 'ORDERS', TYPE: 'F', USERLOGIN: 'noa', PRIV: 'X', EXEC: 21, USER: 8 },
  { ENAME: 'CUSTOMERS', TYPE: 'F', USERLOGIN: 'closed', PRIV: 'X', EXEC: 12, USER: 9 },
  { ENAME: 'ORDERS', TYPE: 'F', USERLOGIN: 'closed', PRIV: 'X', EXEC: 21, USER: 9 },
  { ENAME: 'AINVOICES', TYPE: 'F', USERLOGIN: 'closed', PRIV: '', EXEC: 4062, USER: 9 },
];

function listedService(extra: string[] = []) {
  return {
    value: [
      { name: 'USERS', url: 'USERS' },
      { name: 'CUSTOMERS', url: 'CUSTOMERS' },
      { name: 'ORDERS', url: 'ORDERS' },
      { name: 'AINVOICES', url: 'AINVOICES' },
      { name: 'LOGPART', url: 'LOGPART' },
      { name: EXECUSERPRIV_FORM, url: EXECUSERPRIV_FORM },
      { name: 'FORMPRIV', url: 'FORMPRIV' },
      { name: 'CLMNPRIV', url: 'CLMNPRIV' },
      ...extra.map((name) => ({ name, url: name })),
    ],
  };
}

function filterNames(path: string): string[] {
  const query = path.includes('?') ? path.slice(path.indexOf('?') + 1) : '';
  const filter = new URLSearchParams(query).get('$filter') ?? '';
  return [...filter.matchAll(/ENAME eq '([A-Z][A-Z0-9_]*)'/g)].map((match) => match[1] ?? '');
}

function decodedFilter(path: string): string {
  const query = path.includes('?') ? path.slice(path.indexOf('?') + 1) : '';
  return new URLSearchParams(query).get('$filter') ?? '';
}

function execSource(options: {
  listed?: unknown;
  rows?: ExecRow[];
  execStatus?: number;
  formPriv?: unknown;
  clmnPriv?: unknown;
  pageSize?: number;
  honorTypeFilter?: boolean;
  rejectOrFilter?: boolean;
  nextLinkStyle?: 'relative' | 'absolute' | 'at' | 'drop-filter';
  rejectUnsafePath?: boolean;
  requests?: string[];
}): ODataSource {
  const rows = options.rows ?? liveRows;
  return {
    async get(path: string) {
      options.requests?.push(path);
      if (options.rejectUnsafePath) {
        const head = path.split('?')[0] ?? path;
        if (
          head.includes('://') ||
          head.includes('@') ||
          path.includes('..') ||
          path.includes('\\')
        ) {
          throw new Error('Rejected Priority path.');
        }
      }
      const key = path.split('?')[0] ?? path;
      if (path === '' || key === '') {
        if (options.listed === undefined) return { status: 200, body: listedService() };
        if (options.listed === null) return { status: 404, body: null };
        return { status: 200, body: options.listed };
      }
      if (key === 'USERS') return { status: 200, body: users };
      if (key === 'PRIVUSERS') {
        const rows = users.value.map((row) => ({ USERLOGIN: row.USERLOGIN, ACTIVE: 'Y' }));
        const filtered = path.includes('$filter=');
        return {
          status: 200,
          body: { value: filtered ? rows.filter((row) => row.ACTIVE === 'Y') : rows },
        };
      }
      if (key === EXECUSERPRIV_FORM) {
        if (options.execStatus && options.execStatus !== 200) {
          return { status: options.execStatus, body: null };
        }
        const filter = decodedFilter(path);
        if (options.rejectOrFilter && filter.includes(' or ')) {
          return { status: 400, body: null };
        }
        const names = new Set(filterNames(path));
        const typeOnly = options.honorTypeFilter !== false;
        let matched = names.size === 0 ? rows : rows.filter((row) => names.has(row.ENAME));
        if (typeOnly) matched = matched.filter((row) => row.TYPE === 'F');
        const skipToken = new URLSearchParams(path.split('?')[1] ?? '').get('$skiptoken') ?? '0';
        const skip = Number.parseInt(skipToken, 10) || 0;
        const size = options.pageSize ?? matched.length;
        const page = matched.slice(skip, skip + size);
        const next = skip + size < matched.length ? skip + size : undefined;
        const nextLink =
          next === undefined
            ? undefined
            : options.nextLinkStyle === 'absolute'
              ? `https://priority.example/odata/Priority/tabula.ini/demo/${EXECUSERPRIV_FORM}?$filter=${encodeURIComponent(filter)}&$skiptoken=${next}`
              : options.nextLinkStyle === 'at'
                ? `${EXECUSERPRIV_FORM}?$filter=${encodeURIComponent(filter)}&$skiptoken=${next}@page`
                : options.nextLinkStyle === 'drop-filter'
                  ? `${EXECUSERPRIV_FORM}?$skiptoken=${next}`
                  : `${EXECUSERPRIV_FORM}?$filter=${encodeURIComponent(filter)}&$skiptoken=${next}`;
        return {
          status: 200,
          body: {
            value: page,
            ...(nextLink ? { '@odata.nextLink': nextLink } : {}),
          },
        };
      }
      if (key === 'FORMPRIV') {
        if (options.formPriv === undefined) return { status: 404, body: null };
        return { status: 200, body: options.formPriv };
      }
      if (key === 'CLMNPRIV' || key === 'FORMCLMNPRIV') {
        if (options.clmnPriv === undefined) return { status: 404, body: null };
        return { status: 200, body: options.clmnPriv };
      }
      return { status: 404, body: null };
    },
  };
}

describe('EXECUSERPRIV directory import', () => {
  it('queries TYPE F catalog forms in modest encoded batches', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(execSource({ requests }));
    const execRequests = requests.filter((path) => path.startsWith(`${EXECUSERPRIV_FORM}?`));
    expect(execRequests.length).toBeGreaterThan(1);
    expect(requests.some((path) => path === EXECUSERPRIV_FORM)).toBe(false);
    const catalog = new Set(knownForms());
    const seen = new Set<string>();
    for (const path of execRequests) {
      expect(path).toContain('$filter=');
      expect(path).not.toMatch(/[ ']/);
      expect(path.length).toBeLessThan(1500);
      const filter = decodedFilter(path);
      expect(filter.startsWith("TYPE eq 'F' and (")).toBe(true);
      const names = filterNames(path);
      expect(names.length).toBeGreaterThan(0);
      expect(names.length).toBeLessThanOrEqual(15);
      expect(filter).toBe(execUserPrivFilter(names));
      for (const name of names) {
        expect(catalog.has(name)).toBe(true);
        seen.add(name);
      }
    }
    expect(seen.has('CUSTOMERS')).toBe(true);
    expect(seen.has('ORDERS')).toBe(true);
    expect(report.coverage.formPrivileges).toBe('imported');
  });

  it('maps W to write, R/Q/V to read, and X/N/D/empty to closed', async () => {
    const report = await readPriorityDirectory(execSource({}));
    const liron = report.users.find((user) => user.login === 'liron');
    expect(liron?.forms).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', access: 'write' },
        { form: 'AINVOICES', access: 'write' },
        { form: 'ORDERS', access: 'read' },
        { form: 'LOGPART', access: 'read' },
        { form: 'SUPPLIERS', access: 'read' },
      ]),
    );
    expect(liron?.forms.map((form) => form.form)).not.toEqual(
      expect.arrayContaining(['PORDERS', 'WAREHOUSES', 'ABSENTCHART']),
    );
    expect(report.users.find((user) => user.login === 'noa')?.forms).toEqual([
      { form: 'CUSTOMERS', access: 'read' },
    ]);
  });

  it('ignores menu and report rows that share a form ENAME', async () => {
    const report = await readPriorityDirectory(
      execSource({
        honorTypeFilter: false,
        rows: [
          { ENAME: 'CUSTOMERS', TYPE: 'M', USERLOGIN: 'liron', PRIV: 'W' },
          { ENAME: 'CUSTOMERS', TYPE: 'R', USERLOGIN: 'liron', PRIV: 'V' },
          { ENAME: 'CUSTOMERS', TYPE: 'F', USERLOGIN: 'liron', PRIV: 'R' },
        ],
      }),
    );
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.users.find((user) => user.login === 'liron')?.forms).toEqual([
      { form: 'CUSTOMERS', access: 'read' },
    ]);
  });

  it('imports the ceiling when a user only has closed X rows', async () => {
    const report = await readPriorityDirectory(execSource({}));
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.coverage.truncated).toBe(false);
    expect(report.coverage.usersWithoutPrivileges).toEqual(['closed']);
    expect(report.users.find((user) => user.login === 'closed')?.forms).toEqual([]);
  });

  it('does not let a later FORMPRIV probe overwrite a successful EXECUSERPRIV read', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(
      execSource({
        requests,
        formPriv: {
          value: Array.from({ length: 2001 }, (_, index) => ({
            USERLOGIN: 'liron',
            ENAME: 'CUSTOMERS',
            EXEC: 'Y',
            NOTE: index,
          })),
        },
      }),
    );
    expect(requests.some((path) => path.split('?')[0] === 'FORMPRIV')).toBe(false);
    expect(report.coverage.truncated).toBe(false);
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.users.find((user) => user.login === 'liron')?.forms).toEqual(
      expect.arrayContaining([{ form: 'CUSTOMERS', access: 'write' }]),
    );
  });

  it('falls back to FORMPRIV when EXECUSERPRIV returns 400 or 404', async () => {
    for (const status of [400, 404, 501]) {
      const requests: string[] = [];
      const report = await readPriorityDirectory(
        execSource({
          requests,
          execStatus: status,
          formPriv: {
            value: [{ USERLOGIN: 'liron', ENAME: 'ORDERS', EXEC: 'Y', UPDATE: 'Y' }],
          },
        }),
      );
      expect(report.coverage.formPrivileges, `HTTP ${status}`).toBe('imported');
      expect(report.users.find((user) => user.login === 'liron')?.forms).toEqual([
        { form: 'ORDERS', access: 'write' },
      ]);
      expect(
        report.coverage.notes.some(
          (note) => note.name === EXECUSERPRIV_FORM && note.status === 'missing',
        ),
      ).toBe(true);
      expect(requests.some((path) => path.split('?')[0] === 'FORMPRIV')).toBe(true);
    }
  });

  it('still tries EXECUSERPRIV when the service document could not be read', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(execSource({ listed: null, requests }));
    expect(requests.some((path) => path.startsWith(`${EXECUSERPRIV_FORM}?$filter=`))).toBe(true);
    expect(report.coverage.formPrivileges).toBe('imported');
  });

  it('still reads EXECUSERPRIV when the service document omitted that form', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(
      execSource({
        requests,
        listed: {
          value: [
            { name: 'USERS', url: 'USERS' },
            { name: 'CUSTOMERS', url: 'CUSTOMERS' },
            { name: 'ORDERS', url: 'ORDERS' },
          ],
        },
      }),
    );
    expect(requests.some((path) => path.startsWith(`${EXECUSERPRIV_FORM}?$filter=`))).toBe(true);
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.users.find((user) => user.login === 'liron')?.forms).toEqual(
      expect.arrayContaining([{ form: 'CUSTOMERS', access: 'write' }]),
    );
  });

  it('retries a rejected batch filter and keeps the ceiling', async () => {
    const report = await readPriorityDirectory(execSource({ rejectOrFilter: true }));
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.coverage.truncated).toBe(false);
    expect(report.users.find((user) => user.login === 'liron')?.forms).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', access: 'write' },
        { form: 'ORDERS', access: 'read' },
      ]),
    );
  });

  it('follows @odata.nextLink inside a batch', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(execSource({ requests, pageSize: 2 }));
    expect(requests.some((path) => path.includes('$skiptoken='))).toBe(true);
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.users.find((user) => user.login === 'liron')?.forms).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', access: 'write' },
        { form: 'ORDERS', access: 'read' },
      ]),
    );
  });

  it('follows an absolute nextLink and a skiptoken that contains @', async () => {
    for (const nextLinkStyle of ['absolute', 'at', 'drop-filter'] as const) {
      const requests: string[] = [];
      const report = await readPriorityDirectory(
        execSource({
          requests,
          pageSize: 1,
          nextLinkStyle,
          rejectUnsafePath: true,
        }),
      );
      expect(report.coverage.formPrivileges, nextLinkStyle).toBe('imported');
      expect(report.coverage.truncated, nextLinkStyle).toBe(false);
      expect(report.users.find((user) => user.login === 'liron')?.forms).toEqual(
        expect.arrayContaining([
          { form: 'CUSTOMERS', access: 'write' },
          { form: 'ORDERS', access: 'read' },
        ]),
      );
      expect(requests.some((path) => path.includes('$skiptoken='))).toBe(true);
      expect(
        requests.every((path) => !path.includes('://') && !path.split('?')[0]?.includes('@')),
      ).toBe(true);
    }
  });

  it('matches EXECUSERPRIV rows by Priority user id when the login differs', async () => {
    const report = await readPriorityDirectory(
      execSource({
        rows: [
          { ENAME: 'CUSTOMERS', TYPE: 'F', USERLOGIN: 'other-login', PRIV: 'W', USER: 7 },
          { ENAME: 'ORDERS', TYPE: 'F', USERLOGIN: 'liron', PRIV: 'R', USER: 7 },
        ],
      }),
    );
    expect(report.users.find((user) => user.login === 'liron')?.forms).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', access: 'write' },
        { form: 'ORDERS', access: 'read' },
      ]),
    );
  });

  it('does not treat CLMNPRIV rows without USERLOGIN as a truncated privilege read', async () => {
    const report = await readPriorityDirectory(
      execSource({
        clmnPriv: {
          value: [
            {
              TNAME: 'CUSTOMERS',
              CNAME: 'CONFIDENTIAL',
              MTNAME: 'CUSTOMERS',
              MCNAME: 'CONFIDENTIAL',
              MTITLE: 'לקוח חסוי?',
              COLUMNA: 16810,
            },
          ],
        },
      }),
    );
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.coverage.fieldPrivileges).toBe('unavailable');
    expect(report.coverage.truncated).toBe(false);
    const db = new AuthzStore(':memory:');
    open.push(db);
    const applied = applyPriorityDirectory(db, report);
    expect(applied.status).toBe('partial');
    const user = db.userByUsername('liron');
    expect(user?.formsKnown).toBe(true);
    expect(user?.fieldsKnown).toBe(false);
    expect(db.formCeilingFor(user?.id ?? '')).toEqual(
      expect.arrayContaining([{ form: 'CUSTOMERS', access: 'write' }]),
    );
  });

  it('includes extra form names passed through directory options', async () => {
    const requests: string[] = [];
    await readPriorityDirectory(execSource({ requests }), { forms: ['ABSENTCHART'] });
    expect(requests.some((path) => decodedFilter(path).includes("ENAME eq 'ABSENTCHART'"))).toBe(
      true,
    );
  });
});

function ownMark(html: string, form: string): string | undefined {
  return html.match(new RegExp(`data-code="${form}"[^>]*data-own-mark="([^"]+)"`))?.[1];
}

describe('admin tree after EXECUSERPRIV sync', () => {
  it('shows Priority W and R after sync even when MCP screen toggles stay off', async () => {
    const db = new AuthzStore(':memory:');
    open.push(db);
    db.upsertAdmin('root', passwordHash);
    const app = createAdminApp(db, {
      secureCookie: false,
      readOnly: false,
      directory: execSource({}),
    });
    const loginPage = await app.request(`${origin}/login`);
    const loginHtml = await loginPage.text();
    const loginCookie =
      loginPage.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_login_csrf='))
        ?.split(';')[0] ?? '';
    const login = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: {
        origin,
        'content-type': 'application/x-www-form-urlencoded',
        cookie: loginCookie,
      },
      body: new URLSearchParams({
        csrf: loginHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '',
        username: 'root',
        password,
      }),
    });
    const session =
      login.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_session='))
        ?.split(';')[0] ?? '';
    const home = await app.request(`${origin}/?confirm=sync`, { headers: { cookie: session } });
    const homeHtml = await home.text();
    const synced = await app.request(`${origin}/sync`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: homeHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '',
      }),
    });
    expect(synced.status).toBe(303);
    const user = db.userByUsername('liron');
    expect(user?.formsKnown).toBe(true);
    expect(db.formCeilingFor(user?.id ?? '')).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', access: 'write' },
        { form: 'ORDERS', access: 'read' },
      ]),
    );
    expect(
      db
        .permissionsFor('user', user?.id ?? '')
        .some((grant) => grant.scope === 'entity' && grant.effect === 'allow'),
    ).toBe(false);
    const page = await app.request(`${origin}/users/${user?.id}`, {
      headers: { cookie: session },
    });
    const html = await page.text();
    expect(page.status).toBe(200);
    expect(ownMark(html, 'CUSTOMERS')).toBe('W');
    expect(ownMark(html, 'AINVOICES')).toBe('W');
    expect(ownMark(html, 'ORDERS')).toBe('R');
    expect(ownMark(html, 'LOGPART')).toBe('R');
    expect(ownMark(html, 'PORDERS')).toBe('X');
    expect(html).toMatch(/data-code="CUSTOMERS"[^>]*data-enabled="0"/);
    expect(html).toMatch(/data-code="ORDERS"[^>]*data-enabled="0"/);
    expect(html).toMatch(/data-code="PORDERS"[^>]*data-enabled="0"/);
    expect(html).toContain('>!</span>');
    expect(html).toContain('data-code="CUSTOMERS"');
    expect(html).toMatch(/data-code="CUSTOMERS"[\s\S]*?>סגור</);
    expect(html).toContain('נעול לפי פריוריטי: אין גישה');
    expect(html).toContain('תקרת פריוריטי: אפשר גם לשנות');
  });

  it('renders W, R, X, and mixed module marks from imported privileges', async () => {
    const db = new AuthzStore(':memory:');
    open.push(db);
    db.upsertAdmin('root', passwordHash);
    const source = execSource({});
    const app = createAdminApp(db, { secureCookie: false, readOnly: false, directory: source });
    const loginPage = await app.request(`${origin}/login`);
    const loginHtml = await loginPage.text();
    const loginCookie =
      loginPage.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_login_csrf='))
        ?.split(';')[0] ?? '';
    const login = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: {
        origin,
        'content-type': 'application/x-www-form-urlencoded',
        cookie: loginCookie,
      },
      body: new URLSearchParams({
        csrf: loginHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '',
        username: 'root',
        password,
      }),
    });
    const session =
      login.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_session='))
        ?.split(';')[0] ?? '';
    const home = await app.request(`${origin}/?confirm=sync`, { headers: { cookie: session } });
    const homeHtml = await home.text();
    const synced = await app.request(`${origin}/sync`, {
      method: 'POST',
      headers: {
        origin,
        cookie: session,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: homeHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '',
      }),
    });
    expect(synced.status).toBe(303);
    const user = db.userByUsername('liron');
    expect(user?.formsKnown).toBe(true);
    db.replaceApiForms(['CUSTOMERS', 'ORDERS', 'AINVOICES', 'PORDERS']);
    db.grant({
      subjectType: 'user',
      subjectId: user?.id ?? '',
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    db.setScreen(user?.id ?? '', 'CUSTOMERS', true);
    db.setScreen(user?.id ?? '', 'ORDERS', true);
    const page = await app.request(`${origin}/users/${user?.id}`, {
      headers: { cookie: session },
    });
    const html = await page.text();
    expect(page.status).toBe(200);
    expect(html).toContain('data-code="CUSTOMERS"');
    expect(html).toContain('data-own-mark="W"');
    expect(html).toContain('data-code="ORDERS"');
    expect(html).toContain('data-own-mark="R"');
    expect(html).toContain('data-code="PORDERS"');
    expect(html).toContain('נעול לפי פריוריטי: אין גישה');
    expect(html).toContain('>!</span>');
    expect(html).toContain('תקרת פריוריטי: אפשר גם לשנות');
    expect(html).toContain('תקרת פריוריטי: קריאה בלבד');
  });
});
