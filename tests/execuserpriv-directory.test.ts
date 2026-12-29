import { randomBytes } from 'node:crypto';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createAdminApp } from '../src/admin/app.js';
import { buildPriorityMenu } from '../src/admin/screen-tree.js';
import { knownForms } from '../src/authz/entities.js';
import { canListTool, decide } from '../src/authz/evaluate.js';
import { hashPassword } from '../src/authz/password.js';
import {
  EXECUSERPRIV_FORM,
  type ODataSource,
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
  FATENAME?: string;
  FATTYPE?: string;
  USERLOGIN: string;
  PRIV: string | null;
  EXEC?: number;
  USER?: number;
}

const users = {
  value: [
    { USERLOGIN: 'usera', SNAME: 'משתמש א', USERID: 7, INACTIVE: 'N' },
    { USERLOGIN: 'userb', SNAME: 'משתמש ב', USERID: 8, INACTIVE: 'N' },
    { USERLOGIN: 'closed', SNAME: 'סגור', USERID: 9, INACTIVE: 'N' },
  ],
};

const liveRows: ExecRow[] = [
  {
    ENAME: 'AINVOICES',
    TYPE: 'F',
    TITLE: 'חשבוניות מס',
    USERLOGIN: 'usera',
    PRIV: 'W',
    EXEC: 4062,
    USER: 7,
  },
  {
    ENAME: 'ABSENTCHART',
    TYPE: 'F',
    TITLE: 'העדרויות לעובד',
    USERLOGIN: 'usera',
    PRIV: 'X',
    EXEC: 6135,
    USER: 7,
  },
  { ENAME: 'CUSTOMERS', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'W', EXEC: 12, USER: 7 },
  { ENAME: 'CUSTOMERS', TYPE: 'M', USERLOGIN: 'usera', PRIV: 'W', EXEC: 11, USER: 7 },
  { ENAME: 'CUSTOMERS', TYPE: 'R', USERLOGIN: 'usera', PRIV: 'V', EXEC: 13, USER: 7 },
  { ENAME: 'ORDERS', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'R', EXEC: 21, USER: 7 },
  { ENAME: 'LOGPART', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'Q', EXEC: 31, USER: 7 },
  { ENAME: 'SUPPLIERS', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'V', EXEC: 41, USER: 7 },
  { ENAME: 'PORDERS', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'N', EXEC: 51, USER: 7 },
  { ENAME: 'WAREHOUSES', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'D', EXEC: 61, USER: 7 },
  { ENAME: 'CUSTOMERS', TYPE: 'F', USERLOGIN: 'userb', PRIV: 'R', EXEC: 12, USER: 8 },
  { ENAME: 'ORDERS', TYPE: 'F', USERLOGIN: 'userb', PRIV: 'X', EXEC: 21, USER: 8 },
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
  ignoreOffset?: boolean;
  omitNextLink?: boolean;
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
        const typeOnly = options.honorTypeFilter !== false;
        const matched = typeOnly
          ? rows.filter((row) => ['F', 'M', 'R', 'P'].includes(row.TYPE))
          : rows;
        const query = new URLSearchParams(path.split('?')[1] ?? '');
        const skip = options.ignoreOffset
          ? 0
          : Number(query.get('$skiptoken') ?? query.get('$skip') ?? '0');
        const size = options.pageSize ?? matched.length;
        const page = matched.slice(skip, skip + size);
        const next = skip + size < matched.length ? skip + size : undefined;
        const nextLink =
          next === undefined || options.omitNextLink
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
  it('imports service forms outside the MCP catalog even without next links or counts', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(
      execSource({
        requests,
        pageSize: 2,
        omitNextLink: true,
        rows: [
          ...liveRows,
          { ENAME: 'DOCUMENTS_Q', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'W' },
          { ENAME: 'SERNUMBERS', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'R' },
          { ENAME: 'DOCUMENTS_Z', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'X' },
        ],
      }),
    );
    expect(knownForms()).not.toContain('DOCUMENTS_Q');
    const execRequests = requests.filter((path) => path.startsWith(`${EXECUSERPRIV_FORM}?`));
    expect(execRequests.length).toBeGreaterThan(2);
    expect(execRequests.every((path) => !decodedFilter(path).includes('ENAME eq'))).toBe(true);
    expect(report.coverage.formPrivileges).toBe('imported');
    const usera = report.users.find((user) => user.login === 'usera');
    expect(usera?.forms).toEqual(
      expect.arrayContaining([
        { form: 'DOCUMENTS_Q', access: 'write' },
        { form: 'SERNUMBERS', access: 'read' },
      ]),
    );
    expect(usera?.forms.map((form) => form.form)).not.toContain('DOCUMENTS_Z');

    const db = new AuthzStore(':memory:');
    open.push(db);
    applyPriorityDirectory(db, report);
    const user = db.userByUsername('usera');
    expect(db.formCeilingFor(user?.id ?? '')).toContainEqual({
      form: 'DOCUMENTS_Q',
      access: 'write',
    });
    expect(db.permissionsFor('user', user?.id ?? '')).toEqual([]);
  });

  it('persists Priority menu paths independently of grants, preserving repeated placements', async () => {
    const rows: ExecRow[] = [
      {
        ENAME: 'SERVICE_MODULE',
        TITLE: 'שרות ואחזקה',
        TYPE: 'M',
        FATENAME: 'MAIN',
        FATTYPE: 'M',
        USERLOGIN: 'usera',
        PRIV: 'W',
      },
      {
        ENAME: 'SERVCALLS',
        TITLE: 'קריאות שרות',
        TYPE: 'M',
        FATENAME: 'SERVICE_MODULE',
        FATTYPE: 'M',
        USERLOGIN: 'usera',
        PRIV: 'W',
      },
      {
        ENAME: 'OTHER_MENU',
        TITLE: 'שירות נוסף',
        TYPE: 'M',
        FATENAME: 'MAIN',
        FATTYPE: 'M',
        USERLOGIN: 'usera',
        PRIV: 'W',
      },
      {
        ENAME: 'DOCUMENTS_Q',
        TYPE: 'F',
        FATENAME: 'SERVCALLS',
        FATTYPE: 'M',
        USERLOGIN: 'usera',
        PRIV: 'W',
      },
      {
        ENAME: 'DOCUMENTS_Q',
        TYPE: 'F',
        FATENAME: 'OTHER_MENU',
        FATTYPE: 'M',
        USERLOGIN: 'usera',
        PRIV: 'W',
      },
      {
        ENAME: 'DETAIL',
        TYPE: 'F',
        FATENAME: 'DOCUMENTS_Q',
        FATTYPE: 'F',
        USERLOGIN: 'usera',
        PRIV: 'R',
      },
      {
        ENAME: 'SERVICE_MODULE',
        TYPE: 'M',
        FATENAME: 'SERVCALLS',
        FATTYPE: 'M',
        USERLOGIN: 'usera',
        PRIV: 'W',
      },
      {
        ENAME: 'SERVICE_REPORT',
        TYPE: 'R',
        FATENAME: 'SERVCALLS',
        FATTYPE: 'M',
        USERLOGIN: 'usera',
        PRIV: 'V',
      },
    ];
    const db = new AuthzStore(':memory:');
    open.push(db);
    applyPriorityDirectory(db, await readPriorityDirectory(execSource({ rows })));
    const usera = db.userByUsername('usera');
    if (!usera) throw new Error('Missing synced user');
    const ceiling = db.formCeilingFor(usera.id);
    expect(ceiling.map((form) => form.form).sort()).toEqual(['DETAIL', 'DOCUMENTS_Q']);
    expect(db.permissionsFor('user', usera.id)).toEqual([]);
    const tree = buildPriorityMenu(
      ceiling.map(({ form }) => ({ form, label: form, allowed: false, locked: false, note: '' })),
      db.priorityMenuFor(usera),
    );
    const branch = tree.find((node) => node.form === 'SERVICE_MODULE');
    expect(branch?.label).toBe('שרות ואחזקה');
    const calls = branch?.children?.find((node) => node.form === 'SERVCALLS');
    expect(calls?.children?.find((node) => node.form === 'SERVICE_REPORT')).toMatchObject({
      menu: true,
      allowed: false,
    });
    const call = calls?.children?.find((node) => node.form === 'DOCUMENTS_Q');
    expect(call?.form).toBe('DOCUMENTS_Q');
    expect(call?.children?.[0]?.form).toBe('DETAIL');
    expect(tree.find((node) => node.form === 'OTHER_MENU')?.children?.[0]?.form).toBe(
      'DOCUMENTS_Q',
    );
  });

  it('lists mirrored read tools by screen without granting unverified columns', async () => {
    const db = new AuthzStore(':memory:');
    open.push(db);
    const report = await readPriorityDirectory(execSource({}));
    report.coverage.fieldPrivileges = 'unavailable';
    applyPriorityDirectory(db, report);
    for (const login of ['usera', 'userb']) {
      const who = db.principalByUsername(login);
      if (!who) throw new Error('Missing imported principal');
      expect(canListTool(who, 'priority_list_customers')).toBe(true);
      expect(canListTool(who, 'priority_create_record')).toBe(false);
      expect(decide(who, 'priority_list_customers', {}).reason).toBe('fields_unknown');
    }
    const user = report.users.find((entry) => entry.login === 'usera');
    if (!user) throw new Error('Missing source account');
    user.forms = user.forms.filter((entry) => entry.form !== 'CUSTOMERS');
    applyPriorityDirectory(db, report);
    const who = db.principalByUsername('usera');
    if (!who) throw new Error('Missing imported principal');
    expect(canListTool(who, 'priority_list_customers')).toBe(false);
  });

  it('mirrors synced screens for every active user, revokes removed screens and blocks writes and hidden fields', async () => {
    const db = new AuthzStore(':memory:');
    open.push(db);
    const report = await readPriorityDirectory(execSource({}));
    report.coverage.fieldPrivileges = 'imported';
    report.users
      .find((user) => user.login === 'usera')
      ?.fields.push({
        form: 'CUSTOMERS',
        field: 'COST',
        restriction: 'hidden',
      });
    applyPriorityDirectory(db, report);
    const usera = db.userByUsername('usera');
    if (!usera) throw new Error('Missing imported account');
    db.setScreen(usera.id, 'CUSTOMERS', false);
    db.setScreen(usera.id, 'ORDERS', true);
    const decision = (login: string, form: string, select = ['CUSTNAME']) => {
      const principal = db.principalByUsername(login);
      if (!principal) throw new Error('Missing imported principal');
      return decide(principal, 'priority_query', { form, select, top: 1 });
    };
    expect(decision('usera', 'CUSTOMERS')).toMatchObject({
      allow: false,
      reason: 'entity_denied',
      detail: 'CUSTOMERS',
    });
    expect(decision('usera', 'ORDERS', ['ORDNAME']).reason).toBe('row_scope_unknown');
    expect(decision('userb', 'CUSTOMERS').reason).toBe('row_scope_unknown');
    expect(decision('usera', 'PORDERS').allow).toBe(false);
    db.setScreen(usera.id, 'CUSTOMERS', true);
    expect(decision('usera', 'CUSTOMERS').reason).toBe('row_scope_unknown');
    expect(decision('usera', 'CUSTOMERS', ['COST']).reason).toBe('field_denied');

    const principal = db.principalByUsername('usera');
    if (!principal) throw new Error('Missing imported principal');
    principal.userGrants.push({ scope: 'access', value: 'write', effect: 'allow' });
    expect(decide(principal, 'priority_create_record', { form: 'CUSTOMERS' }).reason).toBe(
      'read_only',
    );

    const user = report.users.find((entry) => entry.login === 'usera');
    if (!user) throw new Error('Missing source account');
    user.forms = user.forms.filter((entry) => entry.form !== 'ORDERS');
    applyPriorityDirectory(db, report);
    expect(decision('usera', 'ORDERS').allow).toBe(false);

    user.inactive = true;
    applyPriorityDirectory(db, report);
    expect(decision('usera', 'CUSTOMERS').allow).toBe(false);
    user.inactive = false;
    applyPriorityDirectory(db, report);
    expect(decision('usera', 'CUSTOMERS').reason).toBe('row_scope_unknown');
    applyPriorityDirectory(db, await readPriorityDirectory(execSource({ execStatus: 404 })));
    expect(decision('usera', 'CUSTOMERS').allow).toBe(false);
  });

  it('keeps role template screen denies when mirroring Priority screens', async () => {
    const db = new AuthzStore(':memory:');
    open.push(db);
    const report = await readPriorityDirectory(execSource({}));
    report.coverage.fieldPrivileges = 'imported';
    applyPriorityDirectory(db, report);
    expect(db.mirrorPriorityRead()).toBe(true);
    const usera = db.userByUsername('usera');
    if (!usera) throw new Error('Missing imported account');
    const decision = (form: string, select: string[]) => {
      const principal = db.principalByUsername('usera');
      if (!principal) throw new Error('Missing imported principal');
      return decide(principal, 'priority_query', { form, select, top: 1 });
    };
    expect(decision('CUSTOMERS', ['CUSTNAME']).reason).toBe('row_scope_unknown');

    const role = db.createRole('no-customers', '');
    db.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'deny',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    db.setUserRole(usera.id, role.id, true);
    expect(decision('CUSTOMERS', ['CUSTNAME'])).toMatchObject({
      allow: false,
      reason: 'entity_denied',
    });
    expect(decision('ORDERS', ['ORDNAME']).reason).toBe('row_scope_unknown');

    const principal = db.principalByUsername('usera');
    if (!principal) throw new Error('Missing imported principal');
    principal.userGrants.push({ scope: 'entity', value: 'CUSTOMERS', effect: 'allow' });
    expect(
      decide(principal, 'priority_query', { form: 'CUSTOMERS', select: ['CUSTNAME'] }).reason,
    ).toBe('entity_denied');
    if (!principal.ceiling) throw new Error('Missing ceiling');
    principal.ceiling.rowScopeUnverified = false;
    expect(decide(principal, 'priority_query', { form: 'ORDERS', select: ['ORDNAME'] }).allow).toBe(
      true,
    );
    principal.roleGrants.push({ scope: 'entity', value: '*', effect: 'deny' });
    expect(
      decide(principal, 'priority_query', { form: 'ORDERS', select: ['ORDNAME'], top: 1 }).reason,
    ).toBe('entity_denied');
  });

  it('maps W to write, R/Q/V to read, and X/N/D/empty to closed', async () => {
    const report = await readPriorityDirectory(execSource({}));
    const usera = report.users.find((user) => user.login === 'usera');
    expect(usera?.forms).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', access: 'write' },
        { form: 'AINVOICES', access: 'write' },
        { form: 'ORDERS', access: 'read' },
        { form: 'LOGPART', access: 'read' },
        { form: 'SUPPLIERS', access: 'read' },
      ]),
    );
    expect(usera?.forms.map((form) => form.form)).not.toEqual(
      expect.arrayContaining(['PORDERS', 'WAREHOUSES', 'ABSENTCHART']),
    );
    expect(report.users.find((user) => user.login === 'userb')?.forms).toEqual([
      { form: 'CUSTOMERS', access: 'read' },
    ]);
  });

  it('ignores menu and report rows that share a form ENAME', async () => {
    const report = await readPriorityDirectory(
      execSource({
        honorTypeFilter: false,
        rows: [
          { ENAME: 'CUSTOMERS', TYPE: 'M', USERLOGIN: 'usera', PRIV: 'W' },
          { ENAME: 'CUSTOMERS', TYPE: 'R', USERLOGIN: 'usera', PRIV: 'V' },
          { ENAME: 'CUSTOMERS', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'R' },
        ],
      }),
    );
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.users.find((user) => user.login === 'usera')?.forms).toEqual([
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
            USERLOGIN: 'usera',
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
    expect(report.users.find((user) => user.login === 'usera')?.forms).toEqual(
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
            value: [{ USERLOGIN: 'usera', ENAME: 'ORDERS', EXEC: 'Y', UPDATE: 'Y' }],
          },
        }),
      );
      expect(report.coverage.formPrivileges, `HTTP ${status}`).toBe('imported');
      expect(report.users.find((user) => user.login === 'usera')?.forms).toEqual([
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
    expect(report.users.find((user) => user.login === 'usera')?.forms).toEqual(
      expect.arrayContaining([{ form: 'CUSTOMERS', access: 'write' }]),
    );
  });

  it('discards partial privileges when Priority ignores the offset', async () => {
    const report = await readPriorityDirectory(
      execSource({ pageSize: 2, omitNextLink: true, ignoreOffset: true }),
    );
    expect(report.coverage.formPrivileges).toBe('unavailable');
    expect(report.coverage.truncated).toBe(true);
    expect(report.users.every((user) => user.forms.length === 0)).toBe(true);
  });

  it('follows @odata.nextLink within a page', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(execSource({ requests, pageSize: 2 }));
    expect(requests.some((path) => path.includes('$skiptoken='))).toBe(true);
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.users.find((user) => user.login === 'usera')?.forms).toEqual(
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
      expect(report.users.find((user) => user.login === 'usera')?.forms).toEqual(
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
          { ENAME: 'ORDERS', TYPE: 'F', USERLOGIN: 'usera', PRIV: 'R', USER: 7 },
        ],
      }),
    );
    expect(report.users.find((user) => user.login === 'usera')?.forms).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', access: 'write' },
        { form: 'ORDERS', access: 'read' },
      ]),
    );
  });

  it('keeps mirrored columns unknown when only an empty CLMNPRIV form answers', async () => {
    const requests: string[] = [];
    const report = await readPriorityDirectory(
      execSource({ requests, clmnPriv: { value: [] }, listed: listedService(['FORMCLMNPRIV']) }),
    );
    expect(report.coverage.effectiveFormPrivileges).toBe(true);
    expect(report.coverage.fieldPrivileges).toBe('unavailable');
    expect(report.coverage.truncated).toBe(false);
    expect(
      requests.some((path) => ['CLMNPRIV', 'FORMCLMNPRIV'].includes(path.split('?')[0] ?? '')),
    ).toBe(false);
    const db = new AuthzStore(':memory:');
    open.push(db);
    applyPriorityDirectory(db, report);
    expect(db.mirrorPriorityRead()).toBe(true);
    expect(db.userByUsername('usera')?.fieldsKnown).toBe(false);
    const principal = db.principalByUsername('usera');
    if (!principal) throw new Error('Missing imported principal');
    expect(
      decide(principal, 'priority_query', { form: 'CUSTOMERS', select: ['CUSTNAME'], top: 1 }),
    ).toMatchObject({ allow: false, reason: 'fields_unknown' });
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
    const user = db.userByUsername('usera');
    expect(user?.formsKnown).toBe(true);
    expect(user?.fieldsKnown).toBe(false);
    expect(db.formCeilingFor(user?.id ?? '')).toEqual(
      expect.arrayContaining([{ form: 'CUSTOMERS', access: 'write' }]),
    );
  });
});

function ownMark(html: string, form: string): string | undefined {
  return html.match(new RegExp(`data-code="${form}"[^>]*data-own-mark="([^"]+)"`))?.[1];
}

describe('admin tree after EXECUSERPRIV sync', () => {
  it('shows both Priority W and R screens enabled for MCP reads', async () => {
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
    const user = db.userByUsername('usera');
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
    expect(html).toMatch(/data-code="CUSTOMERS"[^>]*data-enabled="1"/);
    expect(html).toMatch(/data-code="ORDERS"[^>]*data-enabled="1"/);
    expect(html).toMatch(/data-code="PORDERS"[^>]*data-enabled="0"/);
    expect(html).toContain('>!</span>');
    expect(html).toContain('data-code="CUSTOMERS"');
    expect(html).toMatch(/data-code="CUSTOMERS"[\s\S]*?>סגור</);
    expect(html).toContain('נעול לפי פריוריטי: אין גישה');
    expect(html).toContain('תקרת פריוריטי: אפשר גם לשנות');
    if (!user) throw new Error('Missing user');
    const getPage = async () =>
      (await app.request(`${origin}/users/${user.id}`, { headers: { cookie: session } })).text();
    const change = async (action: string, markup: string, index = '0') =>
      app.request(`${origin}/users/${user.id}/branch`, {
        method: 'POST',
        headers: { origin, cookie: session, 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          action,
          index,
          csrf: homeHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '',
          revision: markup.match(/name="revision" value="([^"]+)"/)?.[1] ?? '',
        }),
      });
    const visible = (login: string) =>
      db.principalByUsername(login)?.ceiling?.forms.has('CUSTOMERS');
    expect((await change('write', html)).status).toBe(400);
    expect((await change('block', html, '99999')).status).toBe(400);
    expect((await change('block', html)).status).toBe(303);
    expect(visible('usera')).toBe(false);
    expect(visible('userb')).toBe(true);
    expect((await change('read', html)).status).toBe(409);
    applyPriorityDirectory(db, await readPriorityDirectory(execSource({})));
    expect(visible('usera')).toBe(false);
    const blocked = await getPage();
    expect(blocked).toContain('חסום ידנית בחיבור');
    expect((await change('read', blocked)).status).toBe(303);
    expect(visible('usera')).toBe(true);
    expect(db.principalByUsername('usera')?.ceiling?.forms.has('PORDERS')).toBe(false);
    expect(db.screenChoices(user).get('CUSTOMERS')).toBe('read');
    expect((await change('reset', await getPage())).status).toBe(303);
    expect(db.screenChoices(user).size).toBe(0);
    db.replacePriorityMenu(user.id, user.priorityLogin, [
      {
        parent: 'MAIN',
        parentType: 'M',
        type: 'M',
        code: 'SERVICE',
        title: 'Service',
        access: 'read',
      },
      {
        parent: 'SERVICE',
        parentType: 'M',
        type: 'F',
        code: 'CUSTOMERS',
        title: 'Customers',
        access: 'read',
      },
      {
        parent: 'CUSTOMERS',
        parentType: 'F',
        type: 'F',
        code: 'ORDERS',
        title: 'Orders',
        access: 'read',
      },
      {
        parent: 'MAIN',
        parentType: 'M',
        type: 'F',
        code: 'CUSTOMERS',
        title: 'Alias',
        access: 'read',
      },
    ]);
    const tree = await getPage();
    const index = [...tree.matchAll(/data-tree-node[^>]*data-code="([^"]*)"/g)].findIndex(
      (m) => m[1] === 'SERVICE',
    );
    expect(index).toBeGreaterThan(0);
    expect((await change('block', tree, String(index))).status).toBe(303);
    const principal = db.principalByUsername('usera');
    if (!principal) throw new Error('Missing principal');
    expect(canListTool(principal, 'priority_list_customers')).toBe(false);
    expect(decide(principal, 'priority_query', { form: 'ORDERS', select: ['ORDNAME'] }).allow).toBe(
      false,
    );
    expect(principal.ceiling?.forms.has('AINVOICES')).toBe(true);
    expect([...db.screenChoices(user).keys()].sort()).toEqual(['CUSTOMERS', 'ORDERS']);
    expect((await change('reset', await getPage(), String(index))).status).toBe(303);
    expect(visible('usera')).toBe(true);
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
    const user = db.userByUsername('usera');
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
