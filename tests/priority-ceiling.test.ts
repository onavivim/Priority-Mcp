import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { createAdminApp } from '../src/admin/app.js';
import { decide } from '../src/authz/evaluate.js';
import { fieldRulesFor } from '../src/authz/field-guard.js';
import { prepareRawOData } from '../src/authz/odata-query.js';
import { hashPassword } from '../src/authz/password.js';
import { readPriorityDirectory } from '../src/authz/priority-directory.js';
import type { ODataSource } from '../src/authz/priority-directory.js';
import { applyPriorityDirectory } from '../src/authz/priority-sync.js';
import { redactToolResult, redactValue } from '../src/authz/redact.js';
import { AuthzStore } from '../src/authz/store.js';
import { beginToolCall, finishToolCall, installAuthzListFilters } from '../src/authz/surface.js';
import { hashToken, tokenPrefix } from '../src/authz/tokens.js';
import { projectPriorityUser } from '../src/tools/meta.js';

const open: AuthzStore[] = [];
afterEach(() => {
  for (const store of open.splice(0)) store.close();
});

function must<T>(value: T | undefined | null): T {
  if (value == null) throw new Error('expected a value');
  return value;
}

function store(): AuthzStore {
  const next = new AuthzStore(':memory:');
  open.push(next);
  return next;
}

function source(pages: Record<string, unknown>): ODataSource {
  return {
    async get(path: string) {
      const key = path.split('?')[0] ?? path;
      const body = pages[path] ?? pages[key];
      if (body === undefined) {
        if (key === 'PRIVUSERS' && pages.USERS) {
          const synthesized = privUsersFromUsers(pages.USERS);
          return {
            status: 200,
            body: path.includes('$filter=') ? onlyActivePrivUsers(synthesized) : synthesized,
          };
        }
        return { status: 404, body: null };
      }
      if (key === 'PRIVUSERS' && path.includes('$filter=') && body && typeof body === 'object') {
        return { status: 200, body: onlyActivePrivUsers(body) };
      }
      return { status: 200, body };
    },
  };
}

function privUsersFromUsers(usersBody: unknown): {
  value: { USERLOGIN: string; ACTIVE: string | null }[];
} {
  const rows =
    usersBody &&
    typeof usersBody === 'object' &&
    Array.isArray((usersBody as { value?: unknown }).value)
      ? ((usersBody as { value: Record<string, unknown>[] }).value ?? [])
      : [];
  return {
    value: rows.map((row) => ({
      USERLOGIN: String(row.USERLOGIN ?? row.LOGIN ?? ''),
      ACTIVE: row.INACTIVE === 'Y' ? null : 'Y',
    })),
  };
}

function onlyActivePrivUsers(body: unknown): unknown {
  if (!body || typeof body !== 'object' || !Array.isArray((body as { value?: unknown }).value)) {
    return body;
  }
  const record = body as { value: { ACTIVE?: unknown }[] };
  return {
    ...record,
    value: record.value.filter(
      (row) =>
        String(row.ACTIVE ?? '')
          .trim()
          .toUpperCase() === 'Y',
    ),
  };
}

const service = {
  value: [
    { name: 'USERS', url: 'USERS' },
    { name: 'CUSTOMERS', url: 'CUSTOMERS' },
    { name: 'ORDERS', url: 'ORDERS' },
    { name: 'SUPPLIERS', url: 'SUPPLIERS' },
    { name: 'FORMPRIV', url: 'FORMPRIV' },
    { name: 'FORMCLMNPRIV', url: 'FORMCLMNPRIV' },
  ],
};

const users = {
  value: [
    {
      USERLOGIN: 'noa',
      SNAME: 'נועה לדוגמה',
      USERID: 7,
      INACTIVE: 'N',
      EMAIL: 'noa@example.test',
    },
    { USERLOGIN: 'amir', SNAME: 'אמיר לדוגמה', USERID: 8, INACTIVE: 'Y' },
  ],
};

const formPriv = {
  value: [
    { USERLOGIN: 'noa', ENAME: 'CUSTOMERS', EXEC: 'Y', UPDATE: 'N' },
    { USERLOGIN: 'noa', ENAME: 'ORDERS', EXEC: 'Y', UPDATE: 'Y' },
    { USERLOGIN: 'amir', ENAME: 'CUSTOMERS', EXEC: 'Y' },
  ],
};

const fieldPriv = {
  value: [
    { USERLOGIN: 'noa', ENAME: 'CUSTOMERS', COLUMNNAME: 'PRICE', HIDDEN: 'Y' },
    { USERLOGIN: 'noa', ENAME: 'ORDERS', COLUMNNAME: 'DETAILS', READONLY: 'Y' },
  ],
};

describe('Priority directory', () => {
  it('imports users, screens, and hidden columns from mocked OData', async () => {
    const report = await readPriorityDirectory(
      source({
        '': service,
        USERS: users,
        FORMPRIV: formPriv,
        FORMCLMNPRIV: fieldPriv,
      }),
    );
    expect(report.coverage.users).toBe('imported');
    expect(report.coverage.formPrivileges).toBe('imported');
    expect(report.coverage.fieldPrivileges).toBe('imported');
    expect(report.coverage.apiForms).toBe('imported');
    const noa = report.users.find((user) => user.login === 'noa');
    expect(noa?.displayName).toBe('נועה לדוגמה');
    expect(noa?.forms).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', access: 'read' },
        { form: 'ORDERS', access: 'write' },
      ]),
    );
    expect(noa?.fields).toEqual(
      expect.arrayContaining([
        { form: 'CUSTOMERS', field: 'PRICE', restriction: 'hidden' },
        { form: 'ORDERS', field: 'DETAILS', restriction: 'readonly' },
      ]),
    );
    expect(report.users.find((user) => user.login === 'amir')?.inactive).toBe(true);
  });

  it('leaves privileges unavailable when the forms are not in the API list', async () => {
    const report = await readPriorityDirectory(
      source({
        '': { value: [{ name: 'USERS', url: 'USERS' }] },
        USERS: users,
      }),
    );
    expect(report.coverage.users).toBe('imported');
    expect(report.coverage.formPrivileges).toBe('unavailable');
    expect(report.coverage.fieldPrivileges).toBe('unavailable');
    expect(report.users[0]?.forms).toEqual([]);
  });
});

describe('Priority ceiling', () => {
  it('denies a screen the admin allowed when Priority does not', async () => {
    const db = store();
    const report = await readPriorityDirectory(
      source({ '': service, USERS: users, FORMPRIV: formPriv, FORMCLMNPRIV: fieldPriv }),
    );
    applyPriorityDirectory(db, report);
    const user = db.userByUsername('noa');
    expect(user?.ceilingEnforced).toBe(true);
    expect(user?.priorityLogin).toBe('noa');
    db.grant({
      subjectType: 'user',
      subjectId: user?.id ?? '',
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: user?.id ?? '',
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    expect(() =>
      db.grant({
        subjectType: 'user',
        subjectId: user?.id ?? '',
        effect: 'allow',
        scope: 'entity',
        value: 'SUPPLIERS',
      }),
    ).toThrow(/פריוריטי/);
    const role = db.createRole('רחב', 'יותר ממה שפריוריטי מרשה');
    db.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'entity',
      value: 'SUPPLIERS',
    });
    db.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'entity',
      value: 'NOTAFORM',
    });
    db.setUserRole(user?.id ?? '', role.id, true);
    const principal = db.principalByUsername('noa');
    expect(principal).toBeTruthy();
    expect(decide(must(principal), 'priority_list_customers', {}).allow).toBe(true);
    const suppliers = decide(must(principal), 'priority_query', { form: 'SUPPLIERS' });
    expect(suppliers.allow).toBe(false);
    expect(suppliers.reason).toBe('priority_ceiling');
    const unknown = decide(must(principal), 'priority_query', { form: 'NOTAFORM' });
    expect(unknown.allow).toBe(false);
    expect(['priority_ceiling', 'api_form_disabled']).toContain(unknown.reason);
  });

  it('denies everything when the sync did not resolve screen privileges', () => {
    const db = store();
    db.importPriorityUser({
      login: 'noa',
      priorityUserId: '7',
      displayName: 'נועה לדוגמה',
      inactive: false,
      syncStatus: 'failed',
      syncDetail: 'failed',
      formsKnown: false,
      fieldsKnown: false,
      forms: [{ form: 'CUSTOMERS', access: 'write' }],
      fields: [],
    });
    const user = db.userByUsername('noa');
    db.grant({
      subjectType: 'user',
      subjectId: user?.id ?? '',
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    expect(() =>
      db.grant({
        subjectType: 'user',
        subjectId: user?.id ?? '',
        effect: 'allow',
        scope: 'entity',
        value: 'CUSTOMERS',
      }),
    ).toThrow(/פריוריטי/);
    const role = db.createRole('קוראים', '');
    db.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    db.setUserRole(user?.id ?? '', role.id, true);
    const decision = decide(must(db.principalByUsername('noa')), 'priority_list_customers', {});
    expect(decision.allow).toBe(false);
    expect(decision.reason).toBe('priority_unsynced');
  });

  it('hides a Priority-hidden column even when the admin did not hide it', async () => {
    const db = store();
    applyPriorityDirectory(
      db,
      await readPriorityDirectory(
        source({ '': service, USERS: users, FORMPRIV: formPriv, FORMCLMNPRIV: fieldPriv }),
      ),
    );
    const user = db.userByUsername('noa');
    db.setScreen(user?.id ?? '', 'CUSTOMERS', true);
    const principal = db.principalByUsername('noa');
    expect(principal).toBeTruthy();
    const filtered = decide(must(principal), 'priority_query', {
      form: 'CUSTOMERS',
      filter: 'PRICE gt 1',
    });
    expect(filtered.allow).toBe(false);
    expect(filtered.reason).toBe('field_denied');
    const visible = redactValue(
      { CUSTNAME: 'C100', PRICE: 15, CUSTDES: 'לקוח לדוגמה' },
      fieldRulesFor(must(principal)),
      'CUSTOMERS',
    );
    expect(visible).toMatchObject({ CUSTNAME: 'C100', PRICE: '[hidden]', CUSTDES: 'לקוח לדוגמה' });
    expect(() =>
      db.grant({
        subjectType: 'user',
        subjectId: user?.id ?? '',
        effect: 'allow',
        scope: 'field',
        value: 'CUSTOMERS.PRICE',
      }),
    ).toThrow(/פריוריטי/);
  });

  it('keeps a readonly column visible and blocks writing it', async () => {
    const db = store();
    applyPriorityDirectory(
      db,
      await readPriorityDirectory(
        source({ '': service, USERS: users, FORMPRIV: formPriv, FORMCLMNPRIV: fieldPriv }),
      ),
    );
    const id = db.userByUsername('noa')?.id ?? '';
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    db.setScreen(id, 'ORDERS', true);
    const principal = db.principalByUsername('noa');
    const read = redactValue(
      { ORDNAME: 'SO1', DETAILS: 'סוד' },
      fieldRulesFor(must(principal)),
      'ORDERS',
    );
    expect(read).toMatchObject({ ORDNAME: 'SO1', DETAILS: 'סוד' });
    const write = decide(
      must(principal),
      'priority_update_record',
      { form: 'ORDERS', DETAILS: 'שינוי' },
      {
        readOnly: false,
      },
    );
    expect(write.allow).toBe(false);
    expect(write.reason).toBe('field_denied');
  });

  it('respects server read-only mode inside the ceiling', async () => {
    const db = store();
    applyPriorityDirectory(
      db,
      await readPriorityDirectory(
        source({ '': service, USERS: users, FORMPRIV: formPriv, FORMCLMNPRIV: fieldPriv }),
      ),
    );
    const id = db.userByUsername('noa')?.id ?? '';
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    db.setScreen(id, 'ORDERS', true);
    const principal = db.principalByUsername('noa');
    const blocked = decide(
      must(principal),
      'priority_update_record',
      { form: 'ORDERS', ORDNAME: 'SO1' },
      {
        readOnly: true,
      },
    );
    expect(blocked.reason).toBe('read_only');
    const openWrite = decide(
      must(principal),
      'priority_update_record',
      { form: 'ORDERS', ORDNAME: 'SO1' },
      { readOnly: false },
    );
    expect(openWrite.allow).toBe(true);
  });

  it('issues and revokes a personal token and audits the Priority login', async () => {
    const db = store();
    applyPriorityDirectory(
      db,
      await readPriorityDirectory(
        source({ '': service, USERS: users, FORMPRIV: formPriv, FORMCLMNPRIV: fieldPriv }),
      ),
    );
    const id = db.userByUsername('noa')?.id ?? '';
    db.setScreen(id, 'CUSTOMERS', true);
    const issued = db.issueToken(id, 'מפתח גישה', null);
    expect(issued.token.startsWith('pmcp_')).toBe(true);
    expect(db.authenticateToken(issued.token)?.priorityLogin).toBe('noa');
    const principal = db.principalByUsername('noa');
    const call = beginToolCall(
      { store: db, userId: id, transport: 'http' },
      'priority_list_customers',
      {},
    );
    expect(call.continue).toBe(true);
    if (call.continue) {
      finishToolCall(
        { store: db, userId: id, transport: 'http' },
        call.principal,
        'priority_list_customers',
        {},
        call.started,
        'ok',
      );
    }
    expect(db.listAudit({ username: 'noa' }).some((row) => row.priorityLogin === 'noa')).toBe(true);
    db.revokeToken(issued.id);
    expect(db.authenticateToken(issued.token)).toBeUndefined();
    expect(principal?.priorityLogin).toBe('noa');
  });

  it('copies settings that fit the ceiling and skips the rest', () => {
    const db = store();
    const sourceUser = db.createUser({
      username: 'source',
      displayName: 'מקור',
      isAdmin: false,
      passwordHash: null,
    });
    db.grant({
      subjectType: 'user',
      subjectId: sourceUser.id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    db.grant({
      subjectType: 'user',
      subjectId: sourceUser.id,
      effect: 'allow',
      scope: 'entity',
      value: 'SUPPLIERS',
    });
    const { id } = db.importPriorityUser({
      login: 'noa',
      priorityUserId: '7',
      displayName: 'נועה לדוגמה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
    db.replaceApiForms(['CUSTOMERS', 'SUPPLIERS']);
    const copied = db.copyAccess(sourceUser.id, id);
    expect(copied.skipped).toContain('SUPPLIERS');
    const grants = db.permissionsFor('user', id).map((grant) => grant.value);
    expect(grants).toContain('CUSTOMERS');
    expect(grants).not.toContain('SUPPLIERS');
  });
});

describe('fail closed', () => {
  it('does not grant a screen without an explicit positive flag', async () => {
    for (const row of [
      { USERLOGIN: 'ADA', ENAME: 'ORDERS', PERMISSION: 'NONE' },
      { USERLOGIN: 'ADA', ENAME: 'ORDERS', LEVEL: 0 },
      { USERLOGIN: 'ADA', ENAME: 'ORDERS' },
    ]) {
      const report = await readPriorityDirectory(
        source({
          '': service,
          USERS: { value: [{ USERLOGIN: 'ADA', SNAME: 'עדה' }] },
          FORMPRIV: { value: [row] },
        }),
      );
      expect(report.coverage.formPrivileges).toBe('unavailable');
      expect(report.users[0]?.forms).toEqual([]);
      const db = store();
      applyPriorityDirectory(db, report);
      const id = db.userByUsername('ADA')?.id ?? '';
      const role = db.createRole(`r-${row.ENAME}-${Object.keys(row).length}`, '');
      db.grant({
        subjectType: 'role',
        subjectId: role.id,
        effect: 'allow',
        scope: 'access',
        value: 'read',
      });
      db.grant({
        subjectType: 'role',
        subjectId: role.id,
        effect: 'allow',
        scope: 'entity',
        value: 'ORDERS',
      });
      db.setUserRole(id, role.id, true);
      expect(
        decide(must(db.principalByUsername('ADA')), 'priority_query', { form: 'ORDERS' }).reason,
      ).toBe('priority_unsynced');
    }
  });

  it('drops a truncated column read instead of keeping a partial hide list', async () => {
    const rows = Array.from({ length: 2001 }, (_, index) =>
      index === 2000
        ? { USERLOGIN: 'ada', ENAME: 'CUSTOMERS', COLUMNNAME: 'PHONE', HIDDEN: 'Y' }
        : { USERLOGIN: 'ada', ENAME: 'CUSTOMERS', COLUMNNAME: `F${index}`, HIDDEN: 'N' },
    );
    const report = await readPriorityDirectory(
      source({
        '': service,
        USERS: { value: [{ USERLOGIN: 'ada', SNAME: 'עדה' }] },
        FORMPRIV: { value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', EXEC: 'Y' }] },
        FORMCLMNPRIV: { value: rows },
      }),
    );
    expect(report.coverage.truncated).toBe(true);
    expect(report.coverage.fieldPrivileges).toBe('unavailable');
    const db = store();
    const applied = applyPriorityDirectory(db, report);
    expect(applied.status).toBe('failed');
    const id = must(db.userByUsername('ada')).id;
    const role = db.createRole('קוראים', '');
    db.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    db.setUserRole(id, role.id, true);
    const decision = decide(must(db.principalByUsername('ada')), 'priority_query', {
      form: 'CUSTOMERS',
      select: 'PHONE',
    });
    expect(decision.allow).toBe(false);
    expect(decision.reason).toBe('priority_unsynced');
  });

  it('denies an unlinked non-admin and refuses a token', () => {
    const db = store();
    const user = db.createUser({
      username: 'dana',
      displayName: 'דנה',
      isAdmin: false,
      passwordHash: null,
    });
    db.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    expect(() => db.issueToken(user.id, 'מפתח', null)).toThrow(/פריוריטי/);
    const principal = must(db.principalByUsername('dana'));
    expect(principal.strictUnlinked).toBe(true);
    expect(decide(principal, 'priority_query', { form: 'CUSTOMERS' }).reason).toBe(
      'priority_unlinked',
    );
    expect(decide(principal, 'priority_list_forms', {}).reason).toBe('priority_unlinked');
    expect(decide(principal, 'priority_healthcheck', {}).allow).toBe(true);
    expect(decide(principal, 'priority_healthcheck', { checkBackend: true }).reason).toBe(
      'priority_unlinked',
    );
  });

  it('does not auto-link an admin or a user who already has a token', () => {
    const db = store();
    const admin = db.upsertAdmin('ada', 'not-a-real-hash');
    const raw = `pmcp_${'b'.repeat(24)}`;
    const holder = db.createUser({
      username: 'amir',
      displayName: 'אמיר המקורי',
      isAdmin: false,
      passwordHash: null,
    });
    db.db
      .prepare(
        `INSERT INTO api_tokens
         (id, user_id, label, token_hash, token_prefix, expires_at, revoked_at, created_at, last_used_at)
         VALUES ('tok-amir', ?, 'old', ?, 'pmcp_bbbb', NULL, NULL, 1, NULL)`,
      )
      .run(holder.id, hashToken(raw));
    const report = {
      apiForms: ['USERS', 'CUSTOMERS'],
      usersComplete: true,
      users: [
        {
          login: 'ada',
          priorityId: '1',
          displayName: 'שם חדש',
          inactive: false,
          forms: [{ form: 'CUSTOMERS', access: 'read' as const }],
          fields: [],
        },
        {
          login: 'amir',
          priorityId: '2',
          displayName: 'שם אחר',
          inactive: false,
          forms: [{ form: 'CUSTOMERS', access: 'read' as const }],
          fields: [],
        },
      ],
      coverage: {
        users: 'imported' as const,
        formPrivileges: 'imported' as const,
        fieldPrivileges: 'imported' as const,
        apiForms: 'imported' as const,
        truncated: false,
        usersWithoutPrivileges: [],
        notes: [],
      },
    };
    const applied = applyPriorityDirectory(db, report);
    expect(applied.skipped).toEqual(expect.arrayContaining(['ada', 'amir']));
    expect(db.userByUsername('ada')?.priorityLogin).toBe('');
    expect(db.userByUsername('ada')?.displayName).toBe(admin.displayName);
    expect(db.userByUsername('amir')?.displayName).toBe('אמיר המקורי');
    expect(
      db
        .listPendingLinks()
        .map((item) => item.login)
        .sort(),
    ).toEqual(['ada', 'amir']);
    db.linkPriorityUser(holder.id, 'amir');
    const linked = must(db.userByUsername('amir'));
    expect(linked.ceilingEnforced).toBe(true);
    expect(linked.priorityLogin).toBe('amir');
    expect(linked.displayName).toBe('אמיר המקורי');
    db.replaceApiForms(['CUSTOMERS']);
    db.grant({
      subjectType: 'user',
      subjectId: linked.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: linked.id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    expect(decide(must(db.principalByUsername('amir')), 'priority_list_customers', {}).allow).toBe(
      true,
    );
  });

  it('matches privilege rows case-insensitively and names people with no screen grant', async () => {
    const report = await readPriorityDirectory(
      source({
        '': service,
        USERS: {
          value: [
            { USERLOGIN: 'Ada', SNAME: 'עדה' },
            { USERLOGIN: 'Bo', SNAME: 'בו' },
          ],
        },
        FORMPRIV: { value: [{ USERLOGIN: 'ADA', ENAME: 'ORDERS', EXEC: 'Y' }] },
      }),
    );
    expect(report.users.find((user) => user.login === 'Ada')?.forms).toEqual([
      { form: 'ORDERS', access: 'read' },
    ]);
    expect(report.coverage.usersWithoutPrivileges).toEqual(['Bo']);
    expect(report.coverage.formPrivileges).toBe('imported');
  });

  it('denies catalog tools for a linked user until the sync actually resolved screens', () => {
    const db = store();
    db.importPriorityUser({
      login: 'noa',
      priorityUserId: '7',
      displayName: 'נועה',
      inactive: false,
      syncStatus: 'failed',
      syncDetail: '',
      formsKnown: false,
      fieldsKnown: false,
      forms: [],
      fields: [],
    });
    const id = must(db.userByUsername('noa')).id;
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    const principal = must(db.principalByUsername('noa'));
    expect(decide(principal, 'priority_healthcheck', {}).allow).toBe(true);
    expect(decide(principal, 'priority_healthcheck', { checkBackend: true }).reason).toBe(
      'priority_unsynced',
    );
    expect(decide(principal, 'priority_list_forms', {}).reason).toBe('priority_unsynced');
    expect(decide(principal, 'priority_list_entities', {}).reason).toBe('priority_unsynced');
    expect(decide(principal, 'priority_get_current_user', {}).reason).toBe('priority_unsynced');
    expect(decide(principal, 'priority_get_capabilities', {}).reason).toBe('priority_unsynced');
  });

  it('loads the principal once per tools list', async () => {
    const db = store();
    const user = db.createUser({
      username: 'dana',
      displayName: 'דנה',
      isAdmin: false,
      passwordHash: null,
    });
    db.importPriorityUser({
      login: 'dana',
      priorityUserId: '1',
      displayName: 'דנה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
    db.replaceApiForms(['CUSTOMERS']);
    db.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    let reads = 0;
    const original = db.principalById.bind(db);
    db.principalById = (id: string) => {
      reads += 1;
      return original(id);
    };
    const handlers = new Map<string, (request: unknown, extra: unknown) => Promise<unknown>>();
    handlers.set('tools/list', async () => ({
      tools: [
        { name: 'priority_healthcheck' },
        { name: 'priority_list_customers' },
        { name: 'priority_list_forms' },
      ],
    }));
    installAuthzListFilters({ server: { _requestHandlers: handlers } } as never, {
      store: db,
      userId: user.id,
      transport: 'http',
    });
    const listed = (await must(handlers.get('tools/list'))({}, {})) as {
      tools: { name: string }[];
    };
    expect(reads).toBe(1);
    expect(listed.tools.map((tool) => tool.name)).toContain('priority_healthcheck');
  });

  it('does not change the local disabled flag when Priority ACTIVE is not Y', () => {
    const db = store();
    db.importPriorityUser({
      login: 'noa',
      priorityUserId: '7',
      displayName: 'נועה',
      inactive: true,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [],
      fields: [],
    });
    expect(db.userByUsername('noa')?.disabled).toBe(false);
    expect(db.userByUsername('noa')?.priorityActive).toBe(false);
    const id = db.userByUsername('noa')?.id ?? '';
    db.setDisabled(id, true);
    db.importPriorityUser({
      login: 'noa',
      priorityUserId: '7',
      displayName: 'נועה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
    expect(db.userByUsername('noa')?.disabled).toBe(true);
    expect(db.userByUsername('noa')?.priorityActive).toBe(true);
  });
});

describe('follow-up ceiling gaps', () => {
  it('hides form-less tools and write tools when the ceiling has no writable screen', () => {
    const db = store();
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [],
      fields: [],
    });
    const id = must(db.userByUsername('ada')).id;
    for (const level of ['read', 'write']) {
      db.grant({
        subjectType: 'user',
        subjectId: id,
        effect: 'allow',
        scope: 'access',
        value: level,
      });
    }
    const principal = must(db.principalByUsername('ada'));
    expect(decide(principal, 'priority_list_forms', {}).reason).toBe('priority_ceiling');
    expect(decide(principal, 'priority_list_entities', {}).reason).toBe('priority_ceiling');
    expect(decide(principal, 'priority_get_current_user', {}).reason).toBe('priority_ceiling');
    expect(decide(principal, 'priority_get_capabilities', {}).reason).toBe('priority_ceiling');
    expect(decide(principal, 'priority_healthcheck', {}).allow).toBe(true);
    expect(decide(principal, 'priority_healthcheck', { checkBackend: true }).reason).toBe(
      'priority_ceiling',
    );
    expect(decide(principal, 'priority_update_record', { form: 'ORDERS' }).reason).not.toBe(
      'allow',
    );
    const handlers = new Map<string, (request: unknown, extra: unknown) => Promise<unknown>>();
    handlers.set('tools/list', async () => ({
      tools: [
        { name: 'priority_healthcheck' },
        { name: 'priority_list_forms' },
        { name: 'priority_update_record' },
        { name: 'priority_create_order' },
      ],
    }));
    installAuthzListFilters({ server: { _requestHandlers: handlers } } as never, {
      store: db,
      userId: id,
      transport: 'http',
      readOnly: true,
    });
    return must(handlers.get('tools/list'))({}, {}).then((listed) => {
      const names = (listed as { tools: { name: string }[] }).tools.map((tool) => tool.name);
      expect(names).toEqual(['priority_healthcheck']);
    });
  });

  it('keeps a column hide when a later sync cannot read column privileges', async () => {
    const users = { value: [{ USERLOGIN: 'ada', SNAME: 'עדה' }] };
    const forms = { value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', EXEC: 'Y', UPDATE: 'Y' }] };
    const hidden = await readPriorityDirectory(
      source({
        '': service,
        USERS: users,
        FORMPRIV: forms,
        FORMCLMNPRIV: {
          value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', COLUMNNAME: 'PHONE', HIDDEN: 'Y' }],
        },
      }),
    );
    const db = store();
    applyPriorityDirectory(db, hidden);
    const id = must(db.userByUsername('ada')).id;
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    db.setScreen(id, 'CUSTOMERS', true);
    expect(
      decide(must(db.principalByUsername('ada')), 'priority_query', {
        form: 'CUSTOMERS',
        select: 'PHONE',
      }).reason,
    ).toBe('field_denied');
    const lost = await readPriorityDirectory(
      source({
        '': service,
        USERS: users,
        FORMPRIV: forms,
      }),
    );
    expect(lost.coverage.fieldPrivileges).toBe('unavailable');
    applyPriorityDirectory(db, lost);
    const kept = must(db.userByUsername('ada'));
    expect(kept.fieldsKnown).toBe(true);
    expect(kept.fieldsStale).toBe(true);
    expect(db.fieldCeilingFor(id)).toEqual([
      { form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' },
    ]);
    expect(
      decide(must(db.principalByUsername('ada')), 'priority_query', {
        form: 'CUSTOMERS',
        select: 'PHONE',
      }).reason,
    ).toBe('field_denied');
  });

  it('denies writes when column privileges were never read', () => {
    const db = store();
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: false,
      forms: [{ form: 'ORDERS', access: 'write' }],
      fields: [],
    });
    db.replaceApiForms(['ORDERS']);
    const id = must(db.userByUsername('ada')).id;
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'entity',
      value: 'ORDERS',
    });
    const principal = must(db.principalByUsername('ada'));
    expect(decide(principal, 'priority_query', { form: 'ORDERS' }).reason).toBe('fields_unknown');
    expect(decide(principal, 'priority_query', { form: 'ORDERS', select: 'ORDNAME' }).reason).toBe(
      'fields_unknown',
    );
    expect(decide(principal, 'priority_list_orders', {}, { listOnly: true }).reason).toBe(
      'fields_unknown',
    );
    expect(decide(principal, 'priority_query', {}, { listOnly: true }).allow).toBe(true);
    expect(
      decide(principal, 'priority_update_record', { form: 'ORDERS', ORDNAME: 'SO1' }).reason,
    ).toBe('fields_unknown');
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'field',
      value: 'ORDERS.ORDNAME',
    });
    const named = must(db.principalByUsername('ada'));
    expect(decide(named, 'priority_query', { form: 'ORDERS', select: 'ORDNAME' }).allow).toBe(true);
    expect(
      decide(named, 'priority_execute_odata_query', {
        entity: 'ORDERS',
        query: '$select=ORDNAME',
      }).allow,
    ).toBe(true);
    expect(
      decide(named, 'priority_query', { form: 'ORDERS', select: 'ORDNAME,DETAILS' }).detail,
    ).toBe('DETAILS');
    expect(
      decide(named, 'priority_query', {
        form: 'ORDERS',
        select: 'ORDNAME',
        filter: "DETAILS eq 'x'",
      }).detail,
    ).toBe('DETAILS');
    db.replaceUserCeiling(
      id,
      [
        { form: 'ORDERS', access: 'write' },
        { form: 'ORDERITEMS_SUBFORM', access: 'read' },
      ],
      [],
    );
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'entity',
      value: 'ORDERITEMS_SUBFORM',
    });
    expect(
      decide(must(db.principalByUsername('ada')), 'priority_query', {
        form: 'ORDERS',
        select: 'ORDNAME',
        expand: 'ORDERITEMS_SUBFORM',
      }).detail,
    ).toBe('unfiltered');
    db.setAllowUnknownFields(true);
    const openColumns = must(db.principalByUsername('ada'));
    expect(openColumns.allowUnknownFields).toBe(true);
    expect(decide(openColumns, 'priority_query', { form: 'ORDERS' }).allow).toBe(true);
    expect(
      decide(openColumns, 'priority_update_record', { form: 'ORDERS', ORDNAME: 'SO1' }).allow,
    ).toBe(true);
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'deny',
      scope: 'field',
      value: 'ORDERS.DETAILS',
    });
    expect(
      decide(must(db.principalByUsername('ada')), 'priority_query', {
        form: 'ORDERS',
        select: 'DETAILS',
      }).reason,
    ).toBe('field_denied');
  });

  it('denies an unlinked admin and revokes tokens when that account is promoted', () => {
    const db = store();
    const user = db.createUser({
      username: 'root',
      displayName: 'מנהל',
      isAdmin: false,
      passwordHash: null,
    });
    const raw = `pmcp_${'c'.repeat(24)}`;
    db.db
      .prepare(
        `INSERT INTO api_tokens
         (id, user_id, label, token_hash, token_prefix, expires_at, revoked_at, created_at, last_used_at)
         VALUES ('tok-root', ?, 'old', ?, 'pmcp_cccc', NULL, NULL, 1, NULL)`,
      )
      .run(user.id, hashToken(raw));
    db.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    db.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'entity',
      value: 'ORDERS',
    });
    expect(
      decide(must(db.principalByUsername('root')), 'priority_create_order', {
        customerId: 'C1',
        items: [],
      }).reason,
    ).toBe('priority_unlinked');
    db.setAdmin(user.id, true, 'not-a-real-hash');
    const promoted = must(db.principalByUsername('root'));
    expect(promoted.isAdmin).toBe(true);
    expect(promoted.strictUnlinked).toBe(true);
    expect(db.authenticateToken(raw)).toBeUndefined();
    expect(decide(promoted, 'priority_create_order', { customerId: 'C1', items: [] }).reason).toBe(
      'priority_unlinked',
    );
  });

  it('records both logins and revokes tokens when linking a different Priority user', () => {
    const db = store();
    const local = db.createUser({
      username: 'dana',
      displayName: 'דנה כהן',
      isAdmin: false,
      passwordHash: null,
    });
    const raw = `pmcp_${'d'.repeat(24)}`;
    db.importPriorityUser({
      login: 'dana',
      priorityUserId: '1',
      displayName: 'דנה כהן',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
    db.db
      .prepare(
        `INSERT INTO api_tokens
         (id, user_id, label, token_hash, token_prefix, expires_at, revoked_at, created_at, last_used_at)
         VALUES ('tok-dana', ?, 'old', ?, 'pmcp_dddd', NULL, NULL, 1, NULL)`,
      )
      .run(local.id, hashToken(raw));
    db.savePendingLink({
      login: 'noa',
      priorityUserId: '2',
      displayName: 'נועה לדוגמה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'ORDERS', access: 'read' }],
      fields: [],
    });
    const linked = db.linkPriorityUser(local.id, 'noa');
    expect(linked.previousLogin).toBe('dana');
    expect(linked.login).toBe('noa');
    expect(linked.revoked).toBe(1);
    expect(db.authenticateToken(raw)).toBeUndefined();
    expect(db.userByUsername('dana')?.priorityLogin).toBe('noa');
    expect(db.userByUsername('dana')?.displayName).toBe('דנה כהן');
  });

  it('shows the local person and the Priority person before linking', async () => {
    const db = store();
    const password = 'Link-admin-pass-1';
    db.upsertAdmin('admin', await hashPassword(password));
    const person = db.createUser({
      username: 'dana',
      displayName: 'דנה כהן',
      isAdmin: false,
      passwordHash: null,
    });
    db.savePendingLink({
      login: 'noa',
      priorityUserId: '2',
      displayName: 'נועה לדוגמה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'ORDERS', access: 'read' }],
      fields: [],
    });
    const app = createAdminApp(db, { secureCookie: false, readOnly: true });
    const origin = 'http://127.0.0.1:8787';
    const login = await app.request(`${origin}/login`);
    const loginHtml = await login.text();
    const csrf = loginHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const cookie =
      login.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_login_csrf='))
        ?.split(';')[0] ?? '';
    const signed = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: { origin, cookie, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf, username: 'admin', password }),
    });
    const session =
      signed.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_session='))
        ?.split(';')[0] ?? '';
    const page = await app.request(`${origin}/users/${person.id}`, {
      headers: { cookie: session },
    });
    const html = await page.text();
    expect(html).toContain('דנה כהן');
    expect(html).toContain('dana');
    expect(html).toContain('נועה לדוגמה');
    expect(html).toContain('noa');
    expect(html).toContain('לפני האישור');
  });
});

describe('schema migration', () => {
  it('keeps an existing user, role, and token working', () => {
    const dir = mkdtempSync(join(tmpdir(), 'priority-authz-'));
    const path = join(dir, 'authz.sqlite');
    const raw = 'pmcp_migrationtokenvalue000000000000000000';
    const legacy = new DatabaseSync(path);
    legacy.exec(`
      CREATE TABLE users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL DEFAULT '',
        password_hash TEXT,
        is_admin INTEGER NOT NULL DEFAULT 0,
        disabled INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE roles (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL DEFAULT '',
        name_key TEXT
      ) STRICT;
      CREATE TABLE user_roles (
        user_id TEXT NOT NULL,
        role_id TEXT NOT NULL,
        PRIMARY KEY (user_id, role_id)
      ) STRICT;
      CREATE TABLE permissions (
        id INTEGER PRIMARY KEY,
        subject_type TEXT NOT NULL CHECK (subject_type IN ('role', 'user')),
        subject_id TEXT NOT NULL,
        effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
        scope TEXT NOT NULL CHECK (scope IN ('tool', 'access', 'entity', 'field', 'print')),
        value TEXT NOT NULL,
        UNIQUE (subject_type, subject_id, effect, scope, value)
      ) STRICT;
      CREATE TABLE api_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        label TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        expires_at INTEGER,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
      ) STRICT;
      CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        user_id TEXT,
        username TEXT NOT NULL,
        transport TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        arguments_json TEXT NOT NULL,
        decision TEXT NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL,
        duration_ms INTEGER,
        detail TEXT NOT NULL DEFAULT ''
      ) STRICT;
    `);
    legacy
      .prepare(
        `INSERT INTO users (id, username, display_name, password_hash, is_admin, disabled, created_at)
         VALUES ('user-1', 'ada', 'Ada', NULL, 0, 0, 1)`,
      )
      .run();
    legacy
      .prepare(
        `INSERT INTO roles (id, name, description, name_key) VALUES ('role-1', 'readers', '', 'readers')`,
      )
      .run();
    legacy.prepare(`INSERT INTO user_roles (user_id, role_id) VALUES ('user-1', 'role-1')`).run();
    legacy
      .prepare(
        `INSERT INTO permissions (subject_type, subject_id, effect, scope, value) VALUES ('role', 'role-1', 'allow', 'access', 'read')`,
      )
      .run();
    legacy
      .prepare(
        `INSERT INTO permissions (subject_type, subject_id, effect, scope, value) VALUES ('role', 'role-1', 'allow', 'entity', 'CUSTOMERS')`,
      )
      .run();
    legacy
      .prepare(
        `INSERT INTO api_tokens
         (id, user_id, label, token_hash, token_prefix, expires_at, revoked_at, created_at, last_used_at)
         VALUES ('token-1', 'user-1', 'laptop', ?, ?, NULL, NULL, 1, NULL)`,
      )
      .run(hashToken(raw), tokenPrefix(raw));
    legacy.close();

    const db = new AuthzStore(path);
    open.push(db);
    const columns = db.db.prepare('PRAGMA table_info(users)').all() as Array<{ name?: string }>;
    expect(columns.some((column) => column.name === 'ceiling_enforced')).toBe(true);
    expect(columns.some((column) => column.name === 'priority_login')).toBe(true);
    const user = db.userByUsername('ada');
    expect(user?.ceilingEnforced).toBe(false);
    expect(user?.syncStatus).toBe('legacy');
    expect(db.manualPermissions()).toBe(false);
    const policy = db.db.prepare('PRAGMA table_info(mcp_policy)').all() as Array<{ name?: string }>;
    expect(policy.some((column) => column.name === 'manual_permissions')).toBe(true);
    expect(policy.some((column) => column.name === 'allow_unknown_fields')).toBe(true);
    const principal = db.authenticateToken(raw);
    expect(principal?.username).toBe('ada');
    expect(principal?.strictUnlinked).toBe(true);
    expect(decide(must(principal), 'priority_list_customers', {}).reason).toBe('priority_unlinked');
  });

  it('unlinks both accounts when two Priority logins differ only by case', () => {
    const dir = mkdtempSync(join(tmpdir(), 'priority-case-'));
    const path = join(dir, 'authz.sqlite');
    const legacy = new DatabaseSync(path);
    legacy.exec(`
      CREATE TABLE users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL DEFAULT '',
        password_hash TEXT,
        is_admin INTEGER NOT NULL DEFAULT 0,
        disabled INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        priority_login TEXT NOT NULL DEFAULT '',
        priority_user_id TEXT NOT NULL DEFAULT '',
        ceiling_enforced INTEGER NOT NULL DEFAULT 0,
        sync_status TEXT NOT NULL DEFAULT 'legacy',
        synced_at INTEGER,
        sync_detail TEXT NOT NULL DEFAULT '',
        forms_known INTEGER NOT NULL DEFAULT 0,
        fields_known INTEGER NOT NULL DEFAULT 0
      ) STRICT;
      CREATE TABLE priority_form_ceiling (
        user_id TEXT NOT NULL,
        form_name TEXT NOT NULL,
        access TEXT NOT NULL,
        PRIMARY KEY (user_id, form_name)
      ) STRICT;
      CREATE TABLE priority_field_ceiling (
        user_id TEXT NOT NULL,
        form_name TEXT NOT NULL,
        field_name TEXT NOT NULL,
        restriction TEXT NOT NULL,
        PRIMARY KEY (user_id, form_name, field_name)
      ) STRICT;
      CREATE TABLE api_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        label TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        expires_at INTEGER,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
      ) STRICT;
      CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        user_id TEXT,
        username TEXT NOT NULL,
        transport TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        arguments_json TEXT NOT NULL,
        decision TEXT NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL,
        duration_ms INTEGER,
        detail TEXT NOT NULL DEFAULT ''
      ) STRICT;
      CREATE UNIQUE INDEX users_priority_login ON users(priority_login) WHERE priority_login <> '';
    `);
    legacy
      .prepare(
        `INSERT INTO users (id, username, display_name, is_admin, disabled, created_at, priority_login, ceiling_enforced, sync_status, forms_known)
         VALUES ('u-ada', 'ada', 'עדה', 0, 0, 1, 'Ada', 1, 'ok', 1)`,
      )
      .run();
    legacy
      .prepare(
        `INSERT INTO users (id, username, display_name, is_admin, disabled, created_at, priority_login, ceiling_enforced, sync_status, forms_known)
         VALUES ('u-ADA', 'ADA', 'עדה ב', 0, 0, 1, 'ada', 1, 'ok', 1)`,
      )
      .run();
    legacy
      .prepare(
        `INSERT INTO priority_form_ceiling (user_id, form_name, access) VALUES ('u-ada', 'ORDERS', 'write')`,
      )
      .run();
    legacy.close();
    const db = new AuthzStore(path);
    open.push(db);
    expect(db.userByUsername('ada')?.ceilingEnforced).toBe(false);
    expect(db.userByUsername('ADA')?.priorityLogin).toBe('');
    expect(db.formCeilingFor('u-ada')).toEqual([]);
    expect(db.listAudit({ name: 'priority_login_collision' })).toHaveLength(1);
    expect(must(db.principalByUsername('ada')).strictUnlinked).toBe(true);
    expect(must(db.principalByUsername('ADA')).strictUnlinked).toBe(true);
  });

  it('drops the previous login hides when relinking to a different person', () => {
    const db = store();
    db.importPriorityUser({
      login: 'dana',
      priorityUserId: '1',
      displayName: 'דנה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'write' }],
      fields: [{ form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' }],
    });
    db.replaceApiForms(['CUSTOMERS']);
    const id = must(db.userByUsername('dana')).id;
    db.savePendingLink({
      login: 'eve',
      priorityUserId: '2',
      displayName: 'חוה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: false,
      forms: [{ form: 'CUSTOMERS', access: 'write' }],
      fields: [],
    });
    db.linkPriorityUser(id, 'eve');
    const linked = must(db.userByUsername('dana'));
    expect(linked.priorityLogin).toBe('eve');
    expect(linked.fieldsKnown).toBe(false);
    expect(linked.fieldsStale).toBe(false);
    expect(db.fieldCeilingFor(id)).toEqual([]);
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    const principal = must(db.principalByUsername('dana'));
    expect(decide(principal, 'priority_query', { form: 'CUSTOMERS', select: 'EMAIL' }).reason).toBe(
      'fields_unknown',
    );
    expect(
      decide(principal, 'priority_update_record', { form: 'CUSTOMERS', CUSTNAME: 'c1' }).reason,
    ).toBe('fields_unknown');
  });

  it('keeps column hides when the same login is linked again and the new read failed', () => {
    const db = store();
    db.importPriorityUser({
      login: 'dana',
      priorityUserId: '1',
      displayName: 'דנה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [{ form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' }],
    });
    const id = must(db.userByUsername('dana')).id;
    db.savePendingLink({
      login: 'dana',
      priorityUserId: '1',
      displayName: 'דנה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: false,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
    db.linkPriorityUser(id, 'DANA');
    const linked = must(db.userByUsername('dana'));
    expect(linked.fieldsKnown).toBe(true);
    expect(linked.fieldsStale).toBe(true);
    expect(db.fieldCeilingFor(id)).toEqual([
      { form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' },
    ]);
  });

  it('treats an empty column form as no hides and keeps a failed read unknown', async () => {
    const usersPage = { value: [{ USERLOGIN: 'ada', SNAME: 'עדה' }] };
    const forms = { value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', EXEC: 'Y', UPDATE: 'Y' }] };
    const hidden = await readPriorityDirectory(
      source({
        '': service,
        USERS: usersPage,
        FORMPRIV: forms,
        FORMCLMNPRIV: {
          value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', COLUMNNAME: 'PHONE', HIDDEN: 'Y' }],
        },
      }),
    );
    const db = store();
    applyPriorityDirectory(db, hidden);
    const empty = await readPriorityDirectory(
      source({
        '': service,
        USERS: usersPage,
        FORMPRIV: forms,
        FORMCLMNPRIV: { value: [] },
      }),
    );
    expect(empty.coverage.fieldPrivileges).toBe('imported');
    applyPriorityDirectory(db, empty);
    const id = must(db.userByUsername('ada')).id;
    const user = must(db.userByUsername('ada'));
    expect(user.fieldsKnown).toBe(true);
    expect(user.fieldsStale).toBe(true);
    expect(db.fieldCeilingFor(id)).toEqual([
      { form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' },
    ]);
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    db.setScreen(id, 'CUSTOMERS', true);
    const principal = must(db.principalByUsername('ada'));
    expect(decide(principal, 'priority_query', { form: 'CUSTOMERS', select: 'PHONE' }).reason).toBe(
      'field_denied',
    );
    expect(decide(principal, 'priority_query', { form: 'CUSTOMERS', select: 'EMAIL' }).allow).toBe(
      true,
    );
    expect(
      decide(principal, 'priority_update_record', { form: 'CUSTOMERS', CUSTNAME: 'c1' }).allow,
    ).toBe(true);
    const missing = await readPriorityDirectory(
      source({ '': service, USERS: usersPage, FORMPRIV: forms, FORMCLMNPRIV: null }),
    );
    expect(missing.coverage.fieldPrivileges).toBe('unavailable');
    const garbage = await readPriorityDirectory(
      source({
        '': service,
        USERS: usersPage,
        FORMPRIV: forms,
        FORMCLMNPRIV: { value: [{ NOTE: 'not a column privilege' }] },
      }),
    );
    expect(garbage.coverage.fieldPrivileges).toBe('unavailable');
  });

  it('shows the unknown-column switch and can clear a stale hide list', async () => {
    const db = store();
    const password = 'Columns-admin-pass-1';
    db.upsertAdmin('admin', await hashPassword(password));
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [{ form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' }],
    });
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: false,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
    const person = must(db.userByUsername('ada'));
    expect(person.fieldsStale).toBe(true);
    expect(db.allowUnknownFields()).toBe(false);
    const app = createAdminApp(db, { secureCookie: false, readOnly: true });
    const origin = 'http://127.0.0.1:8787';
    const login = await app.request(`${origin}/login`);
    const loginHtml = await login.text();
    const loginCsrf = loginHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const loginCookie =
      login.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_login_csrf='))
        ?.split(';')[0] ?? '';
    const signed = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: { origin, cookie: loginCookie, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf: loginCsrf, username: 'admin', password }),
    });
    const session =
      signed.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_session='))
        ?.split(';')[0] ?? '';
    const home = await app.request(`${origin}/`, { headers: { cookie: session } });
    const homeHtml = await home.text();
    expect(homeHtml).toContain(
      'הרשאות עמודות לא יובאו מפריוריטי - לאפשר בכל זאת קריאה וכתיבה לכל האנשים',
    );
    expect(homeHtml).toContain('זה כבוי');
    const csrf = homeHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const turnedOn = await app.request(`${origin}/settings/unknown-fields`, {
      method: 'POST',
      headers: { origin, cookie: session, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf, enabled: '1', confirm: 'yes' }),
    });
    expect(turnedOn.status).toBe(303);
    expect(db.allowUnknownFields()).toBe(true);
    expect(db.listAudit({ name: 'unknown_fields_policy' })[0]?.argumentsJson).toContain(
      '"old":false',
    );
    expect(db.listAudit({ name: 'unknown_fields_policy' })[0]?.argumentsJson).toContain(
      '"new":true',
    );
    const page = await app.request(`${origin}/users/${person.id}`, {
      headers: { cookie: session },
    });
    const html = await page.text();
    expect(html).toContain('נקה את רשימת העמודות המוסתרות הישנה');
    const pageCsrf = html.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const cleared = await app.request(`${origin}/users/${person.id}/clear-stale-fields`, {
      method: 'POST',
      headers: { origin, cookie: session, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf: pageCsrf, confirm: 'yes' }),
    });
    expect(cleared.status).toBe(303);
    const after = must(db.userByUsername('ada'));
    expect(after.fieldsKnown).toBe(false);
    expect(after.fieldsStale).toBe(false);
    expect(db.fieldCeilingFor(person.id)).toEqual([]);
    expect(db.listAudit({ name: 'stale_fields_cleared' })).toHaveLength(1);
    expect(() => db.clearStaleFields(person.id)).toThrow(/ישנה/);
  });

  it('treats a short column page whose count is larger as an incomplete read', async () => {
    const usersPage = { value: [{ USERLOGIN: 'ada', SNAME: 'עדה' }] };
    const forms = { value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', EXEC: 'Y' }] };
    const phone = {
      value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', COLUMNNAME: 'PHONE', HIDDEN: 'Y' }],
    };
    const db = store();
    applyPriorityDirectory(
      db,
      await readPriorityDirectory(
        source({ '': service, USERS: usersPage, FORMPRIV: forms, FORMCLMNPRIV: phone }),
      ),
    );
    const short = await readPriorityDirectory(
      source({
        '': service,
        USERS: usersPage,
        FORMPRIV: forms,
        FORMCLMNPRIV: {
          value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', COLUMNNAME: 'EMAIL', HIDDEN: 'Y' }],
          '@odata.count': 50,
        },
      }),
    );
    expect(short.coverage.fieldPrivileges).toBe('unavailable');
    applyPriorityDirectory(db, short);
    const user = must(db.userByUsername('ada'));
    expect(user.fieldsStale).toBe(true);
    expect(db.fieldCeilingFor(user.id)).toEqual([
      { form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' },
    ]);
    const exact = await readPriorityDirectory(
      source({
        '': service,
        USERS: usersPage,
        FORMPRIV: forms,
        FORMCLMNPRIV: {
          value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', COLUMNNAME: 'EMAIL', HIDDEN: 'Y' }],
          '@odata.count': 1,
        },
      }),
    );
    expect(exact.coverage.fieldPrivileges).toBe('imported');
    applyPriorityDirectory(db, exact);
    expect(must(db.userByUsername('ada')).fieldsStale).toBe(false);
    expect(db.fieldCeilingFor(user.id)).toEqual([
      { form: 'CUSTOMERS', field: 'EMAIL', restriction: 'hidden' },
    ]);
  });

  it('keeps a first empty column read as no hides', async () => {
    const report = await readPriorityDirectory(
      source({
        '': service,
        USERS: { value: [{ USERLOGIN: 'ada', SNAME: 'עדה' }] },
        FORMPRIV: { value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', EXEC: 'Y', UPDATE: 'Y' }] },
        FORMCLMNPRIV: { value: [] },
      }),
    );
    expect(report.coverage.fieldPrivileges).toBe('imported');
    const db = store();
    applyPriorityDirectory(db, report);
    const user = must(db.userByUsername('ada'));
    expect(user.fieldsKnown).toBe(true);
    expect(user.fieldsStale).toBe(false);
    expect(db.fieldCeilingFor(user.id)).toEqual([]);
  });

  it('does not wipe stored hides when a later column read is empty or untrustworthy', async () => {
    const usersPage = { value: [{ USERLOGIN: 'ada', SNAME: 'עדה' }] };
    const forms = { value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', EXEC: 'Y', UPDATE: 'Y' }] };
    const hidden = {
      value: [{ USERLOGIN: 'ada', ENAME: 'CUSTOMERS', COLUMNNAME: 'PHONE', HIDDEN: 'Y' }],
    };
    const bodies: unknown[] = [
      { value: [] },
      [],
      { d: { results: [] } },
      { value: [], '@odata.count': 5 },
      { value: [null, 5] },
      { value: [{ USERLOGIN: 'other', ENAME: 'CUSTOMERS', COLUMNNAME: 'EMAIL', HIDDEN: 'Y' }] },
      { value: [], '@odata.nextLink': 'FORMCLMNPRIV?$skip=1' },
      {},
    ];
    for (const body of bodies) {
      const db = store();
      applyPriorityDirectory(
        db,
        await readPriorityDirectory(
          source({ '': service, USERS: usersPage, FORMPRIV: forms, FORMCLMNPRIV: hidden }),
        ),
      );
      const again = await readPriorityDirectory({
        async get(path: string) {
          const key = path.split('?')[0] ?? path;
          if (key === 'FORMCLMNPRIV') {
            if (path.includes('$skip')) return { status: 200, body: { value: [] } };
            return { status: 200, body };
          }
          if (key === 'PRIVUSERS') {
            return { status: 200, body: { value: [{ USERLOGIN: 'ada', ACTIVE: 'Y' }] } };
          }
          const page = { '': service, USERS: usersPage, FORMPRIV: forms }[key];
          if (page === undefined) return { status: 404, body: null };
          return { status: 200, body: page };
        },
      });
      applyPriorityDirectory(db, again);
      const user = must(db.userByUsername('ada'));
      expect(user.fieldsStale, JSON.stringify(body)).toBe(true);
      expect(db.fieldCeilingFor(user.id), JSON.stringify(body)).toEqual([
        { form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' },
      ]);
    }
    for (const status of [401, 403, 500]) {
      const db = store();
      applyPriorityDirectory(
        db,
        await readPriorityDirectory(
          source({ '': service, USERS: usersPage, FORMPRIV: forms, FORMCLMNPRIV: hidden }),
        ),
      );
      applyPriorityDirectory(
        db,
        await readPriorityDirectory({
          async get(path: string) {
            const key = path.split('?')[0] ?? path;
            if (key === 'FORMCLMNPRIV') return { status, body: { value: [] } };
            if (key === 'PRIVUSERS') {
              return { status: 200, body: { value: [{ USERLOGIN: 'ada', ACTIVE: 'Y' }] } };
            }
            const page = { '': service, USERS: usersPage, FORMPRIV: forms }[key];
            if (page === undefined) return { status: 404, body: null };
            return { status: 200, body: page };
          },
        }),
      );
      const user = must(db.userByUsername('ada'));
      expect(user.fieldsStale).toBe(true);
      expect(db.fieldCeilingFor(user.id)).toEqual([
        { form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' },
      ]);
    }
  });

  it('denies select bypasses while column privileges were never read', () => {
    const db = store();
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: false,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [],
    });
    db.replaceApiForms(['CUSTOMERS']);
    const id = must(db.userByUsername('ada')).id;
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'field',
      value: 'CUSTOMERS.CUSTNAME',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'field',
      value: 'CUSTOMERS.CUSTDES',
    });
    const principal = () => must(db.principalByUsername('ada'));
    expect(
      decide(principal(), 'priority_query', { form: 'CUSTOMERS', select: 'CUSTNAME,CUSTDES' })
        .allow,
    ).toBe(true);
    expect(
      decide(principal(), 'priority_get_record', { form: 'CUSTOMERS', select: ['CUSTNAME', '*'] })
        .allow,
    ).toBe(false);
    expect(
      decide(principal(), 'priority_query', { form: 'CUSTOMERS', select: ['CUSTNAME,*'] }).allow,
    ).toBe(false);
    expect(
      decide(principal(), 'priority_query', {
        form: 'CUSTOMERS',
        select: 'CUSTNAME,CUSTOMERS/PHONE',
      }).allow,
    ).toBe(false);
    expect(
      decide(principal(), 'priority_query', { form: 'CUSTOMERS', select: 'CUSTNAME, ' }).allow,
    ).toBe(false);
    expect(
      decide(principal(), 'priority_query', {
        form: 'CUSTOMERS',
        select: 'CUSTNAME',
        filter: 'CUSTNAME eq "PHONE"',
      }).allow,
    ).toBe(false);
    expect(
      decide(principal(), 'priority_query', {
        form: 'CUSTOMERS',
        select: 'CUSTNAME',
        filter: "CUSTNAME eq 'PHONE'",
      }).allow,
    ).toBe(true);
    expect(
      decide(principal(), 'priority_query', {
        form: 'CUSTOMERS',
        select: 'CUSTNAME',
        filter: "CUSTNAME eq 'O''PHONE'",
      }).allow,
    ).toBe(true);
    expect(
      decide(principal(), 'priority_query', {
        form: 'CUSTOMERS',
        filter: 'A eq 1',
        select: 'CUSTNAME',
      }).allow,
    ).toBe(false);
    const blocked = [
      '$select=CUSTNAME&$apply=groupby((PHONE))',
      '$select=CUSTNAME&$apply=aggregate(PHONE with sum as Total)',
      '$select=CUSTNAME&$apply=filter(PHONE eq 1)',
      '$select=CUSTNAME&$search=abc',
      '$select=CUSTNAME&$select=PHONE',
      '$select=CUSTNAME,*',
    ];
    for (const query of blocked) {
      expect(
        decide(principal(), 'priority_execute_odata_query', { entity: 'CUSTOMERS', query }).allow,
        query,
      ).toBe(false);
    }
    expect(
      decide(principal(), 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '$select=CUSTNAME,CUSTDES&$top=1',
      }).allow,
    ).toBe(true);
  });

  it('denies $search when a column is hidden and checks a one-letter filter', () => {
    const db = store();
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'CUSTOMERS', access: 'read' }],
      fields: [
        { form: 'CUSTOMERS', field: 'PHONE', restriction: 'hidden' },
        { form: 'CUSTOMERS', field: 'A', restriction: 'hidden' },
      ],
    });
    db.replaceApiForms(['CUSTOMERS']);
    const id = must(db.userByUsername('ada')).id;
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.setScreen(id, 'CUSTOMERS', true);
    const principal = must(db.principalByUsername('ada'));
    expect(
      decide(principal, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '$select=CUSTNAME&$search=abc',
      }).detail,
    ).toBe('$search');
    expect(
      decide(principal, 'priority_query', { form: 'CUSTOMERS', filter: 'A eq 1' }).reason,
    ).toBe('field_denied');
    expect(
      decide(principal, 'priority_query', { form: 'CUSTOMERS', filter: 'CUSTNAME eq "PHONE"' })
        .reason,
    ).toBe('field_denied');
    const encoded = [
      '?%24search=a',
      '?%2524search=a',
      '?$sear%63h=a',
      '? $search=a',
      '?$expand=CUSTOMERS(%24search=a)',
    ];
    for (const query of encoded) {
      const prepared = prepareRawOData('CUSTOMERS', query, undefined);
      expect(prepared.ok, query).toBe(false);
      expect(
        decide(principal, 'priority_execute_odata_query', { entity: 'CUSTOMERS', query }).reason,
        query,
      ).toBe('query_rejected');
    }
    expect(
      decide(principal, 'priority_query', { form: 'CUSTOMERS', expand: 'CUSTOMERS($search=abc)' })
        .detail,
    ).toBe('$search');
    expect(
      decide(principal, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '$select=CUSTNAME&$select=PHONE',
      }).reason,
    ).toBe('query_rejected');
  });
});

describe('subform path and current user', () => {
  function reader(fieldsKnown: boolean) {
    const db = store();
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: fieldsKnown ? 'ok' : 'partial',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown,
      forms: [
        { form: 'CUSTOMERS', access: 'read' },
        { form: 'CUSTPERSONNEL_SUBFORM', access: 'read' },
        { form: 'C1', access: 'read' },
        { form: 'SUB', access: 'read' },
      ],
      fields: [],
    });
    db.replaceApiForms(['CUSTOMERS', 'CUSTPERSONNEL_SUBFORM', 'C1', 'SUB']);
    const id = must(db.userByUsername('ada')).id;
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    for (const form of ['CUSTOMERS', 'CUSTPERSONNEL_SUBFORM', 'C1', 'SUB']) {
      db.grant({
        subjectType: 'user',
        subjectId: id,
        effect: 'allow',
        scope: 'entity',
        value: form,
      });
    }
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'field',
      value: 'CUSTOMERS.CUSTNAME',
    });
    return db;
  }

  it('denies a subform path while columns were never read, and allows it once they are known', () => {
    const unknown = must(reader(false).principalByUsername('ada'));
    const known = must(reader(true).principalByUsername('ada'));
    const calls = [
      { entity: "CUSTOMERS('C1')/CUSTPERSONNEL_SUBFORM", query: '?$select=CUSTNAME' },
      { entity: 'CUSTOMERS/CUSTPERSONNEL_SUBFORM', query: '?$select=CUSTNAME' },
    ];
    for (const args of calls) {
      const prepared = prepareRawOData(args.entity, args.query, undefined);
      expect(prepared.ok, args.entity).toBe(true);
      if (prepared.ok) {
        expect(prepared.options, args.entity).toContain('$expand');
        expect(prepared.query, args.entity).toContain('CUSTPERSONNEL_SUBFORM');
      }
      expect(decide(unknown, 'priority_execute_odata_query', args).reason, args.entity).toBe(
        'fields_unknown',
      );
      expect(decide(known, 'priority_execute_odata_query', args).allow, args.entity).toBe(true);
    }
    const keyed = { entity: 'CUSTOMERS', key: 'C1/SUB', query: '?$select=CUSTNAME' };
    const preparedKey = prepareRawOData(keyed.entity, keyed.query, keyed.key);
    expect(preparedKey.ok).toBe(true);
    if (preparedKey.ok) expect(preparedKey.options).toContain('$expand');
    expect(decide(unknown, 'priority_execute_odata_query', keyed).reason).toBe('fields_unknown');
    expect(decide(known, 'priority_execute_odata_query', keyed).allow).toBe(true);
  });

  it('does not return the API user phone from the tenant payload', () => {
    const projected = projectPriorityUser(
      {
        userName: 'api',
        company: 'demo',
        tabini: 'tab',
        tenantID: 't1',
        hosting: false,
        PHONE: '03-5550199',
        phone: '03-5550199',
        EMAIL: 'secret@example.test',
        CELLPHONE: '050-0000000',
      },
      undefined,
      { company: 'demo', environment: 'tab' },
    );
    const text = JSON.stringify(projected);
    expect(text).not.toContain('5550199');
    expect(text).not.toContain('secret@example.test');
    expect(text).not.toContain('050-0000000');
    expect(projected).toEqual({
      userName: 'api',
      company: 'demo',
      environment: 'tab',
      tenantId: 't1',
      hosted: false,
      source: 'GetTenantDetails()',
    });
    expect(
      projectPriorityUser({ userName: 7, company: 'demo' }, { value: 3 } as never, {
        company: 'demo',
        environment: 'tab',
      }).userName,
    ).toBeNull();
    const db = store();
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'USERS', access: 'read' }],
      fields: [{ form: 'USERS', field: 'PHONE', restriction: 'hidden' }],
    });
    db.replaceApiForms(['USERS']);
    const id = must(db.userByUsername('ada')).id;
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'entity',
      value: 'USERS',
    });
    const redacted = redactToolResult(
      {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ priorityUser: { userName: 'api', PHONE: '03-5550199' } }),
          },
        ],
      },
      must(db.principalByUsername('ada')),
      'priority_get_current_user',
      {},
    );
    const body = JSON.stringify(redacted);
    expect(body).toContain('[hidden]');
    expect(body).not.toContain('5550199');
  });
});

describe('manual permissions', () => {
  function linked(fieldsKnown = false, formsKnown = false) {
    const db = store();
    db.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'עדה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown,
      fieldsKnown,
      forms: formsKnown ? [{ form: 'CUSTOMERS', access: 'read' }] : [],
      fields: [],
    });
    db.replaceApiForms(['CUSTOMERS', 'LOGPART', 'ORDERS', 'AINVOICES', 'USERS']);
    const id = must(db.userByUsername('ada')).id;
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'access',
      value: 'write',
    });
    return { db, id };
  }

  it('stays denied until manual mode is on, then grants only the named screens and subforms', () => {
    const { db, id } = linked();
    const off = must(db.principalByUsername('ada'));
    expect(decide(off, 'priority_query', { form: 'CUSTOMERS' }).reason).toBe('priority_unsynced');
    db.setManualPermissions(true);
    const bare = must(db.principalByUsername('ada'));
    expect(bare.manualPermissions).toBe(true);
    expect(decide(bare, 'priority_query', { form: 'CUSTOMERS' }).reason).toBe('entity_denied');
    db.setScreen(id, 'CUSTOMERS', true);
    const customers = must(db.principalByUsername('ada'));
    expect(decide(customers, 'priority_query', { form: 'CUSTOMERS' }).allow).toBe(true);
    expect(decide(customers, 'priority_query', { form: 'AINVOICES' }).reason).toBe('entity_denied');
    expect(
      decide(
        customers,
        'priority_update_record',
        { form: 'CUSTOMERS', CUSTNAME: 'c1' },
        {
          readOnly: true,
        },
      ).reason,
    ).toBe('read_only');
    expect(
      decide(customers, 'priority_update_record', { form: 'CUSTOMERS', CUSTNAME: 'c1' }).allow,
    ).toBe(true);
    expect(
      decide(customers, 'priority_execute_odata_query', {
        entity: "CUSTOMERS('C1')/ORDERITEMS_SUBFORM",
        query: '?$select=CUSTNAME',
      }).reason,
    ).toBe('entity_denied');
    expect(
      decide(customers, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '?$select=CUSTNAME&$expand=ORDERITEMS_SUBFORM',
      }).reason,
    ).toBe('entity_denied');
    expect(
      decide(customers, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        key: 'C1/ORDERITEMS_SUBFORM',
        query: '?$select=CUSTNAME',
      }).reason,
    ).toBe('entity_denied');
    db.setScreen(id, 'ORDERITEMS_SUBFORM', true);
    const withLines = must(db.principalByUsername('ada'));
    expect(
      decide(withLines, 'priority_execute_odata_query', {
        entity: "CUSTOMERS('C1')/ORDERITEMS_SUBFORM",
        query: '?$select=CUSTNAME',
      }).allow,
    ).toBe(true);
    expect(
      decide(withLines, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '?$select=CUSTNAME&$expand=ORDERITEMS_SUBFORM',
      }).allow,
    ).toBe(true);
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'deny',
      scope: 'field',
      value: 'CUSTOMERS.PHONE',
    });
    const hidden = must(db.principalByUsername('ada'));
    expect(decide(hidden, 'priority_query', { form: 'CUSTOMERS', select: 'PHONE' }).reason).toBe(
      'field_denied',
    );
    expect(decide(hidden, 'priority_query', { form: 'CUSTOMERS' }).allow).toBe(true);
    expect(
      decide(hidden, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '?$select=CUSTNAME&$search=abc',
      }).detail,
    ).toBe('$search');
    expect(
      decide(hidden, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '?$apply=groupby((PHONE))',
      }).reason,
    ).toBe('field_denied');
    for (const query of [
      '?%24expand=ORDERITEMS_SUBFORM',
      '?%24select=CUSTNAME',
      '?$select=CUSTNAME&$select=PHONE',
    ]) {
      expect(
        decide(hidden, 'priority_execute_odata_query', { entity: 'CUSTOMERS', query }).reason,
        query,
      ).toBe('query_rejected');
    }
    const redacted = redactToolResult(
      {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ value: [{ CUSTNAME: 'c1', PHONE: '03-5550199' }] }),
          },
        ],
      },
      hidden,
      'priority_query',
      { form: 'CUSTOMERS' },
    );
    const body = JSON.stringify(redacted);
    expect(body).toContain('[hidden]');
    expect(body).not.toContain('5550199');
    const blocked = beginToolCall(
      { store: db, userId: id, transport: 'http', readOnly: true },
      'priority_query',
      { form: 'AINVOICES' },
    );
    expect(blocked.continue).toBe(false);
    const wrote = beginToolCall(
      { store: db, userId: id, transport: 'http', readOnly: true },
      'priority_update_record',
      { form: 'CUSTOMERS', CUSTNAME: 'c1' },
    );
    expect(wrote.continue).toBe(false);
    const audit = db.listAudit({ username: 'ada' });
    expect(
      audit.some((row) => row.name === 'priority_query' && row.reason === 'entity_denied'),
    ).toBe(true);
    expect(audit.some((row) => row.reason === 'read_only' && row.decision === 'deny')).toBe(true);
    const stranger = db.createUser({
      username: 'guest',
      displayName: 'אורח',
      isAdmin: false,
      passwordHash: null,
    });
    db.grant({
      subjectType: 'user',
      subjectId: stranger.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.grant({
      subjectType: 'user',
      subjectId: stranger.id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    expect(
      decide(must(db.principalByUsername('guest')), 'priority_query', { form: 'CUSTOMERS' }).reason,
    ).toBe('priority_unlinked');
    expect(() => db.setScreen(id, 'SUPPLIERS', true)).toThrow(/פריוריטי/);
  });

  it('does not replace an imported screen list', () => {
    const { db, id } = linked(true, true);
    db.setManualPermissions(true);
    expect(() => db.setScreen(id, 'AINVOICES', true)).toThrow(/פריוריטי/);
    db.setScreen(id, 'CUSTOMERS', true);
    const principal = must(db.principalByUsername('ada'));
    expect(decide(principal, 'priority_query', { form: 'CUSTOMERS' }).allow).toBe(true);
    expect(decide(principal, 'priority_query', { form: 'ORDERS' }).reason).not.toBe('allow');
  });

  it('adds the manual switch on a database that predates it', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'priority-mcp-')), 'authz.sqlite');
    const legacy = new DatabaseSync(path);
    legacy.exec(`
      CREATE TABLE mcp_policy (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        allow_unknown_fields INTEGER NOT NULL DEFAULT 0
      );
      INSERT INTO mcp_policy (id, allow_unknown_fields) VALUES (1, 1);
    `);
    legacy.close();
    const db = new AuthzStore(path);
    open.push(db);
    expect(db.allowUnknownFields()).toBe(true);
    expect(db.manualPermissions()).toBe(false);
    db.setManualPermissions(true);
    expect(db.manualPermissions()).toBe(true);
    const fresh = store();
    expect(fresh.manualPermissions()).toBe(false);
  });

  it('shows the Hebrew switch and records who turned it on', async () => {
    const db = store();
    const password = 'Manual-admin-pass-1';
    db.upsertAdmin('admin', await hashPassword(password));
    const app = createAdminApp(db, { secureCookie: false, readOnly: true });
    const origin = 'http://127.0.0.1:8787';
    const login = await app.request(`${origin}/login`);
    const loginHtml = await login.text();
    const loginCsrf = loginHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const loginCookie =
      login.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_login_csrf='))
        ?.split(';')[0] ?? '';
    const signed = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: { origin, cookie: loginCookie, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf: loginCsrf, username: 'admin', password }),
    });
    const session =
      signed.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_session='))
        ?.split(';')[0] ?? '';
    const home = await app.request(`${origin}/`, { headers: { cookie: session } });
    const homeHtml = await home.text();
    expect(homeHtml).toContain('מצב הרשאות ידני - הרשאות המסכים לא יובאו מפריוריטי');
    expect(homeHtml).toContain('זה כבוי');
    const csrf = homeHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const turned = await app.request(`${origin}/settings/manual-permissions`, {
      method: 'POST',
      headers: { origin, cookie: session, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf, enabled: '1', confirm: 'yes' }),
    });
    expect(turned.status).toBe(303);
    const row = db.listAudit({ name: 'manual_permissions' })[0];
    expect(row?.username).toBe('admin');
    expect(row?.argumentsJson).toContain('"old":false');
    expect(row?.argumentsJson).toContain('"new":true');
    const again = await app.request(`${origin}/`, { headers: { cookie: session } });
    const onHtml = await again.text();
    expect(onHtml).toContain('מצב הרשאות ידני פועל');
    const log = await app.request(`${origin}/audit`, { headers: { cookie: session } });
    expect(await log.text()).toContain('מצב הרשאות ידני');
  });

  it('keeps a template hide even when the person is allowed that column, and updates everyone', () => {
    const { db, id } = linked();
    db.importPriorityUser({
      login: 'noa',
      priorityUserId: '2',
      displayName: 'נועה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown: false,
      fieldsKnown: false,
      forms: [],
      fields: [],
    });
    const other = must(db.userByUsername('noa')).id;
    db.grant({
      subjectType: 'user',
      subjectId: other,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    const role = db.createRole('מכירות', 'מסכים לדוגמה');
    db.setRoleScreen(role.id, 'CUSTOMERS', true);
    db.setRoleScreen(role.id, 'CUSTPERSONNEL_SUBFORM', true);
    db.setRoleField(role.id, 'CUSTOMERS', 'PHONE', true);
    db.setUserRole(id, role.id, true);
    db.setUserRole(other, role.id, true);
    db.setManualPermissions(true);
    for (const person of [id, other]) {
      const who = must(db.principalById(person));
      expect(decide(who, 'priority_query', { form: 'CUSTOMERS' }).allow).toBe(true);
      expect(decide(who, 'priority_query', { form: 'CUSTOMERS', select: 'PHONE' }).reason).toBe(
        'field_denied',
      );
    }
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'field',
      value: 'CUSTOMERS.PHONE',
    });
    expect(
      decide(must(db.principalById(id)), 'priority_query', {
        form: 'CUSTOMERS',
        select: 'PHONE',
      }).reason,
    ).toBe('field_denied');
    db.setRoleScreen(role.id, 'CUSTOMERS', false);
    expect(decide(must(db.principalById(id)), 'priority_query', { form: 'CUSTOMERS' }).reason).toBe(
      'entity_denied',
    );
    expect(
      decide(must(db.principalById(other)), 'priority_query', { form: 'CUSTOMERS' }).reason,
    ).toBe('entity_denied');
    db.setRoleScreen(role.id, 'CUSTOMERS', true);
    expect(
      decide(must(db.principalById(id)), 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '?$expand=CUSTPERSONNEL_SUBFORM',
      }).allow,
    ).toBe(true);
    db.deleteRole(role.id);
    expect(decide(must(db.principalById(id)), 'priority_query', { form: 'CUSTOMERS' }).reason).toBe(
      'entity_denied',
    );
  });

  it('shows a closed screen list, applies one template to two people, and lists blocked calls in Hebrew', async () => {
    const { db, id } = linked();
    db.importPriorityUser({
      login: 'noa',
      priorityUserId: '2',
      displayName: 'נועה',
      inactive: false,
      syncStatus: 'partial',
      syncDetail: '',
      formsKnown: false,
      fieldsKnown: false,
      forms: [],
      fields: [],
    });
    const other = must(db.userByUsername('noa')).id;
    db.grant({
      subjectType: 'user',
      subjectId: other,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    const password = 'Manual-admin-pass-1';
    db.upsertAdmin('admin', await hashPassword(password));
    const app = createAdminApp(db, { secureCookie: false, readOnly: true });
    const origin = 'http://127.0.0.1:8787';
    const login = await app.request(`${origin}/login`);
    const loginHtml = await login.text();
    const loginCsrf = loginHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const loginCookie =
      login.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_login_csrf='))
        ?.split(';')[0] ?? '';
    const signed = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: { origin, cookie: loginCookie, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf: loginCsrf, username: 'admin', password }),
    });
    const session =
      signed.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_session='))
        ?.split(';')[0] ?? '';
    const home = await app.request(`${origin}/`, { headers: { cookie: session } });
    const homeHtml = await home.text();
    const csrf = homeHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const post = (path: string, fields: Record<string, string> | URLSearchParams) =>
      app.request(`${origin}${path}`, {
        method: 'POST',
        headers: { origin, cookie: session, 'content-type': 'application/x-www-form-urlencoded' },
        body: fields instanceof URLSearchParams ? fields : new URLSearchParams({ csrf, ...fields }),
      });
    expect(
      (await post('/settings/manual-permissions', { enabled: '1', confirm: 'yes' })).status,
    ).toBe(303);

    const person = await app.request(`${origin}/users/${id}`, { headers: { cookie: session } });
    const personHtml = await person.text();
    expect(personHtml).toContain('lang="he"');
    expect(personHtml).toContain('dir="rtl"');
    expect(personHtml).toContain('מפתח אישי');
    expect(personHtml).toContain('כל מסך מתחיל סגור');
    const customers = personHtml.slice(personHtml.indexOf('לקוחות (CUSTOMERS)'));
    expect(customers.startsWith('לקוחות (CUSTOMERS)')).toBe(true);
    const group = customers.slice(0, customers.indexOf('פריטים (LOGPART)'));
    expect(personHtml).toContain('תפריט ראשי');
    expect(personHtml).toContain('data-label="קשרי לקוחות"');
    expect(group).toContain('data-code="CUSTPERSONNEL_SUBFORM"');
    expect(group).toContain('<summary>עמודות</summary>');
    expect(group).not.toContain('<details class="priv-node priv-screen" open');
    expect(group).toContain('אנשי קשר');
    expect(group).toContain('יתרת לקוח');
    expect(group).toContain('מסגרת אשראי');
    expect(group).toContain('>סגור<');
    expect(personHtml).not.toContain('API');

    const created = await post('/roles', { name: 'מכירות', description: 'בלי מחירים' });
    expect(created.status).toBe(303);
    const rolePath = created.headers.get('location')?.replace(/\?.*$/, '') ?? '';
    expect(rolePath.startsWith('/roles/')).toBe(true);
    expect((await post(`${rolePath}/screens`, { form: 'CUSTOMERS', allowed: '1' })).status).toBe(
      303,
    );
    expect(
      (await post(`${rolePath}/screens`, { form: 'CUSTPERSONNEL_SUBFORM', allowed: '1' })).status,
    ).toBe(303);
    expect(
      (await post(`${rolePath}/fields`, { form: 'CUSTOMERS', field: 'PHONE', hidden: '1' })).status,
    ).toBe(303);
    const assign = new URLSearchParams();
    assign.set('csrf', csrf);
    assign.append('userId', id);
    assign.append('userId', other);
    expect((await post(`${rolePath}/assign`, assign)).status).toBe(303);
    for (const personId of [id, other]) {
      const who = must(db.principalById(personId));
      expect(decide(who, 'priority_query', { form: 'CUSTOMERS' }).allow).toBe(true);
      expect(decide(who, 'priority_query', { form: 'AINVOICES' }).reason).toBe('entity_denied');
      expect(decide(who, 'priority_query', { form: 'CUSTOMERS', select: 'PHONE' }).reason).toBe(
        'field_denied',
      );
    }
    db.grant({
      subjectType: 'user',
      subjectId: id,
      effect: 'allow',
      scope: 'field',
      value: 'CUSTOMERS.PHONE',
    });
    expect(
      decide(must(db.principalById(id)), 'priority_query', {
        form: 'CUSTOMERS',
        select: 'PHONE',
      }).reason,
    ).toBe('field_denied');

    const issued = await post(`/users/${id}/tokens`, { label: 'מפתח גישה' });
    const issuedHtml = await issued.text();
    expect(issuedHtml).toContain('העתיקו את המפתח עכשיו');
    expect(issuedHtml).toContain('pmcp_');
    expect(issuedHtml).toContain('עדיין לא השתמשו');
    const token = issuedHtml.match(/id="issued-token">([^<]+)</)?.[1] ?? '';
    expect(db.authenticateToken(token)?.username).toBe('ada');
    const used = await app.request(`${origin}/users/${id}`, { headers: { cookie: session } });
    const usedHtml = await used.text();
    expect(usedHtml).not.toContain('id="issued-token"');
    expect(usedHtml).toContain('שימוש אחרון');
    expect(usedHtml).not.toContain('עדיין לא השתמשו');

    expect(
      beginToolCall(
        { store: db, userId: id, transport: 'http', readOnly: true },
        'priority_query',
        {
          form: 'AINVOICES',
        },
      ).continue,
    ).toBe(false);
    expect(
      beginToolCall(
        { store: db, userId: id, transport: 'http', readOnly: true },
        'priority_update_record',
        { form: 'CUSTOMERS', CUSTNAME: 'c1' },
      ).continue,
    ).toBe(false);
    const day = new Date().toISOString().slice(0, 10);
    const log = await app.request(`${origin}/audit?decision=deny&username=ada&day=${day}`, {
      headers: { cookie: session },
    });
    const logHtml = await log.text();
    expect(logHtml).toContain('שאילתה');
    expect(logHtml).toContain('המסך לא מותר');
    expect(logHtml).toContain('חשבוניות (AINVOICES)');
    expect(logHtml).toContain('שינוי רשומה');
    expect(logHtml).toContain('השרת במצב קריאה בלבד');
    expect(logHtml).toContain('>שינוי<');
    const otherDay = await app.request(
      `${origin}/audit?decision=deny&username=ada&day=2000-01-01`,
      {
        headers: { cookie: session },
      },
    );
    expect(await otherDay.text()).toContain('אין כאן פעילות עדיין');
    const templates = await app.request(`${origin}/audit?name=template_assigned`, {
      headers: { cookie: session },
    });
    const templateHtml = await templates.text();
    expect(templateHtml).toContain('הוחלה תבנית על אנשים');
    expect(templateHtml).not.toContain('>template_assigned<');
    expect(logHtml).toContain('<bdi>חשבוניות (AINVOICES)</bdi>');
  });

  it('ignores a star screen grant in manual mode and rejects a new one over HTTP', async () => {
    const { db, id } = linked();
    db.replaceApiForms(['CUSTOMERS', 'ORDERS', 'FNCTRANS', 'USERS', 'AINVOICES']);
    const role = db.createRole('מכירות', 'ישן');
    db.grant({
      subjectType: 'role',
      subjectId: role.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    db.db
      .prepare(
        `INSERT INTO permissions (subject_type, subject_id, effect, scope, value)
         VALUES ('role', ?, 'allow', 'entity', '*')`,
      )
      .run(role.id);
    db.db
      .prepare(
        `INSERT INTO permissions (subject_type, subject_id, effect, scope, value)
         VALUES ('user', ?, 'allow', 'entity', '*')`,
      )
      .run(id);
    db.setUserRole(id, role.id, true);
    db.setManualPermissions(true);
    expect(() =>
      db.grant({
        subjectType: 'role',
        subjectId: role.id,
        effect: 'allow',
        scope: 'entity',
        value: '*',
      }),
    ).toThrow(/כוכבית/);
    expect(() =>
      db.grant({
        subjectType: 'user',
        subjectId: id,
        effect: 'allow',
        scope: 'entity',
        value: '*',
      }),
    ).toThrow(/כוכבית/);
    const who = must(db.principalById(id));
    for (const form of ['CUSTOMERS', 'ORDERS', 'FNCTRANS', 'USERS']) {
      expect(decide(who, 'priority_query', { form }).reason, form).toBe('entity_denied');
    }
    expect(
      decide(who, 'priority_execute_odata_query', {
        entity: "CUSTOMERS('C1')/ORDERITEMS_SUBFORM",
        query: '?$select=CUSTNAME',
      }).reason,
    ).toBe('entity_denied');
    expect(
      decide(who, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '?$expand=CUSTPERSONNEL_SUBFORM',
      }).reason,
    ).toBe('entity_denied');
    db.setScreen(id, 'CUSTOMERS', true);
    const named = must(db.principalById(id));
    expect(decide(named, 'priority_query', { form: 'CUSTOMERS' }).allow).toBe(true);
    expect(
      decide(named, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '?$expand=CUSTPERSONNEL_SUBFORM',
      }).reason,
    ).toBe('entity_denied');

    const password = 'Manual-admin-pass-1';
    db.upsertAdmin('admin', await hashPassword(password));
    const app = createAdminApp(db, { secureCookie: false, readOnly: true });
    const origin = 'http://127.0.0.1:8787';
    const login = await app.request(`${origin}/login`);
    const loginHtml = await login.text();
    const loginCsrf = loginHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const loginCookie =
      login.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_login_csrf='))
        ?.split(';')[0] ?? '';
    const signed = await app.request(`${origin}/login`, {
      method: 'POST',
      headers: { origin, cookie: loginCookie, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf: loginCsrf, username: 'admin', password }),
    });
    const session =
      signed.headers
        .getSetCookie()
        .find((value) => value.startsWith('priority_admin_session='))
        ?.split(';')[0] ?? '';
    const home = await app.request(`${origin}/`, { headers: { cookie: session } });
    const homeHtml = await home.text();
    expect(homeHtml).toContain('סימון כוכבית');
    expect(homeHtml).toContain('תבנית');
    expect(homeHtml).toContain('מכירות');
    expect(homeHtml).toContain('עדה');
    expect(homeHtml).not.toContain('כל המסכים');
    const person = await app.request(`${origin}/users/${id}`, { headers: { cookie: session } });
    const personHtml = await person.text();
    const customers = personHtml.slice(personHtml.indexOf('לקוחות (CUSTOMERS)'));
    const group = customers.slice(0, customers.indexOf('פריטים (LOGPART)'));
    expect(group).toContain('>פתוח<');
    expect(group).toContain('>סגור<');
    const csrf = homeHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const rejected = await app.request(`${origin}/roles/${role.id}/permissions`, {
      method: 'POST',
      headers: { origin, cookie: session, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf, scope: 'entity', effect: 'allow', value: '*' }),
    });
    expect(rejected.status).toBe(400);
    const rejectedHtml = await rejected.text();
    expect(rejectedHtml).toContain('סימון כוכבית');
    expect(rejectedHtml).not.toContain('כל המסכים');
    expect(rejectedHtml).toContain('מחיקה תסיר את הסתרות העמודות אצל 1 אנשים');
    const userRejected = await app.request(`${origin}/users/${id}/permissions`, {
      method: 'POST',
      headers: { origin, cookie: session, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf, scope: 'entity', effect: 'allow', value: '*' }),
    });
    expect(userRejected.status).toBe(400);
    expect(await userRejected.text()).toContain('סימון כוכבית');
  });

  it('keeps the unread-column gate for a person whose screens are already known', () => {
    const { db, id } = linked(false, true);
    db.setManualPermissions(true);
    db.setScreen(id, 'CUSTOMERS', true);
    const who = must(db.principalByUsername('ada'));
    expect(who.manualPermissions).toBe(true);
    expect(who.ceiling?.formsKnown).toBe(true);
    expect(who.ceiling?.fieldsKnown).toBe(false);
    expect(decide(who, 'priority_query', { form: 'CUSTOMERS' }).reason).toBe('fields_unknown');
    expect(
      decide(who, 'priority_execute_odata_query', {
        entity: 'CUSTOMERS',
        query: '?$top=1',
      }).reason,
    ).toBe('fields_unknown');
    expect(decide(who, 'priority_list_customers', {}).reason).toBe('fields_unknown');
    expect(decide(who, 'priority_get_record', { form: 'CUSTOMERS', key: 'C1' }).reason).toBe(
      'fields_unknown',
    );
  });
});
