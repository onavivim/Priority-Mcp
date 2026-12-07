import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { decide } from '../src/authz/evaluate.js';
import { fieldRulesFor } from '../src/authz/field-guard.js';
import { readPriorityDirectory } from '../src/authz/priority-directory.js';
import type { ODataSource } from '../src/authz/priority-directory.js';
import { applyPriorityDirectory } from '../src/authz/priority-sync.js';
import { redactValue } from '../src/authz/redact.js';
import { AuthzStore } from '../src/authz/store.js';
import { beginToolCall, finishToolCall } from '../src/authz/surface.js';
import { hashToken, tokenPrefix } from '../src/authz/tokens.js';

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
      if (body === undefined) return { status: 404, body: null };
      return { status: 200, body };
    },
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
    const principal = db.authenticateToken(raw);
    expect(principal?.username).toBe('ada');
    expect(decide(must(principal), 'priority_list_customers', {}).allow).toBe(true);
    db.audit({
      userId: user?.id ?? null,
      username: 'ada',
      transport: 'http',
      kind: 'tool',
      name: 'priority_list_customers',
      arguments: {},
      decision: 'allow',
      reason: 'allow',
      status: 'ok',
      durationMs: 1,
      priorityLogin: '',
    });
    const row = db.listAudit({ username: 'ada' })[0];
    expect(row?.priorityLogin).toBe('');
  });
});
