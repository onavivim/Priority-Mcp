import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AdminAuth } from '../src/admin/auth.js';
import { decide } from '../src/authz/evaluate.js';
import { prepareRawOData } from '../src/authz/odata-query.js';
import { hashPassword } from '../src/authz/password.js';
import { AuthzStore, authzLimitsFromEnv } from '../src/authz/store.js';
import type { Grant, Principal } from '../src/authz/types.js';
import { PriorityClient } from '../src/client/priority-client.js';
import { createServer } from '../src/server.js';
import { config, logger } from './runtime-fixture.js';

const allow = (scope: Grant['scope'], value: string): Grant => ({ effect: 'allow', scope, value });
const deny = (scope: Grant['scope'], value: string): Grant => ({ effect: 'deny', scope, value });

function person(roleGrants: Grant[]): Principal {
  return {
    id: 'u1',
    username: 'ada',
    displayName: 'Ada',
    isAdmin: false,
    disabled: false,
    roleGrants,
    userGrants: [],
  };
}

const reader = person([allow('access', 'read'), allow('entity', '*'), deny('field', 'PRICE')]);
const exceptCustomers = person([
  allow('access', 'read'),
  allow('entity', '*'),
  deny('entity', 'CUSTOMERS'),
]);

describe('raw OData authorization', () => {
  it('denies an expanded subform the caller cannot read', () => {
    const limited = person([
      allow('access', 'read'),
      allow('entity', 'LOGPART'),
      deny('entity', 'CUSTPERSONNEL_SUBFORM'),
    ]);
    const decision = decide(limited, 'priority_execute_odata_query', {
      entity: 'LOGPART',
      query: '?$expand=CUSTPERSONNEL_SUBFORM',
    });
    expect(decision.allow).toBe(false);
    expect(decision.reason).toBe('entity_denied');
  });

  it('denies percent-encoded field names in select, filter, orderby, and nested expand', () => {
    const cases = [
      '?$select=%2550RICE',
      '?$select=%50RICE',
      '?$filter=%2550RICE gt 1',
      '?$orderby=%50RICE desc',
      '?$expand=PARTBALANCE_SUBFORM($select=%2550RICE)',
      '?$expand=PARTBALANCE_SUBFORM($filter=%50RICE gt 1;$orderby=%2550RICE)',
    ];
    for (const query of cases) {
      const decision = decide(reader, 'priority_execute_odata_query', {
        entity: 'LOGPART',
        query,
      });
      expect(decision.reason, query).toBe('field_denied');
      expect(decision.detail).toBe('PRICE');
    }
  });

  it('rebuilds an authorized query and drops the raw encoding', () => {
    const prepared = prepareRawOData('logpart', '?$select=%50ARTNAME&$top=2', undefined);
    expect(prepared.ok).toBe(true);
    if (!prepared.ok) return;
    expect(prepared.entity).toBe('LOGPART');
    expect(prepared.query).toBe('?$select=PARTNAME&$top=2');
    expect(prepared.query).not.toContain('%');
  });

  it('rejects a query it cannot parse', () => {
    expect(
      decide(reader, 'priority_execute_odata_query', {
        entity: 'LOGPART',
        query: '?$evil=1',
      }).reason,
    ).toBe('query_rejected');
    expect(
      decide(reader, 'priority_execute_odata_query', {
        entity: 'LOGPART',
        query: '?$select=%ZZ',
      }).reason,
    ).toBe('query_rejected');
    expect(prepareRawOData('LOGPART', '?$filter=PRICE eq 1&$bogus=1', undefined).ok).toBe(false);
  });
});

describe('screen name canonicalization', () => {
  it('treats encoded, mixed-case, path, and navigation names as the real screen', () => {
    const variants: Array<{ tool: string; args: Record<string, unknown> }> = [
      { tool: 'priority_query', args: { form: '%43USTOMERS' } },
      { tool: 'priority_query', args: { form: 'customers' } },
      { tool: 'priority_query', args: { form: 'CuStOmErS' } },
      { tool: 'priority_get_record', args: { form: '%2543USTOMERS' } },
      {
        tool: 'priority_execute_odata_query',
        args: { entity: "CUSTOMERS('X')/CUSTPERSONNEL_SUBFORM" },
      },
      {
        tool: 'priority_execute_odata_query',
        args: { entity: 'ORDERS', query: '?$expand=ORDERITEMS_SUBFORM,CUSTOMERS' },
      },
      { tool: 'priority_execute_odata_query', args: { entity: 'CUSTOMERS/$count' } },
      { tool: 'priority_execute_odata_query', args: { entity: 'CUSTOMERS/$ref' } },
      { tool: 'priority_query', args: { form: 'ORDERS', expand: ['%43USTOMERS'] } },
      { tool: 'priority_query', args: { form: 'ORDERS', expand: ['customers'] } },
    ];
    for (const call of variants) {
      const decision = decide(exceptCustomers, call.tool, call.args);
      expect(decision.reason, JSON.stringify(call)).toBe('entity_denied');
    }
  });

  it('rejects a name that is not a Priority form', () => {
    expect(decide(reader, 'priority_query', { form: '../CUSTOMERS' }).reason).toBe(
      'query_rejected',
    );
    expect(decide(reader, 'priority_query', { form: 'CUSTOMERS;DROP' }).reason).toBe(
      'query_rejected',
    );
  });
});

describe('line tools authorize the sub-form', () => {
  const writer = (extra: Grant[]) =>
    person([
      allow('access', 'write'),
      allow('access', 'irreversible'),
      allow('entity', 'AINVOICES'),
      ...extra,
    ]);
  const line = {
    form: 'AINVOICES',
    key: 'IV1',
    subform: 'AINVOICEITEMS_SUBFORM',
    lineKeys: { KLINE: 1 },
  };

  it('denies add, update, and delete when the sub-form is denied', () => {
    const limited = writer([deny('entity', 'AINVOICEITEMS_SUBFORM')]);
    const calls: Array<[string, Record<string, unknown>]> = [
      ['priority_add_line', { form: 'AINVOICES', key: 'IV1', subform: line.subform, data: {} }],
      ['priority_update_line', { ...line, data: { TQUANT: 2 } }],
      ['priority_delete_line', line],
    ];
    for (const [tool, args] of calls) {
      const decision = decide(limited, tool, args);
      expect(decision.reason, tool).toBe('entity_denied');
      expect(decision.detail, tool).toBe('AINVOICEITEMS_SUBFORM');
    }
    expect(
      decide(limited, 'priority_update_line', { ...line, subform: 'ainvoiceitems_subform' }).reason,
    ).toBe('entity_denied');
  });

  it('checks line data against the sub-form column rules', () => {
    const both = writer([
      allow('entity', 'AINVOICEITEMS_SUBFORM'),
      deny('field', 'AINVOICEITEMS_SUBFORM.PRICE'),
    ]);
    const price = decide(both, 'priority_update_line', { ...line, data: { PRICE: 10 } });
    expect(price.reason).toBe('field_denied');
    expect(price.detail).toBe('PRICE');
    expect(
      decide(both, 'priority_add_line', {
        form: 'AINVOICES',
        key: 'IV1',
        subform: line.subform,
        data: { PARTNAME: 'P1', PRICE: 10 },
      }).reason,
    ).toBe('field_denied');
    expect(decide(both, 'priority_update_line', { ...line, data: { TQUANT: 2 } }).allow).toBe(true);
  });

  it('does not apply a parent-only column hide to the line', () => {
    const parentHide = writer([
      allow('entity', 'AINVOICEITEMS_SUBFORM'),
      deny('field', 'AINVOICES.PRICE'),
    ]);
    expect(decide(parentHide, 'priority_update_line', { ...line, data: { PRICE: 10 } }).allow).toBe(
      true,
    );
  });
});

describe('print permission', () => {
  it('blocks a PDF when a field on the form is hidden unless print is granted', () => {
    const base = [
      allow('access', 'read'),
      allow('entity', 'ORDERS'),
      deny('field', 'PRICE'),
    ] as Grant[];
    expect(decide(person(base), 'priority_print_document', { form: 'ORDERS' }).reason).toBe(
      'print_blocked',
    );
    expect(
      decide(person([...base, allow('print', 'ORDERS')]), 'priority_print_document', {
        form: 'ORDERS',
      }).allow,
    ).toBe(true);
  });

  it('still returns redacted JSON from the ledger when pdf is off', () => {
    const base = [
      allow('access', 'read'),
      allow('entity', 'CUSTOMERS'),
      allow('entity', 'ACCOUNTS_RECEIVABLE'),
      deny('field', 'PRICE'),
    ] as Grant[];
    expect(decide(person(base), 'priority_customer_ledger', {}).reason).toBe('print_blocked');
    expect(decide(person(base), 'priority_customer_ledger', { pdf: false }).allow).toBe(true);
    expect(
      decide(person([...base, allow('print', '*')]), 'priority_customer_ledger', { pdf: true })
        .allow,
    ).toBe(true);
  });

  it('does not block a print of a form whose hidden field is on a different screen', () => {
    const clerk = person([
      allow('access', 'read'),
      allow('entity', 'ORDERS'),
      deny('field', 'LOGPART.PRICE'),
    ]);
    expect(decide(clerk, 'priority_print_document', { form: 'ORDERS' }).allow).toBe(true);
  });
});

describe('admin login backoff', () => {
  it('backs off one address without blocking a correct password or another address', async () => {
    let now = 1_700_000_000_000;
    const store = new AuthzStore(':memory:', () => now, { ipBackoffMs: 60_000 });
    const password = 'correct-horse-battery';
    const hash = await hashPassword(password);
    store.upsertAdmin('admin', hash);
    const auth = new AdminAuth(store);
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/Retry/);
    await expect(auth.login('admin', password, '203.0.113.8')).rejects.toThrow(/Retry/);
    await expect(auth.login('admin', password, '203.0.113.9')).resolves.toMatchObject({
      token: expect.any(String),
    });
    expect(store.unlockLogin('admin')).toBeGreaterThan(0);
    await expect(auth.login('admin', password, '203.0.113.8')).resolves.toMatchObject({
      token: expect.any(String),
    });
    await expect(auth.login('admin', 'wrong', '203.0.113.9')).rejects.toThrow(/password/i);
    now += 1_100;
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/password/i);
    const trail = store.listAudit({ name: 'login' });
    expect(trail.some((row) => row.reason === 'login_failed')).toBe(true);
    expect(trail.some((row) => row.reason === 'rate_limited')).toBe(true);
    expect(trail.some((row) => row.reason === 'login_succeeded')).toBe(true);
    store.close();
  });

  it('slows an unknown source once after eight failing sources and does not lock a known address', async () => {
    const now = 1_700_000_000_000;
    const store = new AuthzStore(':memory:', () => now, {
      ipBackoffMs: 60_000,
      accountBackoffMs: 30,
    });
    const password = 'correct-horse-battery';
    store.upsertAdmin('admin', await hashPassword(password));
    const auth = new AdminAuth(store);
    await expect(auth.login('admin', 'wrong', '2001:db8:1::1')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '2001:db8:1::abcd')).rejects.toThrow(/password/i);
    const grouped = store.db
      .prepare('SELECT COUNT(*) AS n FROM login_sources WHERE username=? AND source LIKE ?')
      .get('admin', '6:%') as { n: number };
    expect(Number(grouped.n)).toBe(1);
    store.db.prepare('DELETE FROM login_sources').run();
    store.db.prepare('DELETE FROM login_throttle').run();
    await auth.login('admin', password, '198.51.100.10');
    for (let octet = 1; octet <= 8; octet++) {
      await expect(auth.login('admin', 'wrong', `203.0.113.${octet}`)).rejects.toThrow(/password/i);
    }
    const started = Date.now();
    await expect(auth.login('admin', password, '203.0.113.9')).resolves.toMatchObject({
      token: expect.any(String),
    });
    expect(Date.now() - started).toBeGreaterThanOrEqual(25);
    await expect(auth.login('admin', password, '198.51.100.10')).resolves.toMatchObject({
      token: expect.any(String),
    });
    store.close();
  }, 20_000);

  it('backs off a rotating IPv6 /64 as one source', async () => {
    const now = 1_700_000_000_000;
    const store = new AuthzStore(':memory:', () => now, { ipBackoffMs: 60_000 });
    const password = 'correct-horse-battery';
    store.upsertAdmin('admin', await hashPassword(password));
    const auth = new AdminAuth(store);
    for (const host of ['2001:db8:abcd::1', '2001:db8:abcd::2', '2001:db8:abcd::3']) {
      await expect(auth.login('admin', 'wrong', host)).rejects.toThrow(/password/i);
    }
    await expect(auth.login('admin', password, '2001:db8:abcd::ffff')).rejects.toThrow(/Retry/);
    await expect(auth.login('admin', password, '2001:db8:eeee::1')).resolves.toMatchObject({
      token: expect.any(String),
    });
    store.close();
  });

  it('prunes stale sign-in sources for every username', async () => {
    let now = 1_700_000_000_000;
    const store = new AuthzStore(':memory:', () => now, { ipBackoffMs: 60_000 });
    store.upsertAdmin('admin', await hashPassword('correct-horse-battery'));
    store.db
      .prepare(
        'INSERT INTO login_sources (username, source, seen_at, good, slowed) VALUES (?, ?, ?, 0, 0)',
      )
      .run('stranger', '4:198.51.100.9', now - 16 * 60_000);
    now += 1;
    await expect(new AdminAuth(store).login('admin', 'wrong', '203.0.113.20')).rejects.toThrow(
      /password/i,
    );
    const left = store.db
      .prepare('SELECT COUNT(*) AS n FROM login_sources WHERE username=?')
      .get('stranger') as { n: number };
    expect(Number(left.n)).toBe(0);
    store.close();
  });

  it('forgets failing sources and failure counts after the window', async () => {
    let now = 1_700_000_000_000;
    const store = new AuthzStore(':memory:', () => now, {
      ipBackoffMs: 60_000,
      accountBackoffMs: 5,
    });
    const password = 'correct-horse-battery';
    store.upsertAdmin('admin', await hashPassword(password));
    const auth = new AdminAuth(store);
    for (let octet = 1; octet <= 8; octet++) {
      await expect(auth.login('admin', 'wrong', `203.0.113.${octet}`)).rejects.toThrow(/password/i);
    }
    now += 15 * 60_000 + 1;
    await expect(auth.login('admin', 'wrong', '203.0.113.9')).rejects.toThrow(/password/i);
    const left = store.db
      .prepare('SELECT COUNT(*) AS n FROM login_sources WHERE username=?')
      .get('admin') as { n: number };
    expect(Number(left.n)).toBe(1);
    await expect(auth.login('admin', 'wrong', '203.0.113.1')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.1')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.1')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.1')).rejects.toThrow(/Retry/);
    now += 15 * 60_000 + 1;
    await expect(auth.login('admin', 'wrong', '203.0.113.1')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.1')).rejects.toThrow(/password/i);
    store.close();
  }, 20_000);
});

describe('audit retention clock', () => {
  const entry = {
    userId: 'ada',
    username: 'ada',
    transport: 'http' as const,
    kind: 'tool' as const,
    name: 'priority_healthcheck',
    arguments: {},
    decision: 'allow' as const,
    reason: 'allow',
    status: 'ok' as const,
    durationMs: 1,
  };

  it('keeps the new event when a row is on the retention line', () => {
    const now = 1_700_000_000_000;
    const retainMs = 7 * 24 * 60 * 60 * 1000;
    const store = new AuthzStore(':memory:', () => now, { retainMs, auditPerMinute: 100 });
    const plant = store.db.prepare(
      `INSERT INTO audit_log
       (at, user_id, username, transport, kind, name, arguments_json, decision, reason, status, duration_ms, detail)
       VALUES (?, 'ada', 'ada', 'http', 'tool', ?, '{}', 'allow', 'allow', 'ok', 0, '')`,
    );
    plant.run(now - retainMs, 'on-line');
    plant.run(now - retainMs - 1999, 'inside-margin');
    plant.run(now - retainMs - 2000, 'on-margin');
    plant.run(now - retainMs - 2001, 'past-margin');
    expect(() => store.audit({ ...entry, name: 'kept-event' })).not.toThrow();
    const names = store.listAudit({}).map((row) => row.name);
    expect(names).toContain('kept-event');
    expect(names).toContain('on-line');
    expect(names).toContain('inside-margin');
    expect(names).toContain('on-margin');
    expect(names).not.toContain('past-margin');
    store.close();
  });

  it('keeps every row when retention is zero', () => {
    const store = new AuthzStore(':memory:', () => Date.now(), {
      retainMs: 0,
      auditPerMinute: 100,
    });
    store.audit(entry);
    store.db
      .prepare(
        `INSERT INTO audit_log
         (at, user_id, username, transport, kind, name, arguments_json, decision, reason, status, duration_ms, detail)
         VALUES (1, 'ada', 'ada', 'http', 'tool', 'ancient', '{}', 'allow', 'allow', 'ok', 0, '')`,
      )
      .run();
    store.audit({ ...entry, name: 'still-here' });
    expect(store.listAudit({ name: 'ancient' })).toHaveLength(1);
    expect(store.listAudit({ name: 'still-here' })).toHaveLength(1);
    expect(() => store.db.exec('DELETE FROM audit_log')).toThrow(/append-only/);
    store.close();
  });

  it('refuses a retention cutoff that moves backward or into the future', () => {
    const store = new AuthzStore(':memory:', () => Date.now(), {
      retainMs: 7 * 24 * 60 * 60 * 1000,
      auditPerMinute: 100,
    });
    store.audit(entry);
    expect(() =>
      store.db
        .prepare('UPDATE audit_retention SET cutoff_ms=? WHERE id=1')
        .run(Date.now() + 86_400_000),
    ).toThrow(/cutoff/);
    expect(() =>
      store.db.prepare('UPDATE audit_retention SET cutoff_ms=? WHERE id=1').run(1),
    ).toThrow(/cutoff/);
    expect(() => store.db.exec('DELETE FROM audit_log')).toThrow(/append-only/);
    store.close();
  });

  it('rejects zeroing retention and then raising the cutoff to wipe the log', () => {
    const store = new AuthzStore(':memory:', () => Date.now(), {
      retainMs: 7 * 24 * 60 * 60 * 1000,
      auditPerMinute: 100,
    });
    store.audit(entry);
    expect(() =>
      store.db.exec('UPDATE audit_retention SET retain_ms=0, cutoff_ms=0 WHERE id=1'),
    ).toThrow(/cutoff/);
    expect(() =>
      store.db
        .prepare('UPDATE audit_retention SET retain_ms=1, cutoff_ms=? WHERE id=1')
        .run(Date.now() + 1500),
    ).toThrow(/cutoff/);
    expect(() => store.db.exec('DELETE FROM audit_log')).toThrow(/append-only/);
    expect(store.listAudit({ name: 'priority_healthcheck' })).toHaveLength(1);
    const policy = store.db
      .prepare('SELECT retain_ms, cutoff_ms FROM audit_retention WHERE id=1')
      .get() as { retain_ms: number; cutoff_ms: number };
    expect(Number(policy.retain_ms)).toBe(7 * 24 * 60 * 60 * 1000);
    expect(Number(policy.cutoff_ms)).toBeLessThanOrEqual(
      Date.now() - 7 * 24 * 60 * 60 * 1000 + 2000,
    );
    store.close();
  });

  it('keeps the stricter stored retention when startup would shorten it', () => {
    const dir = mkdtempSync(join(tmpdir(), 'priority-retain-'));
    const dbPath = join(dir, 'authz.sqlite');
    const day = 24 * 60 * 60 * 1000;
    const wide = new AuthzStore(dbPath, () => Date.now(), { retainMs: 90 * day });
    wide.close();
    const errors: string[] = [];
    const original = console.error;
    console.error = (message?: unknown) => {
      errors.push(String(message ?? ''));
    };
    try {
      const zero = new AuthzStore(dbPath, () => Date.now(), { retainMs: 0 });
      const zeroed = zero.db.prepare('SELECT retain_ms FROM audit_retention WHERE id=1').get() as {
        retain_ms: number;
      };
      expect(Number(zeroed.retain_ms)).toBe(90 * day);
      zero.close();
      const shorter = new AuthzStore(dbPath, () => Date.now(), { retainMs: 7 * day });
      const kept = shorter.db.prepare('SELECT retain_ms FROM audit_retention WHERE id=1').get() as {
        retain_ms: number;
      };
      expect(Number(kept.retain_ms)).toBe(90 * day);
      shorter.db
        .prepare(
          `INSERT INTO audit_log
           (at, user_id, username, transport, kind, name, arguments_json, decision, reason, status, duration_ms, detail)
           VALUES (?, 'ada', 'ada', 'http', 'tool', 'ancient', '{}', 'allow', 'allow', 'ok', 0, '')`,
        )
        .run(Date.now() - 91 * day);
      shorter.audit({
        userId: 'ada',
        username: 'ada',
        transport: 'http',
        kind: 'tool',
        name: 'priority_healthcheck',
        arguments: {},
        decision: 'allow',
        reason: 'allow',
        status: 'ok',
        durationMs: 1,
      });
      expect(shorter.listAudit({ name: 'priority_healthcheck' })).toHaveLength(1);
      expect(shorter.listAudit({ name: 'ancient' })).toHaveLength(0);
      expect(shorter.listAudit({ name: 'audit_retention_ignored' }).length).toBeGreaterThan(0);
      shorter.close();
    } finally {
      console.error = original;
    }
    expect(errors.join('\n')).toMatch(/Keeping the stored audit retention \(90 days\)/);
    expect(errors.join('\n')).toMatch(/is longer/);
    expect(errors.join('\n')).toMatch(/is shorter/);
  });

  it('does not let PRIORITY_AUDIT_MAX_ROWS wipe recent rows', () => {
    const day = 24 * 60 * 60 * 1000;
    const now = Date.now();
    const store = new AuthzStore(':memory:', () => now, {
      retainMs: 90 * day,
      maxRows: 1,
      auditPerMinute: 100,
    });
    const cap = store.db.prepare('SELECT max_rows FROM audit_retention WHERE id=1').get() as {
      max_rows: number;
    };
    expect(Number(cap.max_rows)).toBe(10_000);
    expect(() => store.db.exec('UPDATE audit_retention SET max_rows=1 WHERE id=1')).toThrow(
      /retention|cutoff/i,
    );
    expect(() => store.db.exec('UPDATE audit_retention SET max_rows=5000 WHERE id=1')).toThrow(
      /retention|cutoff/i,
    );
    store.db.exec('UPDATE audit_retention SET max_rows=20000 WHERE id=1');
    expect(() => store.db.exec('UPDATE audit_retention SET max_rows=15000 WHERE id=1')).toThrow(
      /retention|cutoff/i,
    );
    const write = (name: string) =>
      store.audit({
        userId: 'ada',
        username: 'ada',
        transport: 'http',
        kind: 'tool',
        name,
        arguments: {},
        decision: 'allow',
        reason: 'allow',
        status: 'ok',
        durationMs: 1,
      });
    for (const name of ['one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight'])
      write(name);
    expect(store.listAudit({ limit: 20 }).map((row) => row.name)).toEqual([
      'eight',
      'seven',
      'six',
      'five',
      'four',
      'three',
      'two',
      'one',
    ]);
    expect(store.listAudit({ name: 'audit_rows_capped' })).toHaveLength(0);
    expect(() => store.db.exec("DELETE FROM audit_log WHERE name='eight'")).toThrow(/append-only/);
    store.close();

    const cappedStore = new AuthzStore(':memory:', () => now, {
      retainMs: 7 * day,
      maxRows: 10_000,
      auditPerMinute: 100,
    });
    const plant = cappedStore.db.prepare(
      `INSERT INTO audit_log
       (at, user_id, username, transport, kind, name, arguments_json, decision, reason, status, duration_ms, detail)
       VALUES (?, 'ada', 'ada', 'http', 'tool', ?, '{}', 'allow', 'allow', 'ok', 0, '')`,
    );
    plant.run(now - 3 * day, 'still-kept');
    for (let index = 0; index < 10_500; index += 1) plant.run(now - 7 * day - 1000, 'aged');
    const started = Date.now();
    cappedStore.audit({
      userId: 'ada',
      username: 'ada',
      transport: 'http',
      kind: 'tool',
      name: 'after-cap',
      arguments: {},
      decision: 'allow',
      reason: 'allow',
      status: 'ok',
      durationMs: 1,
    });
    expect(Date.now() - started).toBeLessThan(2_000);
    const capped = cappedStore.listAudit({ name: 'audit_rows_capped' });
    expect(capped).toHaveLength(1);
    expect(capped[0]?.argumentsJson).toContain('"deleted":500');
    expect(capped[0]?.argumentsJson).toMatch(/"fromId":\d+/);
    expect(capped[0]?.argumentsJson).toMatch(/"toId":\d+/);
    expect(cappedStore.listAudit({ name: 'after-cap' })).toHaveLength(1);
    expect(cappedStore.listAudit({ name: 'still-kept' })).toHaveLength(1);
    cappedStore.close();
  });

  it('blocks deleting, inserting, replacing, or upserting the audit settings row', () => {
    const store = new AuthzStore(':memory:', () => Date.now(), { auditPerMinute: 100 });
    const statements = [
      'DELETE FROM audit_retention',
      'INSERT INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)',
      'INSERT OR REPLACE INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)',
      'INSERT OR IGNORE INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)',
      'INSERT OR ABORT INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)',
      'INSERT OR FAIL INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)',
      'INSERT OR ROLLBACK INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)',
      'REPLACE INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)',
      `INSERT INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)
       ON CONFLICT(id) DO UPDATE SET cutoff_ms=0, retain_ms=0, max_rows=0`,
      `INSERT INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 0, 0, 0)
       ON CONFLICT(id) DO NOTHING`,
    ];
    for (const statement of statements) {
      expect(() => store.db.exec(statement)).toThrow(/cannot be replaced/);
    }
    const count = store.db.prepare('SELECT COUNT(*) AS n FROM audit_retention').get() as {
      n: number;
    };
    expect(Number(count.n)).toBe(1);
    store.close();
  });

  it('seeds a missing audit settings row on startup', () => {
    const dir = mkdtempSync(join(tmpdir(), 'priority-retain-missing-'));
    const dbPath = join(dir, 'authz.sqlite');
    const first = new AuthzStore(dbPath, () => Date.now(), { auditPerMinute: 100 });
    first.close();
    const raw = new DatabaseSync(dbPath);
    raw.exec(`
      DROP TRIGGER IF EXISTS audit_retention_no_delete;
      DELETE FROM audit_retention;
    `);
    raw.close();
    const again = new AuthzStore(dbPath, () => Date.now(), { auditPerMinute: 100 });
    const count = again.db.prepare('SELECT COUNT(*) AS n FROM audit_retention').get() as {
      n: number;
    };
    expect(Number(count.n)).toBe(1);
    expect(() => again.db.exec('DELETE FROM audit_retention')).toThrow(/cannot be replaced/);
    again.close();
  });

  it('migrates an older audit database that has no settings-row triggers', () => {
    const dir = mkdtempSync(join(tmpdir(), 'priority-retain-old-'));
    const dbPath = join(dir, 'authz.sqlite');
    const raw = new DatabaseSync(dbPath);
    raw.exec(`
      CREATE TABLE audit_retention (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        cutoff_ms INTEGER NOT NULL,
        retain_ms INTEGER NOT NULL DEFAULT 0
      );
      INSERT INTO audit_retention (id, cutoff_ms, retain_ms) VALUES (1, 0, 0);
    `);
    raw.close();
    const store = new AuthzStore(dbPath, () => Date.now(), { auditPerMinute: 100 });
    const row = store.db.prepare('SELECT COUNT(*) AS n FROM audit_retention').get() as {
      n: number;
    };
    expect(Number(row.n)).toBe(1);
    const columns = store.db.prepare('PRAGMA table_info(audit_retention)').all() as Array<{
      name?: string;
    }>;
    expect(columns.some((column) => column.name === 'max_rows')).toBe(true);
    expect(() => store.db.exec('DELETE FROM audit_retention')).toThrow(/cannot be replaced/);
    expect(() =>
      store.db.exec(
        'INSERT OR REPLACE INTO audit_retention (id, cutoff_ms, retain_ms, max_rows) VALUES (1, 1, 0, 0)',
      ),
    ).toThrow(/cannot be replaced/);
    store.close();
  });

  it('does not let padding past the cap delete rows inside a 90-day retention', () => {
    const day = 24 * 60 * 60 * 1000;
    const now = Date.now();
    const store = new AuthzStore(':memory:', () => now, {
      retainMs: 90 * day,
      maxRows: 10_000,
      auditPerMinute: 100,
    });
    const plant = store.db.prepare(
      `INSERT INTO audit_log
       (at, user_id, username, transport, kind, name, arguments_json, decision, reason, status, duration_ms, detail)
       VALUES (?, 'ada', 'ada', 'http', 'tool', ?, '{}', 'allow', 'allow', 'ok', 0, '')`,
    );
    plant.run(now - 8 * day, 'inside-8');
    plant.run(now - 30 * day, 'inside-30');
    plant.run(now - 89 * day, 'inside-89');
    for (let index = 0; index < 10_000; index += 1) plant.run(now, 'pad');
    store.audit({
      userId: 'ada',
      username: 'ada',
      transport: 'http',
      kind: 'tool',
      name: 'after-pad',
      arguments: {},
      decision: 'allow',
      reason: 'allow',
      status: 'ok',
      durationMs: 1,
    });
    expect(store.listAudit({ name: 'inside-8' })).toHaveLength(1);
    expect(store.listAudit({ name: 'inside-30' })).toHaveLength(1);
    expect(store.listAudit({ name: 'inside-89' })).toHaveLength(1);
    expect(store.listAudit({ name: 'audit_rows_capped' })).toHaveLength(0);
    store.close();
  });

  it('clamps a huge PRIORITY_AUDIT_MAX_ROWS and records a cap that cannot be lowered', () => {
    expect(authzLimitsFromEnv({}).maxRows).toBe(100_000);
    expect(authzLimitsFromEnv({ PRIORITY_AUDIT_MAX_ROWS: '' }).maxRows).toBe(100_000);
    for (const raw of ['Infinity', 'NaN', '0', '-3', 'nope']) {
      expect(authzLimitsFromEnv({ PRIORITY_AUDIT_MAX_ROWS: raw }).maxRows).toBe(100_000);
    }
    expect(authzLimitsFromEnv({ PRIORITY_AUDIT_MAX_ROWS: '50' }).maxRows).toBe(10_000);
    expect(authzLimitsFromEnv({ PRIORITY_AUDIT_MAX_ROWS: '25000.9' }).maxRows).toBe(25_000);
    const limits = authzLimitsFromEnv({ PRIORITY_AUDIT_MAX_ROWS: '1e21' });
    expect(limits.maxRows).toBe(Number.MAX_SAFE_INTEGER);
    const dir = mkdtempSync(join(tmpdir(), 'priority-cap-'));
    const dbPath = join(dir, 'authz.sqlite');
    const notes: string[] = [];
    const original = console.error;
    console.error = (message?: unknown) => {
      notes.push(String(message ?? ''));
    };
    try {
      const raised = new AuthzStore(dbPath, () => Date.now(), limits);
      const stored = raised.db.prepare('SELECT max_rows FROM audit_retention WHERE id=1').get() as {
        max_rows: number;
      };
      expect(Number(stored.max_rows)).toBe(Number.MAX_SAFE_INTEGER);
      expect(notes.join('\n')).toContain('1e21');
      expect(notes.join('\n')).not.toMatch(/below its floor/);
      raised.close();
      notes.length = 0;
      const floored = new AuthzStore(
        ':memory:',
        () => Date.now(),
        authzLimitsFromEnv({
          PRIORITY_AUDIT_MAX_ROWS: '50',
        }),
      );
      expect(notes.join('\n')).toMatch(/below 10000/);
      expect(notes.join('\n')).toContain('50');
      const floorCap = floored.db
        .prepare('SELECT max_rows FROM audit_retention WHERE id=1')
        .get() as {
        max_rows: number;
      };
      expect(Number(floorCap.max_rows)).toBe(10_000);
      floored.close();
      notes.length = 0;
      const invalid = new AuthzStore(
        ':memory:',
        () => Date.now(),
        authzLimitsFromEnv({
          PRIORITY_AUDIT_MAX_ROWS: 'Infinity',
        }),
      );
      expect(notes.join('\n')).toMatch(/not a positive finite number/);
      expect(notes.join('\n')).toContain('Infinity');
      expect(notes.join('\n')).toContain('100000');
      const invalidCap = invalid.db
        .prepare('SELECT max_rows FROM audit_retention WHERE id=1')
        .get() as { max_rows: number };
      expect(Number(invalidCap.max_rows)).toBe(100_000);
      invalid.close();
      notes.length = 0;
      const lower = new AuthzStore(dbPath, () => Date.now(), { maxRows: 10_000 });
      expect(lower.listAudit({ name: 'audit_cap_ignored' })).toHaveLength(1);
      const kept = lower.db.prepare('SELECT max_rows FROM audit_retention WHERE id=1').get() as {
        max_rows: number;
      };
      expect(Number(kept.max_rows)).toBe(Number.MAX_SAFE_INTEGER);
      lower.close();
      const again = new AuthzStore(dbPath, () => Date.now(), { maxRows: 10_000 });
      expect(again.listAudit({ name: 'audit_cap_ignored' })).toHaveLength(1);
      again.close();
    } finally {
      console.error = original;
    }
  });

  it('does not repeat an identical audit_retention_ignored row', () => {
    const dir = mkdtempSync(join(tmpdir(), 'priority-retain-dedupe-'));
    const dbPath = join(dir, 'authz.sqlite');
    const day = 24 * 60 * 60 * 1000;
    const notes: string[] = [];
    const original = console.error;
    console.error = (message?: unknown) => {
      notes.push(String(message ?? ''));
    };
    try {
      const first = new AuthzStore(dbPath, () => Date.now(), { retainMs: 365 * day });
      first.close();
      const ignored = new AuthzStore(dbPath, () => Date.now(), { retainMs: 0 });
      expect(notes.join('\n')).toMatch(/is longer/);
      expect(notes.join('\n')).toMatch(/Rows older than 365 days will still be purged/);
      expect(ignored.listAudit({ name: 'audit_retention_ignored' })).toHaveLength(1);
      ignored.close();
      const again = new AuthzStore(dbPath, () => Date.now(), { retainMs: 0 });
      expect(again.listAudit({ name: 'audit_retention_ignored' })).toHaveLength(1);
      again.close();
    } finally {
      console.error = original;
    }
  });
});

describe('admin unlock command', () => {
  it('runs the built script and clears the backoff', async () => {
    const pkg = JSON.parse(readFileSync('package.json', 'utf8')) as {
      scripts: Record<string, string>;
    };
    expect(pkg.scripts['admin:unlock']).toBe('node dist/admin/unlock.js');
    const dir = mkdtempSync(join(tmpdir(), 'priority-unlock-'));
    const dbPath = join(dir, 'authz.sqlite');
    const now = 1_700_000_000_000;
    const store = new AuthzStore(dbPath, () => now, { ipBackoffMs: 60_000 });
    const password = 'correct-horse-battery';
    store.upsertAdmin('admin', await hashPassword(password));
    const auth = new AdminAuth(store);
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/password/i);
    await expect(auth.login('admin', 'wrong', '203.0.113.8')).rejects.toThrow(/Retry/);
    store.close();
    execFileSync('npx', ['tsc', '--pretty', 'false', '--noEmit', 'false'], { cwd: process.cwd() });
    const output = execFileSync('node', ['dist/admin/unlock.js', 'admin'], {
      cwd: process.cwd(),
      env: { ...process.env, PRIORITY_AUTHZ_DB: dbPath },
      encoding: 'utf8',
    });
    expect(output).toMatch(/Cleared/);
    const again = new AuthzStore(dbPath, () => now);
    await expect(
      new AdminAuth(again).login('admin', password, '203.0.113.8'),
    ).resolves.toMatchObject({
      token: expect.any(String),
    });
    again.close();
  }, 30_000);
});

describe('call and audit limits', () => {
  it('limits MCP calls per user and caps audit writes', () => {
    let now = 1_700_000_000_000;
    const store = new AuthzStore(':memory:', () => now, {
      callsPerMinute: 2,
      auditPerMinute: 2,
      maxArgChars: 12,
    });
    expect(store.allowCall('ada')).toBe(true);
    expect(store.allowCall('ada')).toBe(true);
    expect(store.allowCall('ada')).toBe(false);
    expect(store.allowCall('other')).toBe(true);
    now += 61_000;
    expect(store.allowCall('ada')).toBe(true);
    const entry = {
      userId: 'ada',
      username: 'ada',
      transport: 'http' as const,
      kind: 'tool' as const,
      name: 'priority_healthcheck',
      arguments: { secret: 'abcdefghijklmnopqrstuvwxyz' },
      decision: 'allow' as const,
      reason: 'allow',
      status: 'ok' as const,
      durationMs: 1,
    };
    store.audit(entry);
    store.audit(entry);
    store.audit({ ...entry, userId: null, username: 'reader', name: 'login', kind: 'admin' });
    store.audit(entry);
    const rows = store.listAudit({ username: 'ada' });
    expect(rows.some((row) => row.reason === 'audit_suppressed')).toBe(true);
    expect(store.suppressedAudit('user:ada')).toBeGreaterThan(0);
    expect(rows[0]?.argumentsJson.length ?? 0).toBeLessThanOrEqual(12);
    const real = new AuthzStore(':memory:');
    real.audit({ ...entry, userId: 'ada' });
    expect(() => real.db.exec('DELETE FROM audit_log')).toThrow(/append-only/);
    expect(() => real.db.exec("UPDATE audit_log SET detail = 'x'")).toThrow(/append-only/);
    real.db.exec('CREATE TABLE IF NOT EXISTS audit_retention_guard (open INTEGER)');
    real.db.exec('INSERT INTO audit_retention_guard (open) VALUES (1)');
    expect(() => real.db.exec('DELETE FROM audit_log')).toThrow(/append-only/);
    real.close();
    store.close();
  });

  it('does not let anonymous failures consume a user audit budget, and deletes only by age', () => {
    const store = new AuthzStore(':memory:', () => Date.now(), {
      callsPerMinute: 5,
      auditPerMinute: 1,
      anonymousPerMinute: 100,
    });
    const anon = {
      userId: null,
      username: 'reader',
      transport: 'http' as const,
      kind: 'auth' as const,
      name: 'http_auth',
      arguments: {},
      decision: 'deny' as const,
      reason: 'invalid_token',
      status: 'denied' as const,
      durationMs: 0,
      ip: '203.0.113.8',
    };
    for (let i = 0; i < 70; i++) store.audit(anon);
    store.audit({
      userId: 'reader',
      username: 'reader',
      transport: 'http',
      kind: 'tool',
      name: 'priority_healthcheck',
      arguments: {},
      decision: 'allow',
      reason: 'allow',
      status: 'ok',
      durationMs: 0,
    });
    expect(store.listAudit({ username: 'reader', name: 'priority_healthcheck' })).toHaveLength(1);
    const aged = Date.now() - 100 * 24 * 60 * 60 * 1000;
    store.db
      .prepare(
        `INSERT INTO audit_log
         (at, user_id, username, transport, kind, name, arguments_json, decision, reason, status, duration_ms, detail)
         VALUES (?, 'admin', 'admin', 'admin', 'admin', 'permission_granted', '{}', 'allow', 'admin', 'ok', 0, '')`,
      )
      .run(aged);
    store.audit({
      userId: 'reader',
      username: 'reader',
      transport: 'http',
      kind: 'tool',
      name: 'priority_query',
      arguments: {},
      decision: 'allow',
      reason: 'allow',
      status: 'ok',
      durationMs: 0,
    });
    expect(store.listAudit({ name: 'permission_granted' })).toHaveLength(0);
    expect(store.listAudit({ name: 'priority_healthcheck' })).toHaveLength(1);
    expect(() => store.db.exec('DELETE FROM audit_log')).toThrow(/append-only/);
    store.close();
  });
});

describe('rebuilt OData is what Priority receives', () => {
  const closers: Array<() => Promise<unknown> | unknown> = [];
  afterEach(async () => {
    for (const close of closers.splice(0)) await close();
  });

  it('does not forward a raw query, and does not call Priority when the query is denied', async () => {
    const store = new AuthzStore(':memory:', () => 1_700_000_000_000, { callsPerMinute: 10 });
    closers.push(() => store.close());
    const user = store.createUser({
      username: 'ada',
      displayName: 'Ada',
      isAdmin: false,
      passwordHash: null,
    });
    store.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    store.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'entity',
      value: 'LOGPART',
    });
    store.importPriorityUser({
      login: 'ada',
      priorityUserId: '1',
      displayName: 'Ada',
      inactive: false,
      syncStatus: 'ok',
      syncDetail: '',
      formsKnown: true,
      fieldsKnown: true,
      forms: [{ form: 'LOGPART', access: 'read' }],
      fields: [],
    });
    store.replaceApiForms(['LOGPART', 'CUSTPERSONNEL_SUBFORM']);
    store.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'deny',
      scope: 'field',
      value: 'PRICE',
    });
    const backend = new PriorityClient(config, logger);
    closers.push(() => backend.close());
    const list = vi.spyOn(backend, 'list').mockResolvedValue({ value: [{ PARTNAME: 'P1' }] });
    const server = createServer(config, logger, backend, {
      store,
      userId: user.id,
      transport: 'stdio',
    });
    closers.push(() => server.close());
    const client = new Client({ name: 'bypass-test', version: '1' });
    const [local, remote] = InMemoryTransport.createLinkedPair();
    await server.connect(remote);
    await client.connect(local);
    closers.push(() => client.close());

    const hidden = await client.callTool({
      name: 'priority_execute_odata_query',
      arguments: { entity: 'LOGPART', query: '?$select=%2550RICE' },
    });
    expect(hidden.isError).toBe(true);
    expect(JSON.stringify(hidden)).toContain('field_denied');
    expect(list).not.toHaveBeenCalled();

    const expanded = await client.callTool({
      name: 'priority_execute_odata_query',
      arguments: { entity: 'LOGPART', query: '?$expand=CUSTPERSONNEL_SUBFORM' },
    });
    expect(expanded.isError).toBe(true);
    expect(JSON.stringify(expanded)).toContain('entity_denied');
    expect(list).not.toHaveBeenCalled();

    const ok = await client.callTool({
      name: 'priority_execute_odata_query',
      arguments: { entity: 'logpart', query: '?$select=%50ARTNAME&$top=1' },
    });
    expect(ok.isError).not.toBe(true);
    expect(list).toHaveBeenCalledTimes(1);
    expect(list).toHaveBeenCalledWith('LOGPART', '?$select=PARTNAME&$top=1');
  });
});
