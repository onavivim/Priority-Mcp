import { describe, expect, it } from 'vitest';
import { clientAddress } from '../src/admin/app.js';
import { adminConfig } from '../src/admin/config.js';
import { decide } from '../src/authz/evaluate.js';
import { prepareRawOData } from '../src/authz/odata-query.js';
import type { Grant, Principal } from '../src/authz/types.js';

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

const reader = person([
  allow('access', 'read'),
  allow('entity', 'ORDERS'),
  allow('entity', 'ORDERITEMS_SUBFORM'),
  allow('entity', 'CUSTOMERS'),
  allow('entity', 'LOGPART'),
  deny('entity', 'CUSTPERSONNEL_SUBFORM'),
]);

describe('nested expand and query smuggling', () => {
  it('denies a nested expand inside a regular tool expand argument', () => {
    const expand = ['ORDERITEMS_SUBFORM($expand=CUSTPERSONNEL_SUBFORM)'];
    for (const tool of [
      'priority_query',
      'priority_get_record',
      'priority_get_customer',
      'priority_get_product',
      'priority_get_order',
    ]) {
      const args =
        tool === 'priority_get_customer' ||
        tool === 'priority_get_product' ||
        tool === 'priority_get_order'
          ? { expand }
          : { form: 'ORDERS', expand };
      expect(decide(reader, tool, args).reason, tool).toBe('entity_denied');
    }
  });

  it('rejects an apply value that smuggles another option with an ampersand', () => {
    const prepared = prepareRawOData(
      'ORDERS',
      "?$apply=filter(CUSTNAME eq '(')&$expand=CUSTPERSONNEL_SUBFORM&x=')'",
      undefined,
    );
    expect(prepared.ok).toBe(false);
    const allowed = person([
      allow('access', 'read'),
      allow('entity', '*'),
      deny('entity', 'CUSTPERSONNEL_SUBFORM'),
    ]);
    expect(
      decide(allowed, 'priority_execute_odata_query', {
        entity: 'ORDERS',
        query: "?$apply=filter(CUSTNAME eq '(')&$expand=CUSTPERSONNEL_SUBFORM&x=')'",
      }).reason,
    ).not.toBe('allow');
  });

  it('authorizes navigation and expand() inside a filter and rejects a top-level semicolon', () => {
    const limited = person([
      allow('access', 'read'),
      allow('entity', 'ORDERS'),
      deny('entity', 'CUSTPERSONNEL_SUBFORM'),
    ]);
    expect(
      decide(limited, 'priority_execute_odata_query', {
        entity: 'ORDERS',
        query: '?$filter=CUSTPERSONNEL_SUBFORM/any(l:l/NAME eq 1)',
      }).reason,
    ).toBe('entity_denied');
    expect(
      decide(limited, 'priority_execute_odata_query', {
        entity: 'ORDERS',
        query: '?$apply=expand(CUSTPERSONNEL_SUBFORM)',
      }).reason,
    ).toBe('entity_denied');
    expect(prepareRawOData('ORDERS', '?$filter=PRICE gt 1; 1 eq 1', undefined).ok).toBe(false);
  });

  it('rejects leftover percent escapes, non-ASCII names, and a path that drops its key', () => {
    expect(prepareRawOData('LOGPART', '?$select=%u0050RICE', undefined).ok).toBe(false);
    expect(prepareRawOData('LOGPART', '?$filter=\uFF30RICE gt 1', undefined).ok).toBe(false);
    const keyed = prepareRawOData("CUSTOMERS('C1')/CUSTPERSONNEL_SUBFORM", undefined, undefined);
    expect(keyed.ok).toBe(true);
    if (!keyed.ok) return;
    expect(keyed.entity).toBe('CUSTOMERS');
    expect(keyed.key).toBe('C1');
    expect(keyed.forms).toContain('CUSTPERSONNEL_SUBFORM');
    expect(prepareRawOData("CUSTOMERS('C1')/ORDERS('O1')", undefined, undefined).ok).toBe(false);
  });
});

describe('resolve entity form', () => {
  it('authorizes the form for the kind, not a missing identity.form', () => {
    const customers = person([allow('access', 'read'), allow('entity', 'CUSTOMERS')]);
    expect(decide(customers, 'priority_resolve_entity', { kind: 'customer' }).allow).toBe(true);
    expect(decide(customers, 'priority_resolve_entity', { kind: 'product' }).reason).toBe(
      'entity_denied',
    );
  });
});

describe('client address', () => {
  it('uses the rightmost forwarded hop that is not a trusted proxy', () => {
    expect(clientAddress('10.0.0.8', '203.0.113.9', [])).toBe('10.0.0.8');
    expect(clientAddress('127.0.0.1', '198.51.100.4, 203.0.113.9, 10.0.0.8', ['127.0.0.1'])).toBe(
      '10.0.0.8',
    );
    expect(clientAddress('127.0.0.1', '198.51.100.4, 10.1.1.1', ['127.0.0.1', '10.0.0.0/8'])).toBe(
      '198.51.100.4',
    );
    expect(clientAddress('2001:db8::1', '198.51.100.4', ['2001:db8::/32'])).toBe('198.51.100.4');
    expect(clientAddress('127.0.0.1', 'not-an-ip, 203.0.113.9', ['127.0.0.1'])).toBe('203.0.113.9');
    expect(clientAddress('127.0.0.1', 'not-an-ip, also-bad', ['127.0.0.1'])).toBe('127.0.0.1');
    expect(clientAddress('10.1.2.3', '203.0.113.9', ['10.0.0.0/'])).toBe('10.1.2.3');
  });

  it('rejects a malformed trusted proxy when the admin config loads', () => {
    expect(() => adminConfig({ PRIORITY_ADMIN_TRUSTED_PROXY: '10.0.0.0/' })).toThrow(/Malformed/);
    expect(() => adminConfig({ PRIORITY_ADMIN_TRUSTED_PROXY: '10.0.0.0/99' })).toThrow(/Malformed/);
    expect(() => adminConfig({ PRIORITY_ADMIN_TRUSTED_PROXY: 'not-an-ip' })).toThrow(/Malformed/);
    expect(() => adminConfig({ PRIORITY_ADMIN_TRUSTED_PROXY: '10.0.0.0/7' })).toThrow(/too broad/);
    expect(() => adminConfig({ PRIORITY_ADMIN_TRUSTED_PROXY: '::/1' })).toThrow(/too broad/);
    expect(clientAddress('10.1.2.3', '198.51.100.4', ['::ffff:10.0.0.0/104'])).toBe('198.51.100.4');
    expect(clientAddress('::ffff:127.0.0.1', '203.0.113.9', ['127.0.0.1'])).toBe('203.0.113.9');
    expect(
      adminConfig({ PRIORITY_ADMIN_TRUSTED_PROXY: '10.0.0.0/8, 2001:db8::/32' }).trustedProxies,
    ).toEqual(['10.0.0.0/8', '2001:db8::/32']);
  });
});

describe('clauses on regular tools', () => {
  const limited = person([
    allow('access', 'read'),
    allow('entity', 'ORDERS'),
    deny('entity', 'CUSTPERSONNEL_SUBFORM'),
  ]);

  it('parses filter, select, and orderby navigation on priority_query and get_record', () => {
    expect(
      decide(limited, 'priority_query', {
        form: 'ORDERS',
        filter: "CUSTPERSONNEL_SUBFORM/any(d:d/PHONE eq '1')",
      }).reason,
    ).toBe('entity_denied');
    expect(
      decide(limited, 'priority_query', {
        form: 'ORDERS',
        select: ['CUSTPERSONNEL_SUBFORM/PHONE'],
      }).reason,
    ).toBe('entity_denied');
    expect(
      decide(limited, 'priority_get_record', {
        form: 'ORDERS',
        key: 'SO1',
        select: ['CUSTPERSONNEL_SUBFORM/PHONE'],
      }).reason,
    ).toBe('entity_denied');
    expect(
      decide(limited, 'priority_query', {
        form: 'ORDERS',
        orderby: 'CUSTPERSONNEL_SUBFORM/PHONE desc',
      }).reason,
    ).toBe('entity_denied');
  });

  it('accepts ISO-8601 timestamps and does not double-encode Hebrew', () => {
    for (const literal of [
      '2026-03-01T00:00:00Z',
      '2026-03-01T00:00:00+02:00',
      '2026-03-01T00:00:00-05:00',
      '2026-03-01T00:00:00.000Z',
      '2026-03-01T00:00:00.000-05:00',
    ]) {
      const prepared = prepareRawOData('AINVOICES', `?$filter=IVDATE ge ${literal}`, undefined);
      expect(prepared.ok, literal).toBe(true);
      if (!prepared.ok) continue;
      expect(decodeURIComponent(prepared.query ?? '')).toContain(literal);
    }
    const encoded = encodeURIComponent('סופית');
    const fromEncoded = prepareRawOData('AINVOICES', `?$filter=STATDES eq '${encoded}'`, undefined);
    expect(fromEncoded.ok).toBe(true);
    if (fromEncoded.ok) {
      expect(fromEncoded.query).toContain('%D7%A1');
      expect(fromEncoded.query).not.toContain('%25');
    }
    const fromRaw = prepareRawOData('AINVOICES', "?$filter=STATDES eq 'סופית'", undefined);
    expect(fromRaw.ok).toBe(true);
    if (fromRaw.ok) expect(fromRaw.query).not.toContain('%25');
    expect(prepareRawOData('AINVOICES', '?$filter=NOTALAMBDA:NAME eq 1', undefined).ok).toBe(false);
    expect(prepareRawOData('ORDERS', '?$filter=X/any(2026:d/PARTNAME eq 1)', undefined).ok).toBe(
      false,
    );
    expect(prepareRawOData('ORDERS', '?$filter=Sub/any(01T00:d/NAME eq 1)', undefined).ok).toBe(
      false,
    );
    expect(prepareRawOData('ORDERS', '?$filter=X2026-03-01T00:00:00Z eq 1', undefined).ok).toBe(
      false,
    );
    expect(
      prepareRawOData(
        'AINVOICES',
        '?$filter=IVDATE ge 2026-03-01T00:00:00Z&$expand=../SECRET',
        undefined,
      ).ok,
    ).toBe(false);
    const limited = person([
      allow('access', 'read'),
      allow('entity', 'AINVOICES'),
      deny('entity', 'CUSTPERSONNEL_SUBFORM'),
    ]);
    expect(
      decide(limited, 'priority_execute_odata_query', {
        entity: 'AINVOICES',
        query:
          "?$filter=IVDATE ge 2026-03-01T00:00:00Z and CUSTPERSONNEL_SUBFORM/any(l:l/NAME eq 'x')",
      }).reason,
    ).toBe('entity_denied');
  });

  it('scopes lambda variables to their own body and rejects form-named variables', () => {
    const prepared = prepareRawOData(
      'ORDERS',
      "?$filter=ALLOWED_SUBFORM/any(CUSTPERSONNEL_SUBFORM:CUSTPERSONNEL_SUBFORM/CUSTNAME eq 'x') or CUSTPERSONNEL_SUBFORM/any(d:d/PHONE eq '1')",
      undefined,
    );
    expect(prepared.ok).toBe(false);
    expect(
      decide(limited, 'priority_execute_odata_query', {
        entity: 'ORDERS',
        query:
          "?$filter=ALLOWED_SUBFORM/any(d:d/PHONE eq '1') or CUSTPERSONNEL_SUBFORM/any(e:e/NAME eq 'x')",
      }).reason,
    ).toBe('entity_denied');
  });

  it('treats a function call inside aggregate as a navigation and rejects unknown apply', () => {
    expect(
      decide(limited, 'priority_execute_odata_query', {
        entity: 'ORDERS',
        query: '?$apply=groupby((ORDNAME),aggregate(CUSTPERSONNEL_SUBFORM($count as N)))',
      }).reason,
    ).toBe('entity_denied');
    expect(prepareRawOData('ORDERS', '?$apply=foobar(ORDNAME)', undefined).ok).toBe(false);
  });
});
