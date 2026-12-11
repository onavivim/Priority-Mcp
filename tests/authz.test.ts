import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { decide, effectiveGrants } from '../src/authz/evaluate.js';
import { fieldRulesFromGrants, normalizeFieldGrant } from '../src/authz/fields.js';
import { redactValue } from '../src/authz/redact.js';
import { redactArgs } from '../src/authz/redact.js';
import { AuthzStore } from '../src/authz/store.js';
import { stdioSession } from '../src/authz/surface.js';
import type { Grant, Principal } from '../src/authz/types.js';
import { PriorityClient } from '../src/client/priority-client.js';
import { loadConfig } from '../src/config.js';
import { startHttpServer } from '../src/http.js';
import { checkWriteAllowed } from '../src/lib/write-guard.js';
import { createServer } from '../src/server.js';
import { config, logger } from './runtime-fixture.js';

const allow = (scope: Grant['scope'], value: string): Grant => ({ effect: 'allow', scope, value });
const deny = (scope: Grant['scope'], value: string): Grant => ({ effect: 'deny', scope, value });

function person(roleGrants: Grant[] = [], userGrants: Grant[] = []): Principal {
  return {
    id: 'u1',
    username: 'ada',
    displayName: 'Ada',
    isAdmin: false,
    disabled: false,
    roleGrants,
    userGrants,
  };
}

describe('names', () => {
  it('accepts Hebrew role and display names and explains a rejected character', () => {
    const store = new AuthzStore(':memory:');
    expect(store.createRole('מכירות', 'צוות מכירות').name).toBe('מכירות');
    expect(
      store.createUser({
        username: 'ada',
        displayName: 'עדה לוי',
        isAdmin: false,
        passwordHash: null,
      }).displayName,
    ).toBe('עדה לוי');
    expect(() => store.createRole('sales!', '')).toThrow(/Hebrew or unaccented Latin/);
    expect(() => store.createRole('sales\u202E', '')).toThrow(/control, format, or hidden/);
    expect(() => store.createRole('аdmin', '')).toThrow(/Hebrew or unaccented Latin/);
    expect(() => store.createRole('админ', '')).toThrow(/Hebrew or unaccented Latin/);
    expect(() => store.createRole('αδμιν', '')).toThrow(/Hebrew or unaccented Latin/);
    expect(() => store.createRole('café', '')).toThrow(/é/);
    store.createRole('Sales', '');
    expect(() => store.createRole('sales', '')).toThrow(/already exists/i);
    expect(
      store.db
        .prepare("SELECT name FROM sqlite_master WHERE type='index' AND name='roles_name_key'")
        .all(),
    ).toHaveLength(1);
    store.close();
  });
});

describe('permission decisions', () => {
  it('denies by default, including writes, accounting, and generic tools', () => {
    const reader = person([allow('access', 'read')]);
    expect(decide(reader, 'priority_get_customer', {}).reason).toBe('entity_denied');
    expect(decide(reader, 'priority_healthcheck', {}).allow).toBe(true);
    expect(decide(reader, 'priority_create_order', {}).reason).toBe('default_deny');
    expect(decide(reader, 'priority_close_invoice', { form: 'AINVOICES' }).reason).toBe(
      'default_deny',
    );
    expect(decide(reader, 'acct_ledger', {}).reason).toBe('default_deny');
    expect(decide(reader, 'impfile_get', {}).reason).toBe('default_deny');
    expect(decide(reader, 'priority_query', { form: 'CUSTOMERS' }).reason).toBe('entity_denied');
    expect(decide(reader, 'priority_query', {}).reason).toBe('entity_required');
  });

  it('does not let priority_query bypass a tool the user was not given', () => {
    const sales = person([allow('tool', 'priority_get_customer'), allow('entity', 'CUSTOMERS')]);
    expect(decide(sales, 'priority_get_customer', {}).reason).toBe('default_deny');
    const reader = person([
      allow('access', 'read'),
      allow('tool', 'priority_create_order'),
      allow('entity', '*'),
    ]);
    expect(decide(reader, 'priority_create_order', {}).reason).toBe('default_deny');
    expect(decide(sales, 'priority_query', { form: 'CUSTOMERS' }).reason).toBe('default_deny');
  });

  it('requires an entity allow on generic OData tools and honors entity deny', () => {
    const reader = person([
      allow('access', 'read'),
      allow('tool', 'priority_query'),
      allow('entity', 'CUSTOMERS'),
      deny('entity', 'SUPPLIERS'),
    ]);
    expect(decide(reader, 'priority_query', { form: 'customers' }).allow).toBe(true);
    expect(decide(reader, 'priority_query', { form: 'SUPPLIERS' }).reason).toBe('entity_denied');
    expect(decide(reader, 'priority_get_record', {}).reason).toBe('entity_required');
    expect(decide(reader, 'priority_query', { form: 'ORDERS' }).reason).toBe('entity_denied');
  });

  it('still leaves PRIORITY_READ_ONLY in force after a write grant', () => {
    const writer = person([allow('access', 'write'), allow('entity', '*')]);
    expect(decide(writer, 'priority_create_order', {}).allow).toBe(true);
    const guard = checkWriteAllowed({ priorityReadOnly: true } as never);
    expect(guard.blocked).toBe(true);
  });

  it('blocks writes and irreversible calls unless those levels are granted', () => {
    const clerk = person([allow('access', 'read'), allow('access', 'write'), allow('entity', '*')]);
    expect(decide(clerk, 'priority_create_order', {}).allow).toBe(true);
    expect(decide(clerk, 'priority_close_invoice', { form: 'AINVOICES' }).reason).toBe(
      'default_deny',
    );
    const closer = person([
      allow('access', 'irreversible'),
      allow('entity', 'AINVOICES'),
      allow('entity', 'IVFNCTRANS_SUBFORM'),
    ]);
    expect(decide(closer, 'priority_close_invoice', { form: 'AINVOICES' }).allow).toBe(true);
    expect(decide(closer, 'priority_create_order', {}).reason).toBe('default_deny');
  });

  it('keeps accounting and import behind their own levels', () => {
    const books = person([
      allow('access', 'read'),
      allow('access', 'accounting'),
      allow('entity', '*'),
    ]);
    expect(decide(books, 'acct_ledger', {}).allow).toBe(true);
    expect(decide(books, 'acct_je_post', {}).reason).toBe('default_deny');
    const poster = person([
      allow('access', 'irreversible'),
      allow('access', 'accounting'),
      allow('entity', '*'),
    ]);
    expect(decide(poster, 'acct_je_post', {}).allow).toBe(true);
    const importer = person([
      allow('access', 'read'),
      allow('access', 'import'),
      allow('entity', '*'),
    ]);
    expect(decide(importer, 'impfile_get', {}).allow).toBe(true);
    expect(decide(importer, 'impfile_close_run', {}).reason).toBe('default_deny');
  });

  it('lets a user override replace a role grant for the same scope and value', () => {
    const principal = person(
      [
        allow('access', 'read'),
        allow('entity', 'CUSTOMERS'),
        deny('tool', 'priority_get_customer'),
      ],
      [allow('tool', 'priority_get_customer')],
    );
    expect(decide(principal, 'priority_get_customer', {}).allow).toBe(true);
    const blocked = person(
      [allow('access', 'read'), allow('entity', 'CUSTOMERS')],
      [deny('tool', 'priority_query')],
    );
    expect(
      effectiveGrants(blocked).some((grant) => grant.scope === 'tool' && grant.effect === 'deny'),
    ).toBe(true);
    expect(decide(blocked, 'priority_get_customer', {}).allow).toBe(true);
    expect(decide(blocked, 'priority_query', { form: 'CUSTOMERS' }).reason).toBe('tool_denied');
  });

  it('hides generic tools from tools/list until an entity is granted', () => {
    const reader = person([allow('access', 'read')]);
    expect(decide(reader, 'priority_query', undefined, { listOnly: true }).allow).toBe(false);
    expect(decide(reader, 'priority_list_customers', undefined, { listOnly: true }).allow).toBe(
      false,
    );
    const granted = person([allow('access', 'read'), allow('entity', 'CUSTOMERS')]);
    expect(decide(granted, 'priority_query', undefined, { listOnly: true }).allow).toBe(true);
    expect(decide(granted, 'priority_list_customers', undefined, { listOnly: true }).allow).toBe(
      true,
    );
    expect(decide(granted, 'priority_create_order', undefined, { listOnly: true }).allow).toBe(
      false,
    );
  });

  it('applies form grants to dedicated tools, including expanded subforms', () => {
    const parts = person([allow('access', 'read'), allow('entity', 'LOGPART')]);
    expect(decide(parts, 'priority_list_customers', {}).reason).toBe('entity_denied');
    expect(decide(parts, 'priority_get_product', {}).allow).toBe(true);
    expect(decide(parts, 'priority_get_stock_levels', {}).reason).toBe('entity_denied');
    expect(decide(parts, 'priority_get_product', { expand: ['PARTBALANCE_SUBFORM'] }).detail).toBe(
      'PARTBALANCE_SUBFORM',
    );
    const stock = person([
      allow('access', 'read'),
      allow('entity', 'LOGPART'),
      allow('entity', 'PARTBALANCE_SUBFORM'),
    ]);
    expect(decide(stock, 'priority_get_stock_levels', {}).allow).toBe(true);
    const buyer = person([
      allow('access', 'read'),
      allow('access', 'write'),
      allow('entity', 'PORDERS'),
      allow('entity', 'PORDERITEMS_SUBFORM'),
    ]);
    expect(decide(buyer, 'priority_create_purchase_order', {}).allow).toBe(true);
    expect(decide(buyer, 'priority_list_customers', {}).reason).toBe('entity_denied');
    expect(
      decide(person([allow('access', 'irreversible')]), 'priority_void_invoice', {}).reason,
    ).toBe('entity_unmapped');
  });

  it('requires AINVOICES and DOCUMENTS_D together for sales revenue tools', () => {
    const invoicesOnly = person([allow('access', 'read'), allow('entity', 'AINVOICES')]);
    for (const tool of ['priority_get_revenue_by_period', 'priority_get_top_customers'] as const) {
      expect(decide(invoicesOnly, tool, {}).reason).toBe('entity_denied');
      expect(decide(invoicesOnly, tool, {}).detail).toBe('DOCUMENTS_D');
      expect(decide(invoicesOnly, tool, {}, { listOnly: true }).detail).toBe('DOCUMENTS_D');
    }
    const notesOnly = person([allow('access', 'read'), allow('entity', 'DOCUMENTS_D')]);
    expect(decide(notesOnly, 'priority_get_revenue_by_period', {}).detail).toBe('AINVOICES');
    expect(decide(notesOnly, 'priority_get_top_customers', {}).detail).toBe('AINVOICES');
    const both = person([
      allow('access', 'read'),
      allow('entity', 'AINVOICES'),
      allow('entity', 'DOCUMENTS_D'),
    ]);
    expect(decide(both, 'priority_get_revenue_by_period', {}).allow).toBe(true);
    expect(decide(both, 'priority_get_top_customers', {}).allow).toBe(true);
  });

  it('hides fields per screen, blocks filter and sort, and rejects writes of a hidden field', () => {
    const parts = person([
      allow('access', 'read'),
      allow('access', 'write'),
      allow('entity', 'LOGPART'),
      allow('entity', 'CUSTOMERS'),
      allow('entity', 'ORDERS'),
      allow('entity', 'ORDERITEMS_SUBFORM'),
      deny('field', 'LOGPART.PRICE'),
    ]);
    expect(decide(parts, 'priority_query', { form: 'CUSTOMERS', filter: 'PRICE gt 1' }).allow).toBe(
      true,
    );
    expect(decide(parts, 'priority_query', { form: 'LOGPART', filter: 'PRICE gt 1' }).reason).toBe(
      'field_denied',
    );
    expect(
      decide(parts, 'priority_list_products', { orderBy: 'PRICE', orderDir: 'desc' }).reason,
    ).toBe('field_denied');
    expect(
      decide(parts, 'priority_query', {
        form: 'LOGPART',
        select: ['PARTNAME', 'PRICE'],
      }).detail,
    ).toBe('PRICE');
    expect(
      decide(parts, 'priority_update_record', {
        form: 'LOGPART',
        key: 'P1',
        data: { PRICE: 9 },
      }).reason,
    ).toBe('field_denied');
    expect(
      decide(parts, 'priority_update_record', {
        form: 'CUSTOMERS',
        key: 'C1',
        data: { PHONE: '1' },
      }).allow,
    ).toBe(true);
    const rules = fieldRulesFromGrants([
      { effect: 'deny', scope: 'field', value: normalizeFieldGrant('LOGPART.PRICE') },
    ]);
    const product = redactValue(
      {
        PARTNAME: 'P1',
        PRICE: 424242,
        PARTBALANCE_SUBFORM: [{ BALANCE: 3, PRICE: 7 }],
      },
      rules,
      'LOGPART',
    ) as { PRICE: unknown; PARTBALANCE_SUBFORM: Array<{ PRICE: unknown }> };
    expect(product.PRICE).toBe('[hidden]');
    expect(product.PARTBALANCE_SUBFORM[0]?.PRICE).toBe(7);
    const customer = redactValue({ CUSTNAME: 'C1', PRICE: 424242 }, rules, 'CUSTOMERS') as {
      PRICE: unknown;
    };
    expect(customer.PRICE).toBe(424242);
  });
});

describe('tokens, audit, and stdio identity', () => {
  const closers: Array<() => void> = [];
  afterEach(() => {
    for (const close of closers.splice(0)) close();
  });

  it('rejects missing, unknown, expired, revoked, and disabled-user tokens', () => {
    let now = 1_700_000_000_000;
    const store = new AuthzStore(':memory:', () => now);
    closers.push(() => store.close());
    const user = store.createUser({
      username: 'ada',
      displayName: 'Ada',
      isAdmin: false,
      passwordHash: null,
    });
    expect(store.authenticateToken('pmcp_not-a-real-token-value')).toBeUndefined();
    linkSoTokenCanBeIssued(store, user);
    const issued = store.issueToken(user.id, 'laptop', now + 1_000);
    expect(store.authenticateToken(issued.token)?.username).toBe('ada');
    now += 5_000;
    expect(store.authenticateToken(issued.token)).toBeUndefined();
    now = 1_700_000_000_000;
    const lasting = store.issueToken(user.id, 'desktop', null);
    store.revokeToken(lasting.id);
    expect(store.authenticateToken(lasting.token)).toBeUndefined();
    const again = store.issueToken(user.id, 'phone', null);
    store.setDisabled(user.id, true);
    expect(store.authenticateToken(again.token)).toBeUndefined();
  });

  it('stores redacted arguments and refuses to rewrite the audit log', () => {
    const store = new AuthzStore(':memory:');
    closers.push(() => store.close());
    const user = store.createUser({
      username: 'ada',
      displayName: 'Ada',
      isAdmin: false,
      passwordHash: null,
    });
    store.audit({
      userId: user.id,
      username: user.username,
      transport: 'http',
      kind: 'tool',
      name: 'priority_query',
      arguments: redactArgs({
        form: 'CUSTOMERS',
        password: 'secret-value',
        priorityAppKey: 'app-key-value',
        filter: "NAME eq 'pmcp_abcdefghijklmnopqrstuvwxyz'",
      }),
      decision: 'deny',
      reason: 'entity_denied',
      status: 'denied',
      durationMs: 3,
    });
    const [row] = store.listAudit({ username: 'ada' });
    expect(row?.name).toBe('priority_query');
    expect(row?.decision).toBe('deny');
    expect(row?.argumentsJson).toContain('CUSTOMERS');
    expect(row?.argumentsJson).not.toContain('secret-value');
    expect(row?.argumentsJson).not.toContain('app-key-value');
    expect(row?.argumentsJson).not.toContain('pmcp_abcdefghijklmnopqrstuvwxyz');
    expect(row?.argumentsJson).toContain('[REDACTED]');
    expect(() => store.db.exec('DELETE FROM audit_log')).toThrow(/append-only/);
  });

  it('binds stdio to an enabled user and rejects a missing one', () => {
    const store = new AuthzStore(':memory:');
    closers.push(() => store.close());
    store.createUser({
      username: 'local',
      displayName: 'Local',
      isAdmin: false,
      passwordHash: null,
    });
    expect(stdioSession(store, 'local').userId).toBeTruthy();
    expect(() => stdioSession(store, undefined)).toThrow(/PRIORITY_AUTHZ_STDIO_USER/);
    expect(() => stdioSession(store, 'missing')).toThrow(/not an enabled user/);
  });

  it('loads authz config without turning it on by accident', () => {
    const off = loadConfig({
      PRIORITY_SERVICE_ROOT: 'https://example.invalid/odata/Priority/tabula.ini/demo',
      PRIORITY_PAT: 'synthetic',
    });
    expect(off.priorityAuthz).toBe(false);
    const on = loadConfig({
      PRIORITY_SERVICE_ROOT: 'https://example.invalid/odata/Priority/tabula.ini/demo',
      PRIORITY_PAT: 'synthetic',
      PRIORITY_AUTHZ: 'on',
    });
    expect(on.priorityAuthz).toBe(true);
    expect(on.priorityAuthzDb).toBe('data/authz.sqlite');
  });
});

describe('HTTP tokens and live tool filtering', () => {
  const closers: Array<() => Promise<void> | void> = [];
  afterEach(async () => {
    for (const close of closers.splice(0).reverse()) await close();
    vi.restoreAllMocks();
  });

  it('rejects anonymous and legacy shared tokens, and accepts a per-user token', async () => {
    const store = new AuthzStore(':memory:');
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
    linkSoTokenCanBeIssued(store, user);
    const issued = store.issueToken(user.id, 'client', null);
    const fake = { list: vi.fn() } as unknown as PriorityClient;
    const runtime = await startHttpServer(
      { ...config, mcpHttpPort: 0, priorityAuthz: true, mcpHttpAuthToken: 'http-test-secret' },
      logger,
      { authz: store, client: fake },
    );
    closers.push(() => runtime.close());
    const initialize = {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'authz-test', version: '1' },
      },
    };
    const headers = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    };
    expect(
      (
        await fetch(`${runtime.url}/mcp`, {
          method: 'POST',
          headers,
          body: JSON.stringify(initialize),
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await fetch(`${runtime.url}/mcp`, {
          method: 'POST',
          headers: { ...headers, Authorization: 'Bearer http-test-secret' },
          body: JSON.stringify(initialize),
        })
      ).status,
    ).toBe(401);
    const ok = await fetch(`${runtime.url}/mcp`, {
      method: 'POST',
      headers: { ...headers, Authorization: `Bearer ${issued.token}` },
      body: JSON.stringify(initialize),
    });
    expect(ok.status).toBe(200);
    expect((await ok.json()) as { result?: { serverInfo?: { name?: string } } }).toMatchObject({
      result: { serverInfo: { name: 'priority-mcp-server' } },
    });
    const denied = store.listAudit({ name: 'http_auth', decision: 'deny' });
    expect(denied.length).toBeGreaterThan(0);
    expect(JSON.stringify(denied)).not.toContain(issued.token);
  });

  it('filters tools/list, blocks writes and foreign entities, and audits the call', async () => {
    const store = new AuthzStore(':memory:');
    closers.push(() => store.close());
    const user = store.createUser({
      username: 'ada',
      displayName: 'Ada',
      isAdmin: false,
      passwordHash: null,
    });
    linkSoTokenCanBeIssued(store, user);
    store.replaceApiForms(['CUSTOMERS', 'LOGPART']);
    store.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
    const backend = new PriorityClient(config, logger);
    closers.push(() => backend.close());
    const list = vi
      .spyOn(backend, 'list')
      .mockResolvedValue({ value: [{ CUSTNAME: 'C1', PRICE: 424242 }] });
    const server = createServer(config, logger, backend, {
      store,
      userId: user.id,
      transport: 'stdio',
    });
    closers.push(() => server.close());
    const client = new Client({ name: 'authz-test', version: '1' });
    const [local, remote] = InMemoryTransport.createLinkedPair();
    await server.connect(remote);
    await client.connect(local);
    closers.push(() => client.close());

    const names = () => client.listTools().then((result) => result.tools.map((tool) => tool.name));
    expect(await names()).toContain('priority_healthcheck');
    expect(await names()).not.toContain('priority_get_customer');
    expect(await names()).not.toContain('priority_list_customers');
    expect(await names()).not.toContain('priority_create_order');
    expect(await names()).not.toContain('priority_query');
    expect(await names()).not.toContain('acct_ledger');

    const write = await client.callTool({
      name: 'priority_create_order',
      arguments: { customerId: 'C1', items: [{ productId: 'P1', quantity: 1 }] },
    });
    expect(write.isError).toBe(true);
    expect(JSON.stringify(write)).toContain('default_deny');
    expect(list).not.toHaveBeenCalled();

    store.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'allow',
      scope: 'entity',
      value: 'CUSTOMERS',
    });
    store.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'deny',
      scope: 'field',
      value: 'sensitive-cost-price',
    });
    expect(await names()).toContain('priority_query');
    expect(await names()).toContain('priority_list_customers');
    expect(await names()).not.toContain('priority_get_product');
    expect(await names()).not.toContain('priority_get_stock_levels');

    const foreign = await client.callTool({
      name: 'priority_query',
      arguments: { form: 'SUPPLIERS', filter: "X eq 'pmcp_abcdefghijklmnopqrstuvwxyz'" },
    });
    expect(foreign.isError).toBe(true);
    expect(JSON.stringify(foreign)).toContain('entity_denied');
    expect(list).not.toHaveBeenCalled();

    const allowed = await client.callTool({
      name: 'priority_query',
      arguments: { form: 'CUSTOMERS' },
    });
    expect(allowed.isError).not.toBe(true);
    expect(list).toHaveBeenCalledTimes(1);
    const body = JSON.stringify(allowed);
    expect(body).not.toContain('424242');
    expect(body).toContain('[hidden]');

    const audit = store.listAudit({ name: 'priority_query' });
    expect(audit.some((row) => row.decision === 'deny' && row.reason === 'entity_denied')).toBe(
      true,
    );
    expect(audit.some((row) => row.decision === 'allow' && row.status === 'ok')).toBe(true);
    expect(JSON.stringify(audit)).not.toContain('pmcp_abcdefghijklmnopqrstuvwxyz');
  });
});

function linkSoTokenCanBeIssued(
  store: AuthzStore,
  user: { username: string; displayName: string },
) {
  store.importPriorityUser({
    login: user.username,
    priorityUserId: '1',
    displayName: user.displayName || user.username,
    inactive: false,
    syncStatus: 'ok',
    syncDetail: '',
    formsKnown: true,
    fieldsKnown: true,
    forms: [{ form: 'CUSTOMERS', access: 'read' }],
    fields: [],
  });
}
