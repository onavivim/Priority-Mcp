import { afterEach, describe, expect, it, vi } from 'vitest';
import { adminConfig } from '../src/admin/config.js';
import { decide } from '../src/authz/evaluate.js';
import { prepareRawOData } from '../src/authz/odata-query.js';
import { AuthzStore } from '../src/authz/store.js';
import type { Grant, Principal } from '../src/authz/types.js';
import type { PriorityClient } from '../src/client/priority-client.js';
import {
  DEFAULT_MAX_SESSIONS_PER_USER,
  maxSessionsPerUserFromEnv,
  startHttpServer,
} from '../src/http.js';
import { withDefaultTop } from '../src/tools/meta.js';
import { config, logger } from './runtime-fixture.js';

const allow = (scope: Grant['scope'], value: string): Grant => ({ effect: 'allow', scope, value });

const reader: Principal = {
  id: 'u1',
  username: 'ada',
  displayName: 'Ada',
  isAdmin: false,
  disabled: false,
  roleGrants: [allow('access', 'read'), allow('entity', '*')],
  userGrants: [],
};

it('refuses exposed admin HTTP even when secure cookies are enabled', () => {
  expect(() => adminConfig({ PRIORITY_ADMIN_HOST: '0.0.0.0', PRIORITY_ADMIN_SECURE: '1' })).toThrow(
    /HTTPS/,
  );
  expect(adminConfig({}).host).toBe('127.0.0.1');
});
describe('raw OData bounds', () => {
  it('rejects $top above 1000 at the top level and inside $expand', () => {
    expect(prepareRawOData('LOGPART', '?$top=1000', undefined).ok).toBe(true);
    const over = prepareRawOData('LOGPART', '?$top=1001', undefined);
    expect(over).toEqual({ ok: false, detail: '$top exceeds 1000' });
    expect(prepareRawOData('ORDERS', '?$expand=ORDERITEMS_SUBFORM($top=5000)', undefined)).toEqual({
      ok: false,
      detail: '$top exceeds 1000',
    });
    expect(prepareRawOData('LOGPART', '?$skip=50000&$top=10', undefined).ok).toBe(true);
    const decision = decide(reader, 'priority_execute_odata_query', {
      entity: 'LOGPART',
      query: '?$top=999999',
    });
    expect(decision.reason).toBe('query_rejected');
    expect(decision.detail).toBe('$top exceeds 1000');
  });

  it('allows two levels of $expand and rejects a third', () => {
    expect(
      prepareRawOData('ORDERS', '?$expand=ORDERITEMS_SUBFORM($expand=CUSTOMERS)', undefined).ok,
    ).toBe(true);
    const deep = prepareRawOData(
      'ORDERS',
      '?$expand=ORDERITEMS_SUBFORM($expand=CUSTOMERS($expand=CUSTPERSONNEL_SUBFORM))',
      undefined,
    );
    expect(deep).toEqual({ ok: false, detail: '$expand nested deeper than 2 levels' });
    expect(
      decide(reader, 'priority_query', {
        form: 'ORDERS',
        expand: ['ORDERITEMS_SUBFORM($expand=CUSTOMERS($expand=CUSTPERSONNEL_SUBFORM))'],
      }).reason,
    ).toBe('query_rejected');
  });

  it('adds a default $top to a raw list that has none', () => {
    expect(withDefaultTop(undefined)).toBe('?$top=100');
    expect(withDefaultTop('?$select=PARTNAME')).toBe('?$select=PARTNAME&$top=100');
    expect(withDefaultTop('?$select=PARTNAME&$top=5')).toBe('?$select=PARTNAME&$top=5');
    expect(withDefaultTop('?$top=5')).toBe('?$top=5');
    expect(withDefaultTop('?$expand=ORDERITEMS_SUBFORM(%24top%3D5)')).toBe(
      '?$expand=ORDERITEMS_SUBFORM(%24top%3D5)&$top=100',
    );
  });
});

describe('per-user HTTP session cap', () => {
  const closers: Array<() => Promise<unknown> | unknown> = [];
  afterEach(async () => {
    for (const close of closers.splice(0).reverse()) await close();
    vi.restoreAllMocks();
  });

  it('reads the cap from PRIORITY_MCP_MAX_SESSIONS_PER_USER', () => {
    expect(maxSessionsPerUserFromEnv({})).toBe(DEFAULT_MAX_SESSIONS_PER_USER);
    expect(maxSessionsPerUserFromEnv({ PRIORITY_MCP_MAX_SESSIONS_PER_USER: '3' })).toBe(3);
    expect(maxSessionsPerUserFromEnv({ PRIORITY_MCP_MAX_SESSIONS_PER_USER: '0' })).toBe(5);
    expect(maxSessionsPerUserFromEnv({ PRIORITY_MCP_MAX_SESSIONS_PER_USER: 'many' })).toBe(5);
  });

  it("evicts the user's least recently used session and leaves other users alone", async () => {
    const store = new AuthzStore(':memory:');
    closers.push(() => store.close());
    const tokenFor = (username: string, priorityUserId: string) => {
      const user = store.createUser({
        username,
        displayName: username,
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
      store.importPriorityUser({
        login: username,
        priorityUserId,
        displayName: username,
        inactive: false,
        syncStatus: 'ok',
        syncDetail: '',
        formsKnown: true,
        fieldsKnown: true,
        forms: [{ form: 'CUSTOMERS', access: 'read' }],
        fields: [],
      });
      return store.issueToken(user.id, 'client', null).token;
    };
    const ada = tokenFor('ada', '1');
    const bob = tokenFor('bob', '2');
    let now = 1;
    const fake = { list: vi.fn() } as unknown as PriorityClient;
    const runtime = await startHttpServer(
      { ...config, mcpHttpPort: 0, priorityAuthz: true },
      logger,
      { authz: store, client: fake, now: () => now, maxSessionsPerUser: 2 },
    );
    closers.push(() => runtime.close());
    const init = async (token: string) => {
      now += 1000;
      const response = await fetch(`${runtime.url}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'cap-test', version: '1' },
          },
        }),
      });
      await response.json();
      expect(response.status).toBe(200);
      return response.headers.get('mcp-session-id') ?? '';
    };
    const ping = async (token: string, sid: string) => {
      now += 1000;
      const response = await fetch(`${runtime.url}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${token}`,
          'mcp-session-id': sid,
          'mcp-protocol-version': '2025-03-26',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }),
      });
      await response.text();
      return response.status;
    };

    const bobSession = await init(bob);
    const first = await init(ada);
    const second = await init(ada);
    expect(await ping(ada, first)).toBe(200);
    const third = await init(ada);
    expect(runtime.sessionCount).toBe(3);
    expect(await ping(ada, second)).toBe(404);
    expect(await ping(ada, first)).toBe(200);
    expect(await ping(ada, third)).toBe(200);
    expect(await ping(bob, bobSession)).toBe(200);
  });
});
