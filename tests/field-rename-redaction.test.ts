import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import { knownForms } from '../src/authz/entities.js';
import { decide } from '../src/authz/evaluate.js';
import { AuthzStore } from '../src/authz/store.js';
import type { Grant, Principal } from '../src/authz/types.js';
import { PriorityClient } from '../src/client/priority-client.js';
import {
  ACCOUNTING_TOOL_DEFINITIONS,
  TOOL_DEFINITIONS,
} from '../src/lib/capability-definitions.js';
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

const SKIP_FIELDS = new Set([
  'GET',
  'POST',
  'PATCH',
  'DELETE',
  'PUT',
  'JSON',
  'HTML',
  'PDF',
  'URL',
  'URI',
  'HTTP',
  'HTTPS',
  'NULL',
  'TRUE',
  'FALSE',
  'AND',
  'OR',
  'NOT',
  'EQ',
  'TEXT',
  'TYPE',
  'NAME',
  'KEY',
  'ID',
  'OK',
]);

function walk(dir: string): string[] {
  const found: string[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) found.push(...walk(path));
    else if (name.endsWith('.ts')) found.push(path);
  }
  return found;
}

function fieldsIn(source: string): string[] {
  const found = new Set<string>();
  for (const match of source.matchAll(/\.([A-Z][A-Z0-9_]{2,})\b/g)) {
    const field = match[1];
    if (field && !SKIP_FIELDS.has(field)) found.add(field);
  }
  for (const match of source.matchAll(/\[['"]([A-Z][A-Z0-9_]{2,})['"]\]/g)) {
    const field = match[1];
    if (field && !SKIP_FIELDS.has(field)) found.add(field);
  }
  return [...found];
}

function localImports(file: string, source: string): string[] {
  const dir = dirname(file);
  const found: string[] = [];
  for (const match of source.matchAll(/from '(\.[^']+)\.js'/g)) {
    const relative = match[1];
    if (!relative) continue;
    const candidate = join(dir, `${relative}.ts`);
    if (existsSync(candidate)) found.push(candidate);
  }
  return found;
}

/** Priority fields a tool's source, and the modules it imports, actually read. */
function fieldsByTool(): Map<string, string[]> {
  const files = walk(join(process.cwd(), 'src/tools'));
  const map = new Map<string, string[]>();
  for (const file of files) {
    const source = readFileSync(file, 'utf8');
    const tools = [...source.matchAll(/server\.tool\(\s*'([^']+)'/g)].map(
      (match) => match[1] ?? '',
    );
    if (tools.length === 0) continue;
    const sources = [source];
    const seen = new Set<string>([file]);
    const queue = localImports(file, source);
    for (let depth = 0; depth < 2 && queue.length; depth++) {
      const next: string[] = [];
      for (const imported of queue) {
        if (seen.has(imported) || imported.includes(`${join('src', 'client')}`)) continue;
        seen.add(imported);
        if (!existsSync(imported) || imported.endsWith('demo-data.ts')) continue;
        const text = readFileSync(imported, 'utf8');
        sources.push(text);
        next.push(...localImports(imported, text));
      }
      queue.splice(0, queue.length, ...next);
    }
    const fields = fieldsIn(sources.join('\n'));
    for (const tool of tools) if (tool) map.set(tool, fields);
  }
  return map;
}

function argsFromSchema(schema: unknown): Record<string, unknown> {
  const properties =
    schema && typeof schema === 'object' && 'properties' in schema
      ? ((schema as { properties?: Record<string, { type?: string }> }).properties ?? {})
      : {};
  const args: Record<string, unknown> = {};
  for (const [key, spec] of Object.entries(properties)) {
    if (key === 'dryRun' || key === 'confirm') {
      args[key] = true;
      continue;
    }
    if (key === 'pdf') {
      args[key] = false;
      continue;
    }
    const type = spec?.type;
    if (type === 'string') args[key] = 'C1';
    else if (type === 'number' || type === 'integer') args[key] = 1;
    else if (type === 'boolean') args[key] = false;
    else if (type === 'array') args[key] = [];
    else if (type === 'object') args[key] = {};
  }
  return args;
}

describe('renamed Priority fields', () => {
  it('blocks a sales-rep filter or write when AGENTNAME is hidden', () => {
    const reader = person([
      allow('access', 'read'),
      allow('access', 'write'),
      allow('entity', 'CUSTOMERS'),
      deny('field', 'CUSTOMERS.AGENTNAME'),
    ]);
    expect(decide(reader, 'priority_list_customers', { salesRep: 'Dan' }).reason).toBe(
      'field_denied',
    );
    expect(
      decide(reader, 'priority_update_customer', { customerId: 'C1', salesRep: 'Dan' }).reason,
    ).toBe('field_denied');
    expect(decide(reader, 'priority_list_customers', {}).allow).toBe(true);
  });

  it('does not return AGENTNAME as salesRep from priority_list_customers', async () => {
    const secret = 'LEAK-AGENTNAME-VALUE';
    const fetchImpl: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          value: [{ CUSTNAME: 'C1', CUSTDES: 'Ada', AGENTNAME: secret, SNAME: 'other-rep' }],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    const store = new AuthzStore(':memory:');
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
      value: 'CUSTOMERS',
    });
    store.grant({
      subjectType: 'user',
      subjectId: user.id,
      effect: 'deny',
      scope: 'field',
      value: 'CUSTOMERS.AGENTNAME',
    });
    linkForCalls(store, user);
    const backend = new PriorityClient(config, logger, fetchImpl);
    const server = createServer(config, logger, backend, {
      store,
      userId: user.id,
      transport: 'stdio',
    });
    const client = new Client({ name: 'field-rename', version: '1' });
    const [local, remote] = InMemoryTransport.createLinkedPair();
    await server.connect(remote);
    await client.connect(local);
    try {
      const listed = await client.callTool({ name: 'priority_list_customers', arguments: {} });
      const body = JSON.stringify(listed);
      expect(body).not.toContain(secret);
      expect(body).toContain('[hidden]');
      const queried = await client.callTool({
        name: 'priority_query',
        arguments: { form: 'CUSTOMERS', select: ['CUSTNAME'] },
      });
      expect(JSON.stringify(queried)).not.toContain(secret);
    } finally {
      await client.close();
      await server.close();
      backend.close();
      store.close();
    }
  });

  it('keeps every Priority field a tool reads out of that tool output', async () => {
    const byTool = fieldsByTool();
    const implemented = new Set(
      [...TOOL_DEFINITIONS, ...ACCOUNTING_TOOL_DEFINITIONS]
        .filter((tool) => tool.implementation === 'implemented')
        .map((tool) => tool.name),
    );
    const fields = [...new Set([...byTool.values()].flat().filter((name) => implemented.size))];
    const record: Record<string, string> = {};
    for (const field of fields) record[field] = `zzHIDDEN_${field}_zz`;
    const payload = { value: [record, { ...record, ORDERITEMS_SUBFORM: [record] }], ...record };
    let fetches = 0;
    const fetchImpl: typeof fetch = async () => {
      fetches += 1;
      if (fetches > 30) throw new Error('fetch budget');
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
    const store = new AuthzStore(':memory:', () => 1_700_000_000_000, {
      callsPerMinute: 10_000,
      auditPerMinute: 10_000,
    });
    const user = store.createUser({
      username: 'ada',
      displayName: 'Ada',
      isAdmin: false,
      passwordHash: null,
    });
    for (const level of ['read', 'write', 'irreversible', 'accounting', 'import']) {
      store.grant({
        subjectType: 'user',
        subjectId: user.id,
        effect: 'allow',
        scope: 'access',
        value: level,
      });
    }
    for (const form of knownForms()) {
      store.grant({
        subjectType: 'user',
        subjectId: user.id,
        effect: 'allow',
        scope: 'entity',
        value: form,
      });
    }
    linkForCalls(store, user);
    const backend = new PriorityClient(config, logger, fetchImpl);
    const server = createServer(config, logger, backend, {
      store,
      userId: user.id,
      transport: 'stdio',
    });
    const client = new Client({ name: 'field-audit', version: '1' });
    const [local, remote] = InMemoryTransport.createLinkedPair();
    await server.connect(remote);
    await client.connect(local);
    const schemas = new Map(
      (await client.listTools()).tools.map((tool) => [tool.name, tool.inputSchema]),
    );
    try {
      const leaks: string[] = [];
      for (const [tool, names] of byTool) {
        if (!implemented.has(tool) || names.length === 0) continue;
        const grants = names.map((field) =>
          store.grant({
            subjectType: 'user',
            subjectId: user.id,
            effect: 'deny',
            scope: 'field',
            value: field,
          }),
        );
        fetches = 0;
        let body = '';
        try {
          const result = await Promise.race([
            client.callTool({
              name: tool,
              arguments: argsFromSchema(schemas.get(tool)),
            }),
            new Promise<never>((_, reject) =>
              setTimeout(() => reject(new Error('tool timeout')), 3000),
            ),
          ]);
          body = JSON.stringify(result);
        } catch (error) {
          body = error instanceof Error ? error.message : String(error);
        }
        for (const field of names) {
          if (body.includes(`zzHIDDEN_${field}_zz`)) leaks.push(`${tool} ${field}`);
        }
        for (const grant of grants) store.revokePermission(grant.id);
      }
      expect(leaks).toEqual([]);
    } finally {
      await client.close();
      await server.close();
      backend.close();
      store.close();
    }
  }, 120_000);
});

function linkForCalls(store: AuthzStore, user: { username: string; displayName: string }) {
  const forms = knownForms().map((form) => ({ form, access: 'write' as const }));
  store.importPriorityUser({
    login: user.username,
    priorityUserId: '1',
    displayName: user.displayName || user.username,
    inactive: false,
    syncStatus: 'ok',
    syncDetail: '',
    formsKnown: true,
    fieldsKnown: true,
    forms,
    fields: [],
  });
  store.replaceApiForms(forms.map((form) => form.form));
}
