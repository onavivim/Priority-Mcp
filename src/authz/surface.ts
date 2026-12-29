import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { type CallToolResult, ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { CATALOG_TOOLS } from './catalog.js';
import {
  canListTool,
  decide,
  hasAnyToolAccess,
  hasReadAccess,
  hasUsableEntityGrant,
} from './evaluate.js';
import { ceilingFieldRules } from './ceiling.js';
import { fieldDenyGrants } from './evaluate.js';
import { fieldHidden, fieldRulesFromGrants } from './fields.js';
import { redactResourceText, redactSecrets } from './redact.js';
import type { AuthzStore } from './store.js';
import type { Principal } from './types.js';

/** Per-connection identity. Grants are reloaded from the store on every call. */
export interface SessionAuth {
  store: AuthzStore;
  userId: string;
  transport: 'stdio' | 'http';
  /** Server-wide PRIORITY_READ_ONLY. Write tools are denied before Priority is called. */
  readOnly?: boolean;
}

export function stdioSession(
  store: AuthzStore,
  username: string | undefined,
  readOnly = false,
): SessionAuth {
  const name = username?.trim();
  if (!name) {
    throw new Error(
      'PRIORITY_AUTHZ=on requires PRIORITY_AUTHZ_STDIO_USER (an enabled username in the permissions database).',
    );
  }
  const principal = store.principalByUsername(name);
  if (!principal) {
    throw new Error(
      `PRIORITY_AUTHZ_STDIO_USER="${name}" is not an enabled user. Create the user in the admin UI first.`,
    );
  }
  return { store, userId: principal.id, transport: 'stdio', readOnly };
}

export function deniedToolResult(reason: string, tool: string, detail?: string): CallToolResult {
  return {
    isError: true,
    content: [
      {
        type: 'text',
        text: JSON.stringify({
          error: 'Not permitted',
          tool,
          reason,
          ...(detail ? { detail } : {}),
          note: 'This user is not allowed to call this tool. An administrator can change the grant in the admin UI.',
        }),
      },
    ],
  };
}

export function emptyCatalogResult(tool: string): CallToolResult {
  const payload =
    tool === 'priority_list_entities'
      ? {
          entities: [],
          returned: 0,
          matched: 0,
          note: 'No Priority entities are granted to this user.',
        }
      : {
          forms: [],
          returned: 0,
          matched: 0,
          totalFormsOnInstallation: null,
          note: 'No Priority forms are granted to this user.',
        };
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
  };
}

export function beginToolCall(
  auth: SessionAuth,
  name: string,
  args: unknown,
):
  | { continue: true; principal: Principal; started: number }
  | { continue: false; result: CallToolResult } {
  const started = Date.now();
  const principal = auth.store.principalById(auth.userId);
  if (!principal) {
    writeAudit(auth, null, 'tool', name, args, 'deny', 'user_disabled', 'denied', started);
    return { continue: false, result: deniedToolResult('user_disabled', name) };
  }
  if (!auth.store.allowCall(principal.id)) {
    writeAudit(auth, principal, 'tool', name, {}, 'deny', 'rate_limited', 'denied', started);
    return { continue: false, result: deniedToolResult('rate_limited', name) };
  }
  let decision: ReturnType<typeof decide>;
  try {
    decision = decide(principal, name, args, { readOnly: auth.readOnly === true });
  } catch {
    writeAudit(auth, principal, 'tool', name, args, 'deny', 'default_deny', 'denied', started);
    return { continue: false, result: deniedToolResult('default_deny', name) };
  }
  // Use only synchronized column names. The normal describe handler samples a live record.
  if (
    !decision.allow &&
    decision.reason === 'row_scope_unknown' &&
    name === 'priority_describe_form' &&
    principal.ceiling?.fieldsKnown &&
    principal.ceiling.rowScopeUnverified
  ) {
    const form = String((args as { form?: string })?.form ?? '').toUpperCase();
    const rules = [
      ...ceilingFieldRules(principal.ceiling, false),
      ...fieldRulesFromGrants(fieldDenyGrants(principal)),
    ];
    const fields = auth.store
      .syncedColumns(form)
      .filter((x) => !fieldHidden(x, form, rules))
      .map((name) => ({ name }));
    if (fields.length) {
      const payload = {
        form,
        fields,
        fieldCount: fields.length,
        source: 'PRIVFORM',
        sampleAvailable: false,
      };
      writeAudit(auth, principal, 'tool', name, args, 'allow', 'column_metadata', 'ok', started);
      return {
        continue: false,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload) }],
          structuredContent: payload,
        },
      };
    }
  }
  if (!decision.allow) {
    writeAudit(
      auth,
      principal,
      'tool',
      name,
      args,
      'deny',
      decision.reason,
      'denied',
      started,
      decision.detail,
    );
    return {
      continue: false,
      result: deniedToolResult(decision.reason, name, decision.detail),
    };
  }
  if (CATALOG_TOOLS.has(name) && !hasUsableEntityGrant(principal)) {
    writeAudit(auth, principal, 'tool', name, args, 'allow', 'catalog_filtered', 'ok', started);
    return { continue: false, result: emptyCatalogResult(name) };
  }
  return { continue: true, principal, started };
}

export function finishToolCall(
  auth: SessionAuth,
  principal: Principal,
  name: string,
  args: unknown,
  started: number,
  status: 'ok' | 'error',
  detail = '',
) {
  writeAudit(auth, principal, 'tool', name, args, 'allow', 'allow', status, started, detail);
}

export function safeErrorDetail(error: unknown): string {
  const message = error instanceof Error ? error.message : 'error';
  return redactSecrets(message).slice(0, 300);
}

function writeAudit(
  auth: SessionAuth,
  principal: Principal | null | undefined,
  kind: string,
  name: string,
  args: unknown,
  decision: 'allow' | 'deny',
  reason: string,
  status: string,
  started: number,
  detail = '',
) {
  try {
    auth.store.audit({
      userId: principal?.id ?? null,
      username: principal?.username ?? 'anonymous',
      priorityLogin: principal?.priorityLogin ?? '',
      transport: auth.transport,
      kind,
      name,
      arguments: args ?? {},
      decision,
      reason,
      status,
      durationMs: Math.max(0, Date.now() - started),
      detail,
    });
  } catch {
    console.error('[authz] audit write failed');
  }
}

type Handler = (request: unknown, extra: unknown) => Promise<unknown> | unknown;

/**
 * tools/list and prompts/list stay in the SDK (it builds the JSON schemas). This wraps those
 * handlers so the list is recomputed from the database on every request. Calls are still
 * enforced inside the tool callback, including tools a client invokes by name.
 */
export function installAuthzListFilters(server: McpServer, auth: SessionAuth) {
  const protocol = server.server as unknown as { _requestHandlers: Map<string, Handler> };
  wrapList(protocol._requestHandlers, 'tools/list', 'tools', () => {
    const principal = auth.store.principalById(auth.userId);
    const readOnly = auth.readOnly === true;
    return (name: string) => Boolean(principal && canListTool(principal, name, { readOnly }));
  });
  wrapList(protocol._requestHandlers, 'prompts/list', 'prompts', () => {
    const principal = auth.store.principalById(auth.userId);
    const allowed = Boolean(principal && hasReadAccess(principal));
    return () => allowed;
  });
}

function wrapList(
  handlers: Map<string, Handler> | undefined,
  method: string,
  key: string,
  prepare: () => (name: string) => boolean,
) {
  const current = handlers?.get(method);
  if (!handlers || !current) return;
  handlers.set(method, async (request, extra) => {
    const result = await current(request, extra);
    if (!result || typeof result !== 'object' || !(key in result)) return result;
    const list = (result as Record<string, unknown>)[key];
    if (!Array.isArray(list)) return { ...result, [key]: [] };
    let filtered: unknown[] = [];
    try {
      const keep = prepare();
      filtered = list.filter((item) => {
        if (!item || typeof item !== 'object') return false;
        return keep(String((item as { name?: unknown }).name ?? ''));
      });
    } catch {
      filtered = [];
    }
    return { ...result, [key]: filtered };
  });
}

/** Resource and prompt callbacks reload the principal and audit the decision. */
export function withAuthzCallbacks(server: McpServer, auth: SessionAuth): McpServer {
  return new Proxy(server, {
    get(target, prop, receiver) {
      if (prop === 'resource') {
        return (name: string, uri: unknown, metadata: unknown, callback?: unknown) => {
          const metaIsCallback = typeof metadata === 'function';
          const original = (metaIsCallback ? metadata : callback) as
            | ((...args: unknown[]) => unknown)
            | undefined;
          if (!original) throw new Error(`Resource ${name} has no callback.`);
          const wrapped = async (...args: unknown[]) => {
            const started = Date.now();
            const principal = auth.store.principalById(auth.userId);
            const decision = authorizeResource(principal, name, args, auth.readOnly === true);
            if (!principal || !decision.allow) {
              writeAudit(
                auth,
                principal,
                'resource',
                name,
                resourceArgs(args),
                'deny',
                decision.reason,
                'denied',
                started,
                decision.detail,
              );
              throw new McpError(
                ErrorCode.InvalidRequest,
                `Not permitted: ${decision.reason}${decision.detail ? ` (${decision.detail})` : ''}`,
              );
            }
            try {
              const result = await original(...args);
              writeAudit(
                auth,
                principal,
                'resource',
                name,
                resourceArgs(args),
                'allow',
                'allow',
                'ok',
                started,
              );
              return redactResourceResult(result, principal);
            } catch (error) {
              writeAudit(
                auth,
                principal,
                'resource',
                name,
                resourceArgs(args),
                'allow',
                'allow',
                'error',
                started,
                safeErrorDetail(error),
              );
              throw error;
            }
          };
          return metaIsCallback
            ? target.resource(name, uri as never, wrapped as never)
            : target.resource(name, uri as never, metadata as never, wrapped as never);
        };
      }
      if (prop === 'prompt') {
        return (name: string, ...rest: unknown[]) => {
          const index = rest.findIndex((item) => typeof item === 'function');
          if (index === -1) {
            return (target.prompt as (promptName: string, ...args: unknown[]) => unknown)(
              name,
              ...rest,
            );
          }
          const original = rest[index] as (args: unknown) => unknown;
          const next = [...rest];
          next[index] = (args: unknown) => {
            const started = Date.now();
            const principal = auth.store.principalById(auth.userId);
            const allowed = Boolean(principal && hasReadAccess(principal));
            writeAudit(
              auth,
              principal,
              'prompt',
              name,
              args ?? {},
              allowed ? 'allow' : 'deny',
              allowed ? 'allow' : principal ? 'default_deny' : 'user_disabled',
              allowed ? 'ok' : 'denied',
              started,
            );
            if (!allowed) {
              return {
                messages: [
                  {
                    role: 'user' as const,
                    content: {
                      type: 'text' as const,
                      text: `Not permitted to use prompt ${name}.`,
                    },
                  },
                ],
              };
            }
            return original(args);
          };
          return (target.prompt as (promptName: string, ...args: unknown[]) => unknown)(
            name,
            ...next,
          );
        };
      }
      return Reflect.get(target, prop, receiver);
    },
  });
}

function authorizeResource(
  principal: Principal | undefined,
  name: string,
  args: unknown[],
  readOnly = false,
): { allow: boolean; reason: string; detail?: string } {
  if (!principal) return { allow: false, reason: 'user_disabled' };
  if (name === 'entity-schema') {
    const entity = variable(args[1], 'entity');
    return decide(principal, 'priority_get_entity_metadata', { entity }, { readOnly });
  }
  if (name === 'tool-help') {
    const tool = variable(args[1], 'name');
    if (!tool) return { allow: false, reason: 'default_deny' };
    return decide(principal, tool, {}, { listOnly: true, readOnly });
  }
  if (name === 'result-pages') {
    return decide(principal, 'priority_product_sales_by_period', {}, { readOnly });
  }
  if (name === 'company-info' || name === 'user-profile') {
    return hasAnyToolAccess(principal)
      ? { allow: true, reason: 'allow' }
      : { allow: false, reason: 'default_deny' };
  }
  return { allow: false, reason: 'default_deny' };
}

function variable(vars: unknown, key: string): string {
  if (!vars || typeof vars !== 'object') return '';
  const value = (vars as Record<string, unknown>)[key];
  const raw = Array.isArray(value) ? value[0] : value;
  return typeof raw === 'string' ? raw : '';
}

function resourceArgs(args: unknown[]): unknown {
  const uri = args[0];
  const href =
    uri && typeof uri === 'object' && 'href' in uri ? String((uri as { href: unknown }).href) : '';
  return { uri: href.slice(0, 200), vars: args[1] ?? {} };
}

function redactResourceResult(result: unknown, principal: Principal): unknown {
  if (!result || typeof result !== 'object' || !('contents' in result)) return result;
  const contents = (result as { contents?: unknown }).contents;
  if (!Array.isArray(contents)) return result;
  return {
    ...result,
    contents: contents.map((item) => {
      if (!item || typeof item !== 'object' || !('text' in item)) return item;
      const text = (item as { text?: unknown }).text;
      if (typeof text !== 'string') return item;
      return { ...item, text: redactResourceText(stripApiUsername(text), principal) };
    }),
  };
}

function stripApiUsername(text: string): string {
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    if (parsed && typeof parsed === 'object' && 'username' in parsed && 'serviceRoot' in parsed) {
      const { username: _username, ...rest } = parsed;
      return JSON.stringify(rest, null, 2);
    }
  } catch {
    return text;
  }
  return text;
}
