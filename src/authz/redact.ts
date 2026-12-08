import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { CATALOG_TOOLS } from './catalog.js';
import { ceilingFieldRules } from './ceiling.js';
import { entitiesForCall } from './entities.js';
import { effectiveGrants, entityVisible, fieldDenyGrants } from './evaluate.js';
import { type FieldRule, fieldHidden, fieldRulesFromGrants } from './fields.js';
import { outputKeyHidden } from './output-fields.js';
import type { Principal } from './types.js';

const SECRET_KEY =
  /password|passwd|secret|token|pat|authorization|cookie|app[-_]?key|filecontent|credential|session/i;

/** Walk tool arguments before they are written to the audit log. */
export function redactArgs(value: unknown, depth = 0): unknown {
  if (depth > 8) return '[truncated]';
  if (Array.isArray(value)) return value.slice(0, 40).map((item) => redactArgs(item, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      out[key] = SECRET_KEY.test(key) ? '[REDACTED]' : redactArgs(item, depth + 1);
    }
    return out;
  }
  if (typeof value === 'string') return redactSecrets(value).slice(0, 500);
  return value;
}

export function redactSecrets(text: string): string {
  return text
    .replace(/pmcp_[A-Za-z0-9_-]{8,}/g, 'pmcp_[REDACTED]')
    .replace(/Bearer\s+\S+/gi, 'Bearer [REDACTED]');
}

function rulesFor(principal: Principal): FieldRule[] {
  return [
    ...fieldRulesFromGrants(effectiveGrants(principal)),
    ...fieldRulesFromGrants(fieldDenyGrants(principal)),
    ...ceilingFieldRules(principal.ceiling, false),
  ];
}

export function redactValue(
  value: unknown,
  rules: FieldRule[],
  entity: string | undefined,
  depth = 0,
  tool?: string,
): unknown {
  if (rules.length === 0 || depth > 12) return value;
  if (Array.isArray(value))
    return value.map((item) => redactValue(item, rules, entity, depth + 1, tool));
  if (!value || typeof value !== 'object') return value;
  const record = value as Record<string, unknown>;
  if (
    typeof record.name === 'string' &&
    fieldHidden(record.name, entity, rules) &&
    ('type' in record || 'title' in record)
  ) {
    return { name: record.name, hidden: true };
  }
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(record)) {
    const upper = key.toUpperCase();
    const navigation =
      key === upper && upper.length > 2 && (upper.endsWith('_SUBFORM') || Array.isArray(item));
    const next = navigation ? upper : entity;
    out[key] =
      fieldHidden(key, entity, rules) || outputKeyHidden(key, entity, rules, tool)
        ? '[hidden]'
        : redactValue(item, rules, next, depth + 1, tool);
  }
  return out;
}

function filterCatalog(payload: unknown, principal: Principal, tool: string): unknown {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return payload;
  const record = payload as Record<string, unknown>;
  if (tool === 'priority_list_forms' && Array.isArray(record.forms)) {
    const forms = record.forms.filter(
      (form) =>
        form &&
        typeof form === 'object' &&
        typeof (form as { name?: unknown }).name === 'string' &&
        entityVisible(principal, (form as { name: string }).name),
    );
    return { ...record, forms, returned: forms.length, matched: forms.length };
  }
  if (tool === 'priority_list_entities' && Array.isArray(record.entities)) {
    const entities = record.entities.filter(
      (name) => typeof name === 'string' && entityVisible(principal, name),
    );
    return { ...record, entities, returned: entities.length, matched: entities.length };
  }
  return payload;
}

/** Strip hidden fields and catalog entries the caller is not allowed to see. */
export function redactToolResult(
  result: CallToolResult,
  principal: Principal,
  tool: string,
  args?: unknown,
): CallToolResult {
  const rules = rulesFor(principal);
  const filter = CATALOG_TOOLS.has(tool);
  if (rules.length === 0 && !filter) return result;
  const entity =
    tool === 'priority_get_current_user'
      ? 'USERS'
      : entitiesForCall(tool, args, false).entities.find(
          (name) => name !== '*' && !name.endsWith('_SUBFORM'),
        );
  const copy = JSON.parse(JSON.stringify(result)) as CallToolResult;
  const apply = (payload: unknown) => {
    const filtered = filter ? filterCatalog(payload, principal, tool) : payload;
    return redactValue(filtered, rules, entity, 0, tool);
  };
  if (copy.structuredContent !== undefined) {
    copy.structuredContent = apply(copy.structuredContent) as Record<string, unknown>;
  }
  for (const block of copy.content ?? []) {
    if (block.type !== 'text' || !('text' in block) || typeof block.text !== 'string') continue;
    try {
      block.text = JSON.stringify(apply(JSON.parse(block.text)), null, 2);
    } catch {
      // Non-JSON text is left as-is; tool results in this server are JSON.
    }
  }
  return copy;
}

export function redactResourceText(text: string, principal: Principal): string {
  const rules = rulesFor(principal);
  if (rules.length === 0) return text;
  try {
    return JSON.stringify(redactValue(JSON.parse(text), rules, undefined), null, 2);
  } catch {
    return text;
  }
}
