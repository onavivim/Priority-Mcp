import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { CATALOG_TOOLS } from './catalog.js';
import { entityVisible } from './evaluate.js';
import type { Principal } from './types.js';

const SECRET_KEY =
  /password|passwd|secret|token|pat|authorization|cookie|app[-_]?key|filecontent|credential|session/i;

const FIELD_PRESET = 'sensitive-cost-price';
const PRESET_PATTERNS = ['*PRICE', '*COST', 'COSTQUANT'];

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

export function fieldPatterns(principal: Principal): string[] {
  const denies = new Set<string>();
  for (const grant of effectiveFieldDenies(principal)) {
    const value = grant.toLowerCase() === FIELD_PRESET ? grant.toLowerCase() : grant;
    if (value === FIELD_PRESET) {
      for (const pattern of PRESET_PATTERNS) denies.add(pattern);
    } else denies.add(value);
  }
  return [...denies];
}

function effectiveFieldDenies(principal: Principal): string[] {
  // Imported lazily-shaped grants: user field rules replace role field rules for the same pattern.
  const role = principal.roleGrants.filter((grant) => grant.scope === 'field');
  const user = principal.userGrants.filter((grant) => grant.scope === 'field');
  const overridden = new Set(user.map((grant) => normalizeField(grant.value)));
  const merged = [...role.filter((grant) => !overridden.has(normalizeField(grant.value))), ...user];
  return merged.filter((grant) => grant.effect === 'deny').map((grant) => grant.value);
}

function normalizeField(value: string): string {
  return value.trim().toUpperCase();
}

export function keyHidden(key: string, patterns: string[]): boolean {
  const name = key.toUpperCase();
  return patterns.some((pattern) => {
    const normalized = pattern.toUpperCase();
    if (normalized.startsWith('*') && normalized.endsWith('*') && normalized.length > 2) {
      return name.includes(normalized.slice(1, -1));
    }
    if (normalized.startsWith('*')) return name.endsWith(normalized.slice(1));
    if (normalized.endsWith('*')) return name.startsWith(normalized.slice(0, -1));
    return name === normalized;
  });
}

export function redactValue(value: unknown, patterns: string[], depth = 0): unknown {
  if (patterns.length === 0 || depth > 12) return value;
  if (Array.isArray(value)) return value.map((item) => redactValue(item, patterns, depth + 1));
  if (!value || typeof value !== 'object') return value;
  const record = value as Record<string, unknown>;
  if (
    typeof record.name === 'string' &&
    keyHidden(record.name, patterns) &&
    ('type' in record || 'title' in record)
  ) {
    return { name: record.name, hidden: true };
  }
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(record)) {
    out[key] = keyHidden(key, patterns) ? '[hidden]' : redactValue(item, patterns, depth + 1);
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
): CallToolResult {
  const patterns = fieldPatterns(principal);
  const filter = CATALOG_TOOLS.has(tool);
  if (patterns.length === 0 && !filter) return result;
  const copy = JSON.parse(JSON.stringify(result)) as CallToolResult;
  const apply = (payload: unknown) => {
    const filtered = filter ? filterCatalog(payload, principal, tool) : payload;
    return redactValue(filtered, patterns);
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
  const patterns = fieldPatterns(principal);
  if (patterns.length === 0) return text;
  try {
    return JSON.stringify(redactValue(JSON.parse(text), patterns), null, 2);
  } catch {
    return text;
  }
}
