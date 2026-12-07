import { classify, requiredLevels } from './catalog.js';
import {
  ceilingAllowsWrite,
  ceilingDecision,
  ceilingFieldRules,
  ceilingHasNoForms,
} from './ceiling.js';
import { entitiesForCall, toolTouch } from './entities.js';
import {
  deniedFieldUse,
  fieldHiddenFor,
  fieldRulesFromGrants,
  normalizeFieldGrant,
} from './fields.js';
import type { Decision, Grant, Principal } from './types.js';

/**
 * Authorization is default-deny.
 *
 * Merged grants: a user grant replaces every role grant with the same scope and value.
 * Then, in order:
 *  1. An explicit tool deny wins.
 *  2. The access level is required. A tool grant does not replace it.
 *  3. An access-level deny applies even when the tool is explicitly allowed.
 *  4. Every tool that reads or writes Priority must name its screens. Each declared form
 *     and expanded subform has to be allowed, including dedicated tools such as
 *     priority_list_customers. A tool with no mapping is denied. A tool allow does not
 *     skip this check. Filtering, sorting, selecting, or writing a hidden field is denied.
 * Access levels are read, write, and irreversible. Accounting and import tools also
 * require the accounting or import level, so a general reader does not see the ledger
 * or import files. PRIORITY_READ_ONLY, dryRun/confirm, and approval codes still run
 * inside the tool after this check.
 */
export function effectiveGrants(principal: Principal): Grant[] {
  const map = new Map<string, Grant>();
  for (const grant of principal.roleGrants) {
    map.set(grantKey(grant), normalizeGrant(grant));
  }
  const overridden = new Set(principal.userGrants.map((grant) => scopeKey(grant)));
  for (const key of [...map.keys()]) {
    if (overridden.has(scopeKeyFromStored(key))) map.delete(key);
  }
  for (const grant of principal.userGrants) {
    map.set(grantKey(grant), normalizeGrant(grant));
  }
  return [...map.values()];
}

export function decide(
  principal: Principal,
  tool: string,
  args: unknown,
  options?: { listOnly?: boolean; readOnly?: boolean },
): Decision {
  const grants = effectiveGrants(principal);
  const meta = classify(tool);
  const listOnly = options?.listOnly === true;
  const readOnly = options?.readOnly === true;

  if (
    grants.some(
      (grant) => grant.effect === 'deny' && grant.scope === 'tool' && grant.value === tool,
    )
  ) {
    return { allow: false, reason: 'tool_denied' };
  }

  const levels = requiredLevels(meta);
  const levelDenied = levels.find((level) =>
    grants.some(
      (grant) => grant.effect === 'deny' && grant.scope === 'access' && grant.value === level,
    ),
  );
  if (levelDenied) return { allow: false, reason: 'access_denied', detail: levelDenied };

  const accessAllow =
    meta.known &&
    levels.every((level) =>
      grants.some(
        (grant) => grant.effect === 'allow' && grant.scope === 'access' && grant.value === level,
      ),
    );
  if (!accessAllow) return { allow: false, reason: 'default_deny' };
  if (readOnly && meta.operation !== 'read') {
    return { allow: false, reason: 'read_only', detail: meta.operation };
  }
  if (
    principal.ceiling?.enforced &&
    (meta.operation === 'write' || meta.operation === 'irreversible') &&
    !ceilingAllowsWrite(principal.ceiling)
  ) {
    return {
      allow: false,
      reason: principal.ceiling.fieldsKnown ? 'priority_ceiling' : 'fields_unknown',
      detail: meta.operation,
    };
  }

  const touch = toolTouch(tool);
  const resolved = entitiesForCall(tool, args, listOnly);
  if (resolved.rejected)
    return { allow: false, reason: 'query_rejected', detail: resolved.rejected };
  if (!touch.local && resolved.unmapped) return { allow: false, reason: 'entity_unmapped' };
  if (resolved.needsArgument) return { allow: false, reason: 'entity_required' };
  if (listOnly && !touch.local && touch.forms.length === 0 && touch.defaultForms.length === 0) {
    if (touch.argumentFields.length > 0 && !hasUsableEntity(grants)) {
      return { allow: false, reason: 'entity_required' };
    }
  }
  if (principal.strictUnlinked && !localHealthcheck(tool, args, listOnly)) {
    return { allow: false, reason: 'priority_unlinked' };
  }
  if (unsyncedCeiling(principal) && !localHealthcheck(tool, args, listOnly)) {
    return { allow: false, reason: 'priority_unsynced', detail: resolved.entities[0] ?? tool };
  }
  if (
    ceilingHasNoForms(principal.ceiling) &&
    resolved.entities.length === 0 &&
    !localHealthcheck(tool, args, listOnly)
  ) {
    return { allow: false, reason: 'priority_ceiling', detail: tool };
  }
  for (const form of resolved.entities) {
    if (!entityAllowed(grants, form))
      return { allow: false, reason: 'entity_denied', detail: form };
    const capped = ceilingDecision(principal.ceiling, form, meta.operation, readOnly);
    if (capped) return capped;
  }
  const fieldEntities = resolved.entities.filter((form) => form !== '*');
  const rules = [
    ...fieldRulesFromGrants(grants),
    ...ceilingFieldRules(principal.ceiling, meta.operation !== 'read'),
  ];
  for (const field of resolved.fields) {
    if (fieldHiddenFor(field.name, [field.entity, ...fieldEntities], rules)) {
      return { allow: false, reason: 'field_denied', detail: field.name };
    }
  }
  const hidden = deniedFieldUse(args, fieldEntities, rules, meta.operation !== 'read');
  if (hidden) return { allow: false, reason: 'field_denied', detail: hidden };
  if (!listOnly && printBlocked(tool, args, fieldEntities, grants, rules)) {
    return { allow: false, reason: 'print_blocked', detail: fieldEntities.join(',') };
  }
  return { allow: true, reason: 'allow' };
}

const PRINT_TOOLS = new Set(['priority_print_document', 'priority_customer_ledger']);

function printBlocked(
  tool: string,
  args: unknown,
  forms: string[],
  grants: Grant[],
  rules: ReturnType<typeof fieldRulesFromGrants>,
): boolean {
  if (!PRINT_TOOLS.has(tool)) return false;
  if (
    tool === 'priority_customer_ledger' &&
    args &&
    typeof args === 'object' &&
    (args as { pdf?: boolean }).pdf === false
  ) {
    return false;
  }
  const affected = forms.filter((form) =>
    rules.some((rule) => !rule.entity || rule.entity === form),
  );
  if (rules.some((rule) => !rule.entity) && forms.length === 0) return !printCovers(grants, '*');
  if (affected.length === 0 && !rules.some((rule) => !rule.entity)) return false;
  const targets = affected.length > 0 ? affected : forms;
  if (rules.some((rule) => !rule.entity) && targets.length === 0) return !printCovers(grants, '*');
  return targets.some((form) => !printCovers(grants, form));
}

function printCovers(grants: Grant[], form: string): boolean {
  return grants.some(
    (grant) =>
      grant.effect === 'allow' &&
      grant.scope === 'print' &&
      (grant.value === '*' || grant.value === form),
  );
}

export function canListTool(
  principal: Principal,
  tool: string,
  options?: { readOnly?: boolean },
): boolean {
  return decide(principal, tool, undefined, { listOnly: true, readOnly: options?.readOnly }).allow;
}

export function entityVisible(principal: Principal, name: string): boolean {
  if (!entityAllowed(effectiveGrants(principal), name)) return false;
  return !ceilingDecision(principal.ceiling, name, 'read', false);
}

/**
 * priority_healthcheck with the defaults only reports this process.
 * checkBackend and diagnostics talk to Priority, so they stay behind the ceiling.
 */
function localHealthcheck(tool: string, args: unknown, listOnly: boolean): boolean {
  if (tool !== 'priority_healthcheck') return false;
  if (listOnly || args == null || typeof args !== 'object') return true;
  const record = args as { checkBackend?: unknown; diagnostics?: unknown };
  return record.checkBackend !== true && record.diagnostics !== true;
}

function unsyncedCeiling(principal: Principal): boolean {
  const ceiling = principal.ceiling;
  if (!ceiling?.enforced) return false;
  return ceiling.syncStatus === 'failed' || ceiling.syncStatus === 'never' || !ceiling.formsKnown;
}

export function hasUsableEntityGrant(principal: Principal): boolean {
  return hasUsableEntity(effectiveGrants(principal));
}

/** True when the user may run some general read, used to show read-only prompts. */
export function hasReadAccess(principal: Principal): boolean {
  const grants = effectiveGrants(principal);
  const readDenied = grants.some(
    (grant) => grant.effect === 'deny' && grant.scope === 'access' && grant.value === 'read',
  );
  const readAllowed = grants.some(
    (grant) => grant.effect === 'allow' && grant.scope === 'access' && grant.value === 'read',
  );
  if (readAllowed && !readDenied) return true;
  return grants.some((grant) => {
    if (grant.effect !== 'allow' || grant.scope !== 'tool') return false;
    if (
      grants.some(
        (other) => other.effect === 'deny' && other.scope === 'tool' && other.value === grant.value,
      )
    ) {
      return false;
    }
    const meta = classify(grant.value);
    return meta.known && meta.operation === 'read';
  });
}

/** True when any tool or access level is allowed. Used for low-sensitivity resources. */
export function hasAnyToolAccess(principal: Principal): boolean {
  return effectiveGrants(principal).some(
    (grant) => grant.effect === 'allow' && (grant.scope === 'tool' || grant.scope === 'access'),
  );
}

function entityDenied(grants: Grant[], name: string): boolean {
  const normalized = name.toUpperCase();
  return grants.some(
    (grant) =>
      grant.effect === 'deny' &&
      grant.scope === 'entity' &&
      (grant.value === '*' || grant.value === normalized),
  );
}

function entityAllowed(grants: Grant[], name: string): boolean {
  if (entityDenied(grants, name)) return false;
  const normalized = name.toUpperCase();
  return grants.some(
    (grant) =>
      grant.effect === 'allow' &&
      grant.scope === 'entity' &&
      (grant.value === '*' || grant.value === normalized),
  );
}

function hasUsableEntity(grants: Grant[]): boolean {
  const starDenied = grants.some(
    (grant) => grant.effect === 'deny' && grant.scope === 'entity' && grant.value === '*',
  );
  return grants.some((grant) => {
    if (grant.effect !== 'allow' || grant.scope !== 'entity') return false;
    if (grant.value === '*') return !starDenied;
    return !entityDenied(grants, grant.value);
  });
}

function normalizeGrant(grant: Grant): Grant {
  let value = grant.value.trim();
  if (grant.scope === 'entity' || grant.scope === 'print')
    value = value === '*' ? '*' : value.toUpperCase();
  else if (grant.scope === 'access') value = value.toLowerCase();
  else if (grant.scope === 'field') value = normalizeFieldGrant(value);
  return { effect: grant.effect, scope: grant.scope, value };
}

function grantKey(grant: Grant): string {
  const normalized = normalizeGrant(grant);
  return `${normalized.scope}\0${normalized.value}\0${normalized.effect}`;
}

function scopeKey(grant: Grant): string {
  const normalized = normalizeGrant(grant);
  return `${normalized.scope}\0${normalized.value}`;
}

function scopeKeyFromStored(key: string): string {
  const [scope, value] = key.split('\0');
  return `${scope}\0${value}`;
}
