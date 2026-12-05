import { classify, requiredLevels } from './catalog.js';
import { entitiesForCall, toolTouch } from './entities.js';
import { deniedFieldUse, fieldRulesFromGrants, normalizeFieldGrant } from './fields.js';
import type { Decision, Grant, Principal } from './types.js';

/**
 * Authorization is default-deny.
 *
 * Merged grants: a user grant replaces every role grant with the same scope and value.
 * Then, in order:
 *  1. An explicit tool deny wins.
 *  2. A missing access level denies, unless this tool is explicitly allowed.
 *  3. An access-level deny does not override an explicit tool allow (the exception).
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
  options?: { listOnly?: boolean },
): Decision {
  const grants = effectiveGrants(principal);
  const meta = classify(tool);
  const listOnly = options?.listOnly === true;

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
  const toolAllow = grants.some(
    (grant) => grant.effect === 'allow' && grant.scope === 'tool' && grant.value === tool,
  );
  if (levelDenied && !toolAllow)
    return { allow: false, reason: 'access_denied', detail: levelDenied };

  const accessAllow =
    meta.known &&
    levels.every((level) =>
      grants.some(
        (grant) => grant.effect === 'allow' && grant.scope === 'access' && grant.value === level,
      ),
    );
  if (!toolAllow && !accessAllow) return { allow: false, reason: 'default_deny' };

  const touch = toolTouch(tool);
  const resolved = entitiesForCall(tool, args, listOnly);
  if (!touch.local && resolved.unmapped) return { allow: false, reason: 'entity_unmapped' };
  if (resolved.needsArgument) return { allow: false, reason: 'entity_required' };
  if (listOnly && !touch.local && touch.forms.length === 0 && touch.defaultForms.length === 0) {
    if (touch.argumentFields.length > 0 && !hasUsableEntity(grants)) {
      return { allow: false, reason: 'entity_required' };
    }
  }
  for (const form of resolved.entities) {
    if (!entityAllowed(grants, form))
      return { allow: false, reason: 'entity_denied', detail: form };
  }
  const fieldEntities = resolved.entities.filter((form) => form !== '*');
  const hidden = deniedFieldUse(
    args,
    fieldEntities,
    fieldRulesFromGrants(grants),
    meta.operation !== 'read',
  );
  if (hidden) return { allow: false, reason: 'field_denied', detail: hidden };
  return { allow: true, reason: 'allow' };
}

export function canListTool(principal: Principal, tool: string): boolean {
  return decide(principal, tool, undefined, { listOnly: true }).allow;
}

export function entityVisible(principal: Principal, name: string): boolean {
  return entityAllowed(effectiveGrants(principal), name);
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
  if (grant.scope === 'entity') value = value === '*' ? '*' : value.toUpperCase();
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
