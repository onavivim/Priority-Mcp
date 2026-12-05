import { classify, requiredLevels } from './catalog.js';
import type { Decision, Grant, Principal, ToolClass } from './types.js';

/**
 * Authorization is default-deny.
 *
 * Merged grants: a user grant replaces every role grant with the same scope and value.
 * Then, in order:
 *  1. An explicit tool deny wins.
 *  2. A missing access level denies, unless this tool is explicitly allowed.
 *  3. An access-level deny does not override an explicit tool allow (the exception).
 *  4. An entity deny wins over a tool allow, including curated tools whose required forms
 *     are denied. Generic OData tools also need an entity allow for the form they name,
 *     so priority_query cannot bypass a tool that was never granted.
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
  const entities = entitiesFrom(meta, args);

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

  const targeted = new Set<string>(entities);
  if (!meta.entityScoped) {
    for (const form of meta.requiredForms) targeted.add(form.toUpperCase());
  }
  for (const form of targeted) {
    if (entityDenied(grants, form)) return { allow: false, reason: 'entity_denied', detail: form };
  }

  if (meta.entityScoped) {
    if (listOnly) {
      if (!hasUsableEntity(grants)) return { allow: false, reason: 'entity_required' };
    } else if (entities.length === 0) {
      return { allow: false, reason: 'entity_required' };
    } else {
      const missing = entities.find((entity) => !entityAllowed(grants, entity));
      if (missing) return { allow: false, reason: 'entity_denied', detail: missing };
    }
  }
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

function entitiesFrom(meta: ToolClass, args: unknown): string[] {
  const found: string[] = [];
  for (const path of meta.entityFields) {
    const value = valueAt(args, path);
    if (typeof value === 'string' && value.trim()) found.push(value.trim().toUpperCase());
  }
  return found;
}

function valueAt(args: unknown, path: string): unknown {
  let current = args;
  for (const part of path.split('.')) {
    if (!current || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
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
  else if (grant.scope === 'field')
    value =
      value.toLowerCase() === 'sensitive-cost-price' ? 'sensitive-cost-price' : value.toUpperCase();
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
