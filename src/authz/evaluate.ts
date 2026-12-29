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
  patternMatches,
} from './fields.js';
import type { Decision, Grant, Principal } from './types.js';

/**
 * Authorization is default-deny.
 *
 * Merged grants: a user grant replaces every role grant with the same scope and value.
 * Mirror mode replaces screen allows with the Priority ceiling. Screen denies still win.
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
  if (principal.mirrorPriorityRead) {
    for (const [key, grant] of map) {
      if (grant.scope === 'entity' && grant.effect === 'allow') map.delete(key);
    }
    for (const grant of principal.roleGrants) {
      if (grant.scope === 'entity' && grant.effect === 'deny')
        map.set(grantKey(grant), normalizeGrant(grant));
    }
    const ceiling = principal.ceiling;
    if (ceiling?.formsKnown && ceiling.syncStatus !== 'failed' && ceiling.syncStatus !== 'never') {
      const read: Grant = { scope: 'access', effect: 'allow', value: 'read' };
      map.set(grantKey(read), read);
      for (const form of ceiling.forms.keys()) {
        const screen: Grant = { scope: 'entity', effect: 'allow', value: form };
        map.set(grantKey(screen), screen);
      }
    }
  }
  return [...map.values()];
}

/** Column hides from every template and from the person. An allow does not cancel a hide. */
export function fieldDenyGrants(principal: Principal): Grant[] {
  const seen = new Set<string>();
  const out: Grant[] = [];
  for (const grant of [...principal.roleGrants, ...principal.userGrants]) {
    if (grant.effect !== 'deny' || grant.scope !== 'field') continue;
    const value = normalizeFieldGrant(grant.value);
    if (seen.has(value)) continue;
    seen.add(value);
    out.push({ effect: 'deny', scope: 'field', value });
  }
  return out;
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
  const readOnly = options?.readOnly === true || principal.mirrorPriorityRead === true;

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
  const allowUnknownFields = principal.allowUnknownFields === true;
  const manualScreens = manualScreenCeiling(principal);
  if (
    principal.ceiling?.enforced &&
    !manualScreens &&
    (meta.operation === 'write' || meta.operation === 'irreversible') &&
    !ceilingAllowsWrite(principal.ceiling, allowUnknownFields)
  ) {
    return {
      allow: false,
      reason:
        principal.ceiling.fieldsKnown || allowUnknownFields ? 'priority_ceiling' : 'fields_unknown',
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
    if (touch.argumentFields.length > 0 && !hasUsableEntity(grants, manualScreens)) {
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
    if (!entityAllowed(grants, form, manualScreens))
      return { allow: false, reason: 'entity_denied', detail: form };
    const capped = ceilingDecision(
      principal.ceiling,
      form,
      meta.operation,
      readOnly,
      allowUnknownFields,
      manualScreens,
    );
    if (capped) return capped;
  }
  const fieldEntities = resolved.entities.filter((form) => form !== '*');
  const rules = [
    ...fieldRulesFromGrants(grants),
    ...fieldRulesFromGrants(fieldDenyGrants(principal)),
    ...ceilingFieldRules(principal.ceiling, meta.operation !== 'read'),
  ];
  for (const field of resolved.fields) {
    if (fieldHiddenFor(field.name, [field.entity, ...fieldEntities], rules)) {
      return { allow: false, reason: 'field_denied', detail: field.name };
    }
  }
  const hidden = deniedFieldUse(
    args,
    fieldEntities,
    rules,
    meta.operation !== 'read',
    ['priority_add_line', 'priority_update_line', 'priority_delete_line'].includes(tool),
  );
  if (hidden) return { allow: false, reason: 'field_denied', detail: hidden };
  if (rules.length > 0 && resolved.searches) {
    return { allow: false, reason: 'field_denied', detail: '$search' };
  }
  const unread = unreadColumnRead(
    principal,
    tool,
    args,
    meta.operation,
    listOnly,
    resolved.entities,
    grants,
    resolved.fields,
    resolved.options,
    resolved.canonicalQuery,
  );
  if (unread) return unread;
  // The shared Priority 24.1 login cannot establish the caller's row scope.
  // Check screen and column denials first so the audit preserves their specific reason.
  if (
    !listOnly &&
    principal.ceiling?.rowScopeUnverified &&
    meta.operation === 'read' &&
    !localHealthcheck(tool, args, false) &&
    !['priority_list_forms', 'priority_list_entities', 'priority_get_capabilities'].includes(tool)
  ) {
    return { allow: false, reason: 'row_scope_unknown' };
  }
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
  if (!entityAllowed(effectiveGrants(principal), name, manualScreenCeiling(principal)))
    return false;
  return !ceilingDecision(
    principal.ceiling,
    name,
    'read',
    false,
    principal.allowUnknownFields === true,
    manualScreenCeiling(principal),
  );
}

/**
 * priority_healthcheck with the defaults only reports this process.
 * checkBackend and diagnostics talk to Priority, so they stay behind the ceiling.
 */
const COLUMN_SELECT_TOOLS = new Set([
  'priority_query',
  'priority_get_record',
  'priority_execute_odata_query',
]);

/**
 * Column privileges were not read and the server switch is off.
 * A read that would return every column is denied. A read is allowed only when
 * it names a non-empty column list and every named column has an explicit field allow.
 * Mirrored users discover read tools by screen. Execution still requires verified columns. Writes are denied earlier.
 */
function unreadColumnRead(
  principal: Principal,
  tool: string,
  args: unknown,
  operation: string,
  listOnly: boolean,
  entities: string[],
  grants: Grant[],
  callFields: { entity: string; name: string }[],
  options: readonly string[] | undefined,
  canonicalQuery: string | undefined,
): Decision | undefined {
  const ceiling = principal.ceiling;
  if (!ceiling?.enforced || ceiling.fieldsKnown || principal.allowUnknownFields) return undefined;
  if (manualScreenCeiling(principal)) return undefined;
  if (operation !== 'read') return undefined;
  if (localHealthcheck(tool, args, listOnly)) return undefined;
  const business = entities.filter((form) => form !== '*');
  if (business.length === 0) return undefined;
  if (listOnly || !COLUMN_SELECT_TOOLS.has(tool)) {
    if (listOnly && (principal.mirrorPriorityRead || COLUMN_SELECT_TOOLS.has(tool)))
      return undefined;
    return { allow: false, reason: 'fields_unknown', detail: 'unfiltered' };
  }
  const selected =
    tool === 'priority_execute_odata_query'
      ? selectedFromCanonical(options, callFields, business, canonicalQuery)
      : explicitSelect(tool, args, business[0] ?? '');
  if (!selected) return { allow: false, reason: 'fields_unknown', detail: 'unfiltered' };
  const named = [...selected];
  for (const field of callFields) {
    if (!named.some((column) => column.entity === field.entity && column.name === field.name)) {
      named.push(field);
    }
  }
  for (const field of fieldsOnCall(args, business[0] ?? '')) {
    if (!named.some((column) => column.entity === field.entity && column.name === field.name)) {
      named.push(field);
    }
  }
  for (const column of named) {
    if (!columnExplicitlyAllowed(grants, column.entity, column.name)) {
      return { allow: false, reason: 'fields_unknown', detail: column.name };
    }
  }
  return undefined;
}

const CLAUSE_WORDS = new Set([
  'EQ',
  'NE',
  'GT',
  'GE',
  'LT',
  'LE',
  'AND',
  'OR',
  'NOT',
  'TRUE',
  'FALSE',
  'NULL',
  'ADD',
  'SUB',
  'MUL',
  'DIV',
  'MOD',
  'ASC',
  'DESC',
]);

function fieldsOnCall(args: unknown, fallback: string): { entity: string; name: string }[] {
  if (!args || typeof args !== 'object') return [];
  const record = args as Record<string, unknown>;
  const entity = entityOf(record, fallback);
  const texts: string[] = [];
  for (const key of ['filter', 'orderby', 'apply', '$filter', '$orderby', '$apply']) {
    const value = record[key];
    if (typeof value === 'string' && value.trim()) texts.push(value);
  }
  const names = new Set<string>();
  for (const text of texts) {
    const bare = stripODataLiterals(text);
    for (const match of bare.toUpperCase().matchAll(/\b[A-Z][A-Z0-9_]{0,40}\b/g)) {
      const name = match[0];
      if (CLAUSE_WORDS.has(name)) continue;
      names.add(name);
    }
  }
  if (!entity) return [];
  return [...names].map((name) => ({ entity, name }));
}

/** OData literals are single-quoted. `''` is one quote. Double quotes are not literals. */
function stripODataLiterals(text: string): string {
  let bare = '';
  let quoted = false;
  for (let index = 0; index < text.length; index++) {
    const ch = text[index] ?? '';
    if (ch === "'") {
      if (quoted && text[index + 1] === "'") {
        index++;
        continue;
      }
      quoted = !quoted;
      bare += ' ';
      continue;
    }
    bare += quoted ? ' ' : ch;
  }
  return bare;
}

function explicitSelect(
  tool: string,
  args: unknown,
  fallback: string,
): { entity: string; name: string }[] | null {
  if (!args || typeof args !== 'object') return null;
  const record = args as Record<string, unknown>;
  if (hasExpand(record)) return null;
  const raw = record.select ?? record.$select;
  if (raw == null || raw === '') return null;
  const text = Array.isArray(raw)
    ? raw.filter((item): item is string => typeof item === 'string').join(',')
    : String(raw);
  return splitColumns(text, entityOf(record, fallback));
}

function hasExpand(record: Record<string, unknown>): boolean {
  const expand = record.expand ?? record.$expand;
  if (Array.isArray(expand)) return expand.some((item) => String(item).trim() !== '');
  return typeof expand === 'string' && expand.trim() !== '';
}

function entityOf(record: Record<string, unknown>, fallback: string): string {
  const named = record.form ?? record.entity ?? record.entityType;
  const raw = typeof named === 'string' && named.trim() ? named : fallback;
  return raw.trim().toUpperCase();
}

const PLAIN_COLUMN = /^[A-Z][A-Z0-9_]{0,40}$/;
const RAW_READ_KEYS = new Set(['$select', '$top', '$skip', '$count']);

/** Never-read mode uses the options prepareRawOData kept, not the raw string. */
function selectedFromCanonical(
  options: readonly string[] | undefined,
  fields: { entity: string; name: string }[],
  entities: string[],
  canonicalQuery: string | undefined,
): { entity: string; name: string }[] | null {
  if (!options || options.filter((key) => key === '$select').length !== 1) return null;
  if (options.includes('$expand') || options.some((key) => !RAW_READ_KEYS.has(key))) return null;
  const forms = entities.filter((form) => form !== '*');
  if (forms.length !== 1) return null;
  if (canonicalQuery?.includes('*')) return null;
  if (fields.length === 0) return null;
  const entity = forms[0]?.toUpperCase() ?? '';
  if (!PLAIN_COLUMN.test(entity)) return null;
  for (const field of fields) {
    if (!PLAIN_COLUMN.test(field.name) || field.entity.toUpperCase() !== entity) return null;
  }
  return fields.map((field) => ({ entity: field.entity.toUpperCase(), name: field.name }));
}

function splitColumns(text: string, entity: string): { entity: string; name: string }[] | null {
  if (!PLAIN_COLUMN.test(entity)) return null;
  const names: string[] = [];
  for (const part of text.split(',')) {
    const name = part.trim().toUpperCase();
    if (!PLAIN_COLUMN.test(name)) return null;
    names.push(name);
  }
  if (names.length === 0) return null;
  return names.map((name) => ({ entity, name }));
}

function columnExplicitlyAllowed(grants: Grant[], entity: string, field: string): boolean {
  const matches = (value: string) => grantCoversColumn(value, entity, field);
  if (
    grants.some(
      (grant) => grant.effect === 'deny' && grant.scope === 'field' && matches(grant.value),
    )
  ) {
    return false;
  }
  return grants.some(
    (grant) => grant.effect === 'allow' && grant.scope === 'field' && matches(grant.value),
  );
}

function grantCoversColumn(value: string, entity: string, field: string): boolean {
  const upper = value.trim().toUpperCase();
  if (upper === 'SENSITIVE-COST-PRICE') {
    return field.endsWith('PRICE') || field.endsWith('COST') || field === 'COSTQUANT';
  }
  const dot = upper.indexOf('.');
  if (dot > 0) {
    return upper.slice(0, dot) === entity && patternMatches(field, upper.slice(dot + 1));
  }
  return patternMatches(field, upper);
}

function localHealthcheck(tool: string, args: unknown, listOnly: boolean): boolean {
  if (tool !== 'priority_healthcheck') return false;
  if (listOnly || args == null || typeof args !== 'object') return true;
  const record = args as { checkBackend?: unknown; diagnostics?: unknown };
  return record.checkBackend !== true && record.diagnostics !== true;
}

function unsyncedCeiling(principal: Principal): boolean {
  const ceiling = principal.ceiling;
  if (!ceiling?.enforced) return false;
  if (ceiling.syncStatus === 'failed' || ceiling.syncStatus === 'never') return true;
  return !ceiling.formsKnown && !principal.manualPermissions;
}

/** Linked person, manual mode, and Priority never sent a screen list. */
function manualScreenCeiling(principal: Principal): boolean {
  return (
    principal.manualPermissions === true &&
    principal.ceiling?.enforced === true &&
    principal.ceiling.formsKnown === false
  );
}

export function hasUsableEntityGrant(principal: Principal): boolean {
  return hasUsableEntity(effectiveGrants(principal), manualScreenCeiling(principal));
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

function entityAllowed(grants: Grant[], name: string, exact = false): boolean {
  if (entityDenied(grants, name)) return false;
  const normalized = name.toUpperCase();
  return grants.some((grant) => {
    if (grant.effect !== 'allow' || grant.scope !== 'entity') return false;
    if (grant.value === normalized) return true;
    return !exact && grant.value === '*';
  });
}

function hasUsableEntity(grants: Grant[], exact = false): boolean {
  const starDenied = grants.some(
    (grant) => grant.effect === 'deny' && grant.scope === 'entity' && grant.value === '*',
  );
  return grants.some((grant) => {
    if (grant.effect !== 'allow' || grant.scope !== 'entity') return false;
    if (grant.value === '*') return exact ? false : !starDenied;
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
