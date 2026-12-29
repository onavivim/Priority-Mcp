import { decodeRepeated, formReferences } from './odata-query.js';
import type { Grant } from './types.js';

const PRESET = 'sensitive-cost-price';
const PRESET_PATTERNS = ['*PRICE', '*COST', 'COSTQUANT'];
const ODATA_WORDS = new Set([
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
  'CONTAINS',
  'STARTSWITH',
  'ENDSWITH',
  'INDEXOF',
  'LENGTH',
  'SUBSTRING',
  'TOLOWER',
  'TOUPPER',
  'YEAR',
  'MONTH',
  'DAY',
  'HOUR',
  'MINUTE',
  'SECOND',
]);

/** Argument names that are not Priority fields. */
const CONTROL_KEYS = new Set([
  'DRYRUN',
  'CONFIRM',
  'FORM',
  'ENTITY',
  'ENTITYTYPE',
  'ENTITYKEY',
  'KEY',
  'KEYS',
  'TOP',
  'SKIP',
  'LIMIT',
  'CURSOR',
  'PREFIX',
  'CONTAINS',
  'EXPAND',
  'SELECT',
  'FILTER',
  'ORDERBY',
  'ORDERDIR',
  'FORMAT',
  'LISTFORMATS',
  'DEADLINEMS',
  'REFRESH',
  'FORCEREFRESH',
  'ALLOWFULLSCAN',
  'NAMES',
  'VIEW',
  'QUERY',
  'SUBFORM',
  'DESCRIPTION',
  'SUFFIX',
  'FILENAME',
  'FILEPATH',
  'FILEURL',
  'FILECONTENT',
  'LOCALPATH',
  'LABEL',
  'DATA',
  'ITEMS',
  'REMARKS',
  'NOTES',
  'DOMAIN',
  'INCLUDEUNAVAILABLE',
  'CHECKBACKEND',
  'DIAGNOSTICS',
  'SECTIONS',
  'FORMS',
  'IDENTITY',
  'CUSTOMERID',
  'PRODUCTID',
  'SUPPLIERID',
  'ORDERNUMBER',
  'PONUMBER',
  'QUANTITY',
  'STATUS',
  'DATEFROM',
  'DATETO',
  'DOCTYPE',
  'CATEGORY',
  'ACTIVE',
]);

const EXPRESSION_KEYS = new Set(['FILTER', 'ORDERBY', 'SELECT', 'QUERY']);

export interface FieldRule {
  entity?: string;
  pattern: string;
}

export function normalizeFieldGrant(raw: string): string {
  const value = raw.trim();
  const dot = value.indexOf('.');
  if (dot > 0) {
    const entity = value.slice(0, dot).toUpperCase();
    const field = value.slice(dot + 1);
    if (field.toLowerCase() === PRESET) return `${entity}.${PRESET}`;
    return `${entity}.${field.toUpperCase()}`;
  }
  if (value.toLowerCase() === PRESET) return PRESET;
  return value.toUpperCase();
}

export function validFieldGrant(raw: string): boolean {
  const value = raw.trim();
  const dot = value.indexOf('.');
  if (dot > 0) {
    const entity = value.slice(0, dot);
    const field = value.slice(dot + 1);
    return /^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(entity) && validPattern(field);
  }
  return validPattern(value);
}

function validPattern(pattern: string): boolean {
  if (pattern.toLowerCase() === PRESET) return true;
  return /^[A-Za-z*][A-Za-z0-9_*]{0,40}$/.test(pattern) && /[A-Za-z]/.test(pattern);
}

export function fieldRulesFromGrants(grants: Grant[]): FieldRule[] {
  const rules: FieldRule[] = [];
  for (const grant of grants) {
    if (grant.scope !== 'field' || grant.effect !== 'deny') continue;
    let entity: string | undefined;
    let pattern = grant.value;
    const dot = pattern.indexOf('.');
    if (dot > 0) {
      entity = pattern.slice(0, dot);
      pattern = pattern.slice(dot + 1);
    }
    const patterns = pattern === PRESET ? PRESET_PATTERNS : [pattern];
    for (const item of patterns) rules.push(entity ? { entity, pattern: item } : { pattern: item });
  }
  return rules;
}

export function fieldHidden(
  field: string,
  entity: string | undefined,
  rules: FieldRule[],
): boolean {
  return rules.some((rule) => {
    if (rule.entity && rule.entity !== entity) return false;
    return patternMatches(field, rule.pattern);
  });
}

/** Hidden globally, or on any screen this call touches. */
export function fieldHiddenFor(field: string, entities: string[], rules: FieldRule[]): boolean {
  if (rules.some((rule) => !rule.entity && patternMatches(field, rule.pattern))) return true;
  return entities.some((entity) =>
    rules.some((rule) => rule.entity === entity && patternMatches(field, rule.pattern)),
  );
}

export function patternMatches(field: string, pattern: string): boolean {
  const name = field.toUpperCase();
  const normalized = pattern.toUpperCase();
  if (normalized.startsWith('*') && normalized.endsWith('*') && normalized.length > 2) {
    return name.includes(normalized.slice(1, -1));
  }
  if (normalized.startsWith('*')) return name.endsWith(normalized.slice(1));
  if (normalized.endsWith('*')) return name.startsWith(normalized.slice(0, -1));
  return name === normalized;
}

export function identifiers(expression: string): string[] {
  return [...expression.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\b/g)]
    .map((match) => match[0].toUpperCase())
    .filter((word) => !ODATA_WORDS.has(word));
}

/**
 * Deny a read that filters, sorts, or selects a hidden field, and a write that sets one.
 * Output redaction is separate and still runs for fields the caller did not name.
 */
export function deniedFieldUse(
  args: unknown,
  entities: string[],
  rules: FieldRule[],
  writing: boolean,
  isLine = false,
): string | undefined {
  if (rules.length === 0) return undefined;
  const line = isLine ? lineScope(args) : undefined;
  if (!line) return walk(args, entities, rules, writing, 0);
  const parent = entities.filter((entity) => entity !== line.subform);
  return (
    walk(line.rest, parent, rules, writing, 0) ?? walk(line.row, [line.subform], rules, writing, 0)
  );
}

/** Line tools write `data` and address `lineKeys` on the sub-form, not on the parent screen. */
function lineScope(
  args: unknown,
): { subform: string; row: unknown[]; rest: Record<string, unknown> } | undefined {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return undefined;
  const { data, lineKeys, ...rest } = args as Record<string, unknown>;
  if (typeof rest.subform !== 'string' || (data === undefined && lineKeys === undefined)) {
    return undefined;
  }
  const subform = formReferences(rest.subform)?.at(-1);
  if (!subform) return undefined;
  return { subform, row: [data, lineKeys], rest };
}

function walk(
  value: unknown,
  entities: string[],
  rules: FieldRule[],
  writing: boolean,
  depth: number,
): string | undefined {
  if (depth > 8 || value == null) return undefined;
  if (typeof value === 'string') {
    return hiddenIdentifier(value, entities, rules);
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = walk(item, entities, rules, writing, depth + 1);
      if (found) return found;
    }
    return undefined;
  }
  if (typeof value !== 'object') return undefined;
  for (const [key, item] of Object.entries(value)) {
    const upper = key.toUpperCase();
    if (EXPRESSION_KEYS.has(upper)) {
      const found = hiddenIdentifier(item, entities, rules);
      if (found) return found;
      continue;
    }
    const childEntities = upper.endsWith('_SUBFORM') ? [...entities, upper] : entities;
    const alias = argumentAlias(upper, entities);
    if (alias && fieldHiddenFor(alias, entities, rules)) return alias;
    if (writing && !CONTROL_KEYS.has(upper) && !upper.endsWith('_SUBFORM')) {
      if (fieldHiddenFor(upper, entities, rules)) return upper;
    }
    const found = walk(item, childEntities, rules, writing, depth + 1);
    if (found) return found;
  }
  return undefined;
}

/**
 * Curated tools rename Priority fields (`salesRep` is `AGENTNAME`).
 * Check the Priority name, not only the argument key.
 */
export function argumentAlias(key: string, entities: string[]): string | undefined {
  if (key === 'SALESREP') return 'AGENTNAME';
  if (key === 'TAXID') return 'WTAXNUM';
  if (key === 'CREDITLIMIT') return 'MAX_CREDIT';
  if (key === 'PARENTCUSTOMERID') return 'PCUSTNAME';
  if (key === 'CATEGORY') return 'FAMILYDES';
  if (key === 'REFERENCE') return 'ORDNAME';
  if (key === 'STATUS') return 'STATDES';
  if (key === 'REMARK') return 'CUSTREMARK';
  if (key === 'REMARKS') return 'DETAILS';
  if (key === 'NAME' && entities.includes('CUSTOMERS')) return 'CUSTDES';
  return undefined;
}

function hiddenIdentifier(
  value: unknown,
  entities: string[],
  rules: FieldRule[],
): string | undefined {
  const texts: string[] = [];
  if (typeof value === 'string') texts.push(value);
  else if (Array.isArray(value)) {
    for (const item of value) if (typeof item === 'string') texts.push(item);
  }
  for (const text of texts) {
    const decoded = decodeRepeated(text);
    if (decoded === null) return 'encoded';
    for (const word of identifiers(decoded)) {
      if (fieldHiddenFor(word, entities, rules)) return word;
    }
  }
  return undefined;
}
