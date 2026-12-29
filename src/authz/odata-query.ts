/**
 * Canonical Priority screen names and raw OData authorization.
 * Decode percent-encoding until stable, then accept only a strict form-name shape.
 * Anything that still looks encoded, or that cannot be parsed, is rejected.
 */

const FORM_NAME = /^[A-Z][A-Z0-9_]{0,64}$/;
const FIELD_NAME = /^[A-Z][A-Z0-9_]{0,64}$/;
const QUERY_KEYS = new Set([
  '$select',
  '$filter',
  '$orderby',
  '$expand',
  '$top',
  '$skip',
  '$count',
  '$apply',
  '$search',
]);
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
  'ASC',
  'DESC',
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
  'GROUPBY',
  'AGGREGATE',
  'SUM',
  'AVERAGE',
  'MIN',
  'MAX',
  'COUNTDISTINCT',
  'WITH',
  'AS',
  'FILTER',
  'COMPUTE',
  'ANY',
  'ALL',
  'EXPAND',
]);
const SYSTEM_SEGMENTS = new Set(['$COUNT', '$VALUE', '$REF']);
/** Same ceiling as priority_query's `top`. */
export const MAX_TOP = 1000;
const MAX_EXPAND_DEPTH = 2;

export interface FieldRef {
  entity: string;
  name: string;
}

export interface PreparedOData {
  ok: true;
  entity: string;
  key?: string;
  query?: string;
  forms: string[];
  fields: FieldRef[];
  /** True when the canonical query contains $search, including inside $expand. */
  searches: boolean;
  /** Top-level options in the canonical query, such as `$select`. */
  options: string[];
}

export interface RejectedOData {
  ok: false;
  detail: string;
}

export function decodeRepeated(input: string): string | null {
  let current = input;
  for (let i = 0; i < 6; i++) {
    if (!/%[0-9A-Fa-f]{2}/.test(current)) return current;
    const next = current.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
    if (next === current) return null;
    current = next;
  }
  return /%[0-9A-Fa-f]{2}/.test(current) ? null : current;
}

/** A single Priority form or subform name. Null means reject the call. */
export function canonicalizeFormName(raw: string): string | null {
  const decoded = decodeRepeated(raw.trim());
  if (decoded === null) return null;
  if (decoded.includes('%') || decoded.includes('/') || decoded.includes('(')) return null;
  const name = decoded.trim().toUpperCase();
  if (!FORM_NAME.test(name)) return null;
  return name;
}

/**
 * Entity argument, expand item, or resource path.
 * `CUSTOMERS('X')/SUBFORM` and `%43USTOMERS` both become canonical form names.
 */
export function formReferences(raw: string): string[] | null {
  return parseEntityPath(raw)?.forms ?? null;
}

/**
 * `CUSTOMERS('C1')/SUBFORM` keeps the key. A later segment that also has a key,
 * or a key that is not a simple quoted string or number, is rejected.
 */
export function parseEntityPath(raw: string): { forms: string[]; key?: string } | null {
  const decoded = decodeRepeated(raw.trim());
  if (decoded === null || barePercent(decoded) || nonAsciiOutside(decoded)) return null;
  const text = decoded.trim();
  if (!text) return null;
  if (!text.includes('/') && !text.includes('(') && !text.includes(',')) {
    const name = canonicalizeFormName(text);
    return name ? { forms: [name] } : null;
  }
  const segments = splitOutside(text, '/');
  if (!segments) return null;
  const forms: string[] = [];
  let key: string | undefined;
  for (let index = 0; index < segments.length; index++) {
    const piece = segments[index]?.trim() ?? '';
    if (!piece) return null;
    const upper = piece.toUpperCase();
    if (SYSTEM_SEGMENTS.has(upper)) continue;
    const open = piece.indexOf('(');
    const namePart = open === -1 ? piece : piece.slice(0, open);
    const name = canonicalizeFormName(namePart);
    if (!name) return null;
    if (open !== -1) {
      if (!piece.endsWith(')')) return null;
      if (index !== 0 || key !== undefined) return null;
      const simple = simpleKey(piece.slice(open + 1, -1).trim());
      if (simple === null) return null;
      key = simple;
    }
    forms.push(name);
  }
  return forms.length ? { forms, ...(key !== undefined ? { key } : {}) } : null;
}

/** Expand item, including nested `$expand` / `$select` / `$filter`. Bare names stay valid. */
export function describeExpand(
  raw: string,
): { forms: string[]; fields: FieldRef[]; searches: boolean } | null {
  if (raw !== raw.trim()) return null;
  if (!raw.includes('(')) {
    const path = parseEntityPath(raw);
    return path ? { forms: path.forms, fields: [], searches: false } : null;
  }
  const forms: string[] = [];
  const fields: FieldRef[] = [];
  const flags: QueryFlags = { searches: false, options: [] };
  if (!parseExpand(raw, forms, fields, flags)) return null;
  return { forms, fields, searches: flags.searches };
}

const CLAUSE_KEYS = new Set(['FILTER', 'SELECT', 'ORDERBY']);

/** Filter, select, and orderby arguments on any tool, including navigation paths. */
export function describeCallClauses(
  args: unknown,
  entity: string,
): { forms: string[]; fields: FieldRef[] } | null {
  const forms: string[] = [];
  const fields: FieldRef[] = [];
  const walk = (value: unknown, depth: number): boolean => {
    if (depth > 8 || value == null || typeof value !== 'object') return true;
    if (Array.isArray(value)) return value.every((item) => walk(item, depth + 1));
    for (const [key, item] of Object.entries(value)) {
      const upper = key.toUpperCase();
      if (!CLAUSE_KEYS.has(upper)) {
        if (!walk(item, depth + 1)) return false;
        continue;
      }
      const texts =
        typeof item === 'string'
          ? [item]
          : Array.isArray(item)
            ? item.filter((entry): entry is string => typeof entry === 'string')
            : [];
      for (const text of texts) {
        if (!text.trim()) continue;
        if (upper === 'FILTER') {
          if (!parseExpression(text, entity, forms, fields)) return false;
        } else if (upper === 'SELECT') {
          if (!parseSelect(text, entity, forms, fields)) return false;
        } else if (!parseOrderby(text, entity, forms, fields)) return false;
      }
    }
    return true;
  };
  if (!walk(args, 0)) return null;
  return { forms, fields };
}

export function prepareRawOData(
  entity: string | undefined,
  query: string | undefined,
  key: string | undefined,
): PreparedOData | RejectedOData {
  if (!entity || !entity.trim()) return { ok: false, detail: 'missing entity' };
  const path = parseEntityPath(entity);
  if (!path) return { ok: false, detail: 'entity' };
  const forms = [...path.forms];
  const fields: FieldRef[] = [];
  let root = forms[0];
  const extraForms = forms.slice(1);
  let recordKey = path.key;
  if (key?.trim()) {
    if (/[/%()]/.test(key)) {
      const parsed = parseEntityPath(key);
      if (!parsed) return { ok: false, detail: 'key' };
      extraForms.push(...parsed.forms);
      if (parsed.key) recordKey = parsed.key;
    } else if (recordKey && recordKey !== key) {
      return { ok: false, detail: 'key' };
    } else recordKey = key;
  }
  let parsedQuery = '';
  const flags: QueryFlags = { searches: false, options: [] };
  if (query !== undefined && query !== '') {
    if (query !== query.trim() || query.includes('#')) return { ok: false, detail: 'query' };
    const body = query.startsWith('?') ? query.slice(1) : query;
    if (body !== body.trim()) return { ok: false, detail: 'query' };
    const built = parseQuery(body, root, extraForms, fields, flags);
    if (built === null) return { ok: false, detail: flags.rejected ?? 'query' };
    parsedQuery = built;
    root = forms[0];
  }
  for (const form of extraForms) {
    if (!forms.includes(form)) forms.push(form);
  }
  const expandFromPath = extraForms.filter((form) => !queryMentionsExpand(parsedQuery, form));
  if (expandFromPath.length) {
    if (!flags.options.includes('$expand')) flags.options.push('$expand');
    const extra = `$expand=${encodeURIComponent(expandFromPath.join(','))}`;
    parsedQuery = parsedQuery ? `${parsedQuery}&${extra}` : extra;
  }
  return {
    ok: true,
    entity: forms[0],
    ...(recordKey !== undefined ? { key: recordKey } : {}),
    query: parsedQuery ? `?${parsedQuery}` : undefined,
    forms: [...new Set(forms)],
    fields,
    searches: flags.searches,
    options: flags.options,
  };
}

interface QueryFlags {
  searches: boolean;
  options: string[];
  /** Why the query was refused, when a limit rather than a parse error refused it. */
  rejected?: string;
}

function topWithinLimit(key: string, value: string, flags: QueryFlags): boolean {
  if (!/^\d+$/.test(value)) return false;
  if (key === '$top' && Number(value) > MAX_TOP) {
    flags.rejected = `$top exceeds ${MAX_TOP}`;
    return false;
  }
  return true;
}

/** A system option name. Encoded, repeated, or padded keys are rejected. */
function optionKey(rawKey: string): string | null {
  if (rawKey !== rawKey.trim() || rawKey.includes('%') || /\s/.test(rawKey)) return null;
  const decoded = decodeRepeated(rawKey);
  if (decoded === null || decoded.toLowerCase() !== rawKey.toLowerCase()) return null;
  return rawKey.toLowerCase();
}

/**
 * Decode a query value as UTF-8. Byte-wise decoding turns Hebrew `%D7%A1` into Latin-1, and a
 * later encodeURIComponent double-encodes it (`%25D7`). The option key is not decoded here.
 */
function decodeQueryText(raw: string): string | null {
  let current = raw;
  for (let i = 0; i < 6; i++) {
    if (!/%[0-9A-Fa-f]{2}/.test(current)) return current;
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      return null;
    }
    if (next === current) return null;
    current = next;
  }
  return /%[0-9A-Fa-f]{2}/.test(current) ? null : current;
}

function optionValue(raw: string): string | null {
  if (raw !== raw.trim()) return null;
  const decoded = decodeQueryText(raw);
  if (
    decoded === null ||
    decoded.includes('#') ||
    barePercent(decoded) ||
    nonAsciiOutside(decoded)
  ) {
    return null;
  }
  return decoded;
}

function queryMentionsExpand(query: string, form: string): boolean {
  return (
    query.toUpperCase().includes(`$EXPAND=${form}`) || query.toUpperCase().includes(`,${form}`)
  );
}

function parseQuery(
  body: string,
  root: string,
  forms: string[],
  fields: FieldRef[],
  flags: QueryFlags,
): string | null {
  if (!body) return '';
  if (body !== body.trim()) return null;
  const pairs = splitOutside(body, '&');
  if (!pairs) return null;
  const parts: string[] = [];
  const seen = new Set<string>();
  for (const pair of pairs) {
    if (!pair) return null;
    const eq = pair.indexOf('=');
    if (eq <= 0) return null;
    const key = optionKey(pair.slice(0, eq));
    const rawPiece = pair.slice(eq + 1);
    if (!key || rawPiece !== rawPiece.trim() || !QUERY_KEYS.has(key) || seen.has(key)) return null;
    seen.add(key);
    flags.options.push(key);
    if (key === '$search') flags.searches = true;
    if (key === '$expand') {
      const clause = parseExpand(rawPiece, forms, fields, flags);
      if (!clause) return null;
      parts.push(`$expand=${encodeURIComponent(clause)}`);
      continue;
    }
    const value = optionValue(rawPiece);
    if (value === null) return null;
    if (key === '$select') {
      const names = parseSelect(value, root, forms, fields);
      if (!names) return null;
      parts.push(`$select=${encodeURIComponent(names.join(','))}`);
    } else if (key === '$filter') {
      if (!parseExpression(value, root, forms, fields)) return null;
      parts.push(`$filter=${encodeURIComponent(value)}`);
    } else if (key === '$orderby') {
      const clause = parseOrderby(value, root, forms, fields);
      if (!clause) return null;
      parts.push(`$orderby=${encodeURIComponent(clause)}`);
    } else if (key === '$apply' || key === '$search') {
      if (key === '$apply' && !allowedApply(value)) return null;
      if (!parseExpression(value, root, forms, fields)) return null;
      parts.push(`${key}=${encodeURIComponent(value)}`);
    } else if (key === '$top' || key === '$skip') {
      if (!topWithinLimit(key, value, flags)) return null;
      parts.push(`${key}=${value}`);
    } else if (key === '$count') {
      if (value !== 'true' && value !== 'false') return null;
      parts.push(`$count=${value}`);
    }
  }
  return parts.join('&');
}

function parseSelect(
  value: string,
  entity: string,
  forms: string[],
  fields: FieldRef[],
): string[] | null {
  const items = splitOutside(value, ',');
  if (!items || items.length === 0) return null;
  const names: string[] = [];
  for (const item of items) {
    const piece = item.trim();
    if (piece === '*') {
      names.push('*');
      continue;
    }
    const segments = piece.split('/');
    let fieldEntity = entity;
    if (segments.length > 1) {
      const nav: string[] = [];
      for (const segment of segments.slice(0, -1)) {
        const form = canonicalizeFormName(segment);
        if (!form) return null;
        forms.push(form);
        nav.push(form);
        fieldEntity = form;
      }
      const field = segments[segments.length - 1]?.trim().toUpperCase() ?? '';
      if (!FIELD_NAME.test(field)) return null;
      fields.push({ entity: fieldEntity, name: field });
      names.push(`${nav.join('/')}/${field}`);
      continue;
    }
    const field = piece.toUpperCase();
    if (!FIELD_NAME.test(field)) return null;
    fields.push({ entity, name: field });
    names.push(field);
  }
  return names;
}

function parseOrderby(
  value: string,
  entity: string,
  forms: string[],
  fields: FieldRef[],
): string | null {
  const items = splitOutside(value, ',');
  if (!items) return null;
  const clauses: string[] = [];
  for (const item of items) {
    const bits = item.trim().split(/\s+/);
    if (bits.length === 0 || bits.length > 2) return null;
    const path = bits[0]?.split('/') ?? [];
    if (path.length === 0 || path.some((segment) => !segment)) return null;
    let fieldEntity = entity;
    if (path.length > 1) {
      for (const segment of path.slice(0, -1)) {
        const form = canonicalizeFormName(segment);
        if (!form) return null;
        forms.push(form);
        fieldEntity = form;
      }
    }
    const field = path[path.length - 1]?.toUpperCase() ?? '';
    if (!FIELD_NAME.test(field)) return null;
    fields.push({ entity: fieldEntity, name: field });
    const dir = bits[1]?.toLowerCase();
    if (dir && dir !== 'asc' && dir !== 'desc') return null;
    const canon = path.length > 1 ? `${path.slice(0, -1).join('/')}/${field}` : field;
    clauses.push(dir ? `${canon} ${dir}` : canon);
  }
  return clauses.join(',');
}

const APPLY_TRANSFORMS = new Set(['filter', 'groupby', 'aggregate', 'expand', 'compute']);
const LAMBDA_NAME = /^[a-z][a-z0-9]{0,5}$/;
/**
 * A complete unquoted OData datetime literal, only at an identifier boundary.
 * `X2026-03-01T00:00:00Z` stays intact so its colons are not masked out of a larger name.
 */
const ISO_8601_LITERAL =
  /(?<![A-Za-z0-9_])\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?(?![A-Za-z0-9_])/g;

/** Hide colons that belong to a full timestamp so they are not read as lambda operators. */
function maskIsoTimestamps(value: string): string {
  return value.replace(ISO_8601_LITERAL, '0');
}

function allowedApply(value: string): boolean {
  const first = tokenize(value).find((token) => /^[A-Za-z]/.test(token));
  return Boolean(first && APPLY_TRANSFORMS.has(first.toLowerCase()));
}

function parseExpression(
  value: string,
  entity: string,
  forms: string[],
  fields: FieldRef[],
): boolean {
  const pieces = splitOutside(value, ';');
  if (!pieces || pieces.length !== 1) return false;
  if (nonAsciiOutside(value)) return false;
  const tokens = tokenize(maskIsoTimestamps(value));
  const scopes: Array<{ name: string; depth: number }> = [];
  let depth = 0;
  let nav = entity;
  let expectForm = false;
  const inScope = (name: string) =>
    scopes.some((scope) => scope.name === name && scope.depth <= depth);
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    if (!token) continue;
    if (token === '(') {
      depth++;
      continue;
    }
    if (token === ')') {
      depth = Math.max(0, depth - 1);
      while (scopes.length && scopes[scopes.length - 1].depth > depth) scopes.pop();
      if (depth === 0) nav = entity;
      continue;
    }
    if (token === '/' || token === ':' || token === ',') continue;
    const word = token.toUpperCase();
    const next = tokens[index + 1];
    if ((word === 'EXPAND' || word === 'AGGREGATE') && next === '(') {
      expectForm = word === 'EXPAND';
      continue;
    }
    if (next === ':') {
      if (!LAMBDA_NAME.test(token)) return false;
      scopes.push({ name: token, depth });
      continue;
    }
    if (inScope(token)) continue;
    if (next === '(' && FORM_NAME.test(word) && !ODATA_WORDS.has(word)) {
      forms.push(word);
      nav = word;
      continue;
    }
    const navigation = next === '/' && word.length > 1;
    if (expectForm || navigation) {
      if (!FORM_NAME.test(word)) return false;
      forms.push(word);
      nav = word;
      expectForm = false;
      continue;
    }
    if (ODATA_WORDS.has(word) || !FIELD_NAME.test(word)) continue;
    fields.push({ entity: nav, name: word });
  }
  return true;
}

function tokenize(value: string): string[] {
  const tokens: string[] = [];
  let quoted = false;
  let current = '';
  const flush = () => {
    if (current) tokens.push(current);
    current = '';
  };
  for (let index = 0; index < value.length; index++) {
    const ch = value[index] ?? '';
    if (ch === "'") {
      if (quoted && value[index + 1] === "'") {
        index++;
        continue;
      }
      quoted = !quoted;
      continue;
    }
    if (quoted) continue;
    if (/[A-Za-z0-9_]/.test(ch)) {
      current += ch;
      continue;
    }
    flush();
    if (ch === '(' || ch === ')' || ch === '/' || ch === ':' || ch === ',') tokens.push(ch);
  }
  flush();
  return tokens;
}

function parseExpand(
  value: string,
  forms: string[],
  fields: FieldRef[],
  flags: QueryFlags,
  depth = 1,
): string | null {
  if (depth > MAX_EXPAND_DEPTH) {
    flags.rejected = `$expand nested deeper than ${MAX_EXPAND_DEPTH} levels`;
    return null;
  }
  const items = splitOutside(value, ',');
  if (!items || items.some((item) => !item.trim())) return null;
  const rebuilt: string[] = [];
  for (const item of items) {
    const open = item.indexOf('(');
    const namePart = (open === -1 ? item : item.slice(0, open)).trim();
    const refs = formReferences(namePart);
    if (!refs || refs.length !== 1) return null;
    const name = refs[0];
    forms.push(name);
    if (open === -1) {
      rebuilt.push(name);
      continue;
    }
    if (!item.trim().endsWith(')')) return null;
    const inner = item.slice(open + 1, item.lastIndexOf(')'));
    const options = splitOutside(inner, ';');
    if (!options) return null;
    const builtOptions: string[] = [];
    const seen = new Set<string>();
    for (const option of options) {
      const eq = option.indexOf('=');
      if (eq <= 0) return null;
      const key = optionKey(option.slice(0, eq));
      const rawPiece = option.slice(eq + 1);
      if (!key || rawPiece !== rawPiece.trim() || !QUERY_KEYS.has(key) || seen.has(key))
        return null;
      seen.add(key);
      if (key === '$search') flags.searches = true;
      if (key === '$expand') {
        const nested = parseExpand(rawPiece, forms, fields, flags, depth + 1);
        if (!nested) return null;
        builtOptions.push(`$expand=${nested}`);
        continue;
      }
      const raw = optionValue(rawPiece);
      if (raw === null) return null;
      if (key === '$select') {
        const names = parseSelect(raw, name, forms, fields);
        if (!names) return null;
        builtOptions.push(`$select=${names.join(',')}`);
      } else if (key === '$filter' || key === '$apply' || key === '$search') {
        if (!parseExpression(raw, name, forms, fields)) return null;
        builtOptions.push(`${key}=${raw}`);
      } else if (key === '$orderby') {
        const clause = parseOrderby(raw, name, forms, fields);
        if (!clause) return null;
        builtOptions.push(`$orderby=${clause}`);
      } else if (key === '$top' || key === '$skip') {
        if (!topWithinLimit(key, raw, flags)) return null;
        builtOptions.push(`${key}=${raw}`);
      } else if (key === '$count') {
        if (raw !== 'true' && raw !== 'false') return null;
        builtOptions.push(`$count=${raw}`);
      } else return null;
    }
    rebuilt.push(`${name}(${builtOptions.join(';')})`);
  }
  return rebuilt.join(',');
}

function identifiersOutsideQuotes(text: string): string[] {
  let bare = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'") {
      if (quoted && text[i + 1] === "'") {
        i++;
        continue;
      }
      quoted = !quoted;
      bare += ' ';
      continue;
    }
    bare += quoted ? ' ' : ch;
  }
  return [...bare.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\b/g)].map((match) => match[0].toUpperCase());
}

function splitOutside(input: string, sep: string): string[] | null {
  const parts: string[] = [];
  let depth = 0;
  let quoted = false;
  let current = '';
  for (let index = 0; index < input.length; index++) {
    const ch = input[index] ?? '';
    if (ch === "'") {
      if (quoted && input[index + 1] === "'") {
        current += "''";
        index++;
        continue;
      }
      quoted = !quoted;
      current += ch;
      continue;
    }
    if (!quoted) {
      if (ch === '(') depth++;
      else if (ch === ')') {
        if (depth === 0) return null;
        depth--;
      }
      if (ch === sep && depth === 0) {
        parts.push(current);
        current = '';
        continue;
      }
    }
    current += ch;
  }
  if (quoted || depth !== 0) return null;
  parts.push(current);
  return parts;
}

function barePercent(text: string): boolean {
  return scanOutsideQuotes(text, (ch) => ch === '%');
}

function nonAsciiOutside(text: string): boolean {
  return scanOutsideQuotes(text, (ch) => ch.charCodeAt(0) > 0x7f);
}

function scanOutsideQuotes(text: string, hit: (ch: string) => boolean): boolean {
  let quoted = false;
  for (let index = 0; index < text.length; index++) {
    const ch = text[index] ?? '';
    if (ch === "'") {
      if (quoted && text[index + 1] === "'") {
        index++;
        continue;
      }
      quoted = !quoted;
      continue;
    }
    if (!quoted && hit(ch)) return true;
  }
  return false;
}

function simpleKey(inner: string): string | null {
  const quoted = inner.match(/^'([^']*)'$/);
  if (quoted) return quoted[1] ? quoted[1] : null;
  if (/^\d+$/.test(inner)) return inner;
  return null;
}
