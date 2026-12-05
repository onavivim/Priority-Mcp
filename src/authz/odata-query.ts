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
]);
const SYSTEM_SEGMENTS = new Set(['$COUNT', '$VALUE', '$REF']);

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
  const decoded = decodeRepeated(raw.trim());
  if (decoded === null || decoded.includes('%')) return null;
  const text = decoded.trim();
  if (!text) return null;
  if (!text.includes('/') && !text.includes('(') && !text.includes(',')) {
    const name = canonicalizeFormName(text);
    return name ? [name] : null;
  }
  const forms: string[] = [];
  const segments = splitOutside(text, '/');
  if (!segments) return null;
  for (const segment of segments) {
    const piece = segment.trim();
    if (!piece) return null;
    const upper = piece.toUpperCase();
    if (SYSTEM_SEGMENTS.has(upper)) continue;
    const open = piece.indexOf('(');
    const namePart = open === -1 ? piece : piece.slice(0, open);
    const name = canonicalizeFormName(namePart);
    if (!name) return null;
    if (open !== -1) {
      if (!piece.endsWith(')') || piece.slice(open).includes('/')) return null;
    }
    forms.push(name);
  }
  return forms.length ? forms : null;
}

export function prepareRawOData(
  entity: string | undefined,
  query: string | undefined,
  key: string | undefined,
): PreparedOData | RejectedOData {
  if (!entity || !entity.trim()) return { ok: false, detail: 'missing entity' };
  const forms = formReferences(entity);
  if (!forms) return { ok: false, detail: 'entity' };
  const fields: FieldRef[] = [];
  let root = forms[0];
  const extraForms = forms.slice(1);
  if (key?.trim() && /[/%()]/.test(key)) {
    const parsed = formReferences(key);
    if (!parsed) return { ok: false, detail: 'key' };
    extraForms.push(...parsed);
  }
  let parsedQuery = '';
  if (query?.trim()) {
    const decoded = decodeRepeated(query.trim().replace(/^\?/, '?'));
    if (decoded === null || decoded.includes('#')) {
      return { ok: false, detail: 'query' };
    }
    const body = decoded.startsWith('?') ? decoded.slice(1) : decoded;
    const built = parseQuery(body, root, extraForms, fields);
    if (!built) return { ok: false, detail: 'query' };
    parsedQuery = built;
    root = forms[0];
  }
  for (const form of extraForms) {
    if (!forms.includes(form)) forms.push(form);
  }
  const expandFromPath = extraForms.filter((form) => !queryMentionsExpand(parsedQuery, form));
  if (expandFromPath.length) {
    const extra = `$expand=${expandFromPath.join(',')}`;
    parsedQuery = parsedQuery ? `${parsedQuery}&${extra}` : extra;
  }
  return {
    ok: true,
    entity: forms[0],
    query: parsedQuery ? `?${parsedQuery}` : undefined,
    forms: [...new Set(forms)],
    fields,
  };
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
): string | null {
  if (!body) return '';
  const pairs = splitOutside(body, '&');
  if (!pairs) return null;
  const parts: string[] = [];
  for (const pair of pairs) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    if (eq <= 0) return null;
    const key = pair.slice(0, eq).trim().toLowerCase();
    const value = pair.slice(eq + 1).trim();
    if (!QUERY_KEYS.has(key)) return null;
    if (key === '$select') {
      const names = parseSelect(value, root, forms, fields);
      if (!names) return null;
      parts.push(`$select=${names.join(',')}`);
    } else if (key === '$filter') {
      if (!parseExpression(value, root, fields)) return null;
      if (value.includes('&') || value.includes('?')) return null;
      parts.push(`$filter=${value}`);
    } else if (key === '$orderby') {
      const clause = parseOrderby(value, root, fields);
      if (!clause) return null;
      parts.push(`$orderby=${clause}`);
    } else if (key === '$expand') {
      const clause = parseExpand(value, forms, fields);
      if (!clause) return null;
      parts.push(`$expand=${clause}`);
    } else if (key === '$apply' || key === '$search') {
      if (!parseExpression(value, root, fields)) return null;
      if (/[/?#]/.test(value)) return null;
      parts.push(`${key}=${value}`);
    } else if (key === '$top' || key === '$skip') {
      if (!/^\d+$/.test(value)) return null;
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

function parseOrderby(value: string, entity: string, fields: FieldRef[]): string | null {
  const items = splitOutside(value, ',');
  if (!items) return null;
  const clauses: string[] = [];
  for (const item of items) {
    const bits = item.trim().split(/\s+/);
    if (bits.length === 0 || bits.length > 2) return null;
    const field = bits[0].toUpperCase();
    if (!FIELD_NAME.test(field)) return null;
    fields.push({ entity, name: field });
    const dir = bits[1]?.toLowerCase();
    if (dir && dir !== 'asc' && dir !== 'desc') return null;
    clauses.push(dir ? `${field} ${dir}` : field);
  }
  return clauses.join(',');
}

function parseExpression(value: string, entity: string, fields: FieldRef[]): boolean {
  if (!splitOutside(value, ',') && value.includes(',')) return false;
  let depth = 0;
  for (const ch of value) {
    if (ch === '(') depth++;
    else if (ch === ')') {
      if (depth === 0) return false;
      depth--;
    }
  }
  if (depth !== 0) return false;
  for (const word of identifiersOutsideQuotes(value)) {
    if (ODATA_WORDS.has(word) || !FIELD_NAME.test(word)) continue;
    fields.push({ entity, name: word });
  }
  return true;
}

function parseExpand(value: string, forms: string[], fields: FieldRef[]): string | null {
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
    for (const option of options) {
      const eq = option.indexOf('=');
      if (eq <= 0) return null;
      const key = option.slice(0, eq).trim().toLowerCase();
      const raw = option.slice(eq + 1).trim();
      if (key === '$select') {
        const names = parseSelect(raw, name, forms, fields);
        if (!names) return null;
        builtOptions.push(`$select=${names.join(',')}`);
      } else if (key === '$filter' || key === '$apply' || key === '$search') {
        if (!parseExpression(raw, name, fields)) return null;
        builtOptions.push(`${key}=${raw}`);
      } else if (key === '$orderby') {
        const clause = parseOrderby(raw, name, fields);
        if (!clause) return null;
        builtOptions.push(`$orderby=${clause}`);
      } else if (key === '$expand') {
        const nested = parseExpand(raw, forms, fields);
        if (!nested) return null;
        builtOptions.push(`$expand=${nested}`);
      } else if (key === '$top' || key === '$skip') {
        if (!/^\d+$/.test(raw)) return null;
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
  let current = '';
  for (const ch of input) {
    if (ch === '(') depth++;
    else if (ch === ')') {
      if (depth === 0) return null;
      depth--;
    }
    if (ch === sep && depth === 0) {
      parts.push(current);
      current = '';
    } else current += ch;
  }
  if (depth !== 0) return null;
  parts.push(current);
  return parts;
}
