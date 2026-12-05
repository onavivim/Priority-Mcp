import { ACCOUNTING_TOOL_DEFINITIONS, TOOL_DEFINITIONS } from '../lib/capability-definitions.js';
import { FORM_SCHEMA } from '../lib/priority-schema.js';
import { ACCOUNTING_PROBE_FORMS } from '../services/accounting/readiness.js';

/**
 * Forms and expanded subforms a tool reads or writes.
 * Argument-driven tools (generic OData, print, close) do not inherit the probe list:
 * the call's own form is what must be granted. A tool that touches Priority and has
 * neither declared forms nor an argument field is unmapped and denied.
 */
export interface ToolTouch {
  local: boolean;
  forms: string[];
  argumentFields: string[];
  expandFields: string[];
  /** Required when the call does not name forms itself (acct_readiness). */
  defaultForms: string[];
}

const LOCAL = new Set([
  'priority_healthcheck',
  'priority_get_current_user',
  'priority_list_forms',
  'priority_list_entities',
]);

/** These tools name the screen in the call. Probe lists are not an allow-all of every alternative. */
const ARGUMENT_FIELDS: Record<string, { fields: string[]; expand?: string[] }> = {
  priority_query: { fields: ['form'], expand: ['expand'] },
  priority_get_record: { fields: ['form'], expand: ['expand'] },
  priority_create_record: { fields: ['form'] },
  priority_update_record: { fields: ['form'] },
  priority_add_line: { fields: ['form'] },
  priority_update_line: { fields: ['form'] },
  priority_delete_line: { fields: ['form'] },
  priority_describe_form: { fields: ['form'] },
  priority_prepare_query: { fields: ['form'] },
  priority_get_entity_metadata: { fields: ['entity'] },
  priority_get_entity_schema: { fields: ['entity'] },
  priority_execute_odata_query: { fields: ['entity'] },
  priority_upload_attachment: { fields: ['entityType'] },
  priority_list_attachments: { fields: ['entityType'] },
  priority_get_attachment_url: { fields: ['entityType'] },
  priority_print_document: { fields: ['form'] },
  priority_close_invoice: { fields: ['form'] },
  priority_resolve_entity: { fields: ['identity.form'] },
  priority_get_product: { fields: [], expand: ['expand'] },
  priority_get_customer: { fields: [], expand: ['expand'] },
  priority_get_order: { fields: [], expand: ['expand'] },
  acct_readiness: { fields: ['forms'] },
};

/** Subforms and screens the handler always touches beyond the probe list. */
const EXTRA_FORMS: Record<string, string[]> = {
  priority_get_stock_levels: ['PARTBALANCE_SUBFORM'],
  priority_get_order: ['ORDERITEMS_SUBFORM'],
  priority_update_order: ['ORDERITEMS_SUBFORM'],
  priority_create_order: ['ORDERITEMS_SUBFORM'],
  priority_create_purchase_order: ['PORDERITEMS_SUBFORM'],
  priority_get_purchase_order: ['PORDERITEMS_SUBFORM'],
  priority_create_invoice: ['AINVOICEITEMS_SUBFORM'],
  priority_get_invoice: ['AINVOICEITEMS_SUBFORM'],
  priority_create_credit_memo: ['AINVOICEITEMS_SUBFORM'],
  priority_get_customer_contacts: ['CUSTPERSONNEL_SUBFORM'],
  priority_customer_ledger: ['ACCOUNTS_RECEIVABLE'],
  impfile_get: ['IMPFILEITEMS_SUBFORM'],
};

const KNOWN = new Map(
  [...TOOL_DEFINITIONS, ...ACCOUNTING_TOOL_DEFINITIONS].map((tool) => [tool.name, tool]),
);

export function toolTouch(name: string): ToolTouch {
  if (LOCAL.has(name)) {
    return { local: true, forms: [], argumentFields: [], expandFields: [], defaultForms: [] };
  }
  const argument = ARGUMENT_FIELDS[name];
  const definition = KNOWN.get(name);
  const extra = EXTRA_FORMS[name] ?? [];
  if (argument) {
    const defaults = name === 'acct_readiness' ? [...ACCOUNTING_PROBE_FORMS] : [];
    const fixed =
      argument.fields.length === 0 && definition
        ? unique([...(definition.requiredForms ?? []), ...extra])
        : extra;
    return {
      local: false,
      forms: fixed,
      argumentFields: argument.fields,
      expandFields: argument.expand ?? [],
      defaultForms: defaults,
    };
  }
  if (!definition) {
    return { local: false, forms: extra, argumentFields: [], expandFields: [], defaultForms: [] };
  }
  return {
    local: false,
    forms: unique([...definition.requiredForms, ...extra]),
    argumentFields: [],
    expandFields: [],
    defaultForms: [],
  };
}

export function entitiesForCall(
  name: string,
  args: unknown,
  listOnly: boolean,
): { entities: string[]; unmapped: boolean; needsArgument: boolean } {
  if (name === 'priority_get_capabilities') {
    const refresh = Boolean(valueAt(args, 'refresh') || valueAt(args, 'forceRefresh'));
    if (!refresh || listOnly) {
      return { entities: [], unmapped: false, needsArgument: false };
    }
    return { entities: ['*'], unmapped: false, needsArgument: false };
  }
  const touch = toolTouch(name);
  if (touch.local) return { entities: [], unmapped: false, needsArgument: false };
  const named = readFields(touch.argumentFields, args);
  const expands = readFields(touch.expandFields, args);
  const writtenSubforms = subformKeys(args);
  if (listOnly) {
    const entities = unique([...touch.forms, ...touch.defaultForms]);
    const unmapped =
      entities.length === 0 && touch.argumentFields.length === 0 && touch.defaultForms.length === 0;
    return { entities, unmapped, needsArgument: false };
  }
  if (
    touch.argumentFields.length > 0 &&
    named.length === 0 &&
    touch.defaultForms.length === 0 &&
    touch.forms.length === 0
  ) {
    return { entities: [], unmapped: false, needsArgument: true };
  }
  const chosen = named.length > 0 ? named : touch.defaultForms;
  const entities = unique([...touch.forms, ...chosen, ...expands, ...writtenSubforms]);
  const unmapped =
    touch.forms.length === 0 &&
    touch.argumentFields.length === 0 &&
    touch.defaultForms.length === 0 &&
    entities.length === 0;
  return { entities, unmapped, needsArgument: false };
}

export function knownForms(): string[] {
  const names = new Set<string>(Object.keys(FORM_SCHEMA));
  for (const tool of KNOWN.keys()) {
    for (const form of toolTouch(tool).forms) names.add(form);
    for (const form of toolTouch(tool).defaultForms) names.add(form);
  }
  for (const extra of Object.values(EXTRA_FORMS)) {
    for (const form of extra) names.add(form);
  }
  for (const schema of Object.values(FORM_SCHEMA)) {
    if (schema.lineSubform) names.add(schema.lineSubform);
  }
  return [...names].sort();
}

export function knownFields(form?: string): string[] {
  const names = new Set<string>(['PRICE', 'TOTPRICE', 'QPRICE', 'COST', 'UCOST', 'COSTQUANT']);
  const schemas = form
    ? [FORM_SCHEMA[form.toUpperCase()]].filter(Boolean)
    : Object.values(FORM_SCHEMA);
  for (const schema of schemas) {
    for (const field of schema.defaultSelect ?? []) names.add(field);
    for (const field of schema.searchFields ?? []) names.add(field);
    for (const field of schema.key ?? []) names.add(field);
    if (schema.dateField) names.add(schema.dateField);
    if (schema.nameField) names.add(schema.nameField);
    if (schema.lineSubform) names.add(schema.lineSubform);
  }
  return [...names].sort();
}

function readFields(paths: string[], args: unknown): string[] {
  const found: string[] = [];
  for (const path of paths) {
    const value = valueAt(args, path);
    collectNames(value, found);
  }
  return found;
}

function collectNames(value: unknown, found: string[]) {
  if (typeof value === 'string' && value.trim()) found.push(value.trim().toUpperCase());
  else if (Array.isArray(value)) {
    for (const item of value) collectNames(item, found);
  }
}

function subformKeys(value: unknown, found: string[] = [], depth = 0): string[] {
  if (depth > 6 || !value || typeof value !== 'object') return found;
  if (Array.isArray(value)) {
    for (const item of value) subformKeys(item, found, depth + 1);
    return found;
  }
  for (const [key, item] of Object.entries(value)) {
    if (key.toUpperCase().endsWith('_SUBFORM')) found.push(key.toUpperCase());
    subformKeys(item, found, depth + 1);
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

function unique(values: string[]): string[] {
  return [...new Set(values.map((value) => value.toUpperCase()))];
}
