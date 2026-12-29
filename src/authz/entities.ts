import { ACCOUNTING_TOOL_DEFINITIONS, TOOL_DEFINITIONS } from '../lib/capability-definitions.js';
import { FORM_SCHEMA } from '../lib/priority-schema.js';
import { ACCOUNTING_PROBE_FORMS } from '../services/accounting/readiness.js';
import {
  type FieldRef,
  describeCallClauses,
  describeExpand,
  formReferences,
  prepareRawOData,
} from './odata-query.js';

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
  priority_add_line: { fields: ['form'], expand: ['subform'] },
  priority_update_line: { fields: ['form'], expand: ['subform'] },
  priority_delete_line: { fields: ['form'], expand: ['subform'] },
  priority_describe_form: { fields: ['form'] },
  priority_prepare_query: { fields: ['form'] },
  priority_get_entity_metadata: { fields: ['entity'] },
  priority_get_entity_schema: { fields: ['entity'] },
  priority_execute_odata_query: { fields: ['entity'] },
  priority_upload_attachment: { fields: ['entityType'], expand: ['subform'] },
  priority_list_attachments: { fields: ['entityType'], expand: ['subform'] },
  priority_get_attachment_url: { fields: ['entityType'], expand: ['subform'] },
  priority_print_document: { fields: ['form'] },
  priority_close_invoice: { fields: ['form'] },
  priority_resolve_entity: { fields: [] },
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
  priority_ar_open_items: ['OBLIGO_FNCITEMS_SUBFORM', 'CUSTOMERS'],
  priority_customer_receipts_cheques: ['TPAYMENT_SUBFORM', 'TPAYMENT2_SUBFORM'],
  impfile_get: [
    'IMPFILEINV_SUBFORM',
    'MANIVDUTIES_SUBFORM',
    'MANIVPARTS2_SUBFORM',
    'EXPIVDUTIES_SUBFORM',
    'IMPFILECUSTOMS_SUBFORM',
    'IMPFILEITEMS_SUBFORM',
    'IMPFILEPORDI_SUBFORM',
  ],
  impfile_link_invoice: ['IMPFILEIV', 'IMPFILEIVS_SUBFORM'],
  pinvoice_create: ['PORDERITEMS_SUBFORM'],
  impfile_run_calc_guide: ['IMPFILECUSTOMS_SUBFORM'],
  bonded_receipt: ['IMPFILEITEMS_SUBFORM', 'TRANSORDER_P_SUBFORM'],
  bonded_release_draft: ['TRANSORDER_J_SUBFORM', 'TRANSIMPFILE_SUBFORM'],
  bonded_line_costs_guide: ['TRANSORDER_J_SUBFORM', 'TRANSIMPFILE_SUBFORM'],
  acct_bank_snapshot: ['BANKLINES_SUBFORM', 'ARFNCITEMS3_SUBFORM', 'ACCFNCITEMS2_SUBFORM'],
  acct_bank_statement_sync: ['BANKLINES_SUBFORM'],
  acct_ap_invoice_draft: ['PINVOICEITEMS_SUBFORM'],
  acct_ar_receipt_draft: ['TPAYMENT_SUBFORM', 'TFNCITEMS_SUBFORM'],
  acct_ap_payment_draft: ['HFNCITEMS_SUBFORM', 'ARFNCITEMS3_SUBFORM'],
  acct_ap_payment_close: ['HFNCITEMS_SUBFORM'],
  acct_bank_recon_approve: ['FNCITEMS_SUBFORM'],
  acct_account_recon_approve: ['ARFNCITEMS3_SUBFORM', 'ARFNCITEMS4_SUBFORM'],
  acct_je_draft: ['FNCITEMS_SUBFORM'],
  acct_ledger: [
    'ACCFNCITEMS2_SUBFORM',
    'ARFNCITEMS3_SUBFORM',
    'ARFNCITEMS4_SUBFORM',
    'FNCBAL_SUBFORM',
    'FNCBAL2_SUBFORM',
  ],
  acct_trial_balance: ['FNCBAL_SUBFORM', 'FNCBAL2_SUBFORM'],
  impfile_preflight: [
    'IMPFILEINV_SUBFORM',
    'MANIVDUTIES_SUBFORM',
    'MANIVPARTS2_SUBFORM',
    'EXPIVDUTIES_SUBFORM',
    'IMPFILECUSTOMS_SUBFORM',
    'IMPFILEITEMS_SUBFORM',
    'IMPFILEPORDI_SUBFORM',
    'IMPFILEIVS_SUBFORM',
    'PINVOICEITEMS_SUBFORM',
    'TRANSORDER_J_SUBFORM',
    'TRANSIMPFILE_SUBFORM',
    'LOGPART',
    'PARTTRANSLAST2_SUBFORM',
  ],
  impfile_landed_cost: [
    'IMPFILEINV_SUBFORM',
    'MANIVDUTIES_SUBFORM',
    'MANIVPARTS2_SUBFORM',
    'EXPIVDUTIES_SUBFORM',
    'IMPFILECUSTOMS_SUBFORM',
    'IMPFILEITEMS_SUBFORM',
    'IMPFILEPORDI_SUBFORM',
  ],
  impfile_close: ['IMPFILEITEMS_SUBFORM', 'IMPFILECUSTOMS_SUBFORM'],
  impfile_reopen: ['IMPFILEITEMS_SUBFORM'],
  impfile_manual_alloc: ['MANIVDUTIES_SUBFORM', 'MANIVPARTS2_SUBFORM'],
  impfile_expected_costs: ['EXPIVDUTIES_SUBFORM'],
  po_match: ['PORDERITEMS_SUBFORM', 'PORDERTRANS_SUBFORM', 'PORDERIV_SUBFORM'],
  pinvoice_set_declaration: [
    'COUNTRIES',
    'IMPFILEIV',
    'IMPFILEIVS_SUBFORM',
    'PINVOICEITEMS_SUBFORM',
  ],
  priority_close_invoice: ['IVFNCTRANS_SUBFORM'],
  priority_product_sales_by_period: ['AINVOICEITEMS_SUBFORM', 'TRANSORDER_D_SUBFORM'],
  impfile_cost_report: [
    'LOGPART',
    'PARTTRANSLAST2_SUBFORM',
    'TRANSORDER_J_SUBFORM',
    'TRANSIMPFILE_SUBFORM',
    'PINVOICEITEMS_SUBFORM',
    'IMPFILEIVS_SUBFORM',
    'IMPFILEINV_SUBFORM',
    'IMPFILEITEMS_SUBFORM',
    'IMPFILECUSTOMS_SUBFORM',
  ],
  impfile_costing_readiness: ['TRANSORDER_J_SUBFORM', 'TRANSIMPFILE_SUBFORM', 'DOCUMENTS_J'],
};

/** Confirmed exceptions. Every other known screen uses the common attachments subform. */
const ATTACHMENT_SUBFORM: Record<string, string> = {
  LOGPART: 'PARTEXTFILE_SUBFORM',
  IMPFILES: 'EXTFILES_SUBFORM',
};

function attachmentSubformFor(form: string): string | undefined {
  if (form === 'CUSTOMERS') return undefined;
  return ATTACHMENT_SUBFORM[form] ?? (FORM_SCHEMA[form] ? 'EXTFILES_SUBFORM' : undefined);
}

/** Parent screens that use each attachment subform. A shared subform lists every owner. */
export function attachmentOwners(): Record<string, string[]> {
  const owners: Record<string, string[]> = {};
  const forms = new Set<string>([...Object.keys(FORM_SCHEMA), ...Object.keys(ATTACHMENT_SUBFORM)]);
  for (const form of forms) {
    const subform = attachmentSubformFor(form);
    if (!subform) continue;
    const list = owners[subform] ?? [];
    if (!list.includes(form)) list.push(form);
    owners[subform] = list;
  }
  return owners;
}

const ATTACHMENT_TOOLS = new Set([
  'priority_upload_attachment',
  'priority_list_attachments',
  'priority_get_attachment_url',
]);

/** Every form a registered tool declares, including subforms and default probes. */
export function declaredForms(): Set<string> {
  const names = new Set<string>();
  for (const tool of KNOWN.keys()) {
    const touch = toolTouch(tool);
    for (const form of [...touch.forms, ...touch.defaultForms]) names.add(form);
  }
  for (const form of Object.keys(FORM_SCHEMA)) {
    const subform = attachmentSubformFor(form);
    if (subform) names.add(subform);
  }
  return names;
}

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
): {
  entities: string[];
  unmapped: boolean;
  needsArgument: boolean;
  rejected?: string;
  fields: FieldRef[];
  searches?: boolean;
  options?: readonly string[];
  /** Canonical query that would be forwarded. Absent when this call has none. */
  canonicalQuery?: string;
} {
  const empty = {
    entities: [] as string[],
    unmapped: false,
    needsArgument: false,
    fields: [] as FieldRef[],
  };
  if (name === 'priority_execute_odata_query' && !listOnly) {
    const record = args && typeof args === 'object' ? (args as Record<string, unknown>) : {};
    const prepared = prepareRawOData(
      typeof record.entity === 'string' ? record.entity : undefined,
      typeof record.query === 'string' ? record.query : undefined,
      typeof record.key === 'string' ? record.key : undefined,
    );
    if (!prepared.ok) return { ...empty, rejected: prepared.detail };
    return {
      entities: prepared.forms,
      unmapped: false,
      needsArgument: false,
      fields: prepared.fields,
      searches: prepared.searches,
      options: prepared.options,
      canonicalQuery: prepared.query,
    };
  }
  if (name === 'priority_resolve_entity' && !listOnly) {
    const kind = valueAt(args, 'kind');
    const form =
      kind === 'customer'
        ? 'CUSTOMERS'
        : kind === 'supplier'
          ? 'SUPPLIERS'
          : kind === 'product'
            ? 'LOGPART'
            : '';
    if (!form) return { ...empty, needsArgument: true };
    return { entities: [form], unmapped: false, needsArgument: false, fields: [] };
  }
  if (name === 'priority_get_capabilities') {
    const refresh = Boolean(valueAt(args, 'refresh') || valueAt(args, 'forceRefresh'));
    if (!refresh || listOnly) return empty;
    return { ...empty, entities: ['*'] };
  }
  const touch = toolTouch(name);
  if (touch.local) return empty;
  const named = readFields(touch.argumentFields, args);
  if (named.rejected) return { ...empty, rejected: named.rejected };
  const expands = readFields(touch.expandFields, args);
  if (expands.rejected) return { ...empty, rejected: expands.rejected };
  const writtenSubforms = subformKeys(args);
  if (writtenSubforms.rejected) return { ...empty, rejected: writtenSubforms.rejected };
  if (listOnly) {
    const entities = unique([...touch.forms, ...touch.defaultForms]);
    const unmapped =
      entities.length === 0 && touch.argumentFields.length === 0 && touch.defaultForms.length === 0;
    return { entities, unmapped, needsArgument: false, fields: [] };
  }
  if (
    touch.argumentFields.length > 0 &&
    named.names.length === 0 &&
    touch.defaultForms.length === 0 &&
    touch.forms.length === 0
  ) {
    return { entities: [], unmapped: false, needsArgument: true, fields: [] };
  }
  const chosen = named.names.length > 0 ? named.names : touch.defaultForms;
  const attachment = ATTACHMENT_TOOLS.has(name)
    ? chosen.flatMap((form) => {
        const mapped = attachmentSubformFor(form);
        return mapped ? [mapped] : [];
      })
    : [];
  const entities = unique([
    ...touch.forms,
    ...chosen,
    ...expands.names,
    ...writtenSubforms.names,
    ...attachment,
  ]);
  const primary = entities.find((form) => form !== '*' && !form.endsWith('_SUBFORM')) ?? '';
  const clauses = describeCallClauses(args, primary);
  if (!clauses) return { ...empty, rejected: 'clause' };
  for (const form of clauses.forms) entities.push(form);
  const unmapped =
    touch.forms.length === 0 &&
    touch.argumentFields.length === 0 &&
    touch.defaultForms.length === 0 &&
    entities.length === 0;
  return {
    entities: unique(entities),
    unmapped,
    needsArgument: false,
    fields: [...expands.fields, ...clauses.fields],
    searches: expands.searches,
  };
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
  for (const form of Object.keys(FORM_SCHEMA)) {
    const subform = attachmentSubformFor(form);
    if (subform) names.add(subform);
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

function readFields(
  paths: string[],
  args: unknown,
): { names: string[]; fields: FieldRef[]; searches: boolean; rejected?: string } {
  const found: string[] = [];
  const fields: FieldRef[] = [];
  let searches = false;
  for (const path of paths) {
    const read = collectNames(valueAt(args, path));
    if (read.rejected) return { names: [], fields: [], searches: false, rejected: read.rejected };
    found.push(...read.names);
    fields.push(...read.fields);
    searches = searches || read.searches;
  }
  return { names: found, fields, searches };
}

function collectNames(value: unknown): {
  names: string[];
  fields: FieldRef[];
  searches: boolean;
  rejected?: string;
} {
  if (typeof value === 'string' && value.trim()) {
    const described = describeExpand(value);
    if (!described) return { names: [], fields: [], searches: false, rejected: 'name' };
    return { names: described.forms, fields: described.fields, searches: described.searches };
  }
  if (Array.isArray(value)) {
    const names: string[] = [];
    const fields: FieldRef[] = [];
    let searches = false;
    for (const item of value) {
      const read = collectNames(item);
      if (read.rejected) return { names: [], fields: [], searches: false, rejected: read.rejected };
      names.push(...read.names);
      fields.push(...read.fields);
      searches = searches || read.searches;
    }
    return { names, fields, searches };
  }
  return { names: [], fields: [], searches: false };
}

function subformKeys(
  value: unknown,
  found: string[] = [],
  depth = 0,
): { names: string[]; rejected?: string } {
  if (depth > 6 || !value || typeof value !== 'object') return { names: found };
  if (Array.isArray(value)) {
    for (const item of value) {
      const read = subformKeys(item, found, depth + 1);
      if (read.rejected) return read;
    }
    return { names: found };
  }
  for (const [key, item] of Object.entries(value)) {
    if (key.toUpperCase().endsWith('_SUBFORM') || key.includes('%')) {
      const forms = formReferences(key);
      if (!forms) return { names: found, rejected: 'name' };
      found.push(...forms);
    }
    const read = subformKeys(item, found, depth + 1);
    if (read.rejected) return read;
  }
  return { names: found };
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
