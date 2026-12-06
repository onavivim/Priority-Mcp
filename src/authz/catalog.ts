import {
  ACCOUNTING_TOOL_DEFINITIONS,
  TOOL_DEFINITIONS,
  type ToolDefinition,
} from '../lib/capability-definitions.js';
import type { ToolClass } from './types.js';

/**
 * Tools that post, approve, close, finalize, void, cancel, delete a line, export a statutory
 * file, or run company-wide costing. Granting `write` does not include these.
 */
export const IRREVERSIBLE_TOOLS = new Set([
  'priority_close_invoice',
  'priority_void_invoice',
  'priority_cancel_order',
  'priority_delete_line',
  'bonded_receipt_finalize',
  'bonded_release_finalize',
  'impfile_close_run',
  'costing_run',
  'po_close_lines',
  'acct_je_post',
  'acct_je_reverse',
  'acct_ar_receipt_close',
  'acct_ap_payment_close',
  'acct_bank_recon_approve',
  'acct_account_recon_approve',
  'acct_vat_export',
]);

/** Tools whose arguments name a Priority form. An allow on the tool is not enough. */
const ENTITY_FIELDS: Record<string, string[]> = {
  priority_query: ['form'],
  priority_get_record: ['form'],
  priority_create_record: ['form'],
  priority_update_record: ['form'],
  priority_add_line: ['form'],
  priority_update_line: ['form'],
  priority_delete_line: ['form'],
  priority_describe_form: ['form'],
  priority_prepare_query: ['form'],
  priority_get_entity_metadata: ['entity'],
  priority_get_entity_schema: ['entity'],
  priority_execute_odata_query: ['entity'],
  priority_upload_attachment: ['entityType'],
  priority_list_attachments: ['entityType'],
  priority_get_attachment_url: ['entityType'],
  priority_print_document: ['form'],
  priority_close_invoice: ['form'],
  priority_resolve_entity: ['identity.form'],
};

/** Discovery tools whose results are filtered down to granted entities. */
export const CATALOG_TOOLS = new Set(['priority_list_forms', 'priority_list_entities']);

const KNOWN = new Map<string, ToolDefinition>(
  [...TOOL_DEFINITIONS, ...ACCOUNTING_TOOL_DEFINITIONS].map((tool) => [tool.name, tool]),
);

function isAccounting(name: string, domain: string): boolean {
  return domain === 'accounting' || name.startsWith('acct_');
}

function isImport(name: string, domain: string): boolean {
  if (domain === 'impfiles' || domain === 'impfiles-bonded') return true;
  return (
    name.startsWith('impfile_') ||
    name.startsWith('pinvoice_') ||
    name.startsWith('bonded_') ||
    name === 'costing_run' ||
    name === 'po_match' ||
    name === 'po_close_lines'
  );
}

export function classify(name: string): ToolClass {
  const def = KNOWN.get(name);
  if (!def) {
    return {
      name,
      known: false,
      operation: 'read',
      category: 'general',
      entityScoped: false,
      entityFields: [],
      requiredForms: [],
    };
  }
  const category = isAccounting(name, def.domain)
    ? 'accounting'
    : isImport(name, def.domain)
      ? 'import'
      : 'general';
  const operation =
    def.mode === 'guide' || def.mode === 'read'
      ? 'read'
      : IRREVERSIBLE_TOOLS.has(name)
        ? 'irreversible'
        : 'write';
  const entityFields = ENTITY_FIELDS[name] ?? [];
  return {
    name,
    known: true,
    operation,
    category,
    entityScoped: entityFields.length > 0,
    entityFields,
    requiredForms: entityFields.length > 0 ? [] : def.requiredForms,
  };
}

export function requiredLevels(tool: ToolClass): string[] {
  const levels: string[] = [tool.operation];
  if (tool.category !== 'general') levels.push(tool.category);
  return levels;
}

export function catalogSummary(): Array<{
  name: string;
  operation: ToolClass['operation'];
  category: ToolClass['category'];
  entityScoped: boolean;
}> {
  return [...KNOWN.keys()].sort().map((name) => {
    const tool = classify(name);
    return {
      name,
      operation: tool.operation,
      category: tool.category,
      entityScoped: tool.entityScoped,
    };
  });
}
