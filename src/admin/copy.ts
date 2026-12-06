import type { Grant } from '../authz/types.js';

/**
 * Presentation only. Grant checks stay in src/authz. This module turns stored
 * grants into the words the settings pages show.
 */

export interface Outcome {
  headline: string;
  can: string[];
  cannot: string[];
  notes: string[];
}

export interface AccessLevelCopy {
  value: string;
  title: string;
  detail: string;
  risk: boolean;
}

export const ACCESS_LEVELS: readonly AccessLevelCopy[] = [
  {
    value: 'read',
    title: 'Look up records',
    detail: 'Can read data. Cannot create, change, post, or delete.',
    risk: false,
  },
  {
    value: 'write',
    title: 'Create and change records',
    detail:
      'Can add and edit drafts. Does not include posting, closing, voiding, or deleting a line.',
    risk: false,
  },
  {
    value: 'irreversible',
    title: 'Actions that cannot be undone',
    detail:
      'Post, approve, close, void, delete a line, export VAT, or run company-wide costing. Grant this only to people who should do those things.',
    risk: true,
  },
  {
    value: 'accounting',
    title: 'Accounting tools',
    detail:
      'Journals, bank, receipts, and VAT. Also needs Look up records. Posting still needs Actions that cannot be undone.',
    risk: true,
  },
  {
    value: 'import',
    title: 'Import-file tools',
    detail:
      'Bonded import files and landed cost. Also needs Look up records and Create and change records. Closing a file needs Actions that cannot be undone.',
    risk: true,
  },
];

const FORM_LABELS: Record<string, string> = {
  CUSTOMERS: 'Customers',
  SUPPLIERS: 'Suppliers',
  LOGPART: 'Parts / Items',
  PART: 'Part master',
  ORDERS: 'Sales orders',
  PORDERS: 'Purchase orders',
  AINVOICES: 'Sales invoices',
  PINVOICES: 'Supplier invoices',
  TINVOICES: 'Customer receipts',
  CINVOICES: 'Customer invoices (multi)',
  EINVOICES: 'Export invoices',
  OBLIGO: 'Customer balance and credit',
  OPENINVOICES: 'Open delivery notes',
  WAREHOUSES: 'Warehouses',
  IMPFILES: 'Import files',
  CUSTOMSITEMS: 'Customs items',
  ACCOUNTS: 'Ledger accounts',
  ACCOUNTS_PAYABLE: 'Supplier balances',
  ACCOUNTS_RECEIVABLE: 'Customer ledger accounts',
  COMPANIES: 'Companies',
  COUNTRIES: 'Countries',
  DOCUMENTS_D: 'Delivery documents',
  DOCUMENTS_J: 'Bonded release documents',
  DOCUMENTS_P: 'Goods receiving documents',
  PARTBALANCE_SUBFORM: 'Stock by warehouse',
  ORDERITEMS_SUBFORM: 'Sales order lines',
  PORDERITEMS_SUBFORM: 'Purchase order lines',
  AINVOICEITEMS_SUBFORM: 'Sales invoice lines',
  PINVOICEITEMS_SUBFORM: 'Supplier invoice lines',
  OBLIGO_FNCITEMS_SUBFORM: 'Open customer items',
  EXTFILES_SUBFORM: 'Attachments',
  PARTEXTFILE_SUBFORM: 'Part attachments',
  CUSTPERSONNEL_SUBFORM: 'Customer contacts',
  IMPFILEITEMS_SUBFORM: 'Import file lines',
  TPAYMENT_SUBFORM: 'Receipt lines',
};

const FIELD_LABELS: Record<string, string> = {
  PRICE: 'Price',
  TOTPRICE: 'Total price',
  QPRICE: 'Quantity price',
  DISPRICE: 'Discounted price',
  COST: 'Cost',
  UCOST: 'Unit cost',
  COSTQUANT: 'Cost quantity',
  AGENTNAME: 'Sales rep',
  CUSTNAME: 'Customer code',
  CUSTDES: 'Customer name',
  PARTNAME: 'Part code',
  PARTDES: 'Part description',
  SUPNAME: 'Supplier code',
  SUPDES: 'Supplier name',
  PHONE: 'Phone',
  EMAIL: 'Email',
  WARHSNAME: 'Warehouse',
  BALANCE: 'Quantity on hand',
};

const TOOL_LABELS: Record<string, string> = {
  priority_query: 'Run a query',
  priority_list_customers: 'List customers',
  priority_list_products: 'List parts',
  priority_get_customer: 'Open a customer',
  priority_get_stock_levels: 'Read stock levels',
  priority_create_order: 'Create a sales order',
  priority_print_document: 'Print a document',
  priority_customer_ledger: 'Customer ledger',
  priority_get_order: 'Open a sales order',
  priority_list_orders: 'List sales orders',
  help_auth: 'Sign-in check',
};

export const COMMON_FORMS = [
  'CUSTOMERS',
  'LOGPART',
  'PARTBALANCE_SUBFORM',
  'WAREHOUSES',
  'ORDERS',
  'ORDERITEMS_SUBFORM',
  'AINVOICES',
  'AINVOICEITEMS_SUBFORM',
  'OBLIGO',
  'SUPPLIERS',
  'PORDERS',
  'PORDERITEMS_SUBFORM',
  'PINVOICES',
  'TINVOICES',
  'IMPFILES',
  'ACCOUNTS',
];

export interface StarterPack {
  id: string;
  title: string;
  detail: string;
  grants: readonly Grant[];
}

export const STARTERS: readonly StarterPack[] = [
  {
    id: 'warehouse-reader',
    title: 'Warehouse, look up only',
    detail:
      'Can look up parts, stock by warehouse, and warehouses. Cannot change anything. Price and cost columns are hidden, so those forms cannot be printed.',
    grants: [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'entity', value: 'LOGPART' },
      { effect: 'allow', scope: 'entity', value: 'PARTBALANCE_SUBFORM' },
      { effect: 'allow', scope: 'entity', value: 'WAREHOUSES' },
      { effect: 'deny', scope: 'field', value: 'sensitive-cost-price' },
    ],
  },
  {
    id: 'accounting-reader',
    title: 'Accounting, look up only',
    detail:
      'Can look up customers, sales invoices, invoice lines, and balances, and can open accounting tools. Cannot post or change records. Amounts stay visible.',
    grants: [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'access', value: 'accounting' },
      { effect: 'allow', scope: 'entity', value: 'CUSTOMERS' },
      { effect: 'allow', scope: 'entity', value: 'AINVOICES' },
      { effect: 'allow', scope: 'entity', value: 'AINVOICEITEMS_SUBFORM' },
      { effect: 'allow', scope: 'entity', value: 'OBLIGO' },
    ],
  },
  {
    id: 'sales-editor',
    title: 'Sales, edit drafts',
    detail:
      'Can look up and change customers and sales orders, including order lines. Cannot post, close, or void.',
    grants: [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'access', value: 'write' },
      { effect: 'allow', scope: 'entity', value: 'CUSTOMERS' },
      { effect: 'allow', scope: 'entity', value: 'ORDERS' },
      { effect: 'allow', scope: 'entity', value: 'ORDERITEMS_SUBFORM' },
    ],
  },
];

export function starterById(id: string): StarterPack | undefined {
  return STARTERS.find((pack) => pack.id === id);
}

export function formLabel(code: string): string {
  if (code === '*') return 'Every form';
  const key = code.toUpperCase();
  if (FORM_LABELS[key]) return FORM_LABELS[key];
  if (key.endsWith('_SUBFORM')) return 'Related lines';
  return key;
}

export function formChoice(code: string): string {
  if (code === '*') return 'Every form (*)';
  const key = code.toUpperCase();
  const label = formLabel(key);
  if (label === key) return key;
  return `${label} (${key})`;
}

export function fieldLabel(code: string): string {
  const key = code.toUpperCase();
  return FIELD_LABELS[key] ?? FIELD_LABELS[code] ?? code;
}

export function fieldChoice(value: string): string {
  const raw = value.trim();
  if (raw.toLowerCase() === 'sensitive-cost-price') return 'All price and cost columns';
  if (raw.toUpperCase() === '*PRICE') return 'Any column ending in PRICE';
  if (raw.toUpperCase() === '*COST') return 'Any column ending in COST';
  if (raw.toUpperCase() === 'COSTQUANT') return 'Cost quantity';
  const dot = raw.indexOf('.');
  if (dot > 0) {
    const form = raw.slice(0, dot);
    const field = raw.slice(dot + 1);
    return `${fieldLabel(field)} on ${formLabel(form)} (${form.toUpperCase()}.${field.toUpperCase()})`;
  }
  const label = fieldLabel(raw);
  if (label === raw) return raw;
  return `${label} (${raw})`;
}

export function humanizeTool(name: string): string {
  if (TOOL_LABELS[name]) return TOOL_LABELS[name];
  return name
    .replace(/^priority_/, '')
    .replace(/^acct_/, 'accounting ')
    .replaceAll('_', ' ');
}

export function accessCopy(value: string): AccessLevelCopy | undefined {
  return ACCESS_LEVELS.find((level) => level.value === value);
}

const AUDIT_ACTIONS: Record<string, string> = {
  login: 'Signed in to this settings page',
  token_issued: 'Issued a connection token',
  token_revoked: 'Revoked a connection token',
  user_created: 'Added a person',
  user_disabled: 'Enabled or disabled a person',
  admin_access: 'Changed settings-page access',
  role_assignment: 'Assigned or removed a role',
  role_created: 'Created a role',
  permission_granted: 'Added a permission',
  permission_revoked: 'Removed a permission',
  help_auth: 'Rejected a connection token',
};

const AUDIT_REASONS: Record<string, string> = {
  allow: 'Allowed',
  admin: 'Changed here',
  login_succeeded: 'Signed in',
  invalid_token: 'The token was not accepted',
  field_denied: 'A hidden field was requested',
  tool_denied: 'This tool is blocked for them',
  default_deny: 'No permission for this',
  access_denied: 'That kind of work is not allowed',
  entity_denied: 'That form is not allowed',
  entity_required: 'The call did not name an allowed form',
  entity_unmapped: 'This tool has no form mapping',
  query_rejected: 'The query could not be checked',
  print_blocked: 'Printing is blocked because a field is hidden',
  user_disabled: 'The person is disabled',
  audit_suppressed: 'Further detail was counted, not stored',
};

export function auditWhat(name: string): string {
  return AUDIT_ACTIONS[name] ?? humanizeTool(name);
}

export function auditReason(reason: string): string {
  return AUDIT_REASONS[reason] ?? reason.replaceAll('_', ' ');
}

export function auditResult(decision: string, reason: string): string {
  if (decision === 'allow') return 'Allowed';
  return `Blocked — ${auditReason(reason)}`;
}

export function describeOutcome(grants: Grant[]): Outcome {
  if (grants.length === 0) {
    return {
      headline: 'Nothing is allowed yet.',
      can: [],
      cannot: ['Cannot use any tool.'],
      notes: [
        'Add Look up records, then the forms this job needs, such as Customers or Parts / Items. Until then every tool call is refused.',
      ],
    };
  }

  const accessAllow = new Set(
    grants
      .filter((grant) => grant.scope === 'access' && grant.effect === 'allow')
      .map((g) => g.value),
  );
  const accessDeny = new Set(
    grants
      .filter((grant) => grant.scope === 'access' && grant.effect === 'deny')
      .map((g) => g.value),
  );
  const on = (level: string) => accessAllow.has(level) && !accessDeny.has(level);

  const entityAllows = unique(
    grants
      .filter((grant) => grant.scope === 'entity' && grant.effect === 'allow')
      .map((grant) => grant.value.toUpperCase()),
  );
  const entityDenies = unique(
    grants
      .filter((grant) => grant.scope === 'entity' && grant.effect === 'deny')
      .map((grant) => grant.value.toUpperCase()),
  );
  const starDenied = entityDenies.includes('*');
  const starAllowed = entityAllows.includes('*') && !starDenied;
  const open = starAllowed
    ? []
    : entityAllows.filter((value) => value !== '*' && !entityDenies.includes(value) && !starDenied);
  const closed = entityDenies.filter((value) => value !== '*');

  const hides = grants.filter((grant) => grant.scope === 'field' && grant.effect === 'deny');
  const fieldAllows = grants.filter((grant) => grant.scope === 'field' && grant.effect === 'allow');
  const printAllows = unique(
    grants
      .filter((grant) => grant.scope === 'print' && grant.effect === 'allow')
      .map((grant) => grant.value.toUpperCase()),
  );
  const printStar = printAllows.includes('*');
  const toolDenies = grants.filter((grant) => grant.scope === 'tool' && grant.effect === 'deny');
  const toolAllows = grants.filter((grant) => grant.scope === 'tool' && grant.effect === 'allow');

  const can: string[] = [];
  const cannot: string[] = [];
  const notes: string[] = [];

  if (on('read') && on('write')) can.push('Look up, create, and change records.');
  else if (on('read')) can.push('Look up records.');
  else if (on('write')) can.push('Create and change records.');
  if (!on('read') && !on('write') && !on('accounting') && !on('import') && !on('irreversible')) {
    cannot.push('Cannot use tools yet. No kind of work is allowed.');
  } else if (!on('read')) cannot.push('Cannot look up records.');
  if (on('read') && !on('write')) cannot.push('Cannot create or change records.');
  if (on('write') && !on('irreversible')) {
    cannot.push('Cannot post, close, void, or delete a line.');
  }
  if (on('irreversible')) {
    can.push(
      'Do actions that cannot be undone (post, approve, close, void, delete a line, export VAT, company-wide costing).',
    );
    notes.push(
      'Actions that cannot be undone are on. Grant this only to people who should do them.',
    );
  }
  if (on('accounting')) can.push('Use accounting tools.');
  if (on('import')) can.push('Use import-file tools.');
  if ((on('accounting') || on('import')) && !on('read')) {
    notes.push(
      'Accounting and import tools also need Look up records, or those calls are refused.',
    );
  }
  if (on('read') && !on('accounting') && !on('import')) {
    notes.push('Accounting tools and import-file tools are not included.');
  }
  for (const level of ACCESS_LEVELS) {
    if (accessAllow.has(level.value) && accessDeny.has(level.value)) {
      notes.push(`${level.title} is blocked. A block wins over an allow of the same item.`);
    }
  }

  if (starDenied) cannot.push('Cannot open any Priority form. Every form is blocked.');
  else if (starAllowed) {
    can.push(
      closed.length > 0
        ? `Open every form except ${sentence(closed.map(formChoice))}.`
        : 'Open every form.',
    );
  } else if (open.length > 0) {
    can.push(`Open ${sentence(open.map(formChoice))}.`);
  } else if (on('read') || on('write') || on('accounting') || on('import')) {
    cannot.push('Cannot open a Priority form yet, so tools that read Priority are refused.');
  }
  if (!starDenied && closed.length > 0 && !starAllowed) {
    cannot.push(`Cannot open ${sentence(closed.map(formChoice))}.`);
  }
  if (starAllowed && closed.length > 0) {
    cannot.push(`Cannot open ${sentence(closed.map(formChoice))}.`);
  }

  if (hides.length > 0) {
    cannot.push(`Cannot see ${sentence(hides.map((grant) => fieldChoice(grant.value)))}.`);
    notes.push(
      'A hidden field is removed from results and cannot be filtered, sorted, selected, or written.',
    );
  }
  for (const grant of fieldAllows) {
    const blocked = hides.some((hide) => hide.value.toUpperCase() === grant.value.toUpperCase());
    if (blocked) {
      notes.push(
        `${fieldChoice(grant.value)} has both an allow and a block. The block wins until the block is removed.`,
      );
    } else {
      notes.push(
        `${fieldChoice(grant.value)} is allowed here. That replaces a block of this exact field from a role. It does not reveal other columns.`,
      );
    }
  }

  if (hides.length > 0 && printStar) {
    can.push(
      'Print every form. The printed file is not filtered, so hidden columns can appear on paper.',
    );
  } else if (hides.length > 0 && printAllows.length > 0) {
    can.push(
      `Print ${sentence(printAllows.filter((value) => value !== '*').map(formChoice))}. The printed file is not filtered.`,
    );
    cannot.push('Cannot print other forms that include a hidden field.');
  } else if (hides.length > 0) {
    cannot.push('Cannot print a form that includes a hidden field.');
  } else if (printStar || printAllows.length > 0) {
    notes.push(
      'A print permission is stored. Nothing is hidden, so printing was not blocked by a field rule. A printout still shows every column.',
    );
  } else {
    notes.push(
      'Nothing is hidden, so printing is not blocked by a field rule. A printout still shows every column on the form.',
    );
  }

  if (toolDenies.length > 0) {
    cannot.push(
      `Blocked ${toolDenies.length === 1 ? 'tool' : 'tools'}: ${sentence(toolDenies.map((grant) => `${humanizeTool(grant.value)} (${grant.value})`))}.`,
    );
  }
  if (toolAllows.length > 0) {
    can.push(
      `Named ${toolAllows.length === 1 ? 'tool' : 'tools'}: ${sentence(toolAllows.map((grant) => `${humanizeTool(grant.value)} (${grant.value})`))}.`,
    );
    notes.push(
      'Naming a tool does not skip the kind of work or the forms it uses. A block on a tool stops it even when the kind of work would allow it.',
    );
  }

  return { headline: headlineFrom(can, cannot), can, cannot, notes };
}

function headlineFrom(can: string[], cannot: string[]): string {
  const lead = [...can, ...cannot].slice(0, 4).map((line) => line.replace(/\.$/, ''));
  if (lead.length === 0) return 'Nothing is allowed yet.';
  return `${lead.join('. ')}.`;
}

function sentence(items: string[]): string {
  if (items.length <= 1) return items[0] ?? '';
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')}, and ${items[items.length - 1]}`;
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}
