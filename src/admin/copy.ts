import { catalogSummary, classify, requiredLevels } from '../authz/catalog.js';
import { knownForms, toolTouch } from '../authz/entities.js';
import { decide, entityVisible } from '../authz/evaluate.js';
import type { Grant, Principal } from '../authz/types.js';
export { COMMON_FORMS, SCREEN_GROUPS } from './screens.js';

/**
 * Presentation only. Grant checks stay in src/authz. This module turns stored
 * grants into the words the settings pages show.
 */

export interface Outcome {
  headline: string;
  can: string[];
  cannot: string[];
  notes: string[];
  /** Non-print tools `decide()` allows for this grant set (`listOnly`). */
  allowedTools: string[];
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
      'Extra level for tools that post, approve, close, void, delete a line, export VAT, or run company-wide costing. Those tools also need their own operation level and every form they use. This level alone does not run them.',
    risk: true,
  },
  {
    value: 'accounting',
    title: 'Accounting tools',
    detail:
      'Extra level for accounting tools. Each tool also needs its own operation (look up, change, or actions that cannot be undone) and the forms it uses. A change tool does not also need Look up records.',
    risk: true,
  },
  {
    value: 'import',
    title: 'Import-file tools',
    detail:
      'Extra level for import-file tools. Each tool also needs its own operation and the forms it uses. Closing a file also needs Actions that cannot be undone.',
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
  CUST_AGED_BALANCES: 'Customer aging',
  AGED_BALANCES: 'Aging balances',
  OPENDEBT: 'Open customer debts',
  SUP_OPENDEBT: 'Open supplier debts',
  PAYMENTHIST: 'Payment history',
  SUP_AGED_BALANCES: 'Supplier aging',
  SALESINVOICEITEMS: 'Sales invoice lines (blocked screen)',
  COSTINGLOG: 'Costing log',
  IMPFILEIV: 'Import-file invoices',
  PIVDETAILS: 'Supplier invoice detail',
  ORDERSBKMN: 'Back orders',
  ACCDATES: 'Accounting periods',
  CASH_BANKS: 'Cash and banks',
  BANKPAGES: 'Bank statement pages',
  BANKLINESA: 'Bank statement lines',
  FNCTRANS: 'Journal entries',
  BANKRECONSP: 'Bank reconciliations',
  BANKRECONQ: 'Bank reconciliation drafts',
  QINVOICES: 'Supplier payments',
  ACCRECON: 'Account reconciliations',
  PARTBAL: 'Stock balances',
  TRIALBAL: 'Trial balance',
  FNCPATTERNS: 'Journal templates',
  BANKTRANSTYPES: 'Bank transaction types',
  RECONMETHODS: 'Reconciliation methods',
  RECONTYPES: 'Reconciliation types',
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
  TPAYMENT2_SUBFORM: 'Receipt lines (second)',
  TRANSORDER_D_SUBFORM: 'Delivery note lines',
  TRANSORDER_J_SUBFORM: 'Bonded release lines',
  TRANSORDER_P_SUBFORM: 'Goods receiving lines',
  TRANSIMPFILE_SUBFORM: 'Release cost lines',
  IMPFILEINV_SUBFORM: 'Invoices on an import file',
  IMPFILEIVS_SUBFORM: 'Supplier invoices on an import file',
  IMPFILECUSTOMS_SUBFORM: 'Customs on an import file',
  IMPFILEPORDI_SUBFORM: 'Purchase orders on an import file',
  MANIVDUTIES_SUBFORM: 'Allocated import costs',
  MANIVPARTS2_SUBFORM: 'Import parts allocation',
  EXPIVDUTIES_SUBFORM: 'Expected import costs',
  PARTTRANSLAST2_SUBFORM: 'Recent part movements',
  PORDERTRANS_SUBFORM: 'Purchase order movements',
  PORDERIV_SUBFORM: 'Purchase order invoices',
  IVFNCTRANS_SUBFORM: 'Invoice journal lines',
  BANKLINES_SUBFORM: 'Bank page lines',
  ACCFNCITEMS2_SUBFORM: 'Account movements',
  ARFNCITEMS3_SUBFORM: 'Open account movements',
  ARFNCITEMS4_SUBFORM: 'Reconciled account movements',
  FNCBAL_SUBFORM: 'Period balances',
  FNCBAL2_SUBFORM: 'Period balances (second)',
  FNCITEMS_SUBFORM: 'Journal lines',
  TFNCITEMS_SUBFORM: 'Receipt allocation lines',
  HFNCITEMS_SUBFORM: 'Supplier payment lines',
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

/** Columns an admin can hide on a screen, in plain language. */
export const COLUMN_PICKS: Record<string, string[]> = {
  CUSTOMERS: ['CUSTBALANCE', 'MAX_CREDIT', 'PRICE', 'PHONE', 'EMAIL'],
  LOGPART: ['PRICE', 'COST', 'COSTQUANT'],
  ORDERS: ['TOTPRICE', 'QPRICE', 'DISPRICE'],
  AINVOICES: ['TOTPRICE', 'VAT'],
  DOCUMENTS_D: ['TOTPRICE', 'QPRICE', 'DISPRICE', 'VAT'],
};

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
      'Can look up parts, stock by warehouse, and warehouses. Cannot change anything. Price and cost columns are hidden on every form, so printing is blocked until print is allowed.',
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
      'Looks up customers, invoices, the ledger, journals, and the accounting period. Cannot change or post. Amounts stay visible. The accounting level is paired with the forms those read tools actually use, so it is not a spare grant.',
    grants: [
      { effect: 'allow', scope: 'access', value: 'read' },
      { effect: 'allow', scope: 'access', value: 'accounting' },
      { effect: 'allow', scope: 'entity', value: 'CUSTOMERS' },
      { effect: 'allow', scope: 'entity', value: 'AINVOICES' },
      { effect: 'allow', scope: 'entity', value: 'AINVOICEITEMS_SUBFORM' },
      { effect: 'allow', scope: 'entity', value: 'OBLIGO' },
      { effect: 'allow', scope: 'entity', value: 'ACCOUNTS' },
      { effect: 'allow', scope: 'entity', value: 'ACCFNCITEMS2_SUBFORM' },
      { effect: 'allow', scope: 'entity', value: 'ARFNCITEMS3_SUBFORM' },
      { effect: 'allow', scope: 'entity', value: 'ARFNCITEMS4_SUBFORM' },
      { effect: 'allow', scope: 'entity', value: 'FNCBAL_SUBFORM' },
      { effect: 'allow', scope: 'entity', value: 'FNCBAL2_SUBFORM' },
      { effect: 'allow', scope: 'entity', value: 'FNCTRANS' },
      { effect: 'allow', scope: 'entity', value: 'ACCDATES' },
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

const HE_FORMS: Record<string, string> = {
  CUSTOMERS: 'לקוחות',
  SUPPLIERS: 'ספקים',
  LOGPART: 'פריטים',
  PART: 'כרטיס פריט',
  ORDERS: 'הזמנות לקוח',
  PORDERS: 'הזמנות רכש',
  AINVOICES: 'חשבוניות',
  PINVOICES: 'חשבוניות ספק',
  TINVOICES: 'קבלות',
  CINVOICES: 'חשבוניות מרכזות',
  EINVOICES: 'חשבוניות יצוא',
  OBLIGO: 'יתרת לקוח',
  OPENINVOICES: 'תעודות משלוח פתוחות',
  WAREHOUSES: 'מחסנים',
  IMPFILES: 'תיקי יבוא',
  CUSTOMSITEMS: 'פריטי מכס',
  ACCOUNTS: 'חשבונות',
  ACCOUNTS_PAYABLE: 'יתרות ספקים',
  ACCOUNTS_RECEIVABLE: 'כרטיסי לקוחות',
  COMPANIES: 'חברות',
  COUNTRIES: 'מדינות',
  DOCUMENTS_D: 'תעודות משלוח',
  DOCUMENTS_J: 'שחרור מפיקוח',
  DOCUMENTS_P: 'קליטת סחורה',
  CUST_AGED_BALANCES: 'גיול לקוחות',
  AGED_BALANCES: 'גיול יתרות',
  OPENDEBT: 'חובות פתוחים',
  SUP_OPENDEBT: 'חובות ספקים פתוחים',
  PAYMENTHIST: 'היסטוריית תשלומים',
  SUP_AGED_BALANCES: 'גיול ספקים',
  SALESINVOICEITEMS: 'שורות חשבוניות מכירה',
  COSTINGLOG: 'יומן תמחיר',
  IMPFILEIV: 'חשבוניות בתיק יבוא',
  PIVDETAILS: 'פירוט חשבונית ספק',
  ORDERSBKMN: 'הזמנות בהמתנה',
  ACCDATES: 'תקופות חשבונאיות',
  CASH_BANKS: 'קופות ובנקים',
  BANKPAGES: 'דפי בנק',
  BANKLINESA: 'שורות בנק להתאמה',
  FNCTRANS: 'פקודות יומן',
  BANKRECONSP: 'התאמות בנק',
  BANKRECONQ: 'טיוטות התאמת בנק',
  QINVOICES: 'תשלומים לספקים',
  ACCRECON: 'התאמות חשבון',
  PARTBAL: 'יתרות מלאי',
  TRIALBAL: 'מאזן בוחן',
  FNCPATTERNS: 'תבניות פקודה',
  BANKTRANSTYPES: 'סוגי תנועות בנק',
  RECONMETHODS: 'שיטות התאמה',
  RECONTYPES: 'סוגי התאמה',
  PARTBALANCE_SUBFORM: 'מלאי לפי מחסן',
  ORDERITEMS_SUBFORM: 'שורות הזמנה',
  PORDERITEMS_SUBFORM: 'שורות הזמנת רכש',
  AINVOICEITEMS_SUBFORM: 'שורות חשבונית',
  PINVOICEITEMS_SUBFORM: 'שורות חשבונית ספק',
  OBLIGO_FNCITEMS_SUBFORM: 'תנועות פתוחות',
  EXTFILES_SUBFORM: 'קבצים מצורפים',
  PARTEXTFILE_SUBFORM: 'קבצים של פריט',
  CUSTPERSONNEL_SUBFORM: 'אנשי קשר',
  IMPFILEITEMS_SUBFORM: 'שורות תיק יבוא',
  TPAYMENT_SUBFORM: 'שורות קבלה',
  TPAYMENT2_SUBFORM: 'שורות קבלה נוספות',
  TRANSORDER_D_SUBFORM: 'שורות תעודת משלוח',
  TRANSORDER_J_SUBFORM: 'שורות שחרור מפיקוח',
  TRANSORDER_P_SUBFORM: 'שורות קליטת סחורה',
  TRANSIMPFILE_SUBFORM: 'עלויות שחרור',
  IMPFILEINV_SUBFORM: 'חשבוניות על תיק יבוא',
  IMPFILEIVS_SUBFORM: 'חשבוניות ספק בתיק',
  IMPFILECUSTOMS_SUBFORM: 'מכס בתיק יבוא',
  IMPFILEPORDI_SUBFORM: 'הזמנות רכש בתיק',
  MANIVDUTIES_SUBFORM: 'עלויות מחולקות ליבוא',
  MANIVPARTS2_SUBFORM: 'פריטים בחלוקת יבוא',
  EXPIVDUTIES_SUBFORM: 'עלויות צפויות ליבוא',
  PARTTRANSLAST2_SUBFORM: 'תנועות אחרונות של פריט',
  PORDERTRANS_SUBFORM: 'תנועות הזמנת רכש',
  PORDERIV_SUBFORM: 'חשבוניות להזמנת רכש',
  IVFNCTRANS_SUBFORM: 'פקודת יומן של חשבונית',
  BANKLINES_SUBFORM: 'שורות דף בנק',
  ACCFNCITEMS2_SUBFORM: 'תנועות כרטיס',
  ARFNCITEMS3_SUBFORM: 'תנועות פתוחות בכרטיס',
  ARFNCITEMS4_SUBFORM: 'תנועות מותאמות בכרטיס',
  FNCBAL_SUBFORM: 'יתרות לתקופה',
  FNCBAL2_SUBFORM: 'יתרות לתקופה נוספות',
  FNCITEMS_SUBFORM: 'שורות פקודת יומן',
  TFNCITEMS_SUBFORM: 'שורות קיזוז בקבלה',
  HFNCITEMS_SUBFORM: 'שורות תשלום לספק',
};

const HE_FIELDS: Record<string, string> = {
  PRICE: 'מחיר',
  TOTPRICE: 'מחיר כולל',
  QPRICE: 'מחיר לפי כמות',
  DISPRICE: 'מחיר אחרי הנחה',
  COST: 'עלות',
  UCOST: 'עלות ליחידה',
  COSTQUANT: 'כמות לעלות',
  AGENTNAME: 'סוכן',
  CUSTNAME: 'מספר לקוח',
  CUSTDES: 'שם לקוח',
  PARTNAME: 'מק״ט',
  PARTDES: 'תיאור פריט',
  SUPNAME: 'מספר ספק',
  SUPDES: 'שם ספק',
  PHONE: 'טלפון',
  EMAIL: 'דוא״ל',
  CUSTBALANCE: 'יתרת לקוח',
  MAX_CREDIT: 'מסגרת אשראי',
  VAT: 'מע״מ',
  WARHSNAME: 'מחסן',
  BALANCE: 'כמות במלאי',
};

export function heFormLabel(code: string): string {
  if (code === '*') return 'סימון כוכבית לא נספר';
  const key = code.toUpperCase();
  return HE_FORMS[key] ?? key;
}

export function heFormChoice(code: string): string {
  if (code === '*') return 'סימון כוכבית לא נספר';
  const key = code.toUpperCase();
  const label = heFormLabel(key);
  if (label === key) return key;
  return `${label} (${key})`;
}

export function heFieldChoice(value: string): string {
  const raw = value.trim();
  if (raw.toLowerCase() === 'sensitive-cost-price') return 'עמודות המחיר והעלות';
  if (raw.toUpperCase() === '*PRICE') return 'כל עמודה שמסתיימת ב-PRICE';
  if (raw.toUpperCase() === '*COST') return 'כל עמודה שמסתיימת ב-COST';
  const dot = raw.indexOf('.');
  if (dot > 0) {
    const form = raw.slice(0, dot);
    const field = raw.slice(dot + 1).toUpperCase();
    const label = HE_FIELDS[field] ?? field;
    return `${label} במסך ${heFormLabel(form)}`;
  }
  return HE_FIELDS[raw.toUpperCase()] ?? raw;
}

export function heRoleSummary(grants: Grant[]): string {
  if (grants.length === 0) return 'עדיין אין הרשאות';
  const forms = grants
    .filter((grant) => grant.scope === 'entity' && grant.effect === 'allow')
    .map((grant) => heFormChoice(grant.value));
  if (forms.length === 0) return 'הוגדרו הרשאות, בלי מסך פתוח';
  return forms.slice(0, 4).join(', ');
}

export function formLabel(code: string): string {
  if (code === '*') return 'Every form';
  const key = code.toUpperCase();
  return FORM_LABELS[key] ?? key;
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

const PRINT_TOOLS = new Set(['priority_print_document', 'priority_customer_ledger']);
const CATEGORY_LABEL: Record<string, string> = {
  general: 'General tools',
  accounting: 'Accounting tools',
  import: 'Import-file tools',
};

/** Same call the summary uses when it says a tool can run. Print tools are checked separately. */
export function summaryAllowsTool(grants: Grant[], name: string): boolean {
  if (PRINT_TOOLS.has(name)) return false;
  return decide(summaryPrincipal(grants), name, undefined, { listOnly: true }).allow;
}

export function describeOutcome(grants: Grant[]): Outcome {
  if (grants.length === 0) {
    return {
      headline: 'Nothing is allowed yet.',
      can: [],
      cannot: ['Cannot use any tool.'],
      notes: [
        'Add a kind of work, then the forms that job needs, such as Customers or Parts / Items. Until then every tool call is refused.',
      ],
      allowedTools: [],
    };
  }

  const principal = summaryPrincipal(grants);
  const catalog = catalogSummary();
  const allowedTools = catalog
    .map((tool) => tool.name)
    .filter((name) => summaryAllowsTool(grants, name))
    .sort();
  const ledgerData = decide(principal, 'priority_customer_ledger', { pdf: false });
  const ledgerPdf = decide(principal, 'priority_customer_ledger', { pdf: true });
  if ((ledgerData.allow || ledgerPdf.allow) && !allowedTools.includes('priority_customer_ledger')) {
    allowedTools.push('priority_customer_ledger');
    allowedTools.sort();
  }
  const allowed = new Set(allowedTools);

  const can: string[] = [];
  const cannot: string[] = [];
  const notes: string[] = [];

  const forms = formGrants(grants);
  if (forms.starDenied) cannot.push('Cannot open any Priority form. Every form is blocked.');
  else if (forms.starAllowed) {
    can.push(
      forms.closed.length > 0
        ? `Forms allowed: every form except ${sentence(forms.closed.map(formChoice))}.`
        : 'Forms allowed: every form (*).',
    );
  } else if (forms.open.length > 0) {
    can.push(`Forms allowed: ${sentence(forms.open.map(formChoice))}.`);
  }
  const levelOpen = ACCESS_LEVELS.some((level) => accessOpen(grants, level.value));
  if (!forms.starDenied && !forms.starAllowed && forms.open.length === 0 && levelOpen) {
    cannot.push(
      'Cannot open a Priority form yet, so tools that read or change Priority are refused.',
    );
  }
  if (!forms.starDenied && forms.closed.length > 0) {
    cannot.push(`Cannot open ${sentence(forms.closed.map(formChoice))}.`);
  }

  if (allowedTools.length > 0) {
    can.push(`Can run ${allowedTools.length} ${allowedTools.length === 1 ? 'tool' : 'tools'}.`);
  }
  if (ledgerData.allow && !ledgerPdf.allow) {
    notes.push(
      'priority_customer_ledger can run as data (pdf: false). A PDF of that ledger is a print and follows the print rules.',
    );
  }
  for (const category of ['general', 'accounting', 'import'] as const) {
    const label = CATEGORY_LABEL[category];
    const inCategory = catalog.filter((tool) => tool.category === category);
    const matched = inCategory.filter((tool) =>
      levelsOpen(grants, requiredLevels(classify(tool.name))),
    );
    const running = matched.filter((tool) => allowed.has(tool.name));
    const stalled = matched.filter((tool) => {
      if (allowed.has(tool.name) || PRINT_TOOLS.has(tool.name)) return false;
      return decide(principal, tool.name, undefined, { listOnly: true }).reason !== 'tool_denied';
    });
    if (running.length > 0) {
      can.push(`Can run ${label}: ${sentence(running.map((tool) => tool.name))}.`);
    }
    if (matched.length === 0) cannot.push(`${label} are refused.`);
    else if (running.length === 0 && stalled.length > 0) {
      cannot.push(
        `None of these ${label} can run yet: ${sentence(stalled.map((tool) => tool.name))}.`,
      );
    }
  }

  const blockedTools = catalog
    .filter(
      (tool) =>
        decide(principal, tool.name, undefined, { listOnly: true }).reason === 'tool_denied',
    )
    .map((tool) => tool.name);
  if (blockedTools.length > 0) {
    cannot.push(`Blocked tools: ${sentence(blockedTools)}.`);
  }

  const missingLines = new Set<string>();
  for (const tool of catalog) {
    if (!levelsOpen(grants, requiredLevels(classify(tool.name)))) continue;
    const decision = decide(principal, tool.name, undefined, { listOnly: true });
    if (decision.reason !== 'entity_denied' || !decision.detail?.endsWith('_SUBFORM')) continue;
    const touch = toolTouch(tool.name);
    const siblingOpen = touch.forms.some(
      (form) => form !== decision.detail && entityVisible(principal, form),
    );
    if (siblingOpen && decision.detail) missingLines.add(decision.detail);
  }
  if (missingLines.has('ORDERITEMS_SUBFORM')) {
    notes.push('Order lines need ORDERITEMS_SUBFORM before a sales order can be opened.');
  }
  const attachmentNote = attachmentRequirementNote(principal, grants, forms);
  if (attachmentNote) notes.push(attachmentNote);
  const otherLines = [...missingLines].filter((form) => form !== 'ORDERITEMS_SUBFORM').sort();
  if (otherLines.length > 0) {
    notes.push(
      `Line forms still needed before the related tools can run: ${sentence(otherLines.map(formChoice))}.`,
    );
  }

  for (const level of ACCESS_LEVELS) {
    const allowedLevel = grants.some(
      (grant) =>
        grant.effect === 'allow' && grant.scope === 'access' && grant.value === level.value,
    );
    const deniedLevel = grants.some(
      (grant) => grant.effect === 'deny' && grant.scope === 'access' && grant.value === level.value,
    );
    if (allowedLevel && deniedLevel) {
      notes.push(`${level.title} is blocked. A block wins over an allow of the same item.`);
    }
  }

  const hides = grants.filter((grant) => grant.scope === 'field' && grant.effect === 'deny');
  const fieldAllows = grants.filter((grant) => grant.scope === 'field' && grant.effect === 'allow');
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
        `${fieldChoice(grant.value)} is allowed. A personal exception that allows this column replaces the role's rule for this exact column. It does not reveal other columns.`,
      );
    }
  }

  const globalHide = hides.some((grant) => !grant.value.includes('.'));
  const probed = printProbeForms(forms);
  const printResults = probed.map((form) => ({
    form,
    decision: decide(principal, 'priority_print_document', { form }),
  }));
  const printable = printResults.filter((row) => row.decision.allow).map((row) => row.form);
  const printBlocked = printResults
    .filter((row) => row.decision.reason === 'print_blocked')
    .map((row) => row.form);
  if (globalHide && printBlocked.length > 0 && printable.length === 0) {
    cannot.push(
      'Cannot print any form. A hidden column applies to every form, and the printed file is not filtered.',
    );
  } else if (printBlocked.length > 0 && printable.length > 0) {
    can.push(
      `Can print ${printable.length} of ${printResults.length} forms, except ${sentence(printBlocked.map(formChoice))}. The printed file is not filtered.`,
    );
    cannot.push(`Cannot print ${sentence(printBlocked.map(formChoice))}.`);
  } else if (printBlocked.length > 0) {
    cannot.push(`Cannot print ${sentence(printBlocked.map(formChoice))}.`);
  } else if (printable.length > 0 && hides.length > 0) {
    can.push(
      `Can print all ${printable.length} relevant forms. The printed file is not filtered, so a hidden column can appear on paper.`,
    );
  } else if (hides.length === 0 && printable.length > 0) {
    notes.push(
      'Nothing is hidden, so printing is not blocked by a field rule. A printout still shows every column.',
    );
  }

  return { headline: headlineFrom(can, cannot), can, cannot, notes, allowedTools };
}

function summaryPrincipal(grants: Grant[]): Principal {
  return {
    id: 'summary',
    username: 'summary',
    displayName: '',
    isAdmin: false,
    disabled: false,
    roleGrants: grants,
    userGrants: [],
  };
}

function accessOpen(grants: Grant[], level: string): boolean {
  const allowed = grants.some(
    (grant) => grant.effect === 'allow' && grant.scope === 'access' && grant.value === level,
  );
  const denied = grants.some(
    (grant) => grant.effect === 'deny' && grant.scope === 'access' && grant.value === level,
  );
  return allowed && !denied;
}

function levelsOpen(grants: Grant[], levels: string[]): boolean {
  return levels.every((level) => accessOpen(grants, level));
}

function formGrants(grants: Grant[]): {
  starAllowed: boolean;
  starDenied: boolean;
  open: string[];
  closed: string[];
} {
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
  return { starAllowed, starDenied, open, closed: entityDenies.filter((value) => value !== '*') };
}

function printProbeForms(forms: ReturnType<typeof formGrants>): string[] {
  if (forms.starDenied) return [];
  if (forms.starAllowed) {
    return knownForms().filter((form) => !form.endsWith('_SUBFORM'));
  }
  return forms.open.filter((form) => !form.endsWith('_SUBFORM'));
}

const ATTACHMENT_TOOLS = [
  'priority_list_attachments',
  'priority_get_attachment_url',
  'priority_upload_attachment',
] as const;

function attachmentRequirementNote(
  principal: Principal,
  grants: Grant[],
  forms: ReturnType<typeof formGrants>,
): string {
  const tools = ATTACHMENT_TOOLS.filter((name) =>
    levelsOpen(grants, requiredLevels(classify(name))),
  );
  if (tools.length === 0) return '';
  const parents = forms.starAllowed
    ? ['LOGPART', 'ORDERS', 'AINVOICES', 'IMPFILES']
    : forms.open.filter((form) => !form.endsWith('_SUBFORM'));
  const gaps = new Set<string>();
  for (const name of tools) {
    for (const form of parents) {
      const decision = decide(principal, name, { entityType: form });
      if (
        decision.reason === 'entity_denied' &&
        (decision.detail === 'EXTFILES_SUBFORM' || decision.detail === 'PARTEXTFILE_SUBFORM')
      ) {
        gaps.add(`${formChoice(form)} needs ${decision.detail}`);
      }
    }
  }
  if (gaps.size === 0) return '';
  return `Attachment tools need the attachment lines as well: ${sentence([...gaps])}. Parts / Items use PARTEXTFILE_SUBFORM. Most other forms use EXTFILES_SUBFORM.`;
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
