import { attachmentOwners, knownForms, toolTouch } from '../authz/entities.js';
import {
  ACCOUNTING_TOOL_DEFINITIONS,
  TOOL_DEFINITIONS,
  type ToolDefinition,
} from '../lib/capability-definitions.js';
import { FORM_SCHEMA } from '../lib/priority-schema.js';

/**
 * Admin screen tree, derived from the MCP registry (capability definitions,
 * tool touches, form schema, and attachment owners). New tools show up here
 * without another hardcoded list.
 */
export interface ScreenGroup {
  form: string;
  children: string[];
}

/** Operational screens stay first. Everything else is sorted by form code. */
export const LEADING_SCREENS = [
  'CUSTOMERS',
  'LOGPART',
  'ORDERS',
  'AINVOICES',
  'DOCUMENTS_D',
  'PORDERS',
  'SUPPLIERS',
  'WAREHOUSES',
] as const;

/**
 * Forms that ride along on a tool but do not own its lines. Dropped only to
 * break a tie, never to hide a screen.
 */
const CONTEXT_FORMS = new Set(['ACCDATES', 'COMPANIES', 'COUNTRIES', 'COSTINGLOG']);

/** Tokens that identify the parent when two forms tie. */
const PARENT_TOKENS = ['IMPFILE', 'PORDER', 'ORDER', 'PART', 'CUST', 'BANK', 'INVOICE', 'FNC'];

const DEFINITIONS: readonly ToolDefinition[] = [
  ...TOOL_DEFINITIONS,
  ...ACCOUNTING_TOOL_DEFINITIONS,
];

function normalize(value: string): string {
  return value.trim().toUpperCase();
}

function accepted(value: string): boolean {
  return Boolean(value) && value !== '*' && !value.includes('*');
}

function byCode(left: string, right: string): number {
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function stem(parent: string): string {
  return parent.endsWith('S') && parent.length > 4 ? parent.slice(0, -1) : parent;
}

interface Touch {
  parents: string[];
  subs: string[];
}

function touches(): Touch[] {
  const rows: Touch[] = [];
  for (const tool of DEFINITIONS) {
    const touch = toolTouch(tool.name);
    const names = [...touch.forms, ...touch.defaultForms].map(normalize).filter(accepted);
    rows.push({
      parents: [...new Set(names.filter((form) => !form.endsWith('_SUBFORM')))],
      subs: [...new Set(names.filter((form) => form.endsWith('_SUBFORM')))],
    });
  }
  return rows;
}

function directParents(forms: Set<string>): Map<string, string> {
  const direct = new Map<string, string>();
  const claim = (subform: string, parent: string) => {
    const sub = normalize(subform);
    const owner = normalize(parent);
    if (!accepted(sub) || !sub.endsWith('_SUBFORM') || !accepted(owner)) return;
    if (owner.endsWith('_SUBFORM') || direct.has(sub)) return;
    direct.set(sub, owner);
  };

  for (const [parent, schema] of Object.entries(FORM_SCHEMA)) {
    if (schema.lineSubform) claim(schema.lineSubform, parent);
  }
  for (const subform of forms) {
    const match = /^TRANSORDER_([A-Z])_SUBFORM$/.exec(subform);
    if (!match) continue;
    const parent = `DOCUMENTS_${match[1]}`;
    if (forms.has(parent)) claim(subform, parent);
  }
  for (const [subform, owners] of Object.entries(attachmentOwners())) {
    const unique = [...new Set(owners.map(normalize))].filter(accepted);
    if (unique.length === 1 && unique[0]) claim(subform, unique[0]);
  }
  return direct;
}

/**
 * Name match used only when a subform never shares a tool with a parent.
 * A screen whose own code is a prefix of the subform (PARTBAL / PARTBALANCE)
 * is not its parent.
 */
function stemParent(subform: string, parents: readonly string[]): string | undefined {
  const name = subform.replace(/_SUBFORM$/, '');
  let best = '';
  let bestLen = 0;
  for (const parent of parents) {
    if (name.startsWith(parent) && name.length > parent.length && !name.startsWith(`${parent}_`)) {
      continue;
    }
    const token = stem(parent);
    if (token.length >= 5 && name.startsWith(token) && token.length > bestLen) {
      best = parent;
      bestLen = token.length;
    }
  }
  return best || undefined;
}

function countsFor(subform: string, rows: Touch[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const row of rows) {
    if (!row.subs.includes(subform)) continue;
    for (const parent of row.parents) counts.set(parent, (counts.get(parent) ?? 0) + 1);
  }
  return counts;
}

function tokenWinner(subform: string, candidates: string[]): string | undefined {
  const name = subform.replace(/_SUBFORM$/, '');
  const hits = candidates.filter((parent) =>
    PARENT_TOKENS.some((token) => name.includes(token) && parent.includes(token)),
  );
  const unique = [...new Set(hits)];
  return unique.length === 1 ? unique[0] : undefined;
}

function majorityParent(subform: string, rows: Touch[]): string | undefined {
  const ranked = [...countsFor(subform, rows).entries()].sort(
    (left, right) => right[1] - left[1] || byCode(left[0], right[0]),
  );
  const top = ranked[0];
  if (!top) return undefined;
  const tied = ranked.filter((entry) => entry[1] === top[1]).map((entry) => entry[0]);
  const narrowed = tied.filter((parent) => !CONTEXT_FORMS.has(parent));
  const pool = narrowed.length > 0 ? narrowed : tied;
  if (pool.length === 1) return pool[0];
  return tokenWinner(subform, pool);
}

export function buildScreenGroups(): ScreenGroup[] {
  const forms = new Set(knownForms().map(normalize).filter(accepted));
  const direct = directParents(forms);
  const rows = touches();
  const subforms = [...forms].filter((form) => form.endsWith('_SUBFORM')).sort(byCode);
  const assigned = new Map<string, string>();

  for (const subform of subforms) {
    const parent = direct.get(subform);
    if (parent) assigned.set(subform, parent);
  }
  for (const subform of subforms) {
    if (assigned.has(subform)) continue;
    const parent = majorityParent(subform, rows);
    if (parent) assigned.set(subform, parent);
  }
  const parentNames = [...forms].filter((form) => !form.endsWith('_SUBFORM'));
  for (const subform of subforms) {
    if (assigned.has(subform)) continue;
    const parent = stemParent(subform, parentNames);
    if (parent) assigned.set(subform, parent);
  }

  const children = new Map<string, string[]>();
  for (const form of forms) {
    if (!form.endsWith('_SUBFORM')) children.set(form, []);
  }
  for (const [subform, parent] of assigned) {
    const list = children.get(parent) ?? [];
    list.push(subform);
    children.set(parent, list);
  }
  for (const subform of subforms) {
    if (assigned.has(subform) || children.has(subform)) continue;
    children.set(subform, []);
  }

  const leadingSet = new Set<string>(LEADING_SCREENS);
  const leading = LEADING_SCREENS.filter((form) => children.has(form));
  const restParents = [...children.keys()]
    .filter((form) => !form.endsWith('_SUBFORM') && !leadingSet.has(form))
    .sort(byCode);
  const orphans = [...children.keys()].filter((form) => form.endsWith('_SUBFORM')).sort(byCode);
  return [...leading, ...restParents, ...orphans].map((form) => ({
    form,
    children: [...(children.get(form) ?? [])].sort(byCode),
  }));
}

export const SCREEN_GROUPS: ScreenGroup[] = buildScreenGroups();

/** Same forms as the screen tree, parent then its subforms, so the two cannot diverge. */
export const COMMON_FORMS: string[] = SCREEN_GROUPS.flatMap((group) => [
  group.form,
  ...group.children,
]);
