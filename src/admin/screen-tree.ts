import type { PriorityMenuEntry } from '../authz/types.js';
import { SCREEN_GROUPS, type ScreenGroup } from './screens.js';

/** Priority-style privilege mark: write, read, closed, or mixed descendants. */
export type PrivilegeMark = 'W' | 'R' | 'X' | '!';

/** Minimal screen row the privilege tree groups and marks. */
export interface TreeScreen {
  form: string;
  menu?: boolean;
  managed?: boolean;
  label: string;
  allowed: boolean;
  locked: boolean;
  note: string;
  ceilingAccess?: '' | 'read' | 'write';
  lockKind?: '' | 'priority' | 'unimported' | 'manual' | 'unlinked';
  ownMark?: PrivilegeMark;
  mark?: PrivilegeMark;
  children?: TreeScreen[];
  columns?: {
    form: string;
    field: string;
    label: string;
    hidden: boolean;
    locked: boolean;
  }[];
}

export interface ScreenModule {
  id: string;
  label: string;
  mark: PrivilegeMark;
  screens: TreeScreen[];
}

export interface PrivilegeContext {
  readOnly: boolean;
  canWrite: boolean;
}

interface ModuleDef {
  id: string;
  label: string;
  forms: readonly string[];
}

/**
 * Priority main-menu modules, in the same order as Privileges Manager.
 * Subforms inherit the parent screen's module.
 */
export const SCREEN_MODULES: readonly ModuleDef[] = [
  {
    id: 'finance',
    label: 'כספים',
    forms: [
      'ACCOUNTS',
      'ACCOUNTS_PAYABLE',
      'ACCOUNTS_RECEIVABLE',
      'ACCDATES',
      'CASH_BANKS',
      'BANKPAGES',
      'BANKLINESA',
      'FNCTRANS',
      'BANKRECONSP',
      'BANKRECONQ',
      'QINVOICES',
      'ACCRECON',
      'TRIALBAL',
      'FNCPATTERNS',
      'BANKTRANSTYPES',
      'RECONMETHODS',
      'RECONTYPES',
      'COSTINGLOG',
      'TINVOICES',
      'PINVOICES',
      'PIVDETAILS',
      'PAYMENTHIST',
      'AGED_BALANCES',
      'COMPANIES',
      'COUNTRIES',
    ],
  },
  {
    id: 'crm',
    label: 'קשרי לקוחות',
    forms: ['CUSTOMERS', 'OBLIGO', 'CUST_AGED_BALANCES', 'OPENDEBT'],
  },
  {
    id: 'sales',
    label: 'מכירות',
    forms: [
      'ORDERS',
      'AINVOICES',
      'CINVOICES',
      'EINVOICES',
      'DOCUMENTS_D',
      'OPENINVOICES',
      'SALESINVOICEITEMS',
      'ORDERSBKMN',
    ],
  },
  {
    id: 'purchasing',
    label: 'רכש',
    forms: ['PORDERS', 'SUPPLIERS', 'DOCUMENTS_P', 'SUP_OPENDEBT', 'SUP_AGED_BALANCES'],
  },
  {
    id: 'inventory',
    label: 'ניהול מלאי',
    forms: ['LOGPART', 'PART', 'WAREHOUSES', 'PARTBAL', 'DOCUMENTS_J'],
  },
  {
    id: 'import',
    label: 'יבוא',
    forms: ['IMPFILES', 'CUSTOMSITEMS', 'IMPFILEIV'],
  },
];

const FORM_MODULE = new Map<string, string>();
for (const module of SCREEN_MODULES) {
  for (const form of module.forms) FORM_MODULE.set(form, module.id);
}

const PARENT_OF = new Map<string, string>();
for (const group of SCREEN_GROUPS) {
  for (const child of group.children) PARENT_OF.set(child, group.form);
}

export function moduleIdForForm(form: string): string {
  const key = form.trim().toUpperCase();
  const direct = FORM_MODULE.get(key);
  if (direct) return direct;
  const parent = PARENT_OF.get(key);
  if (parent) return FORM_MODULE.get(parent) ?? 'other';
  return 'other';
}

export function moduleLabel(id: string): string {
  return SCREEN_MODULES.find((module) => module.id === id)?.label ?? 'מסכים נוספים';
}

/**
 * Leaf mark for the privilege tree.
 * When Priority published a ceiling, the mark is that right (W / R), even if the
 * local MCP toggle is still off. The toggle cannot raise a closed Priority screen.
 * Rows with no ceiling (manual mode, templates) still follow the local grant.
 */
export function leafMark(
  screen: Pick<TreeScreen, 'allowed' | 'locked' | 'ceilingAccess'>,
  ctx: PrivilegeContext,
): PrivilegeMark {
  if (screen.locked) return 'X';
  if (screen.ceilingAccess === 'write') return 'W';
  if (screen.ceilingAccess === 'read') return 'R';
  if (!screen.allowed) return 'X';
  if (ctx.readOnly) return 'R';
  if (!ctx.canWrite) return 'R';
  return 'W';
}

/**
 * Parent mark: same as every descendant, otherwise mixed.
 * Mix of open and closed, or of read and write, is `!`.
 */
export function rollupMarks(marks: readonly PrivilegeMark[]): PrivilegeMark {
  if (marks.length === 0) return 'X';
  const unique = new Set(marks);
  if (unique.size === 1) {
    const only = marks[0];
    return only ?? 'X';
  }
  return '!';
}

export function descendantMarks(screen: TreeScreen): PrivilegeMark[] {
  const own = screen.ownMark ?? screen.mark ?? 'X';
  const nested = (screen.children ?? []).flatMap((child) => descendantMarks(child));
  return screen.menu && nested.length ? nested : [own, ...nested];
}

export function nestScreenToggles<T extends TreeScreen>(
  flat: T[],
  groups: readonly ScreenGroup[] = SCREEN_GROUPS,
): T[] {
  const byForm = new Map(flat.map((screen) => [screen.form, screen]));
  const used = new Set<string>();
  const nested: T[] = [];
  for (const group of groups) {
    const parent = byForm.get(group.form);
    if (!parent) continue;
    used.add(group.form);
    const children = group.children.flatMap((child) => {
      const node = byForm.get(child);
      if (!node) return [];
      used.add(child);
      return [{ ...node, children: undefined }];
    });
    nested.push({
      ...parent,
      children: children.length > 0 ? children : undefined,
    } as T);
  }
  for (const screen of flat) {
    if (used.has(screen.form)) continue;
    nested.push({ ...screen, children: undefined } as T);
  }
  return nested;
}

export function decorateScreenTree<T extends TreeScreen>(screens: T[], ctx: PrivilegeContext): T[] {
  return screens.map((screen) => decorateNode(screen, ctx));
}

function decorateNode<T extends TreeScreen>(screen: T, ctx: PrivilegeContext): T {
  const children = screen.children?.map((child) => decorateNode(child, ctx));
  const ownMark = leafMark(screen, ctx);
  const node = {
    ...screen,
    children: children && children.length > 0 ? children : undefined,
    ownMark,
  } as T;
  node.mark = children && children.length > 0 ? rollupMarks(descendantMarks(node)) : ownMark;
  return node;
}

export function buildPriorityMenu(
  screens: TreeScreen[],
  entries: PriorityMenuEntry[],
): TreeScreen[] {
  const byForm = new Map<string, TreeScreen>();
  for (const screen of screens) {
    byForm.set(screen.form, screen);
    for (const child of screen.children ?? []) byForm.set(child.form, child);
  }
  const children = new Map<string, Map<string, PriorityMenuEntry>>();
  for (const entry of entries) {
    const parent = `${entry.parentType}:${entry.parent}`;
    const siblings = children.get(parent) ?? new Map<string, PriorityMenuEntry>();
    siblings.set(`${entry.type}:${entry.code}`, entry);
    children.set(parent, siblings);
  }
  const collator = new Intl.Collator('he', { numeric: true });
  const placed = new Set<string>();
  const lineage = new Set<string>();
  // Repeated placements under different menus are legitimate. Limit malformed graphs.
  let remaining = 30000;
  function visit(parent: string): TreeScreen[] {
    if (lineage.has(parent) || lineage.size >= 40 || remaining <= 0) return [];
    lineage.add(parent);
    const siblings = [...(children.get(parent)?.values() ?? [])].sort(
      (a, b) => collator.compare(a.title, b.title) || a.code.localeCompare(b.code),
    );
    const nodes: TreeScreen[] = [];
    for (const entry of siblings) {
      const key = `${entry.type}:${entry.code}`;
      if (lineage.has(key) || remaining <= 0) continue;
      const screen = byForm.get(entry.code);
      if (entry.type === 'F' && !screen) continue;
      remaining -= 1;
      const nested = visit(key);
      if (entry.type !== 'F') {
        nodes.push({
          form: entry.code,
          label: entry.title,
          menu: true,
          ceilingAccess: entry.access,
          allowed: false,
          locked: false,
          note: '',
          children: nested,
        });
      } else if (screen) {
        placed.add(entry.code);
        nodes.push({ ...screen, label: `${entry.title} (${entry.code})`, children: nested });
      }
    }
    lineage.delete(parent);
    return nodes;
  }
  const nodes = visit('M:MAIN');
  if (nodes.length === 0) return [];
  const extra = [...byForm.values()]
    .filter((screen) => !placed.has(screen.form))
    .map((screen) => ({ ...screen, children: undefined }));
  if (extra.length) {
    nodes.push({
      form: '',
      label: 'מסכים ללא שיוך לתפריט',
      menu: true,
      allowed: false,
      locked: false,
      note: '',
      children: extra,
    });
  }
  return nodes;
}

export function groupScreenModules(screens: TreeScreen[]): ScreenModule[] {
  const buckets = new Map<string, TreeScreen[]>();
  for (const module of SCREEN_MODULES) buckets.set(module.id, []);
  buckets.set('other', []);
  for (const screen of screens) {
    const id = moduleIdForForm(screen.form);
    const list = buckets.get(id) ?? buckets.get('other');
    list?.push(screen);
  }
  const modules: ScreenModule[] = [];
  for (const module of SCREEN_MODULES) {
    const list = buckets.get(module.id) ?? [];
    if (list.length === 0) continue;
    modules.push({
      id: module.id,
      label: module.label,
      mark: rollupMarks(list.flatMap((screen) => descendantMarks(screen))),
      screens: list,
    });
  }
  const extra = buckets.get('other') ?? [];
  if (extra.length > 0) {
    modules.push({
      id: 'other',
      label: 'מסכים נוספים',
      mark: rollupMarks(extra.flatMap((screen) => descendantMarks(screen))),
      screens: extra,
    });
  }
  return modules;
}

export function rootMark(modules: readonly ScreenModule[]): PrivilegeMark {
  return rollupMarks(modules.flatMap((module) => module.screens.flatMap(descendantMarks)));
}

export function buildPrivilegeTree<T extends TreeScreen>(
  screens: T[],
  ctx: PrivilegeContext,
): { screens: T[]; modules: ScreenModule[]; mark: PrivilegeMark } {
  const decorated = decorateScreenTree(screens, ctx);
  const modules = groupScreenModules(decorated);
  return { screens: decorated, modules, mark: rootMark(modules) };
}

export function accessAllowsWrite(
  grants: readonly { effect: string; scope: string; value: string }[],
): boolean {
  const allowed = grants.some(
    (grant) => grant.effect === 'allow' && grant.scope === 'access' && grant.value === 'write',
  );
  const denied = grants.some(
    (grant) => grant.effect === 'deny' && grant.scope === 'access' && grant.value === 'write',
  );
  return allowed && !denied;
}
