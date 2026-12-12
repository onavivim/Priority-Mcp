import { describe, expect, it } from 'vitest';
import { COLUMN_PICKS, COMMON_FORMS, SCREEN_GROUPS, heFormLabel } from '../src/admin/copy.js';
import { knownForms } from '../src/authz/entities.js';
import {
  ACCOUNTING_TOOL_DEFINITIONS,
  TOOL_DEFINITIONS,
} from '../src/lib/capability-definitions.js';

function listedForms(): Set<string> {
  return new Set(SCREEN_GROUPS.flatMap((group) => [group.form, ...group.children]));
}

function childrenOf(form: string): string[] {
  return SCREEN_GROUPS.find((group) => group.form === form)?.children ?? [];
}

describe('admin screen registry', () => {
  it('lists every capability form and every known subform, once', () => {
    const listed = listedForms();
    const declared = new Set<string>();
    for (const tool of [...TOOL_DEFINITIONS, ...ACCOUNTING_TOOL_DEFINITIONS]) {
      for (const form of tool.requiredForms) {
        const name = form.trim().toUpperCase();
        if (!name || name === '*' || name.includes('*')) continue;
        declared.add(name);
      }
    }
    expect(declared.size).toBeGreaterThan(20);
    for (const form of declared) expect(listed.has(form), form).toBe(true);
    for (const form of knownForms()) {
      if (form === '*' || form.includes('*')) continue;
      expect(listed.has(form), form).toBe(true);
    }
    expect(listed.has('*')).toBe(false);

    const seen = new Map<string, number>();
    for (const group of SCREEN_GROUPS) {
      seen.set(group.form, (seen.get(group.form) ?? 0) + 1);
      for (const child of group.children) {
        expect(child.endsWith('_SUBFORM'), child).toBe(true);
        seen.set(child, (seen.get(child) ?? 0) + 1);
      }
    }
    for (const [form, count] of seen) expect(count, form).toBe(1);
  });

  it('keeps the operational screens first and nests the known subforms', () => {
    expect(SCREEN_GROUPS.slice(0, 8).map((group) => group.form)).toEqual([
      'CUSTOMERS',
      'LOGPART',
      'ORDERS',
      'AINVOICES',
      'DOCUMENTS_D',
      'PORDERS',
      'SUPPLIERS',
      'WAREHOUSES',
    ]);
    const rest = SCREEN_GROUPS.slice(8).map((group) => group.form);
    const parents = rest.filter((form) => !form.endsWith('_SUBFORM'));
    const orphans = rest.filter((form) => form.endsWith('_SUBFORM'));
    expect(parents).toEqual([...parents].sort());
    expect(orphans).toEqual([...orphans].sort());
    expect(rest.indexOf(parents[0] ?? '')).toBeLessThan(rest.indexOf(orphans[0] ?? 'ZZZ'));

    expect(childrenOf('CUSTOMERS')).toContain('CUSTPERSONNEL_SUBFORM');
    expect(childrenOf('LOGPART')).toContain('PARTBALANCE_SUBFORM');
    expect(childrenOf('ORDERS')).toContain('ORDERITEMS_SUBFORM');
    expect(childrenOf('AINVOICES')).toContain('AINVOICEITEMS_SUBFORM');
    expect(childrenOf('PORDERS')).toContain('PORDERITEMS_SUBFORM');
    expect(childrenOf('DOCUMENTS_D')).toEqual(['TRANSORDER_D_SUBFORM']);
  });

  it('derives COMMON_FORMS from the same tree and labels every current screen', () => {
    expect(COMMON_FORMS).toEqual(SCREEN_GROUPS.flatMap((group) => [group.form, ...group.children]));
    expect(COLUMN_PICKS.DOCUMENTS_D).toEqual(['TOTPRICE', 'QPRICE', 'DISPRICE', 'VAT']);
    const missing: string[] = [];
    for (const form of COMMON_FORMS) {
      const label = heFormLabel(form);
      if (label === form || label === 'שורות במסך') missing.push(form);
    }
    expect(missing).toEqual([]);
    expect(heFormLabel('DOCUMENTS_D')).toBe('תעודות משלוח');
    expect(heFormLabel('FUTURE_SCREEN')).toBe('FUTURE_SCREEN');
    expect(heFormLabel('FUTURE_LINES_SUBFORM')).toBe('FUTURE_LINES_SUBFORM');
  });
});
