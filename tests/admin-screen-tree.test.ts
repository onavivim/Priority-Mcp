import { describe, expect, it } from 'vitest';
import { SCREEN_GROUPS } from '../src/admin/copy.js';
import {
  type TreeScreen,
  accessAllowsWrite,
  buildPrivilegeTree,
  decorateScreenTree,
  groupScreenModules,
  leafMark,
  moduleIdForForm,
  nestScreenToggles,
  rollupMarks,
} from '../src/admin/screen-tree.js';

function screen(form: string, extra: Partial<TreeScreen> = {}): TreeScreen {
  return {
    form,
    label: form,
    allowed: false,
    locked: false,
    note: '',
    ceilingAccess: '',
    ...extra,
  };
}

describe('privilege marks', () => {
  it('marks a closed or locked screen as X', () => {
    expect(leafMark(screen('CUSTOMERS'), { readOnly: false, canWrite: true })).toBe('X');
    expect(
      leafMark(screen('CUSTOMERS', { allowed: true, locked: true, ceilingAccess: 'write' }), {
        readOnly: false,
        canWrite: true,
      }),
    ).toBe('X');
  });

  it('shows the Priority ceiling even when the local MCP toggle is still off', () => {
    expect(
      leafMark(screen('CUSTOMERS', { allowed: false, ceilingAccess: 'write' }), {
        readOnly: true,
        canWrite: false,
      }),
    ).toBe('W');
    expect(
      leafMark(screen('ORDERS', { allowed: false, ceilingAccess: 'read' }), {
        readOnly: false,
        canWrite: true,
      }),
    ).toBe('R');
  });

  it('marks a screen with no ceiling as R when the server is read-only or write is not granted', () => {
    expect(
      leafMark(screen('CUSTOMERS', { allowed: true }), {
        readOnly: true,
        canWrite: true,
      }),
    ).toBe('R');
    expect(
      leafMark(screen('CUSTOMERS', { allowed: true, ceilingAccess: 'read' }), {
        readOnly: false,
        canWrite: true,
      }),
    ).toBe('R');
    expect(
      leafMark(screen('CUSTOMERS', { allowed: true }), {
        readOnly: false,
        canWrite: false,
      }),
    ).toBe('R');
  });

  it('marks an open writable screen as W only when write is actually effective', () => {
    expect(
      leafMark(screen('CUSTOMERS', { allowed: true, ceilingAccess: 'write' }), {
        readOnly: false,
        canWrite: true,
      }),
    ).toBe('W');
  });

  it('rolls a mixed branch up to ! and a uniform branch to the shared mark', () => {
    expect(rollupMarks(['W', 'W'])).toBe('W');
    expect(rollupMarks(['R', 'R'])).toBe('R');
    expect(rollupMarks(['X', 'X'])).toBe('X');
    expect(rollupMarks(['W', 'X'])).toBe('!');
    expect(rollupMarks(['R', 'W'])).toBe('!');
    expect(rollupMarks(['R', 'X'])).toBe('!');
    expect(rollupMarks([])).toBe('X');
  });

  it('treats a write deny as no write access', () => {
    expect(
      accessAllowsWrite([
        { effect: 'allow', scope: 'access', value: 'write' },
        { effect: 'deny', scope: 'access', value: 'write' },
      ]),
    ).toBe(false);
    expect(accessAllowsWrite([{ effect: 'allow', scope: 'access', value: 'write' }])).toBe(true);
  });
});

describe('privilege tree grouping', () => {
  it('places screens under Priority modules and nests subforms under their parent', () => {
    expect(moduleIdForForm('CUSTOMERS')).toBe('crm');
    expect(moduleIdForForm('CUSTPERSONNEL_SUBFORM')).toBe('crm');
    expect(moduleIdForForm('ORDERS')).toBe('sales');
    expect(moduleIdForForm('ORDERITEMS_SUBFORM')).toBe('sales');
    expect(moduleIdForForm('PORDERS')).toBe('purchasing');
    expect(moduleIdForForm('LOGPART')).toBe('inventory');
    expect(moduleIdForForm('PARTBALANCE_SUBFORM')).toBe('inventory');
    expect(moduleIdForForm('FNCTRANS')).toBe('finance');
    expect(moduleIdForForm('IMPFILES')).toBe('import');
    expect(moduleIdForForm('FUTURE_SCREEN')).toBe('other');

    const nested = nestScreenToggles([
      screen('CUSTOMERS', { allowed: true, ceilingAccess: 'write' }),
      screen('CUSTPERSONNEL_SUBFORM', { allowed: false, ceilingAccess: 'read' }),
      screen('LOGPART', { allowed: true, locked: true }),
    ]);
    const customers = nested.find((item) => item.form === 'CUSTOMERS');
    expect(customers?.children?.map((child) => child.form)).toEqual(
      SCREEN_GROUPS.find((group) => group.form === 'CUSTOMERS')?.children.filter((child) =>
        ['CUSTPERSONNEL_SUBFORM'].includes(child),
      ),
    );
    expect(nested.some((item) => item.form === 'CUSTPERSONNEL_SUBFORM')).toBe(false);

    const tree = buildPrivilegeTree(nested, { readOnly: false, canWrite: true });
    expect(tree.modules.map((module) => module.label)).toEqual(['קשרי לקוחות', 'ניהול מלאי']);
    expect(tree.modules[0]?.screens[0]?.form).toBe('CUSTOMERS');
    expect(tree.modules[0]?.screens[0]?.ownMark).toBe('W');
    expect(tree.modules[0]?.screens[0]?.children?.[0]?.ownMark).toBe('R');
    expect(tree.modules[0]?.screens[0]?.mark).toBe('!');
    expect(tree.modules[0]?.mark).toBe('!');
    expect(tree.modules[1]?.mark).toBe('X');
    expect(tree.mark).toBe('!');
  });

  it('keeps every nested registry screen in exactly one module', () => {
    const nested = nestScreenToggles(
      SCREEN_GROUPS.flatMap((group) => [
        screen(group.form),
        ...group.children.map((child) => screen(child)),
      ]),
    );
    const modules = groupScreenModules(
      decorateScreenTree(nested, { readOnly: true, canWrite: false }),
    );
    const seen = new Set<string>();
    for (const module of modules) {
      for (const item of module.screens) {
        expect(seen.has(item.form), item.form).toBe(false);
        seen.add(item.form);
        for (const child of item.children ?? []) {
          expect(child.form.endsWith('_SUBFORM'), child.form).toBe(true);
          expect(moduleIdForForm(child.form)).toBe(module.id);
        }
      }
    }
    for (const group of SCREEN_GROUPS) {
      expect(seen.has(group.form), group.form).toBe(true);
    }
  });
});
