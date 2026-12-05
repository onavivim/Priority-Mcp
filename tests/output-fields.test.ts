import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { guardSdkRecord, runWithFieldRules } from '../src/authz/field-guard.js';
import { OUTPUT_BY_TOOL, OUTPUT_SOURCES } from '../src/authz/output-fields.js';
import { redactValue } from '../src/authz/redact.js';

const ROOTS = ['src/tools', 'src/lib', 'src/services'];

function files(path: string): string[] {
  if (!statSync(path).isDirectory()) return [path];
  return readdirSync(path)
    .flatMap((name) => files(join(path, name)))
    .filter((file) => file.endsWith('.ts'));
}

function scannedRenames(): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>();
  for (const file of ROOTS.flatMap((root) => files(join(process.cwd(), root)))) {
    if (file.includes(`${join('src', 'authz')}`) || file.includes(`${join('src', 'demo')}`))
      continue;
    const source = readFileSync(file, 'utf8');
    for (const match of source.matchAll(/(\w+)\s*:\s*([^,\n]{0,200})/g)) {
      const key = match[1] ?? '';
      const fields = [
        ...(match[2] ?? '').matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\??\.([A-Z][A-Z0-9_]{2,})\b/g),
        ...(match[2] ?? '').matchAll(
          /\b[A-Za-z_][A-Za-z0-9_]*\??\.?\[['"]([A-Z][A-Z0-9_]{2,})['"]\]/g,
        ),
      ].map((item) => item[1] ?? '');
      if (!/^[a-z][A-Za-z0-9_]{2,}$/.test(key) || fields.length === 0) continue;
      if (
        [
          'deadlineAt',
          'body',
          'row',
          'lines',
          'reason',
          'result',
          'number',
          'available',
          'mode',
          'title',
          'chromePath',
          'outputDir',
          'limits',
          'null',
          'field',
          'content',
          'continues',
        ].includes(key)
      )
        continue;
      if (fields.length === 1 && fields[0] === key.toUpperCase()) continue;
      const known = map.get(key) ?? new Set<string>();
      for (const field of fields) if (field) known.add(field);
      map.set(key, known);
    }
  }
  return map;
}

describe('renamed output keys', () => {
  it('maps every renamed output key to the Priority fields it is copied from', () => {
    const missing: string[] = [];
    for (const [key, fields] of scannedRenames()) {
      const mapped =
        OUTPUT_SOURCES[key] ?? Object.values(OUTPUT_BY_TOOL).find((table) => table[key])?.[key];
      if (!mapped) {
        missing.push(key);
        continue;
      }
      for (const field of fields) {
        if (!mapped.includes(field)) missing.push(`${key} missing ${field}`);
      }
    }
    expect(missing).toEqual([]);
  });

  it('hides a computed balance when any source field is hidden', () => {
    const hidden = redactValue(
      { balance: 50, creditLimit: 10, salesRep: 'Ada', rows: [{ id: 1 }] },
      [{ pattern: 'MAX_CREDIT' }, { pattern: 'CLOSED' }],
      'CUSTOMERS',
      0,
      'priority_list_customers',
    ) as { balance: unknown; creditLimit: unknown; salesRep: unknown; rows: unknown };
    expect(hidden.creditLimit).toBe('[hidden]');
    expect(hidden.salesRep).toBe('Ada');
    expect(hidden.rows).toEqual([{ id: 1 }]);
    const ledger = redactValue(
      { balance: 12, journal: 'J1', type: 'INV', counterAccount: '1000 Sales' },
      [{ entity: 'ACCFNCITEMS2', pattern: 'DEBIT' }],
      'ACCFNCITEMS2',
      0,
      'priority_customer_ledger',
    ) as { balance: unknown; journal: unknown };
    expect(ledger.balance).toBe('[hidden]');
    expect(ledger.journal).toBe('J1');
  });

  it('hides an expanded subform field under that subform, not the parent', () => {
    const hidden = redactValue(
      { ORDNAME: 'SO1', ALLOWED_SUBFORM: [{ SECRETF: 'LEAK-SECRET' }] },
      [{ entity: 'ALLOWED_SUBFORM', pattern: 'SECRETF' }],
      'ORDERS',
    ) as { ALLOWED_SUBFORM: Array<{ SECRETF: string }> };
    expect(JSON.stringify(hidden)).not.toContain('LEAK-SECRET');
    expect(hidden.ALLOWED_SUBFORM[0]?.SECRETF).toBe('[hidden]');
  });

  it('redacts a Web SDK row at the shared choke point', () => {
    const row = runWithFieldRules([{ entity: 'ACCFNCITEMS2', pattern: 'FNCNUM' }], () =>
      guardSdkRecord({ FNCNUM: 'SECRET-JOURNAL', DETAILS: 'rent' }, 'ACCFNCITEMS2'),
    );
    expect(row.FNCNUM).toBe('[hidden]');
    expect(row.DETAILS).toBe('rent');
  });
});
