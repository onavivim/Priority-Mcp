import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { OUTPUT_SOURCES } from '../src/authz/output-fields.js';
import { redactValue } from '../src/authz/redact.js';

const ROOTS = [
  'src/tools/customers.ts',
  'src/tools/finance.ts',
  'src/tools/debts.ts',
  'src/tools/impfiles.ts',
  'src/tools/products.ts',
  'src/lib/ar-collections.ts',
  'src/services/accounting',
];

function files(path: string): string[] {
  if (!statSync(path).isDirectory()) return [path];
  return readdirSync(path)
    .flatMap((name) => files(join(path, name)))
    .filter((file) => file.endsWith('.ts'));
}

function scannedRenames(): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>();
  for (const file of ROOTS.flatMap((root) => files(join(process.cwd(), root)))) {
    const source = readFileSync(file, 'utf8');
    for (const match of source.matchAll(/(\w+)\s*:\s*([^,\n]{0,200})/g)) {
      const key = match[1] ?? '';
      const fields = [...(match[2] ?? '').matchAll(/\.([A-Z][A-Z0-9_]{2,})/g)].map(
        (item) => item[1] ?? '',
      );
      if (!/^[a-z][A-Za-z0-9_]{2,}$/.test(key) || fields.length === 0) continue;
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
      const mapped = OUTPUT_SOURCES[key];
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
      { balance: 50, creditLimit: 10, salesRep: 'Ada' },
      [{ pattern: 'MAX_CREDIT' }],
      'CUSTOMERS',
    ) as { balance: unknown; creditLimit: unknown; salesRep: unknown };
    expect(hidden.creditLimit).toBe('[hidden]');
    expect(hidden.salesRep).toBe('Ada');
    const priced = redactValue({ balance: 50 }, [{ pattern: 'CUSTBALANCE' }], 'CUSTOMERS') as {
      balance: unknown;
    };
    expect(priced.balance).toBe('[hidden]');
  });
});
