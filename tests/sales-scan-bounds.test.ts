import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { PriorityError } from '../src/client/errors.js';
import type { PriorityClient } from '../src/client/priority-client.js';
import { createOperation } from '../src/runtime/operation-context.js';
import type { SalesParams } from '../src/services/reports/sales-aggregate.js';
import { runSalesReport } from '../src/services/reports/sales-reader.js';
import { productSalesByPeriodFields } from '../src/tools/sales-report.js';
import { reportMetadata } from './report-metadata-fixture.js';

afterEach(() => {
  vi.useRealTimers();
});

const base = {
  fromDate: '2026-01-01',
  toDate: '2026-01-01',
  bucket: 'month' as const,
  metric: 'quantity' as const,
  includeDeliveryNotes: false,
  windowDays: 31,
};

function invoice(lines: Array<Record<string, unknown>>) {
  return {
    IVNUM: 'IV1',
    DEBIT: 'D',
    IVTYPE: 'A',
    STATDES: 'סופית',
    IVDATE: '2026-01-01',
    AINVOICEITEMS_SUBFORM: lines,
  };
}

function clientFor(
  list: (
    form: string,
    query: string,
    options?: { budgetMs?: number; retryMode?: string },
  ) => Promise<unknown>,
) {
  const queries: Array<{
    form: string;
    query: string;
    options?: { budgetMs?: number; retryMode?: string };
  }> = [];
  const client = {
    request: async (path: string) => reportMetadata(path),
    list: async (
      form: string,
      query: string,
      options?: { budgetMs?: number; retryMode?: string },
    ) => {
      queries.push({ form, query, options });
      return list(form, query, options);
    },
    listNext: async () => ({ value: [] }),
  } as unknown as PriorityClient;
  return { client, queries };
}

const run = (client: PriorityClient, params: SalesParams) =>
  runSalesReport(client, params, {
    concurrency: 1,
    ctx: createOperation('report', { workClass: 'report' }),
  });

function filterOf(query: string): string {
  return decodeURIComponent(new URLSearchParams(query.slice(1)).get('$filter') ?? '');
}

describe('product sales scan bounds', () => {
  it('accepts at least 500 SKUs in the tool schema', () => {
    const schema = z.object(productSalesByPeriodFields);
    const day = { fromDate: '2026-01-01', toDate: '2026-03-31' };
    expect(
      schema.safeParse({
        ...day,
        products: Array.from({ length: 500 }, (_, index) => `SKU-${index}`),
      }).success,
    ).toBe(true);
    expect(
      schema.safeParse({
        ...day,
        products: Array.from({ length: 1001 }, (_, index) => `SKU-${index}`),
      }).success,
    ).toBe(false);
  });

  it('keeps 1, 60, and 400 SKU scans on one short query and filters with a set', async () => {
    const lines = [
      { LINEKEY: 1, PARTNAME: 'SKU-KEEP', TQUANT: 4 },
      { LINEKEY: 2, PARTNAME: 'SKU-DROP', TQUANT: 9 },
    ];
    const captured: string[] = [];
    for (const count of [1, 60, 400]) {
      const products = [
        'SKU-KEEP',
        ...Array.from({ length: count - 1 }, (_, index) => `SKU-${index}`),
      ];
      const { client, queries } = clientFor(async (_form, query) => {
        if (Number(new URLSearchParams(query.slice(1)).get('$skip') ?? 0) > 0) return { value: [] };
        return { value: [invoice(lines)] };
      });
      const output = await run(client, { ...base, products });
      expect(output.result.grandTotal).toBe(4);
      expect(output.result.rows[0]?.['SKU-DROP']).toBeUndefined();
      const query = queries[0]?.query ?? '';
      captured.push(query);
      expect(Buffer.byteLength(query)).toBeLessThan(1000);
      expect(decodeURIComponent(query)).not.toContain('PARTNAME eq');
      expect(query).not.toContain('SKU-KEEP');
      expect(Number(new URLSearchParams(query.slice(1)).get('$top'))).toBeLessThanOrEqual(50);
    }
    expect(captured[0]).toBe(captured[1]);
    expect(captured[1]).toBe(captured[2]);
  });

  it('shrinks a timed-out first page instead of waiting out the report deadline', async () => {
    const tops: number[] = [];
    const started = Date.now();
    const { client, queries } = clientFor(async (_form, query, options) => {
      expect(options?.retryMode).toBe('never');
      expect(options?.budgetMs).toBeLessThanOrEqual(25_000);
      const top = Number(new URLSearchParams(query.slice(1)).get('$top'));
      tops.push(top);
      if (Number(new URLSearchParams(query.slice(1)).get('$skip') ?? 0) > 0) return { value: [] };
      if (top > 10) throw new PriorityError('timeout', 408);
      return { value: [invoice([{ LINEKEY: 1, PARTNAME: 'SKU-KEEP', TQUANT: 3 }])] };
    });
    const output = await run(client, { ...base, products: ['SKU-KEEP'] });
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(tops.filter((top) => top > 10)).toEqual([50, 20]);
    expect(tops).toContain(10);
    expect(output.result.grandTotal).toBe(3);
    expect(output.result.meta.coverageComplete).toBe(true);
    expect(output.result.meta.diagnostics).toMatchObject({
      adaptiveShrinks: 2,
      windowSplits: 0,
      initialPageSize: 50,
    });
    expect(queries[0]?.options?.retryMode).toBe('never');
  });

  it('splits the date window after the page ladder is exhausted', async () => {
    const { client } = clientFor(async (_form, query) => {
      const filter = filterOf(query);
      if (Number(new URLSearchParams(query.slice(1)).get('$skip') ?? 0) > 0) return { value: [] };
      if (filter.includes('2026-01-01') && filter.includes('2026-01-03'))
        throw new PriorityError('timeout', 408);
      const day = filter.match(/2026-01-(\d\d)/)?.[1] ?? '01';
      return {
        value: [
          {
            ...invoice([{ LINEKEY: 1, PARTNAME: 'SKU-KEEP', TQUANT: 1 }]),
            IVNUM: `IV${day}`,
            IVDATE: `2026-01-${day}`,
          },
        ],
      };
    });
    const output = await run(client, {
      ...base,
      products: ['SKU-KEEP'],
      toDate: '2026-01-02',
    });
    expect(output.result.meta.coverageComplete).toBe(true);
    expect(output.result.grandTotal).toBe(2);
    expect(output.result.meta.diagnostics.windowSplits).toBeGreaterThanOrEqual(1);
    expect(output.result.meta.diagnostics.adaptiveShrinks).toBeGreaterThanOrEqual(2);
    expect(output.result.meta.diagnostics.metadataMs).toBeGreaterThanOrEqual(0);
    expect(output.result.meta.diagnostics.pagesScanned).toBeGreaterThan(0);
  });

  it('puts final status on the DOCUMENTS_D parent filter', async () => {
    const { client, queries } = clientFor(async (form, query) => {
      if (Number(new URLSearchParams(query.slice(1)).get('$skip') ?? 0) > 0) return { value: [] };
      if (form === 'DOCUMENTS_D') {
        return {
          value: [
            {
              DOCNO: 'DN1',
              CURDATE: '2026-01-01',
              STATDES: 'סופית',
              IVALL: 'Y',
              TRANSORDER_D_SUBFORM: [
                { LINEKEY: 1, PARTNAME: 'SKU-KEEP', TQUANT: 5, IVNUM: 'OTHER' },
              ],
            },
          ],
        };
      }
      return { value: [invoice([{ LINEKEY: 1, PARTNAME: 'SKU-KEEP', TQUANT: 2 }])] };
    });
    const output = await run(client, {
      ...base,
      products: ['SKU-KEEP'],
      includeDeliveryNotes: true,
    });
    const delivery = queries.find((entry) => entry.form === 'DOCUMENTS_D');
    expect(delivery).toBeTruthy();
    expect(filterOf(delivery?.query ?? '')).toContain("STATDES eq 'סופית'");
    expect(filterOf(queries[0]?.query ?? '')).toContain("STATDES eq 'סופית'");
    expect(output.result.grandTotal).toBe(7);
    expect(output.result.meta.coverageComplete).toBe(true);
  });

  it('skips DOCUMENTS_D when the invoice scan is incomplete and does not call that a verified zero', async () => {
    const forms: string[] = [];
    const { client } = clientFor(async (form, query) => {
      forms.push(form);
      if (Number(new URLSearchParams(query.slice(1)).get('$skip') ?? 0) > 0) return { value: [] };
      return {
        value: [
          {
            IVNUM: 'IV1',
            DEBIT: 'D',
            IVTYPE: 'A',
            STATDES: 'סופית',
            IVDATE: '2026-01-01',
            AINVOICEITEMS_SUBFORM: null,
          },
        ],
      };
    });
    const output = await run(client, {
      ...base,
      products: ['SKU-KEEP'],
      includeDeliveryNotes: true,
    });
    expect(forms).not.toContain('DOCUMENTS_D');
    expect(output.result.grandTotal).toBe(0);
    expect(output.result.meta.complete).toBe(false);
    expect(output.result.meta.coverageComplete).toBe(false);
    expect(output.result.meta.missingWindows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ source: 'DOCUMENTS_D', reason: 'invoiceScanIncomplete' }),
      ]),
    );
    expect(output.result.warnings.join(' ')).toContain('not a verified zero');
    expect(output.result.meta.diagnostics.stopReasons).toContain('invoiceScanIncomplete');
  });

  it('does not scan when targeted metadata is unavailable', async () => {
    const list = vi.fn();
    const client = {
      request: async () => {
        throw new Error('metadata down');
      },
      list,
      listNext: async () => ({ value: [] }),
    } as unknown as PriorityClient;
    const output = await run(client, { ...base, products: ['SKU-KEEP'] });
    expect(list).not.toHaveBeenCalled();
    expect(output.result.grandTotal).toBe(0);
    expect(output.result.meta.coverageComplete).toBe(false);
    expect(output.result.warnings.join(' ')).toContain('targeted metadata');
    expect(output.result.meta.missingWindows[0]?.reason).toBe('metadataUnavailable');
    expect(output.result.meta.diagnostics.stopReasons).toContain('metadataUnavailable');
  });

  it('bounds a hung metadata read instead of using the whole report deadline', async () => {
    vi.useFakeTimers();
    const list = vi.fn();
    const client = {
      request: (
        _path: string,
        _key: unknown,
        _query: unknown,
        options?: { signal?: AbortSignal },
      ) =>
        new Promise((_resolve, reject) => {
          const fail = () => reject(new Error('metadata timeout'));
          if (options?.signal?.aborted) fail();
          else options?.signal?.addEventListener('abort', fail, { once: true });
        }),
      list,
      listNext: async () => ({ value: [] }),
    } as unknown as PriorityClient;
    const pending = runSalesReport(
      client,
      { ...base, products: ['SKU-KEEP'] },
      {
        concurrency: 1,
        ctx: createOperation('report', {
          workClass: 'report',
          deadlineAt: Date.now() + 120_000,
        }),
      },
    );
    await vi.advanceTimersByTimeAsync(21_000);
    const output = await pending;
    expect(list).not.toHaveBeenCalled();
    expect(output.result.meta.missingWindows[0]?.reason).toBe('metadataUnavailable');
    expect(output.result.meta.diagnostics.metadataMs).toBeLessThan(120_000);
    expect(output.result.warnings.join(' ')).toContain('targeted metadata');
  });
});
