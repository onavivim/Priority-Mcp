import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { describe, expect, it, vi } from 'vitest';
import type { PriorityClient } from '../src/client/priority-client.js';
import { TOOL_DEFINITIONS } from '../src/lib/capability-definitions.js';
import { registerFinanceTools } from '../src/tools/finance.js';

function harness(list: ReturnType<typeof vi.fn>, listNext = vi.fn()) {
  type Handler = (params: Record<string, unknown>) => Promise<{ content: { text: string }[] }>;
  const handlers = new Map<string, Handler>();
  const server = {
    tool: (name: string, _description: string, _schema: unknown, handler: Handler) =>
      handlers.set(name, handler),
  };
  registerFinanceTools(
    server as unknown as McpServer,
    {
      list,
      listNext,
    } as unknown as PriorityClient,
  );
  return async (name: string, params: Record<string, unknown>) => {
    const handler = handlers.get(name);
    if (!handler) throw new Error(`Missing handler: ${name}`);
    return JSON.parse((await handler(params)).content[0].text) as Record<string, unknown>;
  };
}

const invoices = [
  {
    IVNUM: 'A1',
    DEBIT: 'D',
    IVTYPE: 'A',
    IVDATE: '2026-01-05T00:00:00Z',
    CUSTNAME: 'C1',
    STATDES: 'סופית',
    VAT: 18,
    TOTPRICE: 118,
  },
  {
    IVNUM: 'A2',
    DEBIT: 'D',
    IVTYPE: 'A',
    IVDATE: '2026-02-10T00:00:00Z',
    CUSTNAME: 'C1',
    STATDES: 'סופית',
    VAT: 36,
    TOTPRICE: 236,
  },
  {
    IVNUM: 'A3',
    DEBIT: 'D',
    IVTYPE: 'A',
    IVDATE: '2026-01-20T00:00:00Z',
    CUSTNAME: 'C2',
    STATDES: 'סופית',
    VAT: 18,
    TOTPRICE: 118,
  },
  {
    IVNUM: 'DRAFT',
    IVDATE: '2026-01-08T00:00:00Z',
    CUSTNAME: 'C9',
    STATDES: 'טיוטא',
    VAT: 0,
    TOTPRICE: 1000,
  },
  {
    IVNUM: 'CANCEL',
    IVDATE: '2026-01-09T00:00:00Z',
    CUSTNAME: 'C9',
    STATDES: 'מבוטלת',
    VAT: 0,
    TOTPRICE: 500,
  },
];

const deliveryPage = [
  {
    DOCNO: 'D1',
    TYPE: 'D',
    CURDATE: '2026-01-18T00:00:00Z',
    CUSTNAME: 'C2',
    STATDES: 'סופית',
    VAT: 90,
    TOTPRICE: 590,
  },
  {
    DOCNO: 'DRAFT',
    TYPE: 'D',
    CURDATE: '2026-01-19T00:00:00Z',
    CUSTNAME: 'C9',
    STATDES: 'טיוטא',
    VAT: 0,
    TOTPRICE: 9999,
  },
  {
    DOCNO: 'CANCEL',
    TYPE: 'D',
    CURDATE: '2026-01-19T00:00:00Z',
    CUSTNAME: 'C9',
    STATDES: 'מבוטלת',
    TOTPRICE: 400,
  },
  {
    DOCNO: 'BLANK',
    TYPE: 'D',
    CURDATE: '2026-01-19T00:00:00Z',
    CUSTNAME: 'C9',
    STATDES: '',
    TOTPRICE: 50,
    VAT: 0,
  },
];

const deliveryNext = [
  {
    DOCNO: 'D2',
    TYPE: 'D',
    CURDATE: '2026-03-02T00:00:00Z',
    CUSTNAME: 'C1',
    STATDES: 'סופית',
    DISPRICE: 40,
    QPRICE: 45,
    TOTPRICE: 47,
  },
];

function salesClient() {
  const list = vi.fn(async (form: string, query: string) => {
    const skip = Number(new URLSearchParams(query.slice(1)).get('$skip') ?? 0);
    if (skip > 0) return { value: [] };
    if (form === 'AINVOICES') return { value: invoices };
    if (form === 'DOCUMENTS_D') return { value: deliveryPage, '@odata.nextLink': 'delivery-next' };
    throw new Error(`unexpected form ${form}`);
  });
  const listNext = vi.fn(async (link: string) => {
    if (link !== 'delivery-next') throw new Error(`unexpected link ${link}`);
    return { value: deliveryNext };
  });
  return { list, listNext, call: harness(list, listNext) };
}

describe('sales revenue from AINVOICES + DOCUMENTS_D', () => {
  it('sums both forms, buckets months, ranks customers, and drops drafts and cancellations', async () => {
    const { list, listNext, call } = salesClient();
    const result = await call('priority_get_revenue_by_period', {
      dateFrom: '2026-01-01',
      dateTo: '2026-03-31',
    });
    // Invoices 100+200+100, delivery notes 500 (VAT) + 40 (DISPRICE, not QPRICE).
    expect(result.totalNetRevenue).toBe(940);
    expect(result.totalVat).toBe(169);
    expect(result.totalWithVat).toBe(1109);
    expect(result.invoiceCount).toBe(3);
    expect(result.deliveryNoteCount).toBe(2);
    expect(result.bySource).toEqual({
      AINVOICES: { netRevenue: 400, vat: 72, grossWithVat: 472, count: 3 },
      DOCUMENTS_D: { netRevenue: 540, vat: 97, grossWithVat: 637, count: 2 },
    });
    const months = result.byMonth as Array<Record<string, unknown>>;
    expect(months.map((month) => month.period)).toEqual(['2026-01', '2026-02', '2026-03']);
    expect(months[0]).toMatchObject({
      invoiceCount: 2,
      deliveryNoteCount: 1,
      netRevenue: 700,
    });
    expect(months[2]).toMatchObject({ invoiceCount: 0, deliveryNoteCount: 1, netRevenue: 40 });
    expect(result.scan).toMatchObject({
      complete: true,
      invoicesScanned: 3,
      deliveryNotesScanned: 2,
    });
    expect(result.warning).toBeUndefined();
    expect(result.note).toContain('AINVOICES');
    expect(result.note).toContain('DOCUMENTS_D');
    expect(result.note).toContain('CINVOICES');
    expect(list.mock.calls.map((entry) => entry[0])).toEqual([
      'AINVOICES',
      'AINVOICES',
      'DOCUMENTS_D',
      'DOCUMENTS_D',
    ]);
    expect(list.mock.calls.some((entry) => entry[0] === 'CINVOICES')).toBe(false);
    const invoiceFilter = new URLSearchParams(String(list.mock.calls[0][1]).slice(1)).get(
      '$filter',
    );
    expect(invoiceFilter).toContain('IVDATE');
    expect(invoiceFilter).toContain("STATDES eq 'סופית'");
    const deliveryQuery = new URLSearchParams(String(list.mock.calls[2][1]).slice(1));
    expect(deliveryQuery.get('$filter')).toContain('CURDATE');
    expect(deliveryQuery.get('$filter')).toContain("STATDES eq 'סופית'");
    expect(deliveryQuery.get('$orderby')).toBe('CURDATE asc,DOCNO asc,TYPE asc');
    expect(deliveryQuery.get('$select')).toContain('DOCNO');
    expect(deliveryQuery.get('$select')).toContain('CUSTNAME');
    expect(deliveryQuery.get('$select')).toContain('QPRICE');
    expect(deliveryQuery.get('$select')).toContain('DISPRICE');
    expect(deliveryQuery.get('$select')).toContain('VAT');
    expect(deliveryQuery.get('$select')).toContain('TOTPRICE');
    expect(listNext).toHaveBeenCalledWith('delivery-next');

    const ranked = await call('priority_get_top_customers', {
      dateFrom: '2026-01-01',
      dateTo: '2026-03-31',
      top: 10,
    });
    const top = ranked.topCustomers as Array<Record<string, unknown>>;
    expect(top.map((row) => row.custName)).toEqual(['C2', 'C1']);
    expect(top[0]).toMatchObject({
      netRevenue: 600,
      invoiceCount: 1,
      deliveryNoteCount: 1,
    });
    expect(top[1]).toMatchObject({
      netRevenue: 340,
      invoiceCount: 2,
      deliveryNoteCount: 1,
    });
    expect(ranked.invoiceCount).toBe(3);
    expect(ranked.deliveryNoteCount).toBe(2);
    expect(String(ranked.note)).toContain('CINVOICES');
  });

  it('warns when either scan is incomplete and still separates the two sources', async () => {
    const list = vi.fn(async (form: string, query: string) => {
      const skip = Number(new URLSearchParams(query.slice(1)).get('$skip') ?? 0);
      if (skip > 0) return { value: [] };
      if (form === 'AINVOICES') {
        return {
          value: [
            {
              IVNUM: 'A',
              IVDATE: '2026-01-05T00:00:00Z',
              CUSTNAME: 'C1',
              STATDES: 'סופית',
              VAT: 18,
              TOTPRICE: 118,
            },
          ],
        };
      }
      return {
        value: [
          {
            DOCNO: 'D1',
            CURDATE: '2026-01-06T00:00:00Z',
            CUSTNAME: 'C2',
            STATDES: 'סופית',
            VAT: 18,
            TOTPRICE: 118,
          },
        ],
        '@odata.nextLink': 'loop',
      };
    });
    const listNext = vi.fn(async () => ({
      value: [
        {
          DOCNO: 'D2',
          CURDATE: '2026-01-07T00:00:00Z',
          CUSTNAME: 'C2',
          STATDES: 'סופית',
          VAT: 18,
          TOTPRICE: 118,
        },
      ],
      '@odata.nextLink': 'loop',
    }));
    const call = harness(list, listNext);
    const result = await call('priority_get_revenue_by_period', {
      dateFrom: '2026-01-01',
      dateTo: '2026-01-31',
    });
    expect(result.totalNetRevenue).toBe(300);
    expect(result.invoiceCount).toBe(1);
    expect(result.deliveryNoteCount).toBe(2);
    expect(result.scan).toMatchObject({ complete: false });
    const sources = (result.scan as { sources: Record<string, { complete: boolean }> }).sources;
    expect(sources.AINVOICES.complete).toBe(true);
    expect(sources.DOCUMENTS_D.complete).toBe(false);
    expect(result.warning).toMatch(/INCOMPLETE/);
    expect(result.warning).toMatch(/DOCUMENTS_D/);
    expect(result.warning).toMatch(/AINVOICES/);
    expect((result.meta as { complete: boolean }).complete).toBe(false);
  });

  it('warns when a delivery note has only a VAT-inclusive total', async () => {
    const list = vi.fn(async (form: string, query: string) => {
      const skip = Number(new URLSearchParams(query.slice(1)).get('$skip') ?? 0);
      if (skip > 0 || form === 'AINVOICES') return { value: [] };
      return {
        value: [
          {
            DOCNO: 'D1',
            CURDATE: '2026-01-06T00:00:00Z',
            CUSTNAME: 'C1',
            STATDES: 'סופית',
            TOTPRICE: 118,
          },
        ],
      };
    });
    const call = harness(list);
    const result = await call('priority_get_top_customers', {
      dateFrom: '2026-01-01',
      dateTo: '2026-01-31',
      top: 5,
    });
    expect(result.scan).toMatchObject({ complete: true, deliveryNotesScanned: 1 });
    expect(result.totalNetRevenue).toBe(118);
    expect(result.warning).toMatch(/overstated/);
    expect(result.warning).toMatch(/TOTPRICE/);
  });

  it('declares both sales forms on the revenue tools', () => {
    for (const name of ['priority_get_revenue_by_period', 'priority_get_top_customers']) {
      expect(TOOL_DEFINITIONS.find((tool) => tool.name === name)?.requiredForms).toEqual([
        'AINVOICES',
        'DOCUMENTS_D',
      ]);
    }
    expect(
      TOOL_DEFINITIONS.find((tool) => tool.name === 'priority_product_sales_by_period')
        ?.requiredForms,
    ).toEqual(['AINVOICES', 'DOCUMENTS_D']);
  });
});
