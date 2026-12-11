import { describe, expect, it } from 'vitest';
import {
  FINAL_INVOICE_STATUS,
  deliveryNoteRevenueRow,
  groupRevenueByMonth,
  isFinalSalesDocument,
  rankCustomersByRevenue,
  sumInvoiceRevenue,
} from '../src/lib/revenue.js';

// AINVOICES header rows: TOTPRICE is VAT-inclusive (payable), VAT is the tax, so the
// pre-VAT net revenue is TOTPRICE - VAT. These fixtures mirror live shapes from the audit
// (e.g. IN997904881: QPRICE/net 4147.45, VAT 746.55, TOTPRICE 4894.00).
const rows = [
  { IVNUM: 'A1', IVDATE: '2026-01-05T00:00:00Z', CUSTNAME: 'C1', VAT: 746.55, TOTPRICE: 4894 },
  { IVNUM: 'A2', IVDATE: '2026-01-20T00:00:00Z', CUSTNAME: 'C2', VAT: 18, TOTPRICE: 118 },
  { IVNUM: 'A3', IVDATE: '2026-02-10T00:00:00Z', CUSTNAME: 'C1', VAT: 18, TOTPRICE: 118 },
];

describe('sumInvoiceRevenue', () => {
  it('reports net as VAT-exclusive (TOTPRICE - VAT), not the VAT-inclusive gross', () => {
    const t = sumInvoiceRevenue(rows);
    expect(t.grossWithVat).toBeCloseTo(4894 + 118 + 118, 2);
    expect(t.vat).toBeCloseTo(746.55 + 18 + 18, 2);
    expect(t.netRevenue).toBeCloseTo(4894 + 118 + 118 - (746.55 + 18 + 18), 2);
    // The old bug summed TOTPRICE and called it revenue — net must be strictly less.
    expect(t.netRevenue).toBeLessThan(t.grossWithVat);
    expect(t.count).toBe(3);
  });

  it('treats a missing VAT field as zero (net falls back to gross)', () => {
    const t = sumInvoiceRevenue([{ TOTPRICE: 100 }]);
    expect(t.netRevenue).toBe(100);
    expect(t.vat).toBe(0);
  });

  it('nets credit memos (negative TOTPRICE) down', () => {
    const t = sumInvoiceRevenue([
      { TOTPRICE: 118, VAT: 18 },
      { TOTPRICE: -118, VAT: -18 }, // credit memo
    ]);
    expect(t.netRevenue).toBeCloseTo(0, 6);
    expect(t.grossWithVat).toBeCloseTo(0, 6);
  });

  it('is empty-safe', () => {
    expect(sumInvoiceRevenue([])).toEqual({ netRevenue: 0, vat: 0, grossWithVat: 0, count: 0 });
  });
});

describe('rankCustomersByRevenue', () => {
  it('aggregates by CUSTNAME across pages and ranks by net revenue descending', () => {
    const ranked = rankCustomersByRevenue(rows, 10);
    expect(ranked.map((r) => r.custName)).toEqual(['C1', 'C2']);
    // C1 spans two invoices (A1 + A3) — proves cross-row aggregation, the multi-page bug.
    expect(ranked[0].invoiceCount).toBe(2);
    expect(ranked[0].deliveryNoteCount).toBe(0);
    expect(ranked[0].netRevenue).toBeCloseTo(4894 - 746.55 + (118 - 18), 2);
    expect(ranked[0].grossWithVat).toBeCloseTo(4894 + 118, 2);
  });

  it('adds DOCUMENTS_D onto the same customer and counts the sources apart', () => {
    const delivery = deliveryNoteRevenueRow({
      DOCNO: 'D1',
      CURDATE: '2026-02-02T00:00:00Z',
      CUSTNAME: 'C1',
      STATDES: 'סופית',
      TOTPRICE: 236,
      VAT: 36,
    }).row;
    const ranked = rankCustomersByRevenue([...rows, delivery], 10);
    expect(ranked[0].custName).toBe('C1');
    expect(ranked[0].invoiceCount).toBe(2);
    expect(ranked[0].deliveryNoteCount).toBe(1);
    expect(ranked[0].netRevenue).toBeCloseTo(4894 - 746.55 + (118 - 18) + (236 - 36), 2);
  });

  it('respects the topN slice', () => {
    expect(rankCustomersByRevenue(rows, 1)).toHaveLength(1);
    expect(rankCustomersByRevenue(rows, 1)[0].custName).toBe('C1');
  });

  it('coalesces a missing CUSTNAME into a single empty-name bucket', () => {
    const ranked = rankCustomersByRevenue([{ TOTPRICE: 10 }, { TOTPRICE: 20 }], 10);
    expect(ranked).toHaveLength(1);
    expect(ranked[0].invoiceCount).toBe(2);
  });
});

describe('groupRevenueByMonth', () => {
  it('buckets by YYYY-MM, sorted ascending, with per-month net/gross totals', () => {
    const months = groupRevenueByMonth(rows);
    expect(months.map((m) => m.period)).toEqual(['2026-01', '2026-02']);
    expect(months[0].count).toBe(2);
    expect(months[0].grossWithVat).toBeCloseTo(4894 + 118, 2);
    expect(months[1].period).toBe('2026-02');
    expect(months[1].netRevenue).toBeCloseTo(118 - 18, 2);
  });

  it('skips rows with an unparseable IVDATE rather than crashing', () => {
    const months = groupRevenueByMonth([{ IVDATE: null, TOTPRICE: 5 }, ...rows]);
    expect(months.map((m) => m.period)).toEqual(['2026-01', '2026-02']);
  });

  it('buckets DOCUMENTS_D by CURDATE and keeps invoice and delivery counts apart', () => {
    const delivery = deliveryNoteRevenueRow({
      CURDATE: '2026-01-15T00:00:00Z',
      CUSTNAME: 'C9',
      TOTPRICE: 118,
      VAT: 18,
    }).row;
    const months = groupRevenueByMonth([...rows, delivery]);
    expect(months[0]).toMatchObject({
      period: '2026-01',
      invoiceCount: 2,
      deliveryNoteCount: 1,
      count: 3,
    });
    expect(months[0].netRevenue).toBeCloseTo(4894 + 118 + 118 - (746.55 + 18 + 18), 2);
  });
});

describe('deliveryNoteRevenueRow', () => {
  it('uses TOTPRICE − VAT when VAT is present, including zero-rated notes', () => {
    const mapped = deliveryNoteRevenueRow({
      CURDATE: '2026-03-01T00:00:00Z',
      CUSTNAME: 'C1',
      TOTPRICE: 118,
      VAT: 18,
      QPRICE: 90,
    });
    expect(mapped.grossFallback).toBe(false);
    expect(sumInvoiceRevenue([mapped.row])).toMatchObject({
      netRevenue: 100,
      vat: 18,
      grossWithVat: 118,
    });
    const exempt = deliveryNoteRevenueRow({ TOTPRICE: 50, VAT: 0, CURDATE: '2026-03-01' });
    expect(sumInvoiceRevenue([exempt.row]).netRevenue).toBe(50);
  });

  it('prefers DISPRICE then QPRICE when VAT is absent', () => {
    const discounted = deliveryNoteRevenueRow({
      CURDATE: '2026-04-01T00:00:00Z',
      TOTPRICE: 118,
      DISPRICE: 100,
      QPRICE: 110,
    });
    expect(discounted.grossFallback).toBe(false);
    expect(sumInvoiceRevenue([discounted.row])).toMatchObject({ netRevenue: 100, vat: 18 });
    const qty = deliveryNoteRevenueRow({
      CURDATE: '2026-04-02T00:00:00Z',
      TOTPRICE: 59,
      QPRICE: 50,
    });
    expect(sumInvoiceRevenue([qty.row])).toMatchObject({ netRevenue: 50, vat: 9 });
  });

  it('flags a VAT-inclusive total that has no pre-VAT split', () => {
    const mapped = deliveryNoteRevenueRow({
      CURDATE: '2026-05-01T00:00:00Z',
      CUSTNAME: 'C1',
      TOTPRICE: 118,
    });
    expect(mapped.grossFallback).toBe(true);
    expect(sumInvoiceRevenue([mapped.row]).netRevenue).toBe(118);
  });

  it('nets a negative delivery note down', () => {
    const mapped = deliveryNoteRevenueRow({
      CURDATE: '2026-05-02T00:00:00Z',
      TOTPRICE: -118,
      VAT: -18,
    });
    expect(sumInvoiceRevenue([mapped.row]).netRevenue).toBe(-100);
  });
});

describe('isFinalSalesDocument', () => {
  it('keeps only סופית and lets invoices with a missing status through', () => {
    expect(isFinalSalesDocument('סופית', { missingStatus: 'exclude' })).toBe(true);
    expect(isFinalSalesDocument(' טיוטא ', { missingStatus: 'exclude' })).toBe(false);
    expect(isFinalSalesDocument('מבוטלת', { missingStatus: 'include' })).toBe(false);
    expect(isFinalSalesDocument(undefined, { missingStatus: 'include' })).toBe(true);
    expect(isFinalSalesDocument('', { missingStatus: 'exclude' })).toBe(false);
    expect(FINAL_INVOICE_STATUS).toBe('סופית');
  });
});

describe('FINAL_INVOICE_STATUS', () => {
  it('is the Hebrew "final" status that excludes drafts and cancelled invoices', () => {
    // Drafts are 'טיוטא', cancelled are 'מבוטלת'; only 'סופית' rows are real revenue.
    expect(FINAL_INVOICE_STATUS).toBe('סופית');
  });
});
