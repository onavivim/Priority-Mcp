/**
 * Revenue aggregation over final sales documents.
 *
 * Direct sales are billed on AINVOICES. Shipped sales are delivery notes (DOCUMENTS_D) that are
 * consolidated at month-end onto CINVOICES. Those two sets do not overlap, so sales revenue is
 * the straight sum of final AINVOICES and final DOCUMENTS_D. CINVOICES are not a third source.
 *
 * Three correctness rules:
 *
 *  1. REVENUE IS NET (pre-VAT). On AINVOICES, TOTPRICE is the VAT-inclusive payable total and VAT
 *     is the tax portion, so net revenue = TOTPRICE − VAT. Summing TOTPRICE and calling it
 *     "revenue" overstates by the VAT and will not reconcile with the P&L. Callers get net as
 *     the headline figure plus the VAT-inclusive gross alongside.
 *
 *  2. DOCUMENTS_D uses the same split when VAT is present (header fields TOTPRICE, VAT, and the
 *     pre-VAT QPRICE / DISPRICE). The date is CURDATE and the document key is DOCNO (+ TYPE).
 *     Customer is CUSTNAME. When VAT is absent, DISPRICE then QPRICE is the pre-VAT amount and
 *     VAT is implied as TOTPRICE − that amount. Only a note with TOTPRICE and none of those
 *     fields falls back to treating TOTPRICE as net, and that case is flagged.
 *
 *  3. ONLY FINAL DOCUMENTS COUNT. Drafts ('טיוטא') and cancelled documents ('מבוטלת') are not
 *     revenue. STATDES = FINAL_INVOICE_STATUS excludes both. Credit memos and negative delivery
 *     notes carry negative amounts and net down correctly.
 */

/** STATDES of a FINAL (posted) sales document — excludes drafts and cancelled. */
export const FINAL_INVOICE_STATUS = 'סופית';

/** Delivery-note header date. AINVOICES uses IVDATE and has no CURDATE. */
export const DELIVERY_NOTE_DATE_FIELD = 'CURDATE';

export interface RevenueTotals {
  /** Pre-VAT revenue: sum of (TOTPRICE − VAT). */
  netRevenue: number;
  /** Sum of VAT. */
  vat: number;
  /** VAT-inclusive payable total: sum of TOTPRICE. */
  grossWithVat: number;
  /** Number of invoices summed. */
  count: number;
}

type InvoiceRow = Record<string, unknown>;

const grossOf = (row: InvoiceRow): number => Number(row.TOTPRICE) || 0;
const vatOf = (row: InvoiceRow): number => Number(row.VAT) || 0;

/**
 * A missing status is included only for AINVOICES rows whose query already filtered STATDES
 * server-side and did not project the column. DOCUMENTS_D must carry STATDES = סופית; a blank
 * status is excluded, matching the sales-report reader.
 */
export function isFinalSalesDocument(
  status: unknown,
  options: { missingStatus: 'include' | 'exclude' },
): boolean {
  if (status === undefined || status === null || String(status).trim() === '') {
    return options.missingStatus === 'include';
  }
  return String(status).trim() === FINAL_INVOICE_STATUS;
}

function moneyOrNull(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

/**
 * Map one DOCUMENTS_D header onto the AINVOICES revenue shape (IVDATE, TOTPRICE, VAT) so the
 * shared totals, month buckets, and customer ranking can sum both forms.
 * grossFallback is set when the only amount was VAT-inclusive TOTPRICE.
 */
export function deliveryNoteRevenueRow(row: InvoiceRow): {
  row: InvoiceRow;
  grossFallback: boolean;
} {
  const tot = moneyOrNull(row.TOTPRICE);
  const vat = moneyOrNull(row.VAT);
  const dis = moneyOrNull(row.DISPRICE);
  const q = moneyOrNull(row.QPRICE);
  let gross: number;
  let tax: number;
  let grossFallback = false;
  if (vat !== null) {
    gross = tot ?? (dis ?? q ?? 0) + vat;
    tax = vat;
  } else if (dis !== null) {
    gross = tot ?? dis;
    tax = gross - dis;
  } else if (q !== null) {
    gross = tot ?? q;
    tax = gross - q;
  } else {
    gross = tot ?? 0;
    tax = 0;
    grossFallback = tot !== null && tot !== 0;
  }
  return {
    grossFallback,
    row: {
      source: 'DOCUMENTS_D',
      IVDATE: row.CURDATE,
      CURDATE: row.CURDATE,
      CUSTNAME: row.CUSTNAME ?? '',
      TOTPRICE: gross,
      VAT: tax,
    },
  };
}

/** Sum net / VAT / gross across AINVOICES header rows. */
export function sumInvoiceRevenue(rows: InvoiceRow[]): RevenueTotals {
  let gross = 0;
  let vat = 0;
  for (const r of rows) {
    gross += grossOf(r);
    vat += vatOf(r);
  }
  return { netRevenue: gross - vat, vat, grossWithVat: gross, count: rows.length };
}

export interface CustomerRevenue {
  custName: string;
  netRevenue: number;
  grossWithVat: number;
  /** Final AINVOICES rows. Rows with no source are counted here. */
  invoiceCount: number;
  /** Final DOCUMENTS_D rows (source === 'DOCUMENTS_D'). */
  deliveryNoteCount: number;
}

/** Aggregate rows by CUSTNAME and return the top N customers ranked by net revenue. */
export function rankCustomersByRevenue(rows: InvoiceRow[], topN: number): CustomerRevenue[] {
  const byCustomer = new Map<string, CustomerRevenue>();
  for (const r of rows) {
    const custName = String(r.CUSTNAME ?? '');
    const entry =
      byCustomer.get(custName) ??
      ({
        custName,
        netRevenue: 0,
        grossWithVat: 0,
        invoiceCount: 0,
        deliveryNoteCount: 0,
      } satisfies CustomerRevenue);
    const gross = grossOf(r);
    entry.netRevenue += gross - vatOf(r);
    entry.grossWithVat += gross;
    if (r.source === 'DOCUMENTS_D') entry.deliveryNoteCount += 1;
    else entry.invoiceCount += 1;
    byCustomer.set(custName, entry);
  }
  return [...byCustomer.values()].sort((a, b) => b.netRevenue - a.netRevenue).slice(0, topN);
}

export interface MonthRevenue extends RevenueTotals {
  /** Calendar month, 'YYYY-MM'. */
  period: string;
  /** Final AINVOICES in the month. Rows with no source are counted here. */
  invoiceCount: number;
  /** Final DOCUMENTS_D in the month. */
  deliveryNoteCount: number;
}

/** Group rows into calendar months (IVDATE, else CURDATE) with per-month net/VAT/gross totals. */
export function groupRevenueByMonth(rows: InvoiceRow[]): MonthRevenue[] {
  const byMonth = new Map<string, InvoiceRow[]>();
  for (const r of rows) {
    const period = String(r.IVDATE ?? r.CURDATE ?? '').slice(0, 7); // 'YYYY-MM'
    if (!/^\d{4}-\d{2}$/.test(period)) continue; // skip rows with no usable date
    const bucket = byMonth.get(period) ?? [];
    bucket.push(r);
    byMonth.set(period, bucket);
  }
  return [...byMonth.keys()].sort().map((period) => {
    const bucket = byMonth.get(period) ?? [];
    const deliveryNoteCount = bucket.filter((row) => row.source === 'DOCUMENTS_D').length;
    return {
      period,
      ...sumInvoiceRevenue(bucket),
      invoiceCount: bucket.length - deliveryNoteCount,
      deliveryNoteCount,
    };
  });
}
