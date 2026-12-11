import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { toMcpError } from '../client/errors.js';
import { ODataBuilder } from '../client/odata-builder.js';
import type { PriorityClient } from '../client/priority-client.js';
import { dateRangeFilter } from '../lib/dates.js';
import { type PageScan, fetchAllPages } from '../lib/paginate.js';
import {
  FINAL_INVOICE_STATUS,
  type RevenueTotals,
  deliveryNoteRevenueRow,
  groupRevenueByMonth,
  isFinalSalesDocument,
  rankCustomersByRevenue,
  sumInvoiceRevenue,
} from '../lib/revenue.js';
import { textResult, unavailableHere } from '../lib/write-guard.js';
import { scanObservation, scanOperationOptions } from '../services/reports/observations.js';

// Upper bound on how many documents each revenue/top-customer scan will page through before
// stopping. Applied independently to AINVOICES and DOCUMENTS_D. A hit is an incomplete scan.
const MAX_INVOICE_SCAN = 20000;

const SALES_DATE_SEMANTICS =
  'Date-only ranges use UTC day boundaries. Monthly buckets use AINVOICES.IVDATE and DOCUMENTS_D.CURDATE calendar dates. Explicit offsets retain their instant meaning.';

const SALES_REVENUE_NOTE =
  'Final AINVOICES (STATDES=סופית, by IVDATE) + final DOCUMENTS_D (STATDES=סופית, by CURDATE). CINVOICES excluded — month-end consolidated invoices are not added on top of the delivery notes they bill. Drafts and cancelled documents excluded. totalNetRevenue = Σ(TOTPRICE − VAT) when VAT is present; a delivery note without VAT uses DISPRICE, else QPRICE, as the pre-VAT amount. totalWithVat = Σ TOTPRICE.';

type SalesForm = 'AINVOICES' | 'DOCUMENTS_D';

async function scanSalesForm(
  client: PriorityClient,
  form: SalesForm,
  dateFrom: string,
  dateTo: string,
): Promise<PageScan<Record<string, unknown>>> {
  const dateField = form === 'AINVOICES' ? 'IVDATE' : 'CURDATE';
  const rangeFilter = dateRangeFilter(dateField, dateFrom, dateTo);
  return fetchAllPages<Record<string, unknown>>(
    (skip, top) => {
      const qb = new ODataBuilder()
        .filter(rangeFilter)
        .eq('STATDES', FINAL_INVOICE_STATUS)
        .top(top)
        .skip(skip);
      if (form === 'AINVOICES') {
        qb.select('IVNUM', 'DEBIT', 'IVTYPE', 'IVDATE', 'CUSTNAME', 'VAT', 'TOTPRICE', 'STATDES')
          .orderBy('IVDATE', 'asc')
          .orderBy('IVNUM', 'asc')
          .orderBy('DEBIT', 'asc')
          .orderBy('IVTYPE', 'asc');
      } else {
        // Header money fields match the delivery-note screen: VAT-inclusive TOTPRICE, VAT, and
        // pre-VAT QPRICE / DISPRICE. Date is CURDATE; key is DOCNO + TYPE.
        qb.select(
          'DOCNO',
          'TYPE',
          'CURDATE',
          'CUSTNAME',
          'STATDES',
          'QPRICE',
          'DISPRICE',
          'VAT',
          'TOTPRICE',
        )
          .orderBy('CURDATE', 'asc')
          .orderBy('DOCNO', 'asc')
          .orderBy('TYPE', 'asc');
      }
      return client.list<Record<string, unknown>>(form, qb.build());
    },
    {
      ...scanOperationOptions(),
      maxRows: MAX_INVOICE_SCAN,
      fetchNext: (link) => client.listNext(link),
    },
  );
}

interface SalesRevenueLoad {
  firstObservedAt: string;
  invoiceScan: PageScan<Record<string, unknown>>;
  deliveryScan: PageScan<Record<string, unknown>>;
  invoices: Record<string, unknown>[];
  deliveryNotes: Record<string, unknown>[];
  combined: Record<string, unknown>[];
  grossFallbackCount: number;
  invoiceTotals: RevenueTotals;
  deliveryTotals: RevenueTotals;
  totals: RevenueTotals;
}

async function loadSalesRevenue(
  client: PriorityClient,
  dateFrom: string,
  dateTo: string,
): Promise<SalesRevenueLoad> {
  const firstObservedAt = new Date().toISOString();
  // Both forms are always scanned. An incomplete page scan is reported; it does not drop the
  // other form or get presented as a complete total. There is no overlap to de-duplicate:
  // direct sales stay on AINVOICES, shipped sales stay on DOCUMENTS_D, and CINVOICES is omitted.
  const invoiceScan = await scanSalesForm(client, 'AINVOICES', dateFrom, dateTo);
  const deliveryScan = await scanSalesForm(client, 'DOCUMENTS_D', dateFrom, dateTo);
  const invoices = invoiceScan.rows
    .filter((row) => isFinalSalesDocument(row.STATDES, { missingStatus: 'include' }))
    .map((row) => ({ ...row, source: 'AINVOICES' }));
  let grossFallbackCount = 0;
  const deliveryNotes = deliveryScan.rows
    .filter((row) => isFinalSalesDocument(row.STATDES, { missingStatus: 'exclude' }))
    .map((row) => {
      const mapped = deliveryNoteRevenueRow(row);
      if (mapped.grossFallback) grossFallbackCount += 1;
      return mapped.row;
    });
  const combined = [...invoices, ...deliveryNotes];
  return {
    firstObservedAt,
    invoiceScan,
    deliveryScan,
    invoices,
    deliveryNotes,
    combined,
    grossFallbackCount,
    invoiceTotals: sumInvoiceRevenue(invoices),
    deliveryTotals: sumInvoiceRevenue(deliveryNotes),
    totals: sumInvoiceRevenue(combined),
  };
}

function sourceScan(scan: PageScan<Record<string, unknown>>, included: number) {
  const { rows, ...rest } = scan;
  return { ...rest, documentsScanned: rows.length, included };
}

function salesScanView(loaded: SalesRevenueLoad) {
  const complete = loaded.invoiceScan.complete && loaded.deliveryScan.complete;
  return {
    complete,
    pages: loaded.invoiceScan.pages + loaded.deliveryScan.pages,
    capped: loaded.invoiceScan.capped || loaded.deliveryScan.capped,
    stopReason: loaded.invoiceScan.complete
      ? loaded.deliveryScan.stopReason
      : loaded.invoiceScan.stopReason,
    mode: loaded.invoiceScan.mode === loaded.deliveryScan.mode ? loaded.invoiceScan.mode : 'mixed',
    invoicesScanned: loaded.invoices.length,
    deliveryNotesScanned: loaded.deliveryNotes.length,
    sources: {
      AINVOICES: sourceScan(loaded.invoiceScan, loaded.invoices.length),
      DOCUMENTS_D: sourceScan(loaded.deliveryScan, loaded.deliveryNotes.length),
    },
  };
}

function salesWarning(loaded: SalesRevenueLoad): string | undefined {
  const parts: string[] = [];
  if (!loaded.invoiceScan.complete || !loaded.deliveryScan.complete) {
    const formLine = (form: string, scan: PageScan<Record<string, unknown>>) =>
      `${form}: ${scan.rows.length} rows scanned (${scan.stopReason}, complete=${scan.complete})`;
    parts.push(
      `Totals are INCOMPLETE. ${formLine('AINVOICES', loaded.invoiceScan)}; ${formLine('DOCUMENTS_D', loaded.deliveryScan)}. Narrow the date range.`,
    );
  }
  if (loaded.grossFallbackCount > 0) {
    parts.push(
      `${loaded.grossFallbackCount} final delivery note(s) had TOTPRICE but no VAT, DISPRICE, or QPRICE, so their net revenue fell back to the VAT-inclusive total and may be overstated.`,
    );
  }
  return parts.length ? parts.join(' ') : undefined;
}

function salesBreakdown(loaded: SalesRevenueLoad) {
  return {
    totalNetRevenue: loaded.totals.netRevenue,
    totalVat: loaded.totals.vat,
    totalWithVat: loaded.totals.grossWithVat,
    invoiceCount: loaded.invoiceTotals.count,
    deliveryNoteCount: loaded.deliveryTotals.count,
    bySource: {
      AINVOICES: loaded.invoiceTotals,
      DOCUMENTS_D: loaded.deliveryTotals,
    },
  };
}

export function registerFinanceTools(server: McpServer, client: PriorityClient) {
  server.tool(
    'priority_get_bank_balances',
    `Get current balances for the bank / cash accounts.

Source: the GL form ACCOUNTS, restricted to accounts flagged for cash flow (CASHNAME ne '') —
that is Priority's own "bank account for cash flow" marker, so it yields the bank accounts, the
cash register and the cheque clearing accounts. There is NO bank-account master form on this kind
of installation (BANKACCOUNTS/CASHACC do not exist; BANKS/CASH/BANKPAGES exist but are usually not
API-enabled), so the GL is the authoritative readable source.

Balance fields, straight from Priority (no sign flipping — a GL credit balance is negative):
  BALANCE1 = balance in the local currency, BALANCE2 = in the foreign currency,
  BALANCE3 = in the account's own currency (CODE).`,
    {
      top: z.number().int().min(1).max(200).default(50),
      includeInactive: z
        .boolean()
        .default(false)
        .describe('include accounts marked INACTIVE / CLOSED'),
    },
    async (params) => {
      try {
        const qb = new ODataBuilder()
          .filter("CASHNAME ne ''")
          .select(
            'ACCNAME',
            'ACCDES',
            'CASHNAME',
            'CODE',
            'BALANCE1',
            'BALANCE2',
            'BALANCE3',
            'INACTIVE',
            'CLOSED',
          )
          .orderBy('ACCNAME', 'asc')
          .top(params.top);
        const result = await client.list<Record<string, unknown>>('ACCOUNTS', qb.build());
        const rows = params.includeInactive
          ? result.value
          : result.value.filter((a) => a.INACTIVE !== 'Y' && a.CLOSED !== 'Y');
        return textResult({
          source: { form: 'ACCOUNTS', filter: "CASHNAME ne ''" },
          bankAccounts: rows.map((a) => ({
            account: a.ACCNAME,
            description: a.ACCDES,
            cashFlowCode: a.CASHNAME,
            currency: a.CODE,
            balanceLocal: a.BALANCE1,
            balanceForeign: a.BALANCE2,
            balanceAccountCurrency: a.BALANCE3,
            inactive: a.INACTIVE === 'Y',
            closed: a.CLOSED === 'Y',
          })),
          count: rows.length,
          note: 'GL balances, sign as Priority stores it (credit balances are negative). Includes cash-register and cheque accounts, not just banks — they are what Priority flags for cash flow.',
        });
      } catch (err) {
        throw toMcpError(err);
      }
    },
  );

  server.tool(
    'priority_get_cash_position',
    `Get the current cash position across the bank / cash accounts.

Same source as priority_get_bank_balances (GL ACCOUNTS where CASHNAME ne ''), totalled per
currency — accounts in different currencies are NOT summed into one number.`,
    {
      includeInactive: z.boolean().default(false),
    },
    async (params) => {
      try {
        const firstObservedAt = new Date().toISOString();
        const scan = await fetchAllPages<Record<string, unknown>>(
          (skip, top) =>
            client.list(
              'ACCOUNTS',
              new ODataBuilder()
                .filter("CASHNAME ne ''")
                .select('ACCNAME', 'ACCDES', 'CODE', 'BALANCE1', 'BALANCE3', 'INACTIVE', 'CLOSED')
                .orderBy('ACCNAME', 'asc')
                .top(top)
                .skip(skip)
                .build(),
            ),
          { ...scanOperationOptions(), maxRows: 10000, fetchNext: (link) => client.listNext(link) },
        );
        const rows = params.includeInactive
          ? scan.rows
          : scan.rows.filter((a) => a.INACTIVE !== 'Y' && a.CLOSED !== 'Y');
        const byCurrency: Record<string, number> = {};
        for (const a of rows) {
          const code = String(a.CODE ?? '?');
          byCurrency[code] = (byCurrency[code] ?? 0) + (Number(a.BALANCE3) || 0);
        }
        return textResult({
          source: { form: 'ACCOUNTS', filter: "CASHNAME ne ''" },
          accounts: rows.map((a) => ({
            account: a.ACCNAME,
            description: a.ACCDES,
            currency: a.CODE,
            balanceAccountCurrency: a.BALANCE3,
            balanceLocal: a.BALANCE1,
          })),
          meta: scanObservation(scan, firstObservedAt),
          scan: { ...scan, rows: undefined, accountsScanned: scan.rows.length },
          totalByCurrency: byCurrency,
          totalLocalCurrency: rows.reduce((s, a) => s + (Number(a.BALANCE1) || 0), 0),
          note: "Totals are GL balances with Priority's own sign convention (credit balances negative). totalLocalCurrency sums BALANCE1 across every account; totalByCurrency sums BALANCE3 within each currency.",
        });
      } catch (err) {
        throw toMcpError(err);
      }
    },
  );

  server.tool(
    'priority_get_revenue_by_period',
    `Get revenue for a date range, broken down by calendar month.

Sums final AINVOICES (by IVDATE) and final DOCUMENTS_D delivery notes (by CURDATE). Drafts and
cancelled documents are excluded. CINVOICES are excluded — in the direct-invoice plus month-end
delivery-note workflow they would double-count DOCUMENTS_D. Pages through every matching
document, so the totals cover the whole range. totalNetRevenue is pre-VAT (the P&L figure);
totalWithVat is the VAT-inclusive payable total. If either scan is incomplete, the result
carries a warning and is not a complete total.`,
    {
      dateFrom: z.string().describe('Start date (ISO 8601)'),
      dateTo: z.string().describe('End date (ISO 8601)'),
    },
    async (params) => {
      try {
        const loaded = await loadSalesRevenue(client, params.dateFrom, params.dateTo);
        const scan = salesScanView(loaded);
        const warning = salesWarning(loaded);
        return textResult({
          dateRange: { from: params.dateFrom, to: params.dateTo },
          ...salesBreakdown(loaded),
          byMonth: groupRevenueByMonth(loaded.combined),
          dateSemantics: SALES_DATE_SEMANTICS,
          meta: scanObservation(scan, loaded.firstObservedAt),
          scan,
          ...(warning ? { warning } : {}),
          note: SALES_REVENUE_NOTE,
        });
      } catch (err) {
        throw toMcpError(err);
      }
    },
  );

  server.tool(
    'priority_get_top_customers',
    `Get top customers by revenue for a given period.

Ranks customers by NET revenue (pre-VAT) over final AINVOICES (by IVDATE) and final DOCUMENTS_D
delivery notes (by CURDATE). CINVOICES are excluded so consolidated invoices are not added on
top of the delivery notes they bill. Drafts and cancelled documents are excluded. Pages through
every match. If either scan is incomplete, the ranking carries a warning and is not complete.`,
    {
      dateFrom: z.string().describe('Start date (ISO 8601)'),
      dateTo: z.string().describe('End date (ISO 8601)'),
      top: z.number().int().min(1).max(100).default(10),
    },
    async (params) => {
      try {
        const loaded = await loadSalesRevenue(client, params.dateFrom, params.dateTo);
        const scan = salesScanView(loaded);
        const warning = salesWarning(loaded);
        return textResult({
          topCustomers: rankCustomersByRevenue(loaded.combined, params.top),
          period: { from: params.dateFrom, to: params.dateTo },
          ...salesBreakdown(loaded),
          meta: scanObservation(scan, loaded.firstObservedAt),
          scan,
          ...(warning ? { warning } : {}),
          note: `Ranked by netRevenue over final AINVOICES + final DOCUMENTS_D (CINVOICES excluded). ${SALES_REVENUE_NOTE}`,
        });
      } catch (err) {
        throw toMcpError(err);
      }
    },
  );

  server.tool(
    'priority_get_top_products',
    'Get top-selling products by revenue for a given period.',
    {
      dateFrom: z.string().describe('Start date (ISO 8601)'),
      dateTo: z.string().describe('End date (ISO 8601)'),
      top: z.number().int().min(1).max(100).default(10),
    },
    // The flat sales-line form SALESINVOICEITEMS is API-blocked on this installation
    // ("לא ניתן להפעיל API למסך זה"), so a direct top-products query 400s every time. Return
    // guidance toward the tool that DOES work here rather than a raw error.
    async () =>
      unavailableHere(
        'Ranking all products by revenue needs the sales-line form SALESINVOICEITEMS, which is ' +
          'API-blocked on this installation ("לא ניתן להפעיל API למסך זה"). It cannot be computed directly.',
        'For per-product sales quantities/value over a period use priority_product_sales_by_period ' +
          '(it expands AINVOICEITEMS_SUBFORM and works here). To rank across ALL products, expose ' +
          'SALESINVOICEITEMS (or ORDERITEMS) to the OData API.',
      ),
  );

  server.tool(
    'priority_get_ar_aging_summary',
    `Get accounts receivable aging summary across all customers.

Returns totals for aging buckets (current, 30, 60, 90, 90+ days).`,
    {},
    async () => {
      // AGED_BALANCES is not exposed as an OData entity on this install.
      return unavailableHere(
        'The AGED_BALANCES form is not exposed to the API on this installation.',
        'Use priority_get_open_debts (OBLIGO.CREDIT customer balances) for open A/R, or expose AGEDEBTS_WORKAREA / ' +
          'ACCOUNTS_RECEIVABLE to the API for aged buckets.',
      );
    },
  );

  server.tool(
    'priority_get_ap_aging_summary',
    'Get accounts payable aging summary across all suppliers.',
    {},
    async () => {
      // SUP_AGED_BALANCES is not exposed as an OData entity on this install.
      return unavailableHere(
        'The SUP_AGED_BALANCES form is not exposed to the API on this installation.',
        'Expose a supplier aged-balances form (or ACCOUNTS_PAYABLE) to the API to get A/P aging buckets.',
      );
    },
  );

  server.tool(
    'priority_get_cashflow_projection',
    `Get cashflow projection based on upcoming AR (receivables) vs AP (payables).

Shows expected cash inflows and outflows to help with liquidity planning.`,
    {
      daysAhead: z
        .number()
        .int()
        .min(1)
        .max(365)
        .default(30)
        .describe('How many days ahead to project'),
    },
    async (_params) => {
      // Both due-dated open-item forms this needs (OPENDEBT for A/R, SUP_OPENDEBT for A/P) are
      // not exposed here. OBLIGO supplies customer balances rather than due-dated open items.
      return unavailableHere(
        'Cashflow projection needs due-dated open A/R and A/P items (OPENDEBT / SUP_OPENDEBT), which ' +
          'are not exposed to the API on this installation; OBLIGO supplies customer balances without due-dated open items. OPENINVOICES holds uninvoiced delivery documents.',
        'Use priority_get_open_debts (OBLIGO.CREDIT customer balances) for the open-A/R total, and expose OPENDEBT / ' +
          'SUP_OPENDEBT (with PAYDATE) to the API to project cashflow by due date.',
      );
    },
  );
}
