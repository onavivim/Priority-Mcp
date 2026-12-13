import { PriorityError } from '../../client/errors.js';
import type { PriorityClient, ReadOptions } from '../../client/priority-client.js';
import { dateRange, dateRangeFilter } from '../../lib/dates.js';
import { fetchAllPages } from '../../lib/paginate.js';
import { getSchema } from '../../lib/priority-schema.js';
import { FINAL_INVOICE_STATUS } from '../../lib/revenue.js';
import { knowledgeFor } from '../../lib/schema-service.js';
import { withOperation } from '../../runtime/operation-context.js';
import type { OperationContext } from '../../runtime/types.js';
import {
  type Contribution,
  type SalesLine,
  type SalesParams,
  type SalesSource,
  type SalesState,
  type SalesWindow,
  aggregateSales,
} from './sales-aggregate.js';
import { type WindowProgress, runWindows } from './window-runner.js';

export function addDays(iso: string, days: number): string {
  const date = new Date(`${iso}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

export function salesWindows(params: SalesParams, source: SalesWindow['source']): SalesWindow[] {
  const result: SalesWindow[] = [];
  for (let from = params.fromDate; from <= params.toDate; ) {
    const to = [addDays(from, params.windowDays - 1), params.toDate].sort()[0];
    result.push({ source, from, to });
    from = addDays(to, 1);
  }
  return result;
}

/** Expanded parent pages. 500-row pages walk every header and blow the report deadline. */
const PAGE_SIZES = [50, 20, 10] as const;
const PAGE_BUDGET_MS = 25_000;
/** Cold $metadata on on-prem Priority often takes 60–90s, so identity waits out the report deadline. */
const METADATA_DEADLINE_MS = 120_000;

const DELIVERY_SKIPPED =
  'DOCUMENTS_D was skipped because the AINVOICES scan is incomplete; the result is not a verified zero.';
const METADATA_MISSED =
  'Cannot establish parent identity from current targeted metadata; the window was not scanned.';

function nextPageSize(size: number): number | undefined {
  const index = PAGE_SIZES.indexOf(size as (typeof PAGE_SIZES)[number]);
  if (index < 0) return undefined;
  return PAGE_SIZES[index + 1];
}

const transient = (error: unknown) =>
  error instanceof PriorityError
    ? [408, 429, 500, 502, 503, 504].includes(error.statusCode)
    : error instanceof Error &&
      /terminat|timeout|socket|ECONNRESET|request deadline exceeded/i.test(error.message);

const key = (w: SalesWindow) => JSON.stringify([w.source, w.from, w.to]);

interface SourceIdentity {
  parentKeys: string[];
  lineKeys: string[];
}

export async function runSalesReport(
  client: PriorityClient,
  params: SalesParams,
  options: {
    concurrency: number;
    ctx: OperationContext;
    previous?: SalesState;
    fullRefresh?: boolean;
    onProgress?: (progress: WindowProgress) => void | Promise<void>;
  },
) {
  dateRange(params.fromDate, params.toDate);
  const wanted = new Set(params.products);
  const controller = new AbortController();
  const remaining = options.ctx.deadlineAt - Date.now();
  const timer = setTimeout(() => controller.abort(new Error('deadline')), Math.max(0, remaining));
  timer.unref?.();
  const ctx = { ...options.ctx, signal: AbortSignal.any([options.ctx.signal, controller.signal]) };
  const stopped = () => ctx.signal.aborted || Date.now() >= ctx.deadlineAt;
  const reason = () =>
    options.ctx.signal.aborted && Date.now() < ctx.deadlineAt ? 'cancelled' : 'deadline';
  const missing = (window: SalesWindow, why: string, warning?: string): Contribution => ({
    ...window,
    complete: false,
    stopReason: why,
    records: [],
    rows: 0,
    pages: 0,
    observedAt: null,
    endedAt: null,
    scanStartedAt: null,
    expandedLinesComplete: false,
    warnings: warning ? [warning] : [],
  });
  const request = async <T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> => {
    if (stopped()) throw new Error(reason());
    let abort: () => void = () => {};
    try {
      return await Promise.race([
        run(ctx.signal),
        new Promise<never>((_resolve, reject) => {
          abort = () => reject(new Error(reason()));
          ctx.signal.addEventListener('abort', abort, { once: true });
          if (ctx.signal.aborted) abort();
        }),
      ]);
    } finally {
      ctx.signal.removeEventListener('abort', abort);
    }
  };
  const identities = new Map<SalesSource, SourceIdentity>();
  let metadataMs = 0;
  let pagesScanned = 0;
  let rowsScanned = 0;
  let adaptiveShrinks = 0;
  let windowSplits = 0;
  let maxQueryBytes = 0;
  const pageOptions = (signal: AbortSignal): ReadOptions => ({
    signal,
    cache: false,
    budgetMs: Math.min(PAGE_BUDGET_MS, Math.max(1, ctx.deadlineAt - Date.now())),
    retryMode: 'never',
  });
  const resolveIdentity = async (source: SalesSource): Promise<boolean> => {
    const cached = identities.get(source);
    if (cached) return true;
    const started = Date.now();
    const budget = Math.min(METADATA_DEADLINE_MS, Math.max(0, ctx.deadlineAt - Date.now()));
    const metaCtx: OperationContext = { ...ctx, deadlineAt: Date.now() + budget };
    const invoice = source === 'AINVOICES';
    const field = invoice ? 'AINVOICEITEMS_SUBFORM' : 'TRANSORDER_D_SUBFORM';
    const requiredParent = invoice ? ['IVNUM', 'DEBIT', 'IVTYPE'] : ['DOCNO'];
    const verifiedKeys = async (
      entity: string,
      required: string[] = [],
      parent?: string,
    ): Promise<string[] | null> => {
      try {
        const schemas = knowledgeFor(client).schemas;
        const schema = parent
          ? await schemas.getSubform(
              parent,
              entity,
              { purpose: 'write', allowFullScan: true },
              metaCtx,
            )
          : await schemas.get(entity, { purpose: 'write' }, metaCtx);
        const fields = new Set(schema.schema.fields.map((property) => property.name));
        const keys = [...new Set([...schema.schema.key, ...required])];
        return keys.length &&
          keys.every((name) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) && fields.has(name))
          ? keys
          : null;
      } catch {
        return null;
      }
    };
    try {
      const [parentKeys, lineKeys] = await Promise.all([
        verifiedKeys(source, requiredParent),
        verifiedKeys(field, [], source),
      ]);
      // FORM_SCHEMA keys are a minimum, not a scan identity. Tenant keys and line keys come
      // from metadata; a static key alone would collapse distinct documents, so a miss does not scan.
      const known = getSchema(source)?.key ?? [];
      if (!parentKeys || known.some((name) => !parentKeys.includes(name))) return false;
      // Line metadata can fail closed inside the scan. Parent identity cannot.
      identities.set(source, { parentKeys, lineKeys: lineKeys ?? [] });
      return true;
    } finally {
      metadataMs += Date.now() - started;
    }
  };
  const read = async (
    window: SalesWindow,
    pageSize: number = PAGE_SIZES[0],
  ): Promise<Contribution[]> => {
    if (stopped()) return [missing(window, reason())];
    const identity = identities.get(window.source);
    if (!identity) return [missing(window, 'metadataUnavailable', METADATA_MISSED)];
    const contribution = missing(window, 'readFailure');
    try {
      const invoice = window.source === 'AINVOICES';
      const field = invoice ? 'AINVOICEITEMS_SUBFORM' : 'TRANSORDER_D_SUBFORM';
      const dateField = invoice ? 'IVDATE' : 'CURDATE';
      const filter = `${dateRangeFilter(dateField, window.from, window.to)} and STATDES eq '${FINAL_INVOICE_STATUS}'`;
      const { parentKeys, lineKeys } = identity;
      // SKU matching is in memory for every list size. An $expand $filter OR-list grows past IIS maxQueryString.
      const projection = [
        ...new Set([...lineKeys, 'PARTNAME', 'TQUANT', 'QPRICE', ...(!invoice ? ['IVNUM'] : [])]),
      ];
      const expand = `${field}($select=${projection.join(',')}${lineKeys.length ? `;$orderby=${lineKeys.join(',')}` : ''})`;
      const sourceRead = async <T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> => {
        const value = await request((signal) => {
          if (!contribution.scanStartedAt) contribution.scanStartedAt = new Date().toISOString();
          return run(signal);
        });
        const at = new Date().toISOString();
        if (!contribution.observedAt) contribution.observedAt = at;
        contribution.endedAt = at;
        return value;
      };
      const invalid = (why: string) => {
        contribution.complete = false;
        contribution.expandedLinesComplete = false;
        contribution.stopReason = why;
      };
      const select = [
        ...new Set([
          ...(invoice
            ? ['IVNUM', 'DEBIT', 'IVTYPE', 'IVDATE', 'STATDES']
            : ['DOCNO', 'CURDATE', 'STATDES', 'IVALL']),
          ...parentKeys,
        ]),
      ].join(',');
      const order = [...new Set([dateField, ...parentKeys])].join(',');
      const scan = await fetchAllPages<Record<string, unknown>>(
        (skip, top) =>
          sourceRead(async (signal) => {
            const query = `?$select=${select}&$filter=${encodeURIComponent(filter)}&$expand=${encodeURIComponent(expand)}&$orderby=${order}&$top=${top}&$skip=${skip}`;
            maxQueryBytes = Math.max(maxQueryBytes, Buffer.byteLength(query));
            pagesScanned += 1;
            const page = await client.list<Record<string, unknown>>(
              window.source,
              query,
              pageOptions(signal),
            );
            rowsScanned += Array.isArray(page?.value) ? page.value.length : 0;
            return page;
          }),
        {
          pageSize,
          maxRows: 20000,
          signal: ctx.signal,
          deadlineAt: ctx.deadlineAt,
          fetchNext: (link) =>
            sourceRead(async (signal) => {
              pagesScanned += 1;
              const page = await client.listNext<Record<string, unknown>>(
                link,
                pageOptions(signal),
              );
              rowsScanned += Array.isArray(page?.value) ? page.value.length : 0;
              return page;
            }),
        },
      );
      contribution.rows = scan.rows.length;
      contribution.pages = scan.pages;
      contribution.complete = scan.complete;
      contribution.expandedLinesComplete = scan.complete;
      contribution.stopReason = scan.stopReason;
      const validKey = (value: unknown) =>
        typeof value === 'string'
          ? value.length > 0
          : typeof value === 'number' && Number.isFinite(value);
      for (const row of scan.rows) {
        if (
          invoice
            ? row.STATDES !== undefined && row.STATDES !== FINAL_INVOICE_STATUS
            : row.STATDES !== FINAL_INVOICE_STATUS
        )
          continue;
        if (!parentKeys.every((name) => validKey(row[name]))) {
          invalid('missingParentIdentity');
          continue;
        }
        const parentIdentity = parentKeys.map((name) => row[name]);
        const date = String(row[dateField] ?? '').slice(0, 10);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
          invalid(invoice ? 'missingInvoiceDate' : 'missingDocumentDate');
          continue;
        }
        if (!Array.isArray(row[field])) {
          invalid('missingExpandedCollection');
          continue;
        }
        const initial = row[field] as SalesLine[];
        const lines = initial.slice(0, 20000);
        if (initial.length > 20000) invalid('nestedIncomplete');
        let next = row[`${field}@odata.nextLink`] as string | undefined;
        const seen = new Set<string>();
        while (next) {
          if (seen.has(next) || lines.length >= 20000) {
            invalid('nestedIncomplete');
            break;
          }
          seen.add(next);
          const link = next;
          const page = await sourceRead((signal) =>
            client.listNext<SalesLine>(link, pageOptions(signal)),
          );
          if (!Array.isArray(page.value)) {
            invalid('missingExpandedCollection');
            break;
          }
          const room = 20000 - lines.length;
          lines.push(...page.value.slice(0, room));
          if (page.value.length > room) {
            invalid('nestedIncomplete');
            break;
          }
          next = page['@odata.nextLink'];
        }
        const identified = new Map<string, SalesLine>();
        if (lines.length && !lineKeys.length) {
          invalid('unverifiedLineIdentity');
          contribution.warnings.push(
            `Cannot establish full ${field} line identities from current declared navigation metadata; those rows were not summed.`,
          );
        } else
          for (const line of lines) {
            if (
              !line ||
              typeof line !== 'object' ||
              !lineKeys.every((name) => validKey(line[name]))
            ) {
              invalid('missingLineIdentity');
              continue;
            }
            if (typeof line.PARTNAME !== 'string' || !line.PARTNAME) {
              invalid('missingLineProduct');
              continue;
            }
            if (wanted.has(line.PARTNAME)) {
              const selected = params.metric === 'quantity' ? 'TQUANT' : 'QPRICE';
              const value: unknown = line[selected];
              if (
                !(
                  (typeof value === 'number' ||
                    (typeof value === 'string' && value.trim().length > 0)) &&
                  Number.isFinite(Number(value))
                )
              ) {
                invalid('missingLineMeasure');
                continue;
              }
            }
            identified.set(
              JSON.stringify([...parentIdentity, ...lineKeys.map((name) => line[name])]),
              line,
            );
          }
        contribution.records.push({
          key: JSON.stringify(parentIdentity),
          number: String(invoice ? (row.IVNUM ?? '') : (row.DOCNO ?? '')),
          date,
          lines: [...identified.values()].filter(
            (line) => line.PARTNAME && wanted.has(line.PARTNAME),
          ),
          ...(!invoice ? { uninvoiced: !row.IVALL || row.IVALL === 'N' } : {}),
        });
      }
      return [contribution];
    } catch (error) {
      contribution.expandedLinesComplete = false;
      if (stopped()) {
        contribution.complete = false;
        contribution.stopReason = reason();
        return [contribution];
      }
      if (!transient(error)) throw error;
      const smaller = nextPageSize(pageSize);
      const span = (Date.parse(window.to) - Date.parse(window.from)) / 86400000 + 1;
      const timeLeft = ctx.deadlineAt > Date.now();
      // Shrink once (50 → 20). A second timeout on a multi-day window splits immediately
      // instead of spending another full page budget on $top=10.
      if (pageSize === PAGE_SIZES[0] && smaller && timeLeft) {
        adaptiveShrinks += 1;
        return read(window, smaller);
      }
      if (span > 1 && timeLeft) {
        windowSplits += 1;
        const mid = addDays(window.from, Math.floor(span / 2));
        return [
          ...(await read({ ...window, to: addDays(mid, -1) })),
          ...(await read({ ...window, from: mid })),
        ];
      }
      if (smaller && timeLeft) {
        adaptiveShrinks += 1;
        return read(window, smaller);
      }
      contribution.complete = false;
      contribution.stopReason = 'transientReadFailure';
      return [contribution];
    }
  };
  try {
    return await withOperation(ctx, async () => {
      let completedBefore = 0;
      const old = !options.fullRefresh ? (options.previous?.contributions ?? []) : [];
      const retained: Contribution[] = [];
      const recomputed: SalesWindow[] = [];
      const contributions: Contribution[] = [];
      const select = (source: SalesWindow['source']) => {
        const prior = old
          .filter((c) => c.source === source)
          .sort((a, b) => a.from.localeCompare(b.from));
        if (!prior.length) return salesWindows(params, source);
        const last = prior.filter((c) => c.complete).at(-1);
        return prior.flatMap((c) => {
          if (c.complete && c !== last) {
            retained.push(c);
            return [];
          }
          return [{ source: c.source, from: c.from, to: c.to }];
        });
      };
      const execute = async (source: SalesWindow['source'], blocked = false) => {
        const windows = select(source);
        recomputed.push(...windows);
        if (blocked) {
          contributions.push(
            ...windows.map((w) => missing(w, 'invoiceScanIncomplete', DELIVERY_SKIPPED)),
          );
          return;
        }
        if (stopped()) {
          contributions.push(...windows.map((w) => missing(w, reason())));
          return;
        }
        const identified = await resolveIdentity(source);
        if (!identified) {
          contributions.push(
            ...windows.map((w) => missing(w, 'metadataUnavailable', METADATA_MISSED)),
          );
          return;
        }
        const base = completedBefore;
        const total =
          old.length ||
          salesWindows(params, 'AINVOICES').length * (params.includeDeliveryNotes ? 2 : 1);
        const result = await runWindows(
          windows,
          {
            concurrency: options.concurrency,
            ctx,
            onProgress: options.onProgress
              ? (progress) => options.onProgress?.({ completed: base + progress.completed, total })
              : undefined,
          },
          read,
        );
        completedBefore += result.results.length;
        contributions.push(
          ...result.results.flatMap((r) => r.value),
          ...result.missing.map((m) => missing(m.window, m.reason)),
        );
      };
      await execute('AINVOICES');
      const invoiceComplete = [...retained, ...contributions]
        .filter((c) => c.source === 'AINVOICES')
        .every((c) => c.complete);
      if (params.includeDeliveryNotes) await execute('DOCUMENTS_D', !invoiceComplete);
      contributions.push(...retained);
      contributions.sort((a, b) => key(a).localeCompare(key(b)));
      const aggregated = aggregateSales(
        params,
        contributions,
        retained.map(({ source, from, to }) => ({ source, from, to })),
        recomputed,
      );
      const stopReasons = [
        ...new Set(contributions.filter((c) => !c.complete).map((c) => c.stopReason)),
      ].sort();
      const result = {
        ...aggregated,
        meta: {
          ...aggregated.meta,
          diagnostics: {
            metadataMs,
            pagesScanned,
            rowsScanned,
            adaptiveShrinks,
            windowSplits,
            stopReasons,
            maxQueryBytes,
            initialPageSize: PAGE_SIZES[0],
          },
        },
      };
      const state: SalesState = {
        kind: 'sales-report',
        params,
        contributions,
        rows: result.rows,
        firstObservedAt: result.meta.firstObservedAt,
        lastObservedAt: result.meta.lastObservedAt,
        evidence: structuredClone(result.meta),
        warnings: [...result.warnings],
      };
      return { result, state };
    });
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}
