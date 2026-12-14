import { currentOperation, readObservationSnapshot } from '../runtime/operation-context.js';
import {
  BUILTIN_DEFAULT_OUTPUT_CHARS,
  clampOutputChars,
  resolveOutputLimit,
} from './output-budget.js';

/** Historical chat default. The live budget is `resolveOutputLimit()`. */
export const MAX_RESULT_CHARS = BUILTIN_DEFAULT_OUTPUT_CHARS;

type JsonObject = Record<string, unknown>;

function objectPayload(data: unknown): JsonObject {
  const normalized = JSON.parse(JSON.stringify(data ?? null));
  return normalized && typeof normalized === 'object' && !Array.isArray(normalized)
    ? normalized
    : { value: normalized };
}

function fits(obj: JsonObject, limit: number): boolean {
  return JSON.stringify(obj, null, 2).length <= limit;
}

const TRUNCATION_NOTE = 'Result truncated; narrow with filter/select/top to retrieve omitted rows.';

/** Point returned/nextSkip at the rows actually present so a client does not skip unseen rows. */
function syncPageCounters(parent: JsonObject, before: number, keep: number): void {
  const apply = (container: JsonObject) => {
    container.returned = keep;
    if (typeof container.skip === 'number') {
      container.nextSkip = container.skip + keep;
      if ('hasMore' in container && keep < before) container.hasMore = true;
    }
  };
  if (typeof parent.returned === 'number' && parent.returned === before) apply(parent);
  for (const [name, value] of Object.entries(parent)) {
    if (name === 'meta' || name === '_truncated' || name.endsWith('_truncated')) continue;
    if (!value || typeof value !== 'object' || Array.isArray(value)) continue;
    const container = value as JsonObject;
    if (typeof container.returned !== 'number' || container.returned !== before) continue;
    if (name !== 'pagination' && !('skip' in container) && !('nextSkip' in container)) continue;
    apply(container);
  }
}

function budgetTooSmall(limit: number, arrays: JsonObject = {}): JsonObject {
  const compact: JsonObject = {
    error: 'budget too small',
    ...arrays,
    meta: { outputTruncated: true, outputLimitChars: limit },
  };
  if (fits(compact, limit)) return compact;
  const brief: JsonObject = {
    error: 'budget too small',
    meta: { outputTruncated: true, outputLimitChars: limit },
  };
  return fits(brief, limit) ? brief : { error: 'budget too small' };
}

/** Record the budget that was actually applied. Truncation also sets outputTruncated. */
function stampOutputLimit(
  obj: JsonObject,
  limit: number,
  truncated: boolean,
  preserveSourceCompleteness = false,
): void {
  const existing = obj.meta;
  const meta: JsonObject =
    existing && typeof existing === 'object' && !Array.isArray(existing)
      ? (existing as JsonObject)
      : {};
  meta.outputLimitChars = limit;
  if (truncated) {
    meta.outputTruncated = true;
    if ('complete' in meta && !preserveSourceCompleteness) meta.complete = false;
  }
  obj.meta = meta;
}

/** Keep small results intact aside from the effective-limit stamp; trim payloads, never the serialized JSON text. */
export function boundedPayload(
  data: unknown,
  maxChars?: number,
  preserveSourceCompleteness = false,
): JsonObject {
  const limit = maxChars === undefined ? resolveOutputLimit() : clampOutputChars(maxChars);
  const obj = objectPayload(data);
  stampOutputLimit(obj, limit, false, preserveSourceCompleteness);
  if (fits(obj, limit)) return obj;
  stampOutputLimit(obj, limit, true, preserveSourceCompleteness);
  const originalLengths = new Map<string, number>();
  for (let attempt = 0; attempt < 200; attempt++) {
    if (fits(obj, limit)) return obj;
    let candidate:
      | { parent: JsonObject; key: string; value: unknown; size: number; path: string }
      | undefined;
    const visit = (parent: JsonObject, prefix: string, depth = 0) => {
      if (depth > 30) return;
      for (const [key, value] of Object.entries(parent)) {
        if (key.endsWith('_truncated')) continue;
        const path = `${prefix}/${key}`;
        const trimmable =
          (Array.isArray(value) && value.length > 1) ||
          (typeof value === 'string' && value.length > 200);
        if (trimmable) {
          const size = JSON.stringify(value).length;
          if (!candidate || size > candidate.size) candidate = { parent, key, value, size, path };
        }
        if (value && typeof value === 'object') visit(value as JsonObject, path, depth + 1);
      }
    };
    visit(obj, '');
    if (!candidate) break;
    const { parent, key, value, path } = candidate;
    if (Array.isArray(value)) {
      if (!originalLengths.has(path)) originalLengths.set(path, value.length);
      const before = value.length;
      const keep = Math.max(1, Math.floor(before / 2));
      parent[key] = value.slice(0, keep);
      const omitted = (originalLengths.get(path) ?? before) - keep;
      if (!Array.isArray(parent)) syncPageCounters(parent, before, keep);
      // Array elements cannot hold JSON sibling metadata, so use the containing result if needed.
      if (Array.isArray(parent)) {
        const detail = (obj._truncated ?? {}) as JsonObject;
        const arrays = (detail.arrays ?? {}) as JsonObject;
        arrays[path] = { omitted, kept: keep };
        obj._truncated = { ...detail, arrays };
      }
      if (!Array.isArray(parent))
        parent[`${key}_truncated`] = {
          omitted,
          note: TRUNCATION_NOTE,
        };
    } else if (typeof value === 'string') {
      const keep = Math.max(100, Math.floor(value.length / 2));
      parent[key] = `${value.slice(0, keep)}… [truncated]`;
    }
  }
  // Very wide/deep objects of small scalar fields cannot be shortened by the loop above.
  // Shrink values in place so required keys (the list the caller asked for) stay present.
  for (let guard = 0; guard < 500 && !fits(obj, limit); guard++) {
    const entries = Object.entries(obj).filter(([k, value]) => {
      if (k === 'meta' || k === '_truncated' || k === 'error' || k.endsWith('_truncated'))
        return false;
      if (k === 'pagination') return false;
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        const record = value as JsonObject;
        if ('returned' in record || 'nextSkip' in record || record.omitted === true) return false;
      }
      if (typeof value === 'string' && value.includes('[truncated]')) return false;
      return true;
    });
    if (!entries.length) break;
    entries.sort((a, b) => JSON.stringify(b[1]).length - JSON.stringify(a[1]).length);
    const [key, value] = entries[0];
    if (JSON.stringify(value).length < 16) break;
    if (Array.isArray(value)) {
      if (value.length === 0) break;
      const path = `/${key}`;
      if (!originalLengths.has(path)) originalLengths.set(path, value.length);
      const before = value.length;
      obj[key] = [];
      syncPageCounters(obj, before, 0);
      obj[`${key}_truncated`] = {
        omitted: originalLengths.get(path) ?? before,
        kept: 0,
        note: TRUNCATION_NOTE,
      };
      obj.error = 'budget too small';
    } else if (typeof value === 'string') {
      obj[key] = '… [truncated]';
    } else if (value && typeof value === 'object') {
      obj[key] = { omitted: true };
    } else {
      break;
    }
  }
  if (!fits(obj, limit)) {
    const arrays: JsonObject = {};
    for (const [key, value] of Object.entries(obj)) {
      if (Array.isArray(value)) arrays[key] = [];
      else if (key.endsWith('_truncated')) arrays[key] = value;
    }
    return budgetTooSmall(limit, arrays);
  }
  return obj;
}

export function textResult(data: unknown, maxChars?: number) {
  const observation = readObservationSnapshot();
  let payload = data;
  if (observation.sensitiveReads > 0) {
    const object =
      data && typeof data === 'object' && !Array.isArray(data)
        ? (data as JsonObject)
        : { value: data };
    const previous =
      object.meta && typeof object.meta === 'object' ? (object.meta as JsonObject) : {};
    const ownsObservation = ['observedAt', 'firstObservedAt', 'lastObservedAt', 'freshness'].some(
      (key) => Object.hasOwn(previous, key),
    );
    const sourceStart = previous.firstObservedAt ?? previous.observedAt;
    const sourceTime = typeof sourceStart === 'string' ? Date.parse(sourceStart) : Number.NaN;
    payload = {
      ...object,
      meta: {
        ...previous,
        source: previous.source ?? 'Priority read observations',
        complete: previous.complete ?? null,
        traceId: previous.traceId ?? currentOperation()?.traceId ?? 'local',
        nextCursor: previous.nextCursor ?? null,
        warnings: previous.warnings ?? [],
        ...(ownsObservation
          ? {
              requestObservations: observation,
              ...(Number.isFinite(sourceTime)
                ? { ageMs: Math.max(0, Date.now() - sourceTime) }
                : {}),
            }
          : observation),
      },
    };
  }
  const structuredContent = boundedPayload(payload, resolveOutputLimit(maxChars));
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(structuredContent, null, 2) }],
    structuredContent,
  };
}
