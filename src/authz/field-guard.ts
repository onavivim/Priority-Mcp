import { AsyncLocalStorage } from 'node:async_hooks';
import { ceilingFieldRules } from './ceiling.js';
import { effectiveGrants, fieldDenyGrants } from './evaluate.js';
import { type FieldRule, fieldHidden, fieldRulesFromGrants } from './fields.js';
import { redactValue } from './redact.js';
import type { Principal } from './types.js';

const active = new AsyncLocalStorage<FieldRule[]>();

export function fieldRulesFor(principal: Principal): FieldRule[] {
  return [
    ...fieldRulesFromGrants(effectiveGrants(principal)),
    ...fieldRulesFromGrants(fieldDenyGrants(principal)),
    ...ceilingFieldRules(principal.ceiling, false),
  ];
}

/** True when the active call hides this column on this screen. No active rules means visible. */
export function columnHiddenNow(form: string, field: string): boolean {
  const rules = active.getStore();
  if (!rules?.length) return false;
  return fieldHidden(field, form.toUpperCase(), rules);
}

/** Priority reads inside `fn` are redacted on the client, before a tool renames fields. */
export function runWithFieldRules<T>(rules: FieldRule[], fn: () => T): T {
  return active.run(rules, fn);
}

/**
 * Replace hidden Priority field values in a response body.
 * Keys stay in place so a later mapping copies `[hidden]` instead of the secret.
 * The cached raw body is not mutated.
 */
export function guardOutbound<T>(data: T, entity: string | undefined): T {
  const rules = active.getStore();
  if (!rules?.length || data == null || typeof data !== 'object') return data;
  return redactValue(data, rules, entity?.toUpperCase()) as T;
}

/** One choke point for Web SDK / WCF row bags before a tool renames columns. */
export function guardSdkRecord<T>(row: T, entity?: string): T {
  return guardOutbound(row, entity);
}
