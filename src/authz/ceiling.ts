import type { FieldRule } from './fields.js';
import type { AccessOperation, Decision, PriorityCeiling } from './types.js';

/**
 * Priority's own access is the ceiling. These checks never grant anything;
 * they only refuse a form or field the synced snapshot does not allow.
 * An unknown screen, a missing snapshot, or a failed sync is a deny.
 */

const WRITE_OPS = new Set<AccessOperation>(['write', 'irreversible']);

export function ceilingDecision(
  ceiling: PriorityCeiling | undefined,
  form: string,
  operation: AccessOperation,
  readOnly: boolean,
  allowUnknownFields = false,
  manualScreens = false,
): Decision | undefined {
  if (!ceiling?.enforced) return undefined;
  const name = form.toUpperCase();
  if (ceiling.syncStatus === 'failed' || ceiling.syncStatus === 'never') {
    return { allow: false, reason: 'priority_unsynced', detail: name || ceiling.syncStatus };
  }
  if (!ceiling.formsKnown) {
    if (!manualScreens) {
      return { allow: false, reason: 'priority_unsynced', detail: name || ceiling.syncStatus };
    }
    const subform = name.endsWith('_SUBFORM');
    if (!subform) {
      if (!ceiling.apiForms) return { allow: false, reason: 'api_forms_unknown', detail: name };
      if (!ceiling.apiForms.has(name))
        return { allow: false, reason: 'api_form_disabled', detail: name };
    }
    if (WRITE_OPS.has(operation) && readOnly) {
      return { allow: false, reason: 'read_only', detail: name };
    }
    return undefined;
  }
  const subform = name.endsWith('_SUBFORM');
  if (!subform) {
    if (!ceiling.apiForms) return { allow: false, reason: 'api_forms_unknown', detail: name };
    if (!ceiling.apiForms.has(name))
      return { allow: false, reason: 'api_form_disabled', detail: name };
  }
  const access = ceiling.forms.get(name);
  if (!access) return { allow: false, reason: 'priority_ceiling', detail: name };
  if (WRITE_OPS.has(operation)) {
    if (readOnly) return { allow: false, reason: 'read_only', detail: name };
    if (!ceiling.fieldsKnown && !allowUnknownFields) {
      return { allow: false, reason: 'fields_unknown', detail: name };
    }
    if (access !== 'write') return { allow: false, reason: 'priority_ceiling', detail: name };
  }
  return undefined;
}

/** True when this ceiling includes at least one screen Priority lets the person change. */
export function ceilingAllowsWrite(
  ceiling: PriorityCeiling | undefined,
  allowUnknownFields = false,
): boolean {
  if (!ceiling?.enforced || !ceiling.formsKnown) return false;
  if (!ceiling.fieldsKnown && !allowUnknownFields) return false;
  for (const access of ceiling.forms.values()) {
    if (access === 'write') return true;
  }
  return false;
}

/** A finished sync that found no screens. Form-less tools still describe Priority. */
export function ceilingHasNoForms(ceiling: PriorityCeiling | undefined): boolean {
  if (!ceiling?.enforced || !ceiling.formsKnown) return false;
  if (ceiling.syncStatus === 'failed' || ceiling.syncStatus === 'never') return false;
  return ceiling.forms.size === 0;
}

/** Column rules imported from Priority. Readonly columns stay visible and block writes. */
export function ceilingFieldRules(
  ceiling: PriorityCeiling | undefined,
  writing: boolean,
): FieldRule[] {
  if (!ceiling?.enforced || !ceiling.fieldsKnown) return [];
  const rules: FieldRule[] = [];
  for (const field of ceiling.fields) {
    if (field.restriction !== 'hidden' && !(writing && field.restriction === 'readonly')) continue;
    const pattern = field.field.toUpperCase();
    if (!pattern) continue;
    if (field.form === '*') rules.push({ pattern });
    else rules.push({ entity: field.form.toUpperCase(), pattern });
  }
  return rules;
}

export function ceilingHidesField(ceiling: PriorityCeiling | undefined, value: string): boolean {
  if (!ceiling?.enforced || !ceiling.fieldsKnown) return false;
  const parsed = splitFieldGrant(value);
  if (!parsed) return false;
  return ceiling.fields.some((field) => {
    if (field.restriction !== 'hidden' && field.restriction !== 'readonly') return false;
    const sameField = field.field.toUpperCase() === parsed.field;
    if (!sameField) return false;
    if (field.form === '*') return true;
    return parsed.form === '*' || field.form.toUpperCase() === parsed.form;
  });
}

function splitFieldGrant(value: string): { form: string; field: string } | undefined {
  const trimmed = value.trim();
  const preset = trimmed.toLowerCase() === 'sensitive-cost-price';
  if (preset) return undefined;
  const dot = trimmed.indexOf('.');
  if (dot > 0) {
    return {
      form: trimmed.slice(0, dot).toUpperCase(),
      field: trimmed.slice(dot + 1).toUpperCase(),
    };
  }
  return { form: '*', field: trimmed.toUpperCase() };
}

/** The price/cost preset covers several columns. Any imported hide of those columns blocks an allow. */
export function ceilingBlocksPreset(ceiling: PriorityCeiling | undefined): boolean {
  if (!ceiling?.enforced || !ceiling.fieldsKnown) return false;
  return ceiling.fields.some((field) => {
    const name = field.field.toUpperCase();
    return name.endsWith('PRICE') || name.endsWith('COST') || name === 'COSTQUANT';
  });
}
