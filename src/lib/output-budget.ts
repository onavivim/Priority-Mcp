import { z } from 'zod';
import { currentOperation } from '../runtime/operation-context.js';
import type { OutputBudget, OutputRequest } from '../runtime/types.js';

/**
 * Pretty-printed JSON character budget used when no output env var is set.
 * Kept at the historical chat cap so an ordinary session is not flooded.
 */
export const BUILTIN_DEFAULT_OUTPUT_CHARS = 24_000;

/**
 * Built-in hard cap on one tool result, in characters of pretty-printed JSON.
 *
 * 1_500_000 is about 1.5 MB of text. That is roughly sixty times the chat default,
 * enough for a few hundred expanded rows instead of a handful, and still well under
 * the 16 MB default read-body cap (`PRIORITY_MAX_READ_BODY_BYTES`). A normal chat
 * keeps the 24_000 default. Operators raise or lower the cap with
 * `PRIORITY_MAX_OUTPUT_CHARS_CEILING`; a per-call value cannot exceed it.
 */
export const BUILTIN_OUTPUT_CHARS_CEILING = 1_500_000;

export const DEFAULT_OUTPUT_CHARS_ENV = 'PRIORITY_MAX_OUTPUT_CHARS';
export const OUTPUT_CHARS_CEILING_ENV = 'PRIORITY_MAX_OUTPUT_CHARS_CEILING';

export class OutputBudgetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OutputBudgetError';
  }
}

/** Positive integer, no leading zeros, within Number.MAX_SAFE_INTEGER. */
function parsePositiveInt(name: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const text = raw.trim();
  if (!/^[1-9]\d*$/.test(text)) {
    throw new OutputBudgetError(`${name} must be a positive integer`);
  }
  const value = Number(text);
  if (!Number.isSafeInteger(value)) {
    throw new OutputBudgetError(`${name} exceeds the safe integer range`);
  }
  return value;
}

/** Server default and ceiling. An unset default is lowered to the ceiling; an explicit default above the ceiling is rejected. */
export function readOutputBudget(env: NodeJS.ProcessEnv = process.env): OutputBudget {
  const ceiling = parsePositiveInt(
    OUTPUT_CHARS_CEILING_ENV,
    env[OUTPUT_CHARS_CEILING_ENV],
    BUILTIN_OUTPUT_CHARS_CEILING,
  );
  const explicit = env[DEFAULT_OUTPUT_CHARS_ENV];
  const parsedDefault = parsePositiveInt(
    DEFAULT_OUTPUT_CHARS_ENV,
    explicit,
    BUILTIN_DEFAULT_OUTPUT_CHARS,
  );
  const defaultWasSet = explicit !== undefined && explicit.trim() !== '';
  if (defaultWasSet && parsedDefault > ceiling) {
    throw new OutputBudgetError(
      `${DEFAULT_OUTPUT_CHARS_ENV} (${parsedDefault}) exceeds ${OUTPUT_CHARS_CEILING_ENV} (${ceiling})`,
    );
  }
  return { defaultChars: Math.min(parsedDefault, ceiling), ceiling };
}

function activeBudget(): OutputBudget {
  return currentOperation()?.outputBudget ?? readOutputBudget();
}

export function defaultOutputChars(): number {
  return activeBudget().defaultChars;
}

export function outputCharsCeiling(): number {
  return activeBudget().ceiling;
}

/** Clamp a requested size onto [1, ceiling]. Non-finite or non-positive values fall back to the server default. */
export function clampOutputChars(value: number, budget: OutputBudget = activeBudget()): number {
  if (!Number.isFinite(value) || value < 1) return budget.defaultChars;
  return Math.max(1, Math.min(Math.floor(value), budget.ceiling));
}

/**
 * Effective pretty-printed JSON budget for this call.
 * rawMode uses the ceiling. maxOutputChars is clamped to the ceiling.
 * Otherwise an explicit tool budget is used, then the server default.
 * When both per-call arguments are set, rawMode wins.
 */
export function resolveOutputLimit(explicit?: number): number {
  const budget = activeBudget();
  const request = currentOperation()?.outputRequest;
  if (request?.rawMode) return budget.ceiling;
  if (request?.maxOutputChars !== undefined)
    return clampOutputChars(request.maxOutputChars, budget);
  if (explicit !== undefined) return clampOutputChars(explicit, budget);
  return budget.defaultChars;
}

export function outputRequestFrom(args: unknown): OutputRequest | undefined {
  if (!args || typeof args !== 'object') return undefined;
  const record = args as { maxOutputChars?: unknown; rawMode?: unknown };
  const request: OutputRequest = {};
  if (typeof record.maxOutputChars === 'number') request.maxOutputChars = record.maxOutputChars;
  if (record.rawMode === true) request.rawMode = true;
  return request.maxOutputChars !== undefined || request.rawMode ? request : undefined;
}

export const outputBudgetShape = {
  maxOutputChars: z
    .number()
    .int()
    .positive()
    .optional()
    .describe('JSON character cap for this read. Clamped to the server ceiling.'),
  rawMode: z.boolean().optional().describe('Use the server output ceiling for this read.'),
};
