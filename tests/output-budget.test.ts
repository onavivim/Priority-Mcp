import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { loadConfig } from '../src/config.js';
import { serializeAccountingOutcome } from '../src/lib/accounting/serializer.js';
import {
  BUILTIN_DEFAULT_OUTPUT_CHARS,
  BUILTIN_OUTPUT_CHARS_CEILING,
  outputBudgetShape,
  readOutputBudget,
} from '../src/lib/output-budget.js';
import { formatResult } from '../src/lib/result-contracts.js';
import { textResult } from '../src/lib/tool-result.js';
import { createLogger } from '../src/logger.js';
import { createOperation, withOperation } from '../src/runtime/operation-context.js';
import type { OutputBudget } from '../src/runtime/types.js';
import { createServer } from '../src/server.js';

const baseEnv = {
  PRIORITY_SERVICE_ROOT: 'https://example.invalid/odata/Priority/tabula.ini/demo',
  PRIORITY_PAT: 'synthetic',
  LOG_LEVEL: 'error',
  PRIORITY_READ_ONLY: 'true',
};

function rows(count: number, width = 80) {
  return Array.from({ length: count }, (_, id) => ({ id, blob: 'x'.repeat(width) }));
}

describe('output budget env parsing', () => {
  it('keeps the historical 24000 default and a 1500000 ceiling when unset', () => {
    expect(readOutputBudget({})).toEqual({
      defaultChars: BUILTIN_DEFAULT_OUTPUT_CHARS,
      ceiling: BUILTIN_OUTPUT_CHARS_CEILING,
    });
    expect(BUILTIN_DEFAULT_OUTPUT_CHARS).toBe(24_000);
    expect(BUILTIN_OUTPUT_CHARS_CEILING).toBe(1_500_000);
  });

  it('applies an explicit default and ceiling', () => {
    expect(
      readOutputBudget({
        PRIORITY_MAX_OUTPUT_CHARS: ' 80000 ',
        PRIORITY_MAX_OUTPUT_CHARS_CEILING: '200000',
      }),
    ).toEqual({ defaultChars: 80_000, ceiling: 200_000 });
  });

  it('lowers an unset default to a lower ceiling', () => {
    expect(readOutputBudget({ PRIORITY_MAX_OUTPUT_CHARS_CEILING: '10000' })).toEqual({
      defaultChars: 10_000,
      ceiling: 10_000,
    });
  });

  it('rejects non-integers and a default above the ceiling', () => {
    for (const value of ['0', '-5', '1.5', 'nope', '024000', '1e5', '+100']) {
      expect(() => readOutputBudget({ PRIORITY_MAX_OUTPUT_CHARS: value })).toThrow(
        /positive integer/,
      );
    }
    expect(() => readOutputBudget({ PRIORITY_MAX_OUTPUT_CHARS: '2000000' })).toThrow(/exceeds/);
    expect(() =>
      readOutputBudget({
        PRIORITY_MAX_OUTPUT_CHARS: '100000',
        PRIORITY_MAX_OUTPUT_CHARS_CEILING: '50000',
      }),
    ).toThrow(/exceeds/);
  });
});

describe('loadConfig output budget', () => {
  afterEach(() => vi.restoreAllMocks());

  it('exposes the parsed budget and rejects invalid values at startup', () => {
    const parsed = loadConfig({
      ...baseEnv,
      PRIORITY_MAX_OUTPUT_CHARS: '80000',
      PRIORITY_MAX_OUTPUT_CHARS_CEILING: '200000',
    });
    expect(parsed.priorityMaxOutputChars).toBe(80_000);
    expect(parsed.priorityMaxOutputCharsCeiling).toBe(200_000);

    const exit = vi.spyOn(process, 'exit').mockImplementation(() => {
      throw new Error('configuration rejected');
    });
    vi.spyOn(console, 'error').mockImplementation(() => {});
    expect(() => loadConfig({ ...baseEnv, PRIORITY_MAX_OUTPUT_CHARS: 'nope' })).toThrow(
      'configuration rejected',
    );
    expect(() => loadConfig({ ...baseEnv, PRIORITY_MAX_OUTPUT_CHARS: '9000000' })).toThrow(
      'configuration rejected',
    );
    expect(exit).toHaveBeenCalled();
  });
});

describe('textResult budget', () => {
  // About 35KB pretty-printed: over the 24000 default, inside a 50000 ceiling.
  const wide = { value: rows(80, 350) };

  it('keeps the 24000 default, an accurate omitted count, and the effective limit', () => {
    const result = textResult(wide);
    const text = result.content[0].text;
    const parsed = result.structuredContent as {
      value: unknown[];
      value_truncated: { omitted: number };
      meta: { outputTruncated?: boolean; outputLimitChars?: number };
    };
    expect(text.length).toBeLessThanOrEqual(24_000);
    expect(JSON.parse(text)).toEqual(parsed);
    expect(parsed.value.length).toBeGreaterThan(0);
    expect(parsed.value.length).toBeLessThan(80);
    expect(parsed.value.length + parsed.value_truncated.omitted).toBe(80);
    expect(parsed.meta.outputTruncated).toBe(true);
    expect(parsed.meta.outputLimitChars).toBe(24_000);
  });

  it('uses the server default from the call budget without reading process.env', async () => {
    const budget: OutputBudget = { defaultChars: 100_000, ceiling: 1_500_000 };
    await withOperation(createOperation('priority_query', { outputBudget: budget }), async () => {
      const parsed = textResult(wide).structuredContent as {
        value: unknown[];
        value_truncated?: { omitted: number };
        meta: { outputLimitChars?: number; outputTruncated?: boolean };
      };
      expect(parsed.value).toHaveLength(80);
      expect(parsed.value_truncated).toBeUndefined();
      expect(parsed.meta.outputLimitChars).toBe(100_000);
      expect(parsed.meta.outputTruncated).toBeUndefined();
    });
  });

  it('clamps a per-call maxOutputChars to the ceiling', async () => {
    const budget: OutputBudget = { defaultChars: 24_000, ceiling: 50_000 };
    const limited = textResult(wide).structuredContent as { value: unknown[] };
    await withOperation(
      createOperation('priority_query', {
        outputBudget: budget,
        outputRequest: { maxOutputChars: 9_000_000 },
      }),
      async () => {
        const result = textResult(wide);
        const parsed = result.structuredContent as {
          value: unknown[];
          value_truncated?: { omitted: number };
          meta: { outputLimitChars?: number; outputTruncated?: boolean };
        };
        expect(result.content[0].text.length).toBeLessThanOrEqual(50_000);
        expect(parsed.meta.outputLimitChars).toBe(50_000);
        expect(parsed.value).toHaveLength(80);
        expect(parsed.value.length).toBeGreaterThan(limited.value.length);
        expect(parsed.value_truncated).toBeUndefined();
        expect(parsed.meta.outputTruncated).toBeUndefined();
      },
    );
  });

  it('rawMode uses the ceiling and wins when maxOutputChars is also set', async () => {
    const budget: OutputBudget = { defaultChars: 24_000, ceiling: 80_000 };
    await withOperation(
      createOperation('priority_get_record', {
        outputBudget: budget,
        outputRequest: { rawMode: true, maxOutputChars: 30_000 },
      }),
      async () => {
        const parsed = textResult(wide).structuredContent as {
          value: unknown[];
          meta: { outputLimitChars?: number };
        };
        expect(parsed.value).toHaveLength(80);
        expect(parsed.meta.outputLimitChars).toBe(80_000);
      },
    );
  });

  it('lets a per-call override replace a tighter tool budget such as an 8000 summary', async () => {
    const payload = {
      rows: Array.from({ length: 40 }, (_, id) => ({ id, name: 'a'.repeat(200) })),
    };
    const summary = textResult(payload, 8_000);
    expect(
      (summary.structuredContent as { meta: { outputLimitChars?: number } }).meta.outputLimitChars,
    ).toBe(8_000);
    expect(summary.content[0].text.length).toBeLessThanOrEqual(8_000);

    await withOperation(
      createOperation('priority_get_capabilities', {
        outputBudget: { defaultChars: 24_000, ceiling: 100_000 },
        outputRequest: { rawMode: true },
      }),
      async () => {
        const raised = textResult(payload, 8_000);
        expect(raised.content[0].text.length).toBeGreaterThan(8_000);
        expect(raised.content[0].text.length).toBeLessThanOrEqual(100_000);
        expect(
          (raised.structuredContent as { rows: unknown[]; meta: { outputLimitChars?: number } })
            .rows,
        ).toHaveLength(40);
        expect(
          (raised.structuredContent as { meta: { outputLimitChars?: number } }).meta
            .outputLimitChars,
        ).toBe(100_000);
      },
    );
  });

  it('returns every expanded row once the budget can hold them', async () => {
    const invoices = Array.from({ length: 40 }, (_, id) => ({
      id,
      lines: Array.from({ length: 8 }, (_, n) => ({ n, text: 'l'.repeat(120) })),
    }));
    const clipped = textResult({ value: invoices }).structuredContent as {
      value: Array<{ lines: unknown[] }>;
      value_truncated: { omitted: number };
      meta: { outputTruncated?: boolean; outputLimitChars?: number };
    };
    expect(clipped.meta.outputTruncated).toBe(true);
    expect(clipped.meta.outputLimitChars).toBe(24_000);
    expect(clipped.value.length + clipped.value_truncated.omitted).toBe(40);

    await withOperation(
      createOperation('priority_query', {
        outputBudget: { defaultChars: 24_000, ceiling: 1_500_000 },
        outputRequest: { maxOutputChars: 500_000 },
      }),
      async () => {
        const parsed = textResult({ value: invoices }).structuredContent as {
          value: Array<{ lines: unknown[] }>;
          value_truncated?: { omitted: number };
          meta: { outputTruncated?: boolean; outputLimitChars?: number };
        };
        expect(parsed.value).toHaveLength(40);
        expect(parsed.value.every((row) => row.lines.length === 8)).toBe(true);
        expect(parsed.value_truncated).toBeUndefined();
        expect(parsed.meta.outputTruncated).toBeUndefined();
        expect(parsed.meta.outputLimitChars).toBe(500_000);
      },
    );
  });
});

describe('per-call schema', () => {
  const schema = z.object(outputBudgetShape);

  it('rejects invalid maxOutputChars and rawMode values', () => {
    for (const maxOutputChars of [-1, 0, 1.5, '1000', Number.POSITIVE_INFINITY, Number.NaN]) {
      expect(schema.safeParse({ maxOutputChars }).success).toBe(false);
    }
    expect(schema.safeParse({ rawMode: 'yes' }).success).toBe(false);
    expect(schema.safeParse({ rawMode: 1 }).success).toBe(false);
  });

  it('accepts omitted arguments, a safe integer above the built-in ceiling, and rawMode', () => {
    expect(schema.safeParse({}).success).toBe(true);
    expect(schema.safeParse({ maxOutputChars: 5_000_000 }).success).toBe(true);
    expect(schema.safeParse({ rawMode: true }).success).toBe(true);
    expect(schema.safeParse({ rawMode: false }).success).toBe(true);
    expect(schema.safeParse({ maxOutputChars: 30_000, rawMode: true }).success).toBe(true);
  });
});

describe('formatResult and accounting reads share the ceiling', () => {
  it('reports the ceiling for rawMode without raising the summary row cap', async () => {
    const meta = {
      source: 'fixture',
      observedAt: '2026-10-25T00:00:00Z',
      freshness: 'live' as const,
      complete: true,
      warnings: [],
      traceId: 'test',
      nextCursor: null,
    };
    await withOperation(
      createOperation('priority_customer_snapshot', {
        outputBudget: { defaultChars: 24_000, ceiling: 100_000 },
        outputRequest: { rawMode: true },
      }),
      async () => {
        const result = formatResult(
          { rows: Array.from({ length: 10 }, (_, id) => ({ id, name: 'a'.repeat(50) })) },
          { mode: 'summary', rowLimit: 25, meta },
        );
        expect(result.structuredContent.meta.outputLimitChars).toBe(100_000);
        expect(result.structuredContent.meta.outputTruncated).toBeUndefined();
        expect(result.structuredContent.rows).toHaveLength(10);
      },
    );
  });

  it('lets an accounting read use the ceiling instead of 24000', async () => {
    const outcome = {
      status: 'done' as const,
      step: 'acct_bank_snapshot',
      verified: true,
      nextAction: 'none' as const,
      completeness: { complete: true },
      rows: rows(80, 400),
    };
    const clipped = serializeAccountingOutcome(outcome);
    expect((clipped.content[0] as { text: string }).text.length).toBeLessThanOrEqual(24_000);

    await withOperation(
      createOperation('acct_bank_snapshot', {
        outputBudget: { defaultChars: 24_000, ceiling: 200_000 },
        outputRequest: { rawMode: true },
      }),
      async () => {
        const result = serializeAccountingOutcome(outcome);
        const text = (result.content[0] as { text: string }).text;
        const parsed = result.structuredContent as {
          rows: unknown[];
          completeness: { outputLimitChars?: number; displayTruncated?: boolean };
        };
        expect(text.length).toBeLessThanOrEqual(200_000);
        expect(text.length).toBeGreaterThan(24_000);
        expect(parsed.rows).toHaveLength(80);
        expect(parsed.completeness.outputLimitChars).toBe(200_000);
        expect(parsed.completeness.displayTruncated).toBeUndefined();
      },
    );
  });
});

describe('priority_query MCP surface', () => {
  afterEach(() => vi.unstubAllGlobals());

  async function connect(extra: Record<string, string> = {}) {
    const config = loadConfig({ ...baseEnv, ...extra });
    const server = createServer(config, createLogger(config));
    const client = new Client({ name: 'output-budget', version: '0.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    return {
      client,
      async close() {
        await client.close();
        await server.close();
      },
    };
  }

  function properties(schema: unknown, name: string) {
    const tools = schema as {
      tools: Array<{ name: string; inputSchema?: { properties?: object; required?: string[] } }>;
    };
    const tool = tools.tools.find((entry) => entry.name === name);
    return tool?.inputSchema;
  }

  it('adds the read arguments, keeps writes unchanged, and honors env plus per-call limits', async () => {
    const session = await connect();
    try {
      const listed = await session.client.listTools();
      const query = properties(listed, 'priority_query');
      const record = properties(listed, 'priority_get_record');
      const write = properties(listed, 'priority_create_record');
      const guide = properties(listed, 'bonded_receipt_guide');
      expect(query?.properties).toHaveProperty('maxOutputChars');
      expect(query?.properties).toHaveProperty('rawMode');
      expect(query?.required ?? []).not.toContain('maxOutputChars');
      expect(query?.required ?? []).not.toContain('rawMode');
      expect(record?.properties).toHaveProperty('maxOutputChars');
      expect(write?.properties).not.toHaveProperty('maxOutputChars');
      expect(write?.properties).not.toHaveProperty('rawMode');
      expect(guide?.properties).not.toHaveProperty('rawMode');

      const body = {
        value: rows(60, 500),
      };
      vi.stubGlobal(
        'fetch',
        vi.fn(
          async () =>
            new Response(JSON.stringify(body), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            }),
        ),
      );
      const clipped = await session.client.callTool({
        name: 'priority_query',
        arguments: { form: 'ORDERS', top: 60 },
      });
      const clippedBody = JSON.parse((clipped.content[0] as { text: string }).text) as {
        value: unknown[];
        value_truncated: { omitted: number };
        meta: { outputLimitChars: number; outputTruncated?: boolean };
      };
      expect((clipped.content[0] as { text: string }).text.length).toBeLessThanOrEqual(24_000);
      expect(clippedBody.meta.outputLimitChars).toBe(24_000);
      expect(clippedBody.meta.outputTruncated).toBe(true);
      expect(clippedBody.value.length + clippedBody.value_truncated.omitted).toBe(60);

      const raw = await session.client.callTool({
        name: 'priority_query',
        arguments: { form: 'ORDERS', top: 60, rawMode: true },
      });
      const rawBody = JSON.parse((raw.content[0] as { text: string }).text) as {
        value: unknown[];
        meta: { outputLimitChars: number; outputTruncated?: boolean };
      };
      expect(rawBody.value).toHaveLength(60);
      expect(rawBody.meta.outputLimitChars).toBe(1_500_000);
      expect(rawBody.meta.outputTruncated).toBeUndefined();
    } finally {
      await session.close();
    }
  });

  it('rejects invalid per-call values and clamps maxOutputChars to the configured ceiling', async () => {
    const session = await connect({ PRIORITY_MAX_OUTPUT_CHARS_CEILING: '60000' });
    try {
      for (const maxOutputChars of [-1, 0, 1.5, '1000']) {
        try {
          const result = await session.client.callTool({
            name: 'priority_query',
            arguments: { form: 'ORDERS', maxOutputChars },
          });
          expect(result.isError).toBe(true);
        } catch (err) {
          if (err instanceof Error && err.name === 'AssertionError') throw err;
          expect(String(err)).toMatch(/maxOutputChars|expected|invalid|number|positive/i);
        }
      }

      vi.stubGlobal(
        'fetch',
        vi.fn(
          async () =>
            new Response(JSON.stringify({ value: rows(40, 2_000) }), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            }),
        ),
      );
      const result = await session.client.callTool({
        name: 'priority_query',
        arguments: { form: 'ORDERS', top: 40, maxOutputChars: 500_000 },
      });
      const text = (result.content[0] as { text: string }).text;
      const parsed = JSON.parse(text) as {
        value: unknown[];
        value_truncated: { omitted: number };
        meta: { outputLimitChars: number; outputTruncated?: boolean };
      };
      expect(text.length).toBeLessThanOrEqual(60_000);
      expect(parsed.meta.outputLimitChars).toBe(60_000);
      expect(parsed.meta.outputTruncated).toBe(true);
      expect(parsed.value.length + parsed.value_truncated.omitted).toBe(40);
      expect(parsed.value.length).toBeGreaterThan(0);
    } finally {
      await session.close();
    }
  });

  it('uses PRIORITY_MAX_OUTPUT_CHARS as the default for priority_query', async () => {
    const session = await connect({ PRIORITY_MAX_OUTPUT_CHARS: '100000' });
    try {
      vi.stubGlobal(
        'fetch',
        vi.fn(
          async () =>
            new Response(JSON.stringify({ value: rows(40, 800) }), {
              status: 200,
              headers: { 'content-type': 'application/json' },
            }),
        ),
      );
      const result = await session.client.callTool({
        name: 'priority_query',
        arguments: { form: 'ORDERS', top: 40 },
      });
      const parsed = JSON.parse((result.content[0] as { text: string }).text) as {
        value: unknown[];
        value_truncated?: { omitted: number };
        meta: { outputLimitChars: number; outputTruncated?: boolean };
      };
      expect(parsed.value).toHaveLength(40);
      expect(parsed.value_truncated).toBeUndefined();
      expect(parsed.meta.outputLimitChars).toBe(100_000);
      expect(parsed.meta.outputTruncated).toBeUndefined();
      expect((result.content[0] as { text: string }).text.length).toBeGreaterThan(24_000);
    } finally {
      await session.close();
    }
  });
});
