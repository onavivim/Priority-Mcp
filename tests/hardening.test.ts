import { mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import type { Config } from '../src/config.js';
import { attachmentFromPath } from '../src/lib/attachment-file.js';
import { assertPinnedPrintUrl } from '../src/lib/print-document.js';
import { createLogger } from '../src/logger.js';

const config = {
  logLevel: 'info',
  mcpTransport: 'http',
} as Config;

describe('attachment localPath allowlist', () => {
  it('is disabled until a directory is configured and rejects paths outside it', async () => {
    const root = mkdtempSync(join(tmpdir(), 'att-root-'));
    const outside = mkdtempSync(join(tmpdir(), 'att-out-'));
    const inside = join(root, 'note.txt');
    const external = join(outside, 'secret.txt');
    writeFileSync(inside, 'hello');
    writeFileSync(external, 'nope');
    await expect(attachmentFromPath(inside, 'txt')).rejects.toThrow(/disabled/);
    await expect(attachmentFromPath(external, 'txt', root)).rejects.toThrow(/outside/);
    const file = await attachmentFromPath(inside, 'txt', root);
    expect(file.bytes).toBe(5);
    const link = join(root, 'escape.txt');
    symlinkSync(external, link);
    await expect(attachmentFromPath(link, 'txt', root)).rejects.toThrow(/outside/);
  });
});

describe('print download pinning', () => {
  const origin = new URL('https://priority.example/wcf/service.svc');

  it('accepts the Priority host over HTTPS and rejects other hosts, HTTP, and bad URLs', () => {
    expect(assertPinnedPrintUrl('https://priority.example/netfiles/order.pdf', origin).href).toBe(
      'https://priority.example/netfiles/order.pdf',
    );
    expect(() => assertPinnedPrintUrl('https://evil.example/order.pdf', origin)).toThrow(
      /foreign host/,
    );
    expect(() => assertPinnedPrintUrl('http://priority.example/order.pdf', origin)).toThrow(
      /non-HTTPS/,
    );
    expect(
      assertPinnedPrintUrl('http://127.0.0.1:9/order.pdf', new URL('http://127.0.0.1:9/wcf')).href,
    ).toContain('127.0.0.1');
  });
});

describe('logger app key redaction', () => {
  it('redacts priorityAppKey the same way it redacts a password', async () => {
    const lines: string[] = [];
    const destination = new Writable({
      write(chunk, _encoding, callback) {
        lines.push(String(chunk));
        callback();
      },
    });
    const log = createLogger(config, destination);
    log.info(
      {
        priorityAppKey: 'super-secret-app-key',
        priorityPassword: 'super-secret-password',
        appkey: 'another-app-key',
      },
      'boot',
    );
    await new Promise((resolve) => destination.end(resolve));
    const text = lines.join('');
    expect(text).not.toContain('super-secret-app-key');
    expect(text).not.toContain('super-secret-password');
    expect(text).not.toContain('another-app-key');
    expect(text).toContain('[REDACTED]');
  });
});
