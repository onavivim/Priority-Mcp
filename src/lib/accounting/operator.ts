import { readFileSync, unlinkSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { pathToFileURL } from 'node:url';
import {
  ACCOUNTING_APPROVAL_TTL_MS,
  accountingApprovalFingerprint,
  signIssuerApprovalToken,
} from './approvals.js';

export async function reviewRequest(
  dir: string,
  id: string,
  secret: string,
  confirm: (details: string) => Promise<string>,
  now = Date.now,
) {
  if (!isAbsolute(dir) || !/^[a-f0-9-]{36}$/.test(id) || secret.length < 32)
    throw new Error('Invalid issuer configuration or request ID');
  const file = join(dir, `${id}.request`);
  const { approvalId, binding, fingerprint, expiresAtMs } = JSON.parse(readFileSync(file, 'utf8'));
  if (
    approvalId !== id ||
    fingerprint !== accountingApprovalFingerprint(binding) ||
    !Number.isSafeInteger(expiresAtMs) ||
    expiresAtMs <= now() ||
    expiresAtMs > now() + ACCOUNTING_APPROVAL_TTL_MS
  )
    throw new Error('Invalid or expired request');
  const details = JSON.stringify(
    { approvalId, binding, fingerprint, expiresAt: new Date(expiresAtMs).toISOString() },
    null,
    2,
  ).replace(/[\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '?');
  if ((await confirm(details)) !== `APPROVE ${id}` || expiresAtMs <= now())
    throw new Error('Declined or expired');
  unlinkSync(file);
  return signIssuerApprovalToken({ approvalId, binding, expiresAtMs }, secret);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  if (!process.stdin.isTTY || !process.stdout.isTTY)
    throw new Error('Interactive operator terminal required');
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const id = process.argv[2];
    const token = await reviewRequest(
      process.env.PRIORITY_APPROVAL_REQUEST_DIR ?? '',
      id,
      process.env.PRIORITY_ACCOUNTING_STATE_KEY?.trim() ?? '',
      async (details) => {
        console.log(details);
        return rl.question(
          `Verify the company, document, amounts and fingerprint. Type APPROVE ${id} to authorize once: `,
        );
      },
    );
    console.log(token);
  } catch {
    console.error('Approval was not issued. Check the request and issuer configuration.');
    process.exitCode = 1;
  } finally {
    rl.close();
  }
}
