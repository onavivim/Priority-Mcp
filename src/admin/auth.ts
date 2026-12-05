import { randomBytes, timingSafeEqual } from 'node:crypto';
import { hashPassword, verifyPassword } from '../authz/password.js';
import type { AuthzStore } from '../authz/store.js';
import { AuthzError } from '../authz/types.js';

export function equalSecret(actual: string, expected: string) {
  const left = Buffer.from(actual);
  const right = Buffer.from(expected);
  return left.length === right.length && timingSafeEqual(left, right);
}

export class AdminAuth {
  private dummy = hashPassword(randomBytes(32).toString('base64url'));
  constructor(private store: AuthzStore) {}

  async login(username: string, password: string, ip = 'unknown') {
    const wait = this.store.loginDelay(username, ip);
    if (wait > 0) {
      this.store.audit({
        userId: null,
        username: username.slice(0, 64) || 'anonymous',
        transport: 'admin',
        kind: 'admin',
        name: 'login',
        arguments: { ip },
        decision: 'deny',
        reason: 'rate_limited',
        status: 'denied',
        durationMs: 0,
        detail: `retry_after_ms=${wait}`,
        ip,
      });
      throw new AuthzError(
        429,
        `Too many sign-in attempts. Retry in ${Math.ceil(wait / 1000)} seconds.`,
      );
    }
    const slow = this.store.accountDelay(username, ip);
    if (slow > 0) await delay(slow);
    const account = this.store.credential(username);
    const verified = await verifyPassword(password, account?.passwordHash ?? (await this.dummy));
    if (verified && account && !account.disabled && account.isAdmin) {
      this.store.clearLoginThrottle(username, ip);
      const session = this.store.createAdminSession(account.id);
      this.store.audit({
        userId: account.id,
        username: account.username,
        transport: 'admin',
        kind: 'admin',
        name: 'login',
        arguments: {},
        decision: 'allow',
        reason: 'login_succeeded',
        status: 'ok',
        durationMs: 0,
        ip,
      });
      return session;
    }
    this.store.recordLoginFailure(username, ip);
    this.store.audit({
      userId: null,
      username: username.slice(0, 64) || 'anonymous',
      transport: 'admin',
      kind: 'admin',
      name: 'login',
      arguments: {},
      decision: 'deny',
      reason: 'login_failed',
      status: 'denied',
      durationMs: 0,
      ip,
    });
    throw new AuthzError(401, 'Unknown username or password.');
  }
}

function delay(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
