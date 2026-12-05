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

  async login(username: string, password: string) {
    if (!this.store.chargeLogin(username)) {
      this.store.audit({
        userId: null,
        username: username.slice(0, 64) || 'anonymous',
        transport: 'admin',
        kind: 'admin',
        name: 'login',
        arguments: {},
        decision: 'deny',
        reason: 'rate_limited',
        status: 'denied',
        durationMs: 0,
      });
      throw new AuthzError(429, 'Too many sign-in attempts. Try again in 15 minutes.');
    }
    const account = this.store.credential(username);
    const verified = await verifyPassword(password, account?.passwordHash ?? (await this.dummy));
    if (!verified || !account || account.disabled || !account.isAdmin) {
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
      });
      throw new AuthzError(401, 'Unknown username or password.');
    }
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
    });
    return session;
  }
}
