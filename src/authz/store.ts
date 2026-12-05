import { randomBytes, randomUUID } from 'node:crypto';
import { chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { normalizeFieldGrant, validFieldGrant } from './fields.js';
import { redactArgs } from './redact.js';
import { hashToken, newApiToken, tokenPrefix } from './tokens.js';
import { type AuditInput, AuthzError, type Grant, type Principal } from './types.js';

type Row = Record<string, unknown>;

export interface UserRecord {
  id: string;
  username: string;
  displayName: string;
  isAdmin: boolean;
  disabled: boolean;
  hasPassword: boolean;
  createdAt: number;
}

export interface TokenRecord {
  id: string;
  userId: string;
  label: string;
  prefix: string;
  expiresAt: number | null;
  revokedAt: number | null;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface IssuedToken extends TokenRecord {
  token: string;
}

export interface RoleRecord {
  id: string;
  name: string;
  description: string;
}

export interface PermissionRecord extends Grant {
  id: number;
  subjectType: 'role' | 'user';
  subjectId: string;
}

export interface AuditRecord {
  id: number;
  at: number;
  userId: string | null;
  username: string;
  transport: string;
  kind: string;
  name: string;
  argumentsJson: string;
  decision: string;
  reason: string;
  status: string;
  durationMs: number | null;
  detail: string;
}

export interface AdminCredential {
  id: string;
  username: string;
  passwordHash: string;
  isAdmin: boolean;
  disabled: boolean;
}

export interface AdminSession {
  userId: string;
  username: string;
  csrf: string;
  expiresAt: number;
}

const ACCESS_LEVELS = new Set(['read', 'write', 'irreversible', 'accounting', 'import']);
const USERNAME = /^[a-zA-Z0-9_.-]{1,64}$/;
/** Letters from any language, digits, spaces, dots, hyphens, underscores. */
const LABEL = /^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,63}$/u;

const BIDI_OR_INVISIBLE = /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/u;

function requireLabel(value: string, kind: 'Role name' | 'Display name'): string {
  const trimmed = value.normalize('NFC').trim();
  const chars = [...trimmed];
  if (
    chars.length < 1 ||
    chars.length > 64 ||
    BIDI_OR_INVISIBLE.test(trimmed) ||
    !LABEL.test(trimmed) ||
    (kind === 'Role name' && mixedLookalikeScripts(trimmed))
  ) {
    throw new AuthzError(
      400,
      `${kind} must be 1–64 characters: letters (any language), digits, spaces, dots, hyphens, or underscores.`,
    );
  }
  return trimmed;
}

function mixedLookalikeScripts(value: string): boolean {
  const scripts = new Set<string>();
  for (const char of value) {
    if (/\p{Script=Latin}/u.test(char)) scripts.add('latin');
    else if (/\p{Script=Cyrillic}/u.test(char)) scripts.add('cyrillic');
    else if (/\p{Script=Greek}/u.test(char)) scripts.add('greek');
  }
  return scripts.size > 1;
}

/**
 * Permissions and audit database for one on-prem server.
 * node:sqlite, WAL, mode 0600. Separate from the demo portal database in src/web.
 */
function retainMsFromDays(value: string | undefined): number {
  const day = 24 * 60 * 60 * 1000;
  if (!value?.trim()) return 90 * day;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return 0;
  return Math.max(7, parsed) * day;
}

export function authzLimitsFromEnv(env: NodeJS.ProcessEnv = process.env): {
  callsPerMinute: number;
  auditPerMinute: number;
  maxRows: number;
  retainMs: number;
  maxArgChars: number;
} {
  const num = (value: string | undefined, fallback: number) => {
    if (!value?.trim()) return fallback;
    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
  };
  const callsPerMinute = num(env.PRIORITY_AUTHZ_CALLS_PER_MINUTE, 120);
  return {
    callsPerMinute,
    auditPerMinute: Math.max(num(env.PRIORITY_AUDIT_PER_MINUTE, callsPerMinute), callsPerMinute),
    maxRows: num(env.PRIORITY_AUDIT_MAX_ROWS, 100_000),
    retainMs: retainMsFromDays(env.PRIORITY_AUDIT_RETAIN_DAYS),
    maxArgChars: num(env.PRIORITY_AUDIT_MAX_ARG_CHARS, 4000),
  };
}

export class AuthzStore {
  readonly db: DatabaseSync;
  constructor(
    path: string,
    readonly now: () => number = Date.now,
    readonly limits: {
      callsPerMinute?: number;
      auditPerMinute?: number;
      maxRows?: number;
      retainMs?: number;
      maxArgChars?: number;
      accountBackoffMs?: number;
      ipBackoffMs?: number;
      anonymousPerMinute?: number;
    } = {},
  ) {
    if (path !== ':memory:') {
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    }
    this.db = new DatabaseSync(path);
    if (path !== ':memory:') {
      try {
        chmodSync(path, 0o600);
      } catch {
        // Windows does not implement POSIX modes. The directory ACL is the control there.
      }
    }
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL DEFAULT '',
        password_hash TEXT,
        is_admin INTEGER NOT NULL DEFAULT 0,
        disabled INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS admin_sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id),
        csrf TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS login_limits (
        bucket TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS api_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id),
        label TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        expires_at INTEGER,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
      ) STRICT;
      CREATE TABLE IF NOT EXISTS roles (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL DEFAULT ''
      ) STRICT;
      CREATE TABLE IF NOT EXISTS user_roles (
        user_id TEXT NOT NULL REFERENCES users(id),
        role_id TEXT NOT NULL REFERENCES roles(id),
        PRIMARY KEY (user_id, role_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS permissions (
        id INTEGER PRIMARY KEY,
        subject_type TEXT NOT NULL CHECK (subject_type IN ('role', 'user')),
        subject_id TEXT NOT NULL,
        effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
        scope TEXT NOT NULL CHECK (scope IN ('tool', 'access', 'entity', 'field', 'print')),
        value TEXT NOT NULL,
        UNIQUE (subject_type, subject_id, effect, scope, value)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY,
        at INTEGER NOT NULL,
        user_id TEXT,
        username TEXT NOT NULL,
        transport TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        arguments_json TEXT NOT NULL,
        decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
        reason TEXT NOT NULL,
        status TEXT NOT NULL,
        duration_ms INTEGER,
        detail TEXT NOT NULL DEFAULT ''
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
      CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(username);
      CREATE INDEX IF NOT EXISTS idx_audit_user_at ON audit_log(username, at);
      CREATE TABLE IF NOT EXISTS call_limits (
        bucket TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_start INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS login_throttle (
        bucket TEXT PRIMARY KEY,
        failures INTEGER NOT NULL,
        blocked_until INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS login_sources (
        username TEXT NOT NULL,
        ip TEXT NOT NULL,
        PRIMARY KEY (username, ip)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS audit_windows (
        bucket TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_start INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS audit_aggregates (
        bucket TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_start INTEGER NOT NULL
      ) STRICT;
      CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
        BEGIN SELECT RAISE(ABORT, 'Audit log is append-only'); END;
      DROP TRIGGER IF EXISTS audit_log_no_delete;
      CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
        WHEN ${(this.limits.retainMs ?? 90 * 24 * 60 * 60 * 1000) <= 0 ? '1' : `OLD.at >= (CAST(unixepoch() AS INTEGER) * 1000 - ${Math.floor(this.limits.retainMs ?? 90 * 24 * 60 * 60 * 1000)})`}
        BEGIN SELECT RAISE(ABORT, 'Audit log is append-only'); END;
    `);
    this.migratePermissionScope();
    this.migrateRoleNameKey();
  }

  private migrateRoleNameKey() {
    const columns = this.db.prepare('PRAGMA table_info(roles)').all() as Array<{ name?: string }>;
    if (!columns.some((column) => column.name === 'name_key')) {
      this.db.exec('ALTER TABLE roles ADD COLUMN name_key TEXT');
    }
    const rows = this.db.prepare('SELECT id, name, name_key FROM roles').all() as Row[];
    for (const row of rows) {
      if (row.name_key) continue;
      this.db.prepare('UPDATE roles SET name_key=? WHERE id=?').run(
        String(row.name ?? '')
          .normalize('NFC')
          .toLocaleLowerCase(),
        String(row.id),
      );
    }
    this.db.exec(
      'CREATE UNIQUE INDEX IF NOT EXISTS roles_name_key ON roles(name_key) WHERE name_key IS NOT NULL',
    );
  }

  /** Older databases reject a print grant because the scope CHECK was created without it. */
  private migratePermissionScope() {
    const row = this.db
      .prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='permissions'")
      .get() as Row | undefined;
    const sql = String(row?.sql ?? '');
    if (sql.includes("'print'")) return;
    this.db.exec(`
      CREATE TABLE permissions_new (
        id INTEGER PRIMARY KEY,
        subject_type TEXT NOT NULL CHECK (subject_type IN ('role', 'user')),
        subject_id TEXT NOT NULL,
        effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
        scope TEXT NOT NULL CHECK (scope IN ('tool', 'access', 'entity', 'field', 'print')),
        value TEXT NOT NULL,
        UNIQUE (subject_type, subject_id, effect, scope, value)
      ) STRICT;
      INSERT INTO permissions_new SELECT id, subject_type, subject_id, effect, scope, value FROM permissions;
      DROP TABLE permissions;
      ALTER TABLE permissions_new RENAME TO permissions;
    `);
  }

  close() {
    this.db.close();
  }

  transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  createUser(input: {
    username: string;
    displayName: string;
    isAdmin: boolean;
    passwordHash: string | null;
  }): UserRecord {
    const username = input.username.trim();
    if (!USERNAME.test(username)) {
      throw new AuthzError(
        400,
        'Username must be 1–64 characters: letters, digits, dot, underscore, hyphen.',
      );
    }
    const displayName = input.displayName.trim()
      ? requireLabel(input.displayName, 'Display name')
      : '';
    if (input.isAdmin && !input.passwordHash) {
      throw new AuthzError(400, 'An admin user needs a password.');
    }
    const id = randomUUID();
    try {
      this.db
        .prepare(
          `INSERT INTO users (id, username, display_name, password_hash, is_admin, disabled, created_at)
           VALUES (?, ?, ?, ?, ?, 0, ?)`,
        )
        .run(id, username, displayName, input.passwordHash, input.isAdmin ? 1 : 0, this.now());
    } catch (error) {
      if (String(error).includes('UNIQUE'))
        throw new AuthzError(409, 'That username already exists.');
      throw error;
    }
    const user = this.userById(id);
    if (!user) throw new AuthzError(500, 'User was not stored.');
    return user;
  }

  /** Create or rotate the break-glass admin used by `admin:setup`. */
  upsertAdmin(username: string, passwordHash: string): UserRecord {
    const name = username.trim();
    if (!USERNAME.test(name)) throw new AuthzError(400, 'Admin username is not valid.');
    const existing = this.userByUsername(name);
    if (!existing) {
      return this.createUser({
        username: name,
        displayName: name,
        isAdmin: true,
        passwordHash,
      });
    }
    this.transaction(() => {
      this.db
        .prepare(
          "UPDATE users SET password_hash=?, is_admin=1, disabled=0, display_name=COALESCE(NULLIF(display_name, ''), ?) WHERE id=?",
        )
        .run(passwordHash, name, existing.id);
      this.db.prepare('DELETE FROM admin_sessions WHERE user_id=?').run(existing.id);
    });
    const user = this.userById(existing.id);
    if (!user) throw new AuthzError(500, 'Admin was not stored.');
    return user;
  }

  setDisabled(userId: string, disabled: boolean) {
    const user = this.requireUser(userId);
    if (user.isAdmin && disabled) this.assertNotLastAdmin(userId);
    this.transaction(() => {
      this.db.prepare('UPDATE users SET disabled=? WHERE id=?').run(disabled ? 1 : 0, userId);
      if (disabled) this.db.prepare('DELETE FROM admin_sessions WHERE user_id=?').run(userId);
    });
  }

  setAdmin(userId: string, isAdmin: boolean, passwordHash: string | null) {
    const user = this.requireUser(userId);
    if (!isAdmin && user.isAdmin) this.assertNotLastAdmin(userId);
    if (isAdmin && !passwordHash && !user.hasPassword) {
      throw new AuthzError(400, 'Set a password before granting admin UI access.');
    }
    this.transaction(() => {
      if (passwordHash) {
        this.db
          .prepare('UPDATE users SET is_admin=?, password_hash=? WHERE id=?')
          .run(isAdmin ? 1 : 0, passwordHash, userId);
        this.db.prepare('DELETE FROM admin_sessions WHERE user_id=?').run(userId);
      } else {
        this.db.prepare('UPDATE users SET is_admin=? WHERE id=?').run(isAdmin ? 1 : 0, userId);
      }
    });
  }

  listUsers(): UserRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM users ORDER BY username COLLATE NOCASE')
      .all() as Row[];
    return rows.map((row) => this.userFromRow(row));
  }

  userById(id: string): UserRecord | undefined {
    const row = this.db.prepare('SELECT * FROM users WHERE id=?').get(id) as Row | undefined;
    return row ? this.userFromRow(row) : undefined;
  }

  userByUsername(username: string): UserRecord | undefined {
    const row = this.db.prepare('SELECT * FROM users WHERE username=?').get(username) as
      | Row
      | undefined;
    return row ? this.userFromRow(row) : undefined;
  }

  credential(username: string): AdminCredential | undefined {
    const row = this.db.prepare('SELECT * FROM users WHERE username=?').get(username) as
      | Row
      | undefined;
    if (!row || !row.password_hash) return undefined;
    return {
      id: String(row.id),
      username: String(row.username),
      passwordHash: String(row.password_hash),
      isAdmin: Number(row.is_admin) === 1,
      disabled: Number(row.disabled) === 1,
    };
  }

  createRole(name: string, description: string): RoleRecord {
    const trimmed = requireLabel(name, 'Role name');
    const folded = trimmed.toLocaleLowerCase();
    const existing = this.listRoles().find(
      (role) => role.name.normalize('NFC').toLocaleLowerCase() === folded,
    );
    if (existing) throw new AuthzError(409, 'That role already exists.');
    const id = randomUUID();
    try {
      this.db
        .prepare('INSERT INTO roles (id, name, description, name_key) VALUES (?, ?, ?, ?)')
        .run(id, trimmed, description.trim().slice(0, 200), folded);
    } catch (error) {
      if (String(error).includes('UNIQUE')) throw new AuthzError(409, 'That role already exists.');
      throw error;
    }
    const role = this.roleById(id);
    if (!role) throw new AuthzError(500, 'Role was not stored.');
    return role;
  }

  listRoles(): RoleRecord[] {
    return (this.db.prepare('SELECT * FROM roles ORDER BY name COLLATE NOCASE').all() as Row[]).map(
      (row) => ({
        id: String(row.id),
        name: String(row.name),
        description: String(row.description),
      }),
    );
  }

  roleById(id: string): RoleRecord | undefined {
    const row = this.db.prepare('SELECT * FROM roles WHERE id=?').get(id) as Row | undefined;
    return row
      ? { id: String(row.id), name: String(row.name), description: String(row.description) }
      : undefined;
  }

  setUserRole(userId: string, roleId: string, assigned: boolean) {
    this.requireUser(userId);
    if (!this.roleById(roleId)) throw new AuthzError(404, 'Role not found.');
    if (assigned) {
      this.db
        .prepare('INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)')
        .run(userId, roleId);
    } else {
      this.db.prepare('DELETE FROM user_roles WHERE user_id=? AND role_id=?').run(userId, roleId);
    }
  }

  rolesForUser(userId: string): RoleRecord[] {
    return (
      this.db
        .prepare(
          `SELECT roles.* FROM roles JOIN user_roles ON roles.id = user_roles.role_id
           WHERE user_roles.user_id=? ORDER BY roles.name`,
        )
        .all(userId) as Row[]
    ).map((row) => ({
      id: String(row.id),
      name: String(row.name),
      description: String(row.description),
    }));
  }

  grant(input: {
    subjectType: 'role' | 'user';
    subjectId: string;
    effect: 'allow' | 'deny';
    scope: Grant['scope'];
    value: string;
  }): PermissionRecord {
    if (input.subjectType === 'user') this.requireUser(input.subjectId);
    else if (!this.roleById(input.subjectId)) throw new AuthzError(404, 'Role not found.');
    const grant = normalizeStoredGrant(input.effect, input.scope, input.value);
    try {
      const result = this.db
        .prepare(
          `INSERT INTO permissions (subject_type, subject_id, effect, scope, value)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .run(input.subjectType, input.subjectId, grant.effect, grant.scope, grant.value);
      return {
        id: Number(result.lastInsertRowid),
        subjectType: input.subjectType,
        subjectId: input.subjectId,
        ...grant,
      };
    } catch (error) {
      if (String(error).includes('UNIQUE')) {
        throw new AuthzError(409, 'That permission already exists.');
      }
      throw error;
    }
  }

  permissionById(id: number): PermissionRecord | undefined {
    const row = this.db.prepare('SELECT * FROM permissions WHERE id=?').get(id) as Row | undefined;
    return row ? this.permissionFromRow(row) : undefined;
  }

  revokePermission(id: number) {
    const result = this.db.prepare('DELETE FROM permissions WHERE id=?').run(id);
    if (result.changes === 0) throw new AuthzError(404, 'Permission not found.');
  }

  tokenById(id: string): TokenRecord | undefined {
    const row = this.db.prepare('SELECT * FROM api_tokens WHERE id=?').get(id) as Row | undefined;
    return row ? this.tokenFromRow(row) : undefined;
  }

  permissionsFor(subjectType: 'role' | 'user', subjectId: string): PermissionRecord[] {
    return (
      this.db
        .prepare(
          `SELECT * FROM permissions WHERE subject_type=? AND subject_id=?
           ORDER BY scope, effect, value`,
        )
        .all(subjectType, subjectId) as Row[]
    ).map((row) => this.permissionFromRow(row));
  }

  issueToken(userId: string, label: string, expiresAt: number | null): IssuedToken {
    this.requireUser(userId);
    const trimmed = label.trim().slice(0, 80);
    if (!trimmed) throw new AuthzError(400, 'Token label is required.');
    if (expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= this.now())) {
      throw new AuthzError(400, 'Token expiry must be in the future.');
    }
    const token = newApiToken();
    const id = randomUUID();
    const createdAt = this.now();
    this.db
      .prepare(
        `INSERT INTO api_tokens
         (id, user_id, label, token_hash, token_prefix, expires_at, revoked_at, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL, ?, NULL)`,
      )
      .run(id, userId, trimmed, hashToken(token), tokenPrefix(token), expiresAt, createdAt);
    return {
      id,
      userId,
      label: trimmed,
      prefix: tokenPrefix(token),
      expiresAt,
      revokedAt: null,
      createdAt,
      lastUsedAt: null,
      token,
    };
  }

  revokeToken(id: string) {
    const result = this.db
      .prepare('UPDATE api_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL')
      .run(this.now(), id);
    if (result.changes === 0) throw new AuthzError(404, 'Token not found or already revoked.');
  }

  listTokens(userId: string): TokenRecord[] {
    return (
      this.db
        .prepare('SELECT * FROM api_tokens WHERE user_id=? ORDER BY created_at DESC')
        .all(userId) as Row[]
    ).map((row) => this.tokenFromRow(row));
  }

  /** Validate a per-user bearer token. Missing, revoked, expired, and disabled users fail closed. */
  authenticateToken(raw: string): Principal | undefined {
    if (!raw || raw.length > 200) return undefined;
    const row = this.db
      .prepare(
        `SELECT api_tokens.id AS token_id, api_tokens.expires_at, api_tokens.revoked_at,
                api_tokens.last_used_at, users.id AS user_id, users.disabled
         FROM api_tokens JOIN users ON users.id = api_tokens.user_id
         WHERE api_tokens.token_hash=?`,
      )
      .get(hashToken(raw)) as Row | undefined;
    if (!row) return undefined;
    if (row.revoked_at != null) return undefined;
    if (row.expires_at != null && Number(row.expires_at) <= this.now()) return undefined;
    if (Number(row.disabled) !== 0) return undefined;
    const last = row.last_used_at == null ? 0 : Number(row.last_used_at);
    if (this.now() - last > 60_000) {
      this.db
        .prepare('UPDATE api_tokens SET last_used_at=? WHERE id=?')
        .run(this.now(), String(row.token_id));
    }
    return this.principalById(String(row.user_id));
  }

  principalById(id: string): Principal | undefined {
    const user = this.userById(id);
    if (!user || user.disabled) return undefined;
    return this.principalFor(user);
  }

  principalByUsername(username: string): Principal | undefined {
    const user = this.userByUsername(username);
    if (!user || user.disabled) return undefined;
    return this.principalFor(user);
  }

  /** Per-user tool-call budget. Excess calls are denied; they do not each grow the audit log. */
  allowCall(userId: string): boolean {
    const max = this.limits.callsPerMinute ?? 120;
    const window = 60_000;
    const now = this.now();
    const row = this.db
      .prepare('SELECT count, window_start FROM call_limits WHERE bucket=?')
      .get(userId) as Row | undefined;
    if (!row || now - Number(row.window_start) >= window) {
      this.db
        .prepare(
          `INSERT INTO call_limits (bucket, count, window_start) VALUES (?, 1, ?)
           ON CONFLICT(bucket) DO UPDATE SET count=1, window_start=excluded.window_start`,
        )
        .run(userId, now);
      return true;
    }
    if (Number(row.count) >= max) return false;
    this.db.prepare('UPDATE call_limits SET count=count+1 WHERE bucket=?').run(userId);
    return true;
  }

  /** Suppressed events in the current minute. Login and anonymous rows do not spend a user's budget. */
  suppressedAudit(bucket: string): number {
    const row = this.db
      .prepare('SELECT count, window_start FROM audit_aggregates WHERE bucket=?')
      .get(bucket) as Row | undefined;
    if (!row || this.now() - Number(row.window_start) >= 60_000) return 0;
    return Number(row.count);
  }

  audit(entry: AuditInput) {
    const budgeted = Boolean(entry.userId) && entry.name !== 'login' && entry.kind !== 'admin';
    const bucket = budgeted ? `user:${entry.userId}` : `anon:${entry.ip || 'unknown'}`;
    const limit = budgeted
      ? Math.max(this.limits.auditPerMinute ?? 120, this.limits.callsPerMinute ?? 120)
      : (this.limits.anonymousPerMinute ?? 30);
    if (!this.consumeWindow('audit_windows', bucket, limit)) {
      this.noteSuppressed(bucket, entry);
      return;
    }
    this.purgeAgedAudit();
    this.insertAudit(entry);
  }

  listAudit(filter: {
    username?: string;
    name?: string;
    decision?: string;
    before?: number;
    limit?: number;
  }): AuditRecord[] {
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50));
    return (
      this.db
        .prepare(
          `SELECT * FROM audit_log
           WHERE (? = '' OR username = ?)
             AND (? = '' OR name = ?)
             AND (? = '' OR decision = ?)
             AND (? IS NULL OR id < ?)
           ORDER BY id DESC
           LIMIT ?`,
        )
        .all(
          filter.username ?? '',
          filter.username ?? '',
          filter.name ?? '',
          filter.name ?? '',
          filter.decision ?? '',
          filter.decision ?? '',
          filter.before ?? null,
          filter.before ?? null,
          limit,
        ) as Row[]
    ).map((row) => ({
      id: Number(row.id),
      at: Number(row.at),
      userId: row.user_id == null ? null : String(row.user_id),
      username: String(row.username),
      transport: String(row.transport),
      kind: String(row.kind),
      name: String(row.name),
      argumentsJson: String(row.arguments_json),
      decision: String(row.decision),
      reason: String(row.reason),
      status: String(row.status),
      durationMs: row.duration_ms == null ? null : Number(row.duration_ms),
      detail: String(row.detail),
    }));
  }

  counts() {
    const users = Number(
      (this.db.prepare('SELECT COUNT(*) AS n FROM users').get() as Row | undefined)?.n ?? 0,
    );
    const tokens = Number(
      (
        this.db.prepare('SELECT COUNT(*) AS n FROM api_tokens WHERE revoked_at IS NULL').get() as
          | Row
          | undefined
      )?.n ?? 0,
    );
    const admins = Number(
      (
        this.db.prepare('SELECT COUNT(*) AS n FROM users WHERE is_admin=1 AND disabled=0').get() as
          | Row
          | undefined
      )?.n ?? 0,
    );
    return { users, tokens, admins };
  }

  /**
   * Per-account and per-IP backoff. A failure slows the next try; it does not
   * lock the account for a fixed window that an attacker can hold shut.
   */
  /**
   * Pair backoff blocks only that username and address. A slower account-wide
   * cap counts distinct attacking addresses so one address cannot lock the admin out.
   */
  loginDelay(username: string, ip: string): number {
    return Math.max(
      this.throttleWait(this.pairBucket(username, ip)),
      this.throttleWait(this.accountBucket(username)),
    );
  }

  recordLoginFailure(username: string, ip: string) {
    this.bumpThrottle(this.pairBucket(username, ip), this.limits.ipBackoffMs ?? 15 * 60_000, 3);
    if (this.noteLoginSource(username, ip)) {
      this.bumpThrottle(this.accountBucket(username), this.limits.accountBackoffMs ?? 30_000, 8);
    }
  }

  clearLoginThrottle(username: string, ip: string) {
    this.db.prepare('DELETE FROM login_throttle WHERE bucket=?').run(this.pairBucket(username, ip));
  }

  /** Clear every backoff for this username. Used by `npm run admin:unlock`. */
  unlockLogin(username: string): number {
    const tag = this.userTag(username);
    const result = this.db
      .prepare("DELETE FROM login_throttle WHERE bucket = ? OR bucket LIKE ? ESCAPE '\\'")
      .run(this.accountBucket(username), `${tag}\\:%`);
    this.db.prepare('DELETE FROM login_sources WHERE username=?').run(username.toLowerCase());
    return Number(result.changes);
  }

  private throttleWait(bucket: string): number {
    const row = this.db
      .prepare('SELECT blocked_until FROM login_throttle WHERE bucket=?')
      .get(bucket) as Row | undefined;
    if (!row) return 0;
    return Math.max(0, Number(row.blocked_until) - this.now());
  }

  private userTag(username: string) {
    return hashToken(username.toLowerCase());
  }

  private pairBucket(username: string, ip: string) {
    return `${this.userTag(username)}:${hashToken(ip || 'unknown')}`;
  }

  private accountBucket(username: string) {
    return `acct:${this.userTag(username)}`;
  }

  private noteLoginSource(username: string, ip: string): boolean {
    const result = this.db
      .prepare('INSERT OR IGNORE INTO login_sources (username, ip) VALUES (?, ?)')
      .run(username.toLowerCase(), ip || 'unknown');
    return Number(result.changes) === 1;
  }

  private bumpThrottle(bucket: string, capMs: number, startAt: number) {
    const row = this.db.prepare('SELECT failures FROM login_throttle WHERE bucket=?').get(bucket) as
      | Row
      | undefined;
    const failures = Number(row?.failures ?? 0) + 1;
    const backoff =
      failures < startAt ? 0 : Math.min(capMs, 1000 * 2 ** Math.min(failures - startAt, 16));
    this.db
      .prepare(
        `INSERT INTO login_throttle (bucket, failures, blocked_until) VALUES (?, ?, ?)
         ON CONFLICT(bucket) DO UPDATE SET failures=excluded.failures, blocked_until=excluded.blocked_until`,
      )
      .run(bucket, failures, this.now() + backoff);
  }

  private consumeWindow(table: 'audit_windows', bucket: string, max: number): boolean {
    const now = this.now();
    const row = this.db
      .prepare(`SELECT count, window_start FROM ${table} WHERE bucket=?`)
      .get(bucket) as Row | undefined;
    if (!row || now - Number(row.window_start) >= 60_000) {
      this.db
        .prepare(
          `INSERT INTO ${table} (bucket, count, window_start) VALUES (?, 1, ?)
           ON CONFLICT(bucket) DO UPDATE SET count=1, window_start=excluded.window_start`,
        )
        .run(bucket, now);
      return true;
    }
    if (Number(row.count) >= max) return false;
    this.db.prepare(`UPDATE ${table} SET count=count+1 WHERE bucket=?`).run(bucket);
    return true;
  }

  private noteSuppressed(bucket: string, entry: AuditInput) {
    const now = this.now();
    const row = this.db
      .prepare('SELECT count, window_start FROM audit_aggregates WHERE bucket=?')
      .get(bucket) as Row | undefined;
    const fresh = !row || now - Number(row.window_start) >= 60_000;
    const count = fresh ? 1 : Number(row?.count ?? 0) + 1;
    this.db
      .prepare(
        `INSERT INTO audit_aggregates (bucket, count, window_start) VALUES (?, ?, ?)
         ON CONFLICT(bucket) DO UPDATE SET count=excluded.count, window_start=excluded.window_start`,
      )
      .run(bucket, count, fresh ? now : Number(row?.window_start));
    if (fresh) {
      this.insertAudit({
        ...entry,
        name: 'audit_suppressed',
        reason: 'audit_suppressed',
        arguments: {},
        detail: 'count=1',
      });
    }
  }

  private insertAudit(entry: AuditInput) {
    const args = JSON.stringify(redactArgs(entry.arguments ?? {})).slice(
      0,
      this.limits.maxArgChars ?? 4000,
    );
    const detail = (entry.detail ?? '').slice(0, 500);
    this.db
      .prepare(
        `INSERT INTO audit_log
         (at, user_id, username, transport, kind, name, arguments_json, decision, reason, status, duration_ms, detail)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        this.now(),
        entry.userId,
        entry.username.slice(0, 64),
        entry.transport.slice(0, 16),
        entry.kind.slice(0, 16),
        entry.name.slice(0, 80),
        args,
        entry.decision,
        entry.reason.slice(0, 80),
        entry.status.slice(0, 16),
        entry.durationMs,
        detail,
      );
  }

  /** Age purge only. The delete trigger rejects any newer row, including a full-table delete. */
  private purgeAgedAudit() {
    const retainMs = this.limits.retainMs ?? 90 * 24 * 60 * 60_000;
    if (retainMs <= 0) return;
    this.db.prepare('DELETE FROM audit_log WHERE at < ?').run(this.now() - retainMs);
  }

  createAdminSession(userId: string): { token: string; csrf: string } {
    const user = this.requireUser(userId);
    if (!user.isAdmin || user.disabled || !user.hasPassword) {
      throw new AuthzError(403, 'This account cannot sign in to the admin UI.');
    }
    const token = randomBytes(32).toString('base64url');
    const csrf = randomBytes(32).toString('base64url');
    this.db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(this.now());
    this.db
      .prepare(
        'INSERT INTO admin_sessions (token_hash, user_id, csrf, expires_at) VALUES (?, ?, ?, ?)',
      )
      .run(hashToken(token), userId, csrf, this.now() + 8 * 60 * 60_000);
    return { token, csrf };
  }

  adminSession(token: string): AdminSession | undefined {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return undefined;
    const row = this.db
      .prepare(
        `SELECT users.id, users.username, admin_sessions.csrf, admin_sessions.expires_at
         FROM admin_sessions JOIN users ON users.id = admin_sessions.user_id
         WHERE token_hash=? AND expires_at>? AND disabled=0 AND is_admin=1`,
      )
      .get(hashToken(token), this.now()) as Row | undefined;
    return row
      ? {
          userId: String(row.id),
          username: String(row.username),
          csrf: String(row.csrf),
          expiresAt: Number(row.expires_at),
        }
      : undefined;
  }

  deleteAdminSession(token: string) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return;
    this.db.prepare('DELETE FROM admin_sessions WHERE token_hash=?').run(hashToken(token));
  }

  private principalFor(user: UserRecord): Principal {
    const roles = this.rolesForUser(user.id);
    const roleGrants = roles.flatMap((role) =>
      this.permissionsFor('role', role.id).map(({ effect, scope, value }) => ({
        effect,
        scope,
        value,
      })),
    );
    const userGrants = this.permissionsFor('user', user.id).map(({ effect, scope, value }) => ({
      effect,
      scope,
      value,
    }));
    return {
      id: user.id,
      username: user.username,
      displayName: user.displayName,
      isAdmin: user.isAdmin,
      disabled: user.disabled,
      roleGrants,
      userGrants,
    };
  }

  private requireUser(id: string): UserRecord {
    const user = this.userById(id);
    if (!user) throw new AuthzError(404, 'User not found.');
    return user;
  }

  private assertNotLastAdmin(userId: string) {
    const row = this.db
      .prepare('SELECT COUNT(*) AS n FROM users WHERE is_admin=1 AND disabled=0 AND id<>?')
      .get(userId) as Row | undefined;
    if (Number(row?.n ?? 0) === 0) {
      throw new AuthzError(409, 'Refusing to remove the last active admin.');
    }
  }

  private userFromRow(row: Row): UserRecord {
    return {
      id: String(row.id),
      username: String(row.username),
      displayName: String(row.display_name ?? ''),
      isAdmin: Number(row.is_admin) === 1,
      disabled: Number(row.disabled) === 1,
      hasPassword: row.password_hash != null && String(row.password_hash) !== '',
      createdAt: Number(row.created_at),
    };
  }

  private permissionFromRow(row: Row): PermissionRecord {
    return {
      id: Number(row.id),
      subjectType: row.subject_type === 'role' ? 'role' : 'user',
      subjectId: String(row.subject_id),
      effect: row.effect === 'deny' ? 'deny' : 'allow',
      scope: row.scope as Grant['scope'],
      value: String(row.value),
    };
  }

  private tokenFromRow(row: Row): TokenRecord {
    return {
      id: String(row.id),
      userId: String(row.user_id),
      label: String(row.label),
      prefix: String(row.token_prefix),
      expiresAt: row.expires_at == null ? null : Number(row.expires_at),
      revokedAt: row.revoked_at == null ? null : Number(row.revoked_at),
      createdAt: Number(row.created_at),
      lastUsedAt: row.last_used_at == null ? null : Number(row.last_used_at),
    };
  }
}

export function normalizeStoredGrant(
  effect: 'allow' | 'deny',
  scope: Grant['scope'],
  raw: string,
): Grant {
  const value = raw.trim();
  if (scope === 'access') {
    const level = value.toLowerCase();
    if (!ACCESS_LEVELS.has(level)) {
      throw new AuthzError(
        400,
        'Access level must be read, write, irreversible, accounting, or import.',
      );
    }
    return { effect, scope, value: level };
  }
  if (scope === 'tool') {
    if (!/^[a-z0-9_]{1,80}$/.test(value)) {
      throw new AuthzError(
        400,
        'Tool name must match the registered tool (lowercase, digits, underscore).',
      );
    }
    return { effect, scope, value };
  }
  if (scope === 'entity' || scope === 'print') {
    if (value !== '*' && !/^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(value)) {
      throw new AuthzError(400, 'Screen name must be a Priority form name or *.');
    }
    return { effect, scope, value: value === '*' ? '*' : value.toUpperCase() };
  }
  if (!validFieldGrant(value)) {
    throw new AuthzError(
      400,
      'Field pattern must be a field name, *PRICE / COST* style, sensitive-cost-price, or FORM.FIELD.',
    );
  }
  return { effect, scope: 'field', value: normalizeFieldGrant(value) };
}
