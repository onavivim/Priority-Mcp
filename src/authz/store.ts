import { randomBytes, randomUUID } from 'node:crypto';
import { chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ceilingBlocksPreset, ceilingDecision, ceilingHidesField } from './ceiling.js';
import { normalizeFieldGrant, validFieldGrant } from './fields.js';
import { loginSourceKey } from './ip.js';
import { priorityLoginKey } from './login-key.js';
import { redactArgs } from './redact.js';
import { hashToken, newApiToken, tokenPrefix } from './tokens.js';
import type { PriorityMenuEntry } from './types.js';
import {
  type AuditInput,
  AuthzError,
  type FieldCeiling,
  type Grant,
  type Principal,
  type PriorityCeiling,
} from './types.js';

type Row = Record<string, unknown>;

export interface UserRecord {
  id: string;
  username: string;
  displayName: string;
  isAdmin: boolean;
  disabled: boolean;
  hasPassword: boolean;
  createdAt: number;
  priorityLogin: string;
  priorityUserId: string;
  ceilingEnforced: boolean;
  syncStatus: 'legacy' | 'never' | 'failed' | 'partial' | 'ok';
  syncedAt: number | null;
  syncDetail: string;
  formsKnown: boolean;
  fieldsKnown: boolean;
  /** The latest column read failed, and the previous hide list is still in force. */
  fieldsStale: boolean;
  /** Priority system-user ACTIVE was `Y` on the latest successful user sync. */
  priorityActive: boolean;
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
  priorityLogin: string;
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
/** Role names stay in Hebrew or Latin so a Cyrillic or Greek lookalike cannot impersonate one. */
const ROLE_NAME = /^[\p{Script=Hebrew}A-Za-z0-9][\p{Script=Hebrew}A-Za-z0-9 _-]{0,63}$/u;

/**
 * Hidden, control, and format characters. Hebrew letters stay allowed.
 * Covers bidi overrides, zero-width and word-joiner characters, soft hyphen,
 * the combining grapheme joiner, line and paragraph separators, and Unicode tags.
 */
const FORBIDDEN_TEXT = /[\p{Cc}\p{Cf}\u2028\u2029\u{E0000}-\u{E007F}]|\u034F/u;
/** Blank lookalikes that are not control or format characters. */
const BLANK_LOOKALIKES = /[\uFFFC\u17B4\u3164\u2800]/u;
/**
 * A Hebrew letter, then at most four Hebrew points. Other letters and digits
 * stay allowed and cannot carry those points. Maqaf, geresh, gershayim, and
 * apostrophes stay allowed on their own.
 * The letter alternatives are exclusive: a Hebrew letter matches only the first,
 * so a late failure cannot backtrack across both.
 */
const DISPLAY_UNIT =
  /(?:(?=\p{L})\p{Script=Hebrew}[\u0591-\u05AF\u05B0-\u05BD\u05BF\u05C1\u05C2\u05C4\u05C5\u05C7]{0,4}|(?!\p{Script=Hebrew})[\p{L}\p{N}])/u;
const DISPLAY_NAME = new RegExp(
  `^${DISPLAY_UNIT.source}(?:${DISPLAY_UNIT.source}|[ ._'’\\-]|[\\u05BE\\u05F3\\u05F4]){0,63}$`,
  'u',
);
const LOGIN_WINDOW_MS = 15 * 60_000;
const ACCOUNT_SLOW_MS = 1000;
/** Positive audit retention cannot be shorter than this. Matches PRIORITY_AUDIT_RETAIN_DAYS. */
const MIN_AUDIT_RETAIN_MS = 7 * 24 * 60 * 60 * 1000;
/** A row cap below this would let a setting wipe the audit log. */
const MIN_AUDIT_MAX_ROWS = 10_000;
/** Used when the setting is missing or not a positive finite number. */
const DEFAULT_AUDIT_MAX_ROWS = 100_000;
const AUDIT_CAP_BATCH = 500;

function normalizeText(value: string): string {
  return value.normalize('NFC').replaceAll('\u00A0', ' ');
}

function labelShapeMessage(kind: 'Role name' | 'Display name'): string {
  return kind === 'Role name'
    ? 'Role name must be 1–64 characters: Hebrew or unaccented Latin letters (A–Z), digits, spaces, hyphens, or underscores. Accented letters such as é are not accepted.'
    : `${kind} must be 1–64 characters: letters (any language), digits, spaces, dots, hyphens, underscores, or apostrophes. A Hebrew letter may have at most four Hebrew points. Maqaf, geresh, and gershayim are allowed.`;
}

function requireLabel(value: string, kind: 'Role name' | 'Display name'): string {
  const trimmed = normalizeText(value).trim();
  const chars = [...trimmed];
  if (chars.length < 1 || chars.length > 64) {
    throw new AuthzError(400, labelShapeMessage(kind));
  }
  if (FORBIDDEN_TEXT.test(trimmed) || BLANK_LOOKALIKES.test(trimmed)) {
    throw new AuthzError(400, `${kind} cannot contain control, format, or hidden characters.`);
  }
  const shape = kind === 'Role name' ? ROLE_NAME.test(trimmed) : DISPLAY_NAME.test(trimmed);
  if (!shape) throw new AuthzError(400, labelShapeMessage(kind));
  return trimmed;
}

function requireDescription(value: string): string {
  const trimmed = normalizeText(value).trim().slice(0, 200);
  if (FORBIDDEN_TEXT.test(trimmed) || BLANK_LOOKALIKES.test(trimmed)) {
    throw new AuthzError(
      400,
      'Role description cannot contain control, format, or hidden characters.',
    );
  }
  return trimmed;
}

/**
 * Permissions and audit database for one on-prem server.
 * node:sqlite, WAL, mode 0600. Separate from the demo portal database in src/web.
 */
/**
 * Missing, blank, non-numeric, NaN, Infinity, zero, and negative values stay at
 * the default. A positive finite value below the floor is raised to the floor.
 * A finite value above the safe integer range is stored as that integer.
 */
function resolveMaxRows(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return DEFAULT_AUDIT_MAX_ROWS;
  if (value < MIN_AUDIT_MAX_ROWS) return MIN_AUDIT_MAX_ROWS;
  return Math.min(Math.floor(value), Number.MAX_SAFE_INTEGER);
}

function maxRowsAdjustment(shown: string, value: number, resolved: number): string | undefined {
  if (!Number.isFinite(value) || value <= 0) {
    return `PRIORITY_AUDIT_MAX_ROWS=${shown} is not a positive finite number. Using the default ${DEFAULT_AUDIT_MAX_ROWS}.`;
  }
  if (value > Number.MAX_SAFE_INTEGER) {
    return `PRIORITY_AUDIT_MAX_ROWS=${shown} is above the safe integer range and was clamped to ${resolved}.`;
  }
  if (value < MIN_AUDIT_MAX_ROWS) {
    return `PRIORITY_AUDIT_MAX_ROWS=${shown} is below 10000 and was raised to ${resolved}.`;
  }
  return undefined;
}

function configuredIsLonger(configuredMs: number, storedMs: number): boolean {
  if (configuredMs <= 0) return storedMs > 0;
  if (storedMs <= 0) return false;
  return configuredMs > storedMs;
}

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
  /** Raw PRIORITY_AUDIT_MAX_ROWS text, when the variable was set. */
  configuredMaxRows?: string;
  retainMs: number;
  maxArgChars: number;
} {
  const num = (value: string | undefined, fallback: number) => {
    if (!value?.trim()) return fallback;
    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
  };
  const callsPerMinute = num(env.PRIORITY_AUTHZ_CALLS_PER_MINUTE, 120);
  const configuredMaxRows = env.PRIORITY_AUDIT_MAX_ROWS?.trim() ?? '';
  return {
    callsPerMinute,
    auditPerMinute: Math.max(num(env.PRIORITY_AUDIT_PER_MINUTE, callsPerMinute), callsPerMinute),
    maxRows: configuredMaxRows ? resolveMaxRows(Number(configuredMaxRows)) : DEFAULT_AUDIT_MAX_ROWS,
    ...(configuredMaxRows ? { configuredMaxRows } : {}),
    retainMs: retainMsFromDays(env.PRIORITY_AUDIT_RETAIN_DAYS),
    maxArgChars: num(env.PRIORITY_AUDIT_MAX_ARG_CHARS, 4000),
  };
}

export class AuthzStore {
  readonly db: DatabaseSync;
  /** Retention actually used for purge. The stored value wins when the config was rejected. */
  private effectiveRetainMs = 0;
  constructor(
    path: string,
    readonly now: () => number = Date.now,
    readonly limits: {
      callsPerMinute?: number;
      auditPerMinute?: number;
      maxRows?: number;
      configuredMaxRows?: string;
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
        blocked_until INTEGER NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT 0
      ) STRICT;
      CREATE TABLE IF NOT EXISTS login_sources (
        username TEXT NOT NULL,
        source TEXT NOT NULL,
        seen_at INTEGER NOT NULL,
        good INTEGER NOT NULL DEFAULT 0,
        slowed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (username, source)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS audit_retention (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        cutoff_ms INTEGER NOT NULL,
        retain_ms INTEGER NOT NULL DEFAULT 0
      ) STRICT;
      -- The settings row is seeded in migrateAuditRetention, before insert/delete are blocked.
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
        WHEN COALESCE((SELECT cutoff_ms FROM audit_retention WHERE id = 1), 0) <= 0
          OR OLD.at >= COALESCE((SELECT cutoff_ms FROM audit_retention WHERE id = 1), 0)
        BEGIN SELECT RAISE(ABORT, 'Audit log is append-only'); END;
    `);
    this.migrateAuditRetention();
    this.migratePermissionScope();
    this.migrateRoleNameKey();
    this.migrateLoginTables();
    this.migratePriorityCeiling();
    this.applyConfiguredRetention();
    this.syncMaxRows();
  }

  private readRetainMs(): number {
    const stored = this.db.prepare('SELECT retain_ms FROM audit_retention WHERE id=1').get() as
      | { retain_ms?: number }
      | undefined;
    return Number(stored?.retain_ms ?? 0);
  }

  /**
   * The trigger refuses a shorter retention and also refuses a longer one once the
   * cutoff has moved forward. Purge keeps using the stored value either way.
   */
  private applyConfiguredRetention() {
    const configured = this.limits.retainMs ?? 90 * 24 * 60 * 60 * 1000;
    try {
      if (configured <= 0) {
        this.db.prepare('UPDATE audit_retention SET cutoff_ms=0, retain_ms=0 WHERE id=1').run();
      } else {
        this.db.prepare('UPDATE audit_retention SET retain_ms=? WHERE id=1').run(configured);
      }
      this.effectiveRetainMs = configured;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (!/retention|cutoff/i.test(message)) throw error;
      const storedMs = this.readRetainMs();
      this.effectiveRetainMs = storedMs;
      if (storedMs === configured) return;
      const comparison = configuredIsLonger(configured, storedMs) ? 'longer' : 'shorter';
      const storedDays = storedMs / (24 * 60 * 60 * 1000);
      const stillPurges =
        configured <= 0 && storedMs > 0
          ? ` Rows older than ${storedDays} days will still be purged.`
          : '';
      console.error(
        `Keeping the stored audit retention (${storedDays} days). The configured PRIORITY_AUDIT_RETAIN_DAYS is ${comparison}, and that value was ignored.${stillPurges}`,
      );
      const arguments_ = {
        configuredRetainMs: configured,
        storedRetainMs: storedMs,
        comparison,
      };
      if (!this.sameAsLastRetentionIgnore(arguments_)) {
        this.insertAudit({
          userId: null,
          username: 'system',
          transport: 'system',
          kind: 'admin',
          name: 'audit_retention_ignored',
          arguments: arguments_,
          decision: 'deny',
          reason: 'retention_kept',
          status: 'ok',
          durationMs: 0,
          detail: `configured retention is ${comparison} than the stored value`,
        });
      }
    }
  }

  private sameAsLastRetentionIgnore(arguments_: Record<string, unknown>): boolean {
    return this.sameAsLastNamedIgnore('audit_retention_ignored', arguments_);
  }

  private sameAsLastNamedIgnore(name: string, arguments_: Record<string, unknown>): boolean {
    const last = this.db
      .prepare('SELECT arguments_json FROM audit_log WHERE name=? ORDER BY id DESC LIMIT 1')
      .get(name) as { arguments_json?: string } | undefined;
    if (!last?.arguments_json) return false;
    return last.arguments_json === JSON.stringify(redactArgs(arguments_));
  }

  private syncMaxRows() {
    const raw = this.limits.configuredMaxRows?.trim() ?? '';
    const explicit = raw.length > 0 || this.limits.maxRows !== undefined;
    const value = raw ? Number(raw) : (this.limits.maxRows ?? DEFAULT_AUDIT_MAX_ROWS);
    const shown = raw || String(value);
    const maxRows = resolveMaxRows(value);
    const adjustment = explicit ? maxRowsAdjustment(shown, value, maxRows) : undefined;
    if (adjustment) console.error(adjustment);
    try {
      this.db.prepare('UPDATE audit_retention SET max_rows=? WHERE id=1').run(maxRows);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (!/retention|cutoff/i.test(message)) throw error;
      const stored = this.db.prepare('SELECT max_rows FROM audit_retention WHERE id=1').get() as
        | { max_rows?: number }
        | undefined;
      const storedMax = Number(stored?.max_rows ?? 0);
      console.error(
        `Keeping the stored audit row cap (${storedMax}). PRIORITY_AUDIT_MAX_ROWS=${shown} was ignored because the cap can only be raised.`,
      );
      const arguments_ = {
        configuredMaxRows: Number.isFinite(value) ? value : shown,
        storedMaxRows: storedMax,
      };
      if (!this.sameAsLastNamedIgnore('audit_cap_ignored', arguments_)) {
        this.insertAudit({
          userId: null,
          username: 'system',
          transport: 'system',
          kind: 'admin',
          name: 'audit_cap_ignored',
          arguments: arguments_,
          decision: 'deny',
          reason: 'cap_kept',
          status: 'ok',
          durationMs: 0,
          detail: 'configured row cap was ignored because the cap can only be raised',
        });
      }
    }
  }

  private migrateAuditRetention() {
    const columns = this.db.prepare('PRAGMA table_info(audit_retention)').all() as Array<{
      name?: string;
    }>;
    if (!columns.some((column) => column.name === 'retain_ms')) {
      this.db.exec('ALTER TABLE audit_retention ADD COLUMN retain_ms INTEGER NOT NULL DEFAULT 0');
    }
    if (!columns.some((column) => column.name === 'max_rows')) {
      this.db.exec('ALTER TABLE audit_retention ADD COLUMN max_rows INTEGER NOT NULL DEFAULT 0');
    }
    this.db.exec(`
      DROP TRIGGER IF EXISTS audit_retention_no_insert;
      INSERT OR IGNORE INTO audit_retention (id, cutoff_ms) VALUES (1, 0);
      CREATE TRIGGER audit_retention_no_insert BEFORE INSERT ON audit_retention
        BEGIN
          SELECT RAISE(ABORT, 'Audit retention settings cannot be replaced');
        END;
      DROP TRIGGER IF EXISTS audit_retention_no_delete;
      CREATE TRIGGER audit_retention_no_delete BEFORE DELETE ON audit_retention
        BEGIN
          SELECT RAISE(ABORT, 'Audit retention settings cannot be replaced');
        END;
      DROP TRIGGER IF EXISTS audit_retention_cutoff;
      CREATE TRIGGER audit_retention_cutoff BEFORE UPDATE ON audit_retention
        WHEN NOT (
          (
            OLD.retain_ms = NEW.retain_ms
            AND OLD.cutoff_ms = NEW.cutoff_ms
            AND NEW.max_rows >= ${MIN_AUDIT_MAX_ROWS}
            AND (
              OLD.max_rows < ${MIN_AUDIT_MAX_ROWS}
              OR NEW.max_rows >= OLD.max_rows
            )
          )
          OR (
            OLD.retain_ms <= 0
            AND NEW.retain_ms <= 0
            AND NEW.cutoff_ms = 0
            AND NEW.max_rows = OLD.max_rows
          )
          OR (
            NEW.retain_ms >= CASE
              WHEN OLD.retain_ms > 0 THEN OLD.retain_ms
              ELSE ${MIN_AUDIT_RETAIN_MS}
            END
            AND NEW.cutoff_ms >= OLD.cutoff_ms
            AND NEW.cutoff_ms <= (
              CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) - NEW.retain_ms + 2000
            )
            AND NEW.max_rows = OLD.max_rows
          )
        )
        BEGIN
          SELECT RAISE(ABORT, 'Audit retention cutoff cannot move backward or past the retention line');
        END;
      DROP TRIGGER IF EXISTS audit_log_no_delete;
      CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
        WHEN NOT (
          (
            COALESCE((SELECT cutoff_ms FROM audit_retention WHERE id = 1), 0) > 0
            AND OLD.at < COALESCE((SELECT cutoff_ms FROM audit_retention WHERE id = 1), 0)
          )
          OR (
            COALESCE((SELECT max_rows FROM audit_retention WHERE id = 1), 0) >= ${MIN_AUDIT_MAX_ROWS}
            AND OLD.id <= (
              SELECT MAX(id) FROM audit_log
            ) - COALESCE((SELECT max_rows FROM audit_retention WHERE id = 1), 0)
            AND OLD.at < CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) - CASE
              WHEN COALESCE((SELECT retain_ms FROM audit_retention WHERE id = 1), 0) > 0
              THEN MAX(
                COALESCE((SELECT retain_ms FROM audit_retention WHERE id = 1), 0),
                ${MIN_AUDIT_RETAIN_MS}
              )
              ELSE ${MIN_AUDIT_RETAIN_MS}
            END
          )
        )
        BEGIN SELECT RAISE(ABORT, 'Audit log is append-only'); END;
    `);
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

  private migrateLoginTables() {
    const throttle = this.db.prepare('PRAGMA table_info(login_throttle)').all() as Array<{
      name?: string;
    }>;
    if (!throttle.some((column) => column.name === 'updated_at')) {
      this.db.exec('ALTER TABLE login_throttle ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0');
    }
    const sources = this.db.prepare('PRAGMA table_info(login_sources)').all() as Array<{
      name?: string;
    }>;
    if (!sources.some((column) => column.name === 'source')) {
      this.db.exec('DROP TABLE login_sources');
      this.db.exec(`CREATE TABLE login_sources (
        username TEXT NOT NULL,
        source TEXT NOT NULL,
        seen_at INTEGER NOT NULL,
        good INTEGER NOT NULL DEFAULT 0,
        slowed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (username, source)
      ) STRICT`);
    }
  }

  /**
   * Links local users to a Priority login and stores the imported ceiling.
   * Existing rows stay unbound (`ceiling_enforced=0`, `sync_status=legacy`).
   * A non-admin who is still unbound is denied at call time until an admin links them.
   */
  private migratePriorityCeiling() {
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS priority_column_snapshot (id INTEGER PRIMARY KEY CHECK(id=1), schema_json TEXT NOT NULL) STRICT',
    );
    this.db.exec(`CREATE TABLE IF NOT EXISTS priority_screen_choices (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      login_key TEXT NOT NULL, form TEXT NOT NULL,
      choice TEXT NOT NULL CHECK(choice IN ('block','read')),
      PRIMARY KEY(user_id,login_key,form)
    ) STRICT`);
    this.db.exec(`CREATE TABLE IF NOT EXISTS priority_menu_snapshots (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      login_key TEXT NOT NULL,
      entries TEXT NOT NULL
    ) STRICT`);
    const userColumns = this.db.prepare('PRAGMA table_info(users)').all() as Array<{
      name?: string;
    }>;
    const addUser = (name: string, ddl: string) => {
      if (!userColumns.some((column) => column.name === name)) {
        this.db.exec(`ALTER TABLE users ADD COLUMN ${ddl}`);
      }
    };
    addUser('priority_login', "priority_login TEXT NOT NULL DEFAULT ''");
    addUser('priority_user_id', "priority_user_id TEXT NOT NULL DEFAULT ''");
    addUser('ceiling_enforced', 'ceiling_enforced INTEGER NOT NULL DEFAULT 0');
    addUser('sync_status', "sync_status TEXT NOT NULL DEFAULT 'legacy'");
    addUser('synced_at', 'synced_at INTEGER');
    addUser('sync_detail', "sync_detail TEXT NOT NULL DEFAULT ''");
    addUser('forms_known', 'forms_known INTEGER NOT NULL DEFAULT 0');
    addUser('fields_known', 'fields_known INTEGER NOT NULL DEFAULT 0');
    addUser('fields_stale', 'fields_stale INTEGER NOT NULL DEFAULT 0');
    addUser('priority_login_key', "priority_login_key TEXT NOT NULL DEFAULT ''");
    addUser('priority_active', 'priority_active INTEGER NOT NULL DEFAULT 1');
    const auditColumnsEarly = this.db.prepare('PRAGMA table_info(audit_log)').all() as Array<{
      name?: string;
    }>;
    if (!auditColumnsEarly.some((column) => column.name === 'priority_login')) {
      this.db.exec("ALTER TABLE audit_log ADD COLUMN priority_login TEXT NOT NULL DEFAULT ''");
    }
    this.separateCaseCollisions();
    this.db.exec(
      "CREATE UNIQUE INDEX IF NOT EXISTS users_priority_login ON users(priority_login) WHERE priority_login <> ''",
    );
    this.db.exec(
      "CREATE UNIQUE INDEX IF NOT EXISTS users_priority_login_key ON users(priority_login_key) WHERE priority_login_key <> ''",
    );
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS priority_form_ceiling (
        user_id TEXT NOT NULL,
        form_name TEXT NOT NULL,
        access TEXT NOT NULL CHECK (access IN ('read', 'write')),
        PRIMARY KEY (user_id, form_name)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS priority_field_ceiling (
        user_id TEXT NOT NULL,
        form_name TEXT NOT NULL,
        field_name TEXT NOT NULL,
        restriction TEXT NOT NULL CHECK (restriction IN ('hidden', 'readonly')),
        PRIMARY KEY (user_id, form_name, field_name)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS priority_api_forms (
        form_name TEXT PRIMARY KEY,
        synced_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS priority_link_pending (
        login_key TEXT PRIMARY KEY,
        login TEXT NOT NULL,
        priority_user_id TEXT NOT NULL DEFAULT '',
        display_name TEXT NOT NULL DEFAULT '',
        inactive INTEGER NOT NULL DEFAULT 0,
        sync_status TEXT NOT NULL,
        sync_detail TEXT NOT NULL DEFAULT '',
        forms_known INTEGER NOT NULL DEFAULT 0,
        fields_known INTEGER NOT NULL DEFAULT 0,
        forms_json TEXT NOT NULL DEFAULT '[]',
        fields_json TEXT NOT NULL DEFAULT '[]',
        seen_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS priority_sync (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        at INTEGER NOT NULL,
        status TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        users_imported INTEGER NOT NULL DEFAULT 0,
        coverage_json TEXT NOT NULL DEFAULT ''
      ) STRICT;
      CREATE TABLE IF NOT EXISTS mcp_policy (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        allow_unknown_fields INTEGER NOT NULL DEFAULT 0,
        manual_permissions INTEGER NOT NULL DEFAULT 0
      ) STRICT;
    `);
    const policyColumns = this.db.prepare('PRAGMA table_info(mcp_policy)').all() as Array<{
      name?: string;
    }>;
    if (!policyColumns.some((column) => column.name === 'allow_unknown_fields')) {
      this.db.exec(
        'ALTER TABLE mcp_policy ADD COLUMN allow_unknown_fields INTEGER NOT NULL DEFAULT 0',
      );
    }
    if (!policyColumns.some((column) => column.name === 'manual_permissions')) {
      this.db.exec(
        'ALTER TABLE mcp_policy ADD COLUMN manual_permissions INTEGER NOT NULL DEFAULT 0',
      );
    }
    if (!policyColumns.some((column) => column.name === 'mirror_priority_read')) {
      this.db.exec(
        'ALTER TABLE mcp_policy ADD COLUMN mirror_priority_read INTEGER NOT NULL DEFAULT 0',
      );
    }
    this.db.exec(
      'INSERT OR IGNORE INTO mcp_policy (id, allow_unknown_fields, manual_permissions) VALUES (1, 0, 0)',
    );
  }

  saveColumnSchema(schema: Record<string, string[]>) {
    this.db
      .prepare('INSERT OR REPLACE INTO priority_column_snapshot(id,schema_json) VALUES(1,?)')
      .run(JSON.stringify(schema));
  }

  syncedColumns(form: string): string[] {
    const snapshot = this.db
      .prepare('SELECT schema_json FROM priority_column_snapshot WHERE id=1')
      .get() as Row | undefined;
    if (!snapshot) return [];
    const schema = JSON.parse(String(snapshot.schema_json));
    return Object.hasOwn(schema, form) && Array.isArray(schema[form]) ? schema[form] : [];
  }

  hasColumnSchema(): boolean {
    return !!this.db.prepare('SELECT id FROM priority_column_snapshot WHERE id=1').get();
  }

  mirrorPriorityRead(): boolean {
    const row = this.db.prepare('SELECT mirror_priority_read FROM mcp_policy WHERE id=1').get() as
      | Row
      | undefined;
    return Number(row?.mirror_priority_read ?? 0) === 1;
  }

  enablePriorityReadMirror() {
    this.db.prepare('UPDATE mcp_policy SET mirror_priority_read=1 WHERE id=1').run();
  }

  /** Off unless an admin turns it on. Applies to every person on this server. */
  allowUnknownFields(): boolean {
    const row = this.db.prepare('SELECT allow_unknown_fields FROM mcp_policy WHERE id=1').get() as
      | Row
      | undefined;
    return Number(row?.allow_unknown_fields ?? 0) === 1;
  }

  setAllowUnknownFields(on: boolean) {
    this.db.prepare('UPDATE mcp_policy SET allow_unknown_fields=? WHERE id=1').run(on ? 1 : 0);
  }

  /** Off unless an admin turns it on. Screen grants then replace a missing Priority list. */
  manualPermissions(): boolean {
    const row = this.db.prepare('SELECT manual_permissions FROM mcp_policy WHERE id=1').get() as
      | Row
      | undefined;
    return Number(row?.manual_permissions ?? 0) === 1;
  }

  setManualPermissions(on: boolean) {
    this.db.prepare('UPDATE mcp_policy SET manual_permissions=? WHERE id=1').run(on ? 1 : 0);
  }

  /**
   * Screen allows stored as `*` before this version. They are not deleted:
   * outside manual mode a known screen list still bounds them. Manual mode ignores them.
   */
  starScreenGrants(): { kind: 'template' | 'person'; name: string }[] {
    const rows = this.db
      .prepare(
        `SELECT subject_type, subject_id FROM permissions
         WHERE scope='entity' AND effect='allow' AND value='*'
         ORDER BY subject_type, subject_id`,
      )
      .all() as Row[];
    const listed: { kind: 'template' | 'person'; name: string }[] = [];
    for (const row of rows) {
      if (row.subject_type === 'role') {
        const role = this.roleById(String(row.subject_id));
        if (role) listed.push({ kind: 'template', name: role.name });
      } else if (row.subject_type === 'user') {
        const user = this.userById(String(row.subject_id));
        if (user) listed.push({ kind: 'person', name: user.displayName || user.username });
      }
    }
    return listed;
  }

  /** Manual screen list applies only when Priority never sent one for this person. */
  private manualScreensFor(user: UserRecord): boolean {
    return this.manualPermissions() && user.ceilingEnforced && !user.formsKnown;
  }

  /**
   * Drop a hide list that survived a failed column re-read.
   * Columns become unknown again: writes stay closed, and unfiltered reads stay closed
   * unless the server-wide switch is on.
   */
  clearStaleFields(userId: string) {
    const user = this.requireUser(userId);
    if (!user.fieldsStale) throw new AuthzError(400, 'אין רשימת עמודות ישנה לנקות.');
    this.db.prepare('DELETE FROM priority_field_ceiling WHERE user_id=?').run(userId);
    this.db.prepare('UPDATE users SET fields_known=0, fields_stale=0 WHERE id=?').run(userId);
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
    let revoked = 0;
    this.transaction(() => {
      if (passwordHash) {
        this.db
          .prepare('UPDATE users SET is_admin=?, password_hash=? WHERE id=?')
          .run(isAdmin ? 1 : 0, passwordHash, userId);
        this.db.prepare('DELETE FROM admin_sessions WHERE user_id=?').run(userId);
      } else {
        this.db.prepare('UPDATE users SET is_admin=? WHERE id=?').run(isAdmin ? 1 : 0, userId);
      }
      if (isAdmin && !user.isAdmin && !user.ceilingEnforced)
        revoked = this.revokeUserTokens(userId);
    });
    return revoked;
  }

  listUsers(): UserRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM users ORDER BY username COLLATE NOCASE')
      .all() as Row[];
    return rows.map((row) => this.userFromRow(row));
  }

  /**
   * People who may appear in admin selection lists. A linked Priority user is
   * listed only while the latest sync saw system-user ACTIVE = `Y`. Local
   * accounts that are not linked stay listed so an admin can still open them.
   * Inactive linked rows stay in the database for history.
   */
  listSelectableUsers(): UserRecord[] {
    return this.listUsers().filter((user) => !user.priorityLogin || user.priorityActive);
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

  private userByUsernameFold(username: string): UserRecord | undefined {
    const row = this.db
      .prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE')
      .get(username) as Row | undefined;
    return row ? this.userFromRow(row) : undefined;
  }

  private userByLoginKey(key: string): UserRecord | undefined {
    if (!key) return undefined;
    const row = this.db.prepare('SELECT * FROM users WHERE priority_login_key=?').get(key) as
      | Row
      | undefined;
    return row ? this.userFromRow(row) : undefined;
  }

  private needsExplicitLink(user: UserRecord): boolean {
    if (user.priorityLogin) return false;
    if (user.isAdmin || user.hasPassword) return true;
    const token = this.db
      .prepare('SELECT 1 AS n FROM api_tokens WHERE user_id=? LIMIT 1')
      .get(user.id);
    return Boolean(token);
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
    const note = requireDescription(description);
    try {
      this.db
        .prepare('INSERT INTO roles (id, name, description, name_key) VALUES (?, ?, ?, ?)')
        .run(id, trimmed, note, folded);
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
    if (grant.scope === 'entity' && grant.value === '*') {
      throw new AuthzError(400, 'אי אפשר לשמור סימון כוכבית למסך. פתחו כל מסך בשמו.');
    }
    if (input.subjectType === 'user' && grant.effect === 'allow') {
      this.assertWithinCeiling(input.subjectId, grant);
    }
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
    const owner = this.requireUser(userId);
    if (!owner.ceilingEnforced) {
      throw new AuthzError(400, 'אפשר להנפיק מפתח רק אחרי קישור לפריוריטי.');
    }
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
    this.insertAudit(entry);
    this.purgeAgedAudit();
  }

  listAudit(filter: {
    username?: string;
    name?: string;
    decision?: string;
    before?: number;
    from?: number;
    until?: number;
    limit?: number;
  }): AuditRecord[] {
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50));
    const from = filter.from ?? 0;
    const until = filter.until ?? 0;
    return (
      this.db
        .prepare(
          `SELECT * FROM audit_log
           WHERE (? = '' OR username = ?)
             AND (? = '' OR name = ?)
             AND (? = '' OR decision = ?)
             AND (? = 0 OR at >= ?)
             AND (? = 0 OR at < ?)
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
          from,
          from,
          until,
          until,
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
      priorityLogin: String(row.priority_login ?? ''),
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
   * Pair backoff blocks only that username and address. The account-wide cap
   * counts distinct failing sources in a 15 minute window (an IPv6 /64 is one
   * source) and slows an unknown source once, for one second. It does not
   * lock the account, and a source that signed in during the window is not slowed.
   */
  loginDelay(username: string, ip: string): number {
    this.pruneLoginState();
    return this.throttleWait(this.pairBucket(username, ip));
  }

  /** One-second pause for a new source after many failures. The attempt still proceeds. */
  accountDelay(username: string, ip: string): number {
    this.pruneLoginState();
    return this.accountSlowdown(username, ip);
  }

  recordLoginFailure(username: string, ip: string) {
    this.pruneLoginState();
    this.bumpThrottle(this.pairBucket(username, ip), this.limits.ipBackoffMs ?? 15 * 60_000, 3);
    this.noteLoginSource(username, ip, false);
  }

  clearLoginThrottle(username: string, ip: string) {
    this.db.prepare('DELETE FROM login_throttle WHERE bucket=?').run(this.pairBucket(username, ip));
    this.noteLoginSource(username, ip, true);
  }

  /** Clear every backoff for this username. Used by `npm run admin:unlock`. */
  unlockLogin(username: string): number {
    const tag = this.userTag(username);
    const result = this.db
      .prepare("DELETE FROM login_throttle WHERE bucket LIKE ? ESCAPE '\\'")
      .run(`${tag}\\:%`);
    this.db.prepare('DELETE FROM login_sources WHERE username=?').run(username.toLowerCase());
    return Number(result.changes);
  }

  private throttleWait(bucket: string): number {
    const row = this.db
      .prepare('SELECT blocked_until, updated_at FROM login_throttle WHERE bucket=?')
      .get(bucket) as Row | undefined;
    if (!row) return 0;
    if (this.now() - Number(row.updated_at) >= LOGIN_WINDOW_MS) return 0;
    return Math.max(0, Number(row.blocked_until) - this.now());
  }

  private userTag(username: string) {
    return hashToken(username.toLowerCase());
  }

  private pairBucket(username: string, ip: string) {
    return `${this.userTag(username)}:${hashToken(loginSourceKey(ip || 'unknown'))}`;
  }

  private accountSlowdown(username: string, ip: string): number {
    const name = username.toLowerCase();
    const source = loginSourceKey(ip || 'unknown');
    const since = this.now() - LOGIN_WINDOW_MS;
    const failing = Number(
      (
        this.db
          .prepare(
            'SELECT COUNT(*) AS n FROM login_sources WHERE username=? AND good=0 AND seen_at>=?',
          )
          .get(name, since) as Row | undefined
      )?.n ?? 0,
    );
    if (failing < 8) return 0;
    const row = this.db
      .prepare('SELECT good, slowed FROM login_sources WHERE username=? AND source=?')
      .get(name, source) as Row | undefined;
    if (row && (Number(row.good) === 1 || Number(row.slowed) === 1)) return 0;
    this.db
      .prepare(
        `INSERT INTO login_sources (username, source, seen_at, good, slowed) VALUES (?, ?, ?, 0, 1)
         ON CONFLICT(username, source) DO UPDATE SET slowed=1, seen_at=excluded.seen_at`,
      )
      .run(name, source, this.now());
    return this.limits.accountBackoffMs ?? ACCOUNT_SLOW_MS;
  }

  private noteLoginSource(username: string, ip: string, good: boolean) {
    const name = username.toLowerCase();
    const source = loginSourceKey(ip || 'unknown');
    const now = this.now();
    if (good) {
      this.db
        .prepare(
          `INSERT INTO login_sources (username, source, seen_at, good, slowed) VALUES (?, ?, ?, 1, 0)
           ON CONFLICT(username, source) DO UPDATE SET good=1, slowed=0, seen_at=excluded.seen_at`,
        )
        .run(name, source, now);
      return;
    }
    this.db
      .prepare(
        `INSERT INTO login_sources (username, source, seen_at, good, slowed) VALUES (?, ?, ?, 0, 0)
         ON CONFLICT(username, source) DO UPDATE SET seen_at=excluded.seen_at`,
      )
      .run(name, source, now);
  }

  private pruneLoginState() {
    const cutoff = this.now() - LOGIN_WINDOW_MS;
    this.db.prepare('DELETE FROM login_sources WHERE seen_at < ?').run(cutoff);
    this.db
      .prepare('DELETE FROM login_throttle WHERE updated_at > 0 AND updated_at < ?')
      .run(cutoff);
  }

  private bumpThrottle(bucket: string, capMs: number, startAt: number) {
    const row = this.db
      .prepare('SELECT failures, updated_at FROM login_throttle WHERE bucket=?')
      .get(bucket) as Row | undefined;
    const stale = !row || this.now() - Number(row.updated_at) >= LOGIN_WINDOW_MS;
    const failures = (stale ? 0 : Number(row?.failures ?? 0)) + 1;
    const backoff =
      failures < startAt ? 0 : Math.min(capMs, 1000 * 2 ** Math.min(failures - startAt, 16));
    const now = this.now();
    this.db
      .prepare(
        `INSERT INTO login_throttle (bucket, failures, blocked_until, updated_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(bucket) DO UPDATE SET failures=excluded.failures, blocked_until=excluded.blocked_until, updated_at=excluded.updated_at`,
      )
      .run(bucket, failures, now + backoff, now);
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
         (at, user_id, username, transport, kind, name, arguments_json, decision, reason, status, duration_ms, detail, priority_login)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
        (entry.priorityLogin ?? '').slice(0, 64),
      );
  }

  /**
   * Age purge only, after the new row is stored. The cutoff is the same millisecond
   * clock as `at`. Rows are removed only when they are 2s older than that cutoff,
   * so a row sitting on the retention line cannot make the delete trigger abort the write.
   */
  private purgeAgedAudit() {
    try {
      const retainMs = this.effectiveRetainMs;
      if (retainMs <= 0) {
        try {
          this.db.prepare('UPDATE audit_retention SET cutoff_ms=0, retain_ms=0 WHERE id=1').run();
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          if (!/retention|cutoff/i.test(message)) throw error;
          const stored = this.readRetainMs();
          if (stored > 0) this.purgeWithRetain(stored);
        }
      } else {
        this.purgeWithRetain(retainMs);
      }
      this.enforceMaxRows();
    } catch {
      // Best effort. The event is already inserted.
    }
  }

  private purgeWithRetain(retainMs: number) {
    const cutoff = this.now() - retainMs;
    this.db
      .prepare('UPDATE audit_retention SET cutoff_ms=?, retain_ms=? WHERE id=1')
      .run(cutoff, retainMs);
    this.db.prepare('DELETE FROM audit_log WHERE at < ?').run(cutoff - 2000);
  }

  /**
   * Drop at most one batch of oldest rows past the cap. With a positive retention
   * the row must also be older than that window (at least 7 days). With
   * keep-forever, it must still be older than 7 days.
   */
  private enforceMaxRows() {
    const stored = this.db.prepare('SELECT max_rows FROM audit_retention WHERE id=1').get() as
      | { max_rows?: number }
      | undefined;
    const maxRows = Number(stored?.max_rows ?? 0);
    if (maxRows < MIN_AUDIT_MAX_ROWS) return;
    const bounds = this.db
      .prepare('SELECT MIN(id) AS oldest, MAX(id) AS newest FROM audit_log')
      .get() as { oldest?: number | null; newest?: number | null } | undefined;
    if (bounds?.oldest == null || bounds.newest == null) return;
    const threshold = Number(bounds.newest) - maxRows;
    if (Number(bounds.oldest) > threshold) return;
    const retainMs = this.readRetainMs();
    const windowMs = retainMs > 0 ? Math.max(retainMs, MIN_AUDIT_RETAIN_MS) : MIN_AUDIT_RETAIN_MS;
    const ageFloor = this.now() - windowMs;
    const victims = this.db
      .prepare(
        `SELECT id FROM audit_log WHERE id <= ? AND at < ? ORDER BY id ASC LIMIT ${AUDIT_CAP_BATCH}`,
      )
      .all(threshold, ageFloor) as Array<{ id: number }>;
    if (victims.length === 0) return;
    const fromId = Number(victims[0]?.id);
    const toId = Number(victims[victims.length - 1]?.id);
    this.db
      .prepare(
        `DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE id <= ? AND at < ? ORDER BY id ASC LIMIT ${AUDIT_CAP_BATCH})`,
      )
      .run(threshold, ageFloor);
    this.insertAudit({
      userId: null,
      username: 'system',
      transport: 'system',
      kind: 'admin',
      name: 'audit_rows_capped',
      arguments: { deleted: victims.length, fromId, toId, maxRows },
      decision: 'allow',
      reason: 'audit_rows_capped',
      status: 'ok',
      durationMs: 0,
    });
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

  importPriorityUser(input: {
    login: string;
    priorityUserId: string;
    displayName: string;
    inactive: boolean;
    syncStatus: 'ok' | 'partial' | 'failed';
    syncDetail: string;
    formsKnown: boolean;
    fieldsKnown: boolean;
    forms: { form: string; access: 'read' | 'write' }[];
    fields: FieldCeiling[];
  }): { status: 'saved'; id: string; created: boolean } | { status: 'needs-link' } {
    const login = cleanPriorityLogin(input.login);
    if (!login) throw new AuthzError(400, 'Priority login is empty.');
    const loginKey = priorityLoginKey(login);
    const username = usernameForLogin(login);
    const byLogin = this.userByLoginKey(loginKey);
    if (
      this.hasColumnSchema() &&
      byLogin &&
      byLogin.priorityLogin !== login &&
      byLogin.priorityUserId !== input.priorityUserId
    )
      throw new AuthzError(409, 'Priority identity conflict');
    const byName = this.userByUsername(username) ?? this.userByUsernameFold(username);
    if (byName && byLogin && byName.id !== byLogin.id) {
      throw new AuthzError(409, 'That username is already linked to a different Priority user.');
    }
    if (byName?.priorityLogin && priorityLoginKey(byName.priorityLogin) !== loginKey && !byLogin) {
      throw new AuthzError(409, 'That username is already linked to a different Priority user.');
    }
    if (!byLogin && byName && this.needsExplicitLink(byName)) return { status: 'needs-link' };
    let id = byLogin?.id ?? byName?.id;
    let created = false;
    if (!id) {
      const display = safeDisplay(input.displayName, username);
      id = randomUUID();
      this.db
        .prepare(
          `INSERT INTO users (id, username, display_name, password_hash, is_admin, disabled, created_at, priority_login, priority_login_key)
           VALUES (?, ?, ?, NULL, 0, 0, ?, '', '')`,
        )
        .run(id, username, display, this.now());
      created = true;
    }
    const current = this.requireUser(id);
    const display = created
      ? safeDisplay(input.displayName, current.displayName || username)
      : current.displayName || safeDisplay(input.displayName, username);
    const previousHides = this.fieldCeilingFor(id);
    const emptyAfterHides =
      current.fieldsKnown && previousHides.length > 0 && input.fields.length === 0;
    const keepFields = (!input.fieldsKnown && current.fieldsKnown) || emptyAfterHides;
    this.db
      .prepare(
        `UPDATE users
         SET display_name=?, priority_login=?, priority_login_key=?, priority_user_id=?, ceiling_enforced=1,
             sync_status=?, synced_at=?, sync_detail=?, forms_known=?, fields_known=?, fields_stale=?,
             priority_active=?
         WHERE id=?`,
      )
      .run(
        display,
        login,
        loginKey,
        input.priorityUserId.slice(0, 64),
        input.syncStatus,
        this.now(),
        input.syncDetail.slice(0, 500),
        input.formsKnown ? 1 : 0,
        input.fieldsKnown || keepFields ? 1 : 0,
        keepFields ? 1 : 0,
        input.inactive ? 0 : 1,
        id,
      );
    this.replaceUserCeiling(id, input.forms, input.fieldsKnown ? input.fields : [], keepFields);
    return { status: 'saved', id, created };
  }

  clearPendingLinks() {
    this.db.prepare('DELETE FROM priority_link_pending').run();
  }

  savePendingLink(input: {
    login: string;
    priorityUserId: string;
    displayName: string;
    inactive: boolean;
    syncStatus: 'ok' | 'partial' | 'failed';
    syncDetail: string;
    formsKnown: boolean;
    fieldsKnown: boolean;
    forms: { form: string; access: 'read' | 'write' }[];
    fields: FieldCeiling[];
  }) {
    const login = cleanPriorityLogin(input.login);
    if (!login) return;
    this.db
      .prepare(
        `INSERT INTO priority_link_pending
         (login_key, login, priority_user_id, display_name, inactive, sync_status, sync_detail,
          forms_known, fields_known, forms_json, fields_json, seen_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(login_key) DO UPDATE SET
           login=excluded.login,
           priority_user_id=excluded.priority_user_id,
           display_name=excluded.display_name,
           inactive=excluded.inactive,
           sync_status=excluded.sync_status,
           sync_detail=excluded.sync_detail,
           forms_known=excluded.forms_known,
           fields_known=excluded.fields_known,
           forms_json=excluded.forms_json,
           fields_json=excluded.fields_json,
           seen_at=excluded.seen_at`,
      )
      .run(
        priorityLoginKey(login),
        login,
        input.priorityUserId.slice(0, 64),
        input.displayName.slice(0, 64),
        input.inactive ? 1 : 0,
        input.syncStatus,
        input.syncDetail.slice(0, 500),
        input.formsKnown ? 1 : 0,
        input.fieldsKnown ? 1 : 0,
        JSON.stringify(input.forms),
        JSON.stringify(input.fields),
        this.now(),
      );
  }

  listPendingLinks(): { login: string; displayName: string }[] {
    return (
      this.db
        .prepare(
          'SELECT login, display_name FROM priority_link_pending WHERE inactive=0 ORDER BY login',
        )
        .all() as Row[]
    ).map((row) => ({ login: String(row.login), displayName: String(row.display_name ?? '') }));
  }

  /**
   * Bind a local account to a Priority login that sync refused to attach on its own.
   * Keeps the local display name. Does not change the local disabled flag.
   */
  linkPriorityUser(
    userId: string,
    login: string,
  ): { previousLogin: string; login: string; revoked: number } {
    const user = this.requireUser(userId);
    const key = priorityLoginKey(login);
    if (!key) throw new AuthzError(400, 'Priority login is empty.');
    const pending = this.db
      .prepare('SELECT * FROM priority_link_pending WHERE login_key=?')
      .get(key) as Row | undefined;
    if (!pending) throw new AuthzError(404, 'המשתמש הזה לא ממתין לקישור מפריוריטי.');
    const taken = this.userByLoginKey(key);
    if (taken && taken.id !== user.id) {
      throw new AuthzError(409, 'המשתמש הזה בפריוריטי כבר מקושר למישהו אחר.');
    }
    const previousLogin = user.priorityLogin;
    const forms = parseForms(pending.forms_json);
    const fields = parseFields(pending.fields_json);
    const inactive = Number(pending.inactive) === 1;
    const pendingFieldsKnown = Number(pending.fields_known) === 1;
    const sameLogin = priorityLoginKey(previousLogin) === key;
    const previousHides = this.fieldCeilingFor(user.id);
    const emptyAfterHides =
      sameLogin && user.fieldsKnown && previousHides.length > 0 && fields.length === 0;
    const keepFields = sameLogin && user.fieldsKnown && (!pendingFieldsKnown || emptyAfterHides);
    const revoked = priorityLoginKey(previousLogin) === key ? 0 : this.revokeUserTokens(user.id);
    this.db
      .prepare(
        `UPDATE users
         SET priority_login=?, priority_login_key=?, priority_user_id=?, ceiling_enforced=1,
             sync_status=?, synced_at=?, sync_detail=?, forms_known=?, fields_known=?, fields_stale=?,
             priority_active=?
         WHERE id=?`,
      )
      .run(
        String(pending.login),
        key,
        String(pending.priority_user_id ?? ''),
        String(pending.sync_status ?? 'partial'),
        this.now(),
        String(pending.sync_detail ?? ''),
        Number(pending.forms_known) === 1 ? 1 : 0,
        pendingFieldsKnown || keepFields ? 1 : 0,
        keepFields ? 1 : 0,
        inactive ? 0 : 1,
        user.id,
      );
    this.replaceUserCeiling(user.id, forms, pendingFieldsKnown ? fields : [], keepFields);
    this.db.prepare('DELETE FROM priority_link_pending WHERE login_key=?').run(key);
    return { previousLogin, login: String(pending.login), revoked };
  }

  replaceUserCeiling(
    userId: string,
    forms: { form: string; access: 'read' | 'write' }[],
    fields: FieldCeiling[],
    keepFields = false,
  ) {
    this.requireUser(userId);
    this.db.prepare('DELETE FROM priority_form_ceiling WHERE user_id=?').run(userId);
    if (!keepFields)
      this.db.prepare('DELETE FROM priority_field_ceiling WHERE user_id=?').run(userId);
    const insertForm = this.db.prepare(
      'INSERT INTO priority_form_ceiling (user_id, form_name, access) VALUES (?, ?, ?)',
    );
    for (const form of forms) {
      const name = form.form.toUpperCase();
      if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(name)) continue;
      insertForm.run(userId, name, form.access === 'write' ? 'write' : 'read');
    }
    const insertField = this.db.prepare(
      `INSERT INTO priority_field_ceiling (user_id, form_name, field_name, restriction)
       VALUES (?, ?, ?, ?)`,
    );
    if (!keepFields)
      for (const field of fields) {
        const form = field.form === '*' ? '*' : field.form.toUpperCase();
        const name = field.field.toUpperCase();
        if (form !== '*' && !/^[A-Z][A-Z0-9_]{0,40}$/.test(form)) continue;
        if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(name)) continue;
        const restriction = field.restriction === 'readonly' ? 'readonly' : 'hidden';
        insertField.run(userId, form, name, restriction);
      }
  }

  replacePriorityMenu(userId: string, login: string, entries: PriorityMenuEntry[]) {
    this.db
      .prepare(`INSERT INTO priority_menu_snapshots (user_id, login_key, entries)
      VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET
        login_key=excluded.login_key, entries=excluded.entries`)
      .run(userId, priorityLoginKey(login), JSON.stringify(entries));
  }

  screenChoices(user: UserRecord) {
    const rows = this.db
      .prepare('SELECT form,choice FROM priority_screen_choices WHERE user_id=? AND login_key=?')
      .all(user.id, priorityLoginKey(user.priorityLogin));
    return new Map(rows.map((row) => [String(row.form), String(row.choice)]));
  }

  setScreenChoices(user: UserRecord, forms: string[], action: 'block' | 'read' | 'reset') {
    const stmt = this.db.prepare(
      action === 'reset'
        ? 'DELETE FROM priority_screen_choices WHERE user_id=? AND login_key=? AND form=?'
        : 'INSERT OR REPLACE INTO priority_screen_choices(user_id, login_key, form, choice) VALUES(?,?,?,?)',
    );
    const login = priorityLoginKey(user.priorityLogin);
    for (const form of forms) {
      if (action === 'reset') stmt.run(user.id, login, form);
      else stmt.run(user.id, login, form, action);
    }
  }

  priorityMenuFor(user: UserRecord): PriorityMenuEntry[] {
    if (!user.formsKnown || !user.priorityLogin) return [];
    const row = this.db
      .prepare('SELECT entries FROM priority_menu_snapshots WHERE user_id=? AND login_key=?')
      .get(user.id, priorityLoginKey(user.priorityLogin)) as Row | undefined;
    return row ? (JSON.parse(String(row.entries)) as PriorityMenuEntry[]) : [];
  }

  replaceApiForms(names: readonly string[]) {
    this.db.prepare('DELETE FROM priority_api_forms').run();
    const insert = this.db.prepare(
      'INSERT INTO priority_api_forms (form_name, synced_at) VALUES (?, ?)',
    );
    const now = this.now();
    for (const name of names) {
      const form = name.toUpperCase();
      if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(form)) continue;
      insert.run(form, now);
    }
  }

  markLinkedUsersMissing(seenLogins: readonly string[]) {
    const seen = new Set(seenLogins.map((login) => priorityLoginKey(login)));
    const rows = this.db
      .prepare(
        "SELECT id, priority_login FROM users WHERE ceiling_enforced=1 AND priority_login <> ''",
      )
      .all() as Row[];
    for (const row of rows) {
      const login = String(row.priority_login ?? '');
      if (seen.has(priorityLoginKey(login))) continue;
      this.db
        .prepare(
          `UPDATE users
           SET sync_status='failed', forms_known=0, fields_known=0, synced_at=?, sync_detail=?
           WHERE id=?`,
        )
        .run(this.now(), 'Not in the latest Priority user list.', String(row.id));
      this.db.prepare('DELETE FROM priority_form_ceiling WHERE user_id=?').run(String(row.id));
      this.db.prepare('DELETE FROM priority_field_ceiling WHERE user_id=?').run(String(row.id));
    }
  }

  recordSync(input: {
    status: 'ok' | 'partial' | 'failed';
    detail: string;
    usersImported: number;
    coverageJson: string;
  }) {
    this.db
      .prepare(
        `INSERT INTO priority_sync (id, at, status, detail, users_imported, coverage_json)
         VALUES (1, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           at=excluded.at,
           status=excluded.status,
           detail=excluded.detail,
           users_imported=excluded.users_imported,
           coverage_json=excluded.coverage_json`,
      )
      .run(
        this.now(),
        input.status,
        input.detail.slice(0, 500),
        input.usersImported,
        input.coverageJson.slice(0, 4000),
      );
  }

  lastSync():
    | {
        at: number;
        status: string;
        detail: string;
        usersImported: number;
        coverageJson: string;
      }
    | undefined {
    const row = this.db.prepare('SELECT * FROM priority_sync WHERE id=1').get() as Row | undefined;
    if (!row) return undefined;
    return {
      at: Number(row.at),
      status: String(row.status),
      detail: String(row.detail ?? ''),
      usersImported: Number(row.users_imported ?? 0),
      coverageJson: String(row.coverage_json ?? ''),
    };
  }

  formCeilingFor(userId: string): { form: string; access: 'read' | 'write' }[] {
    return (
      this.db
        .prepare(
          'SELECT form_name, access FROM priority_form_ceiling WHERE user_id=? ORDER BY form_name',
        )
        .all(userId) as Row[]
    ).map((row) => ({
      form: String(row.form_name),
      access: row.access === 'write' ? 'write' : 'read',
    }));
  }

  fieldCeilingFor(userId: string): FieldCeiling[] {
    return (
      this.db
        .prepare(
          `SELECT form_name, field_name, restriction FROM priority_field_ceiling
           WHERE user_id=? ORDER BY form_name, field_name`,
        )
        .all(userId) as Row[]
    ).map((row) => ({
      form: String(row.form_name),
      field: String(row.field_name),
      restriction: row.restriction === 'readonly' ? 'readonly' : 'hidden',
    }));
  }

  apiFormNames(): string[] | null {
    const rows = this.db.prepare('SELECT form_name FROM priority_api_forms').all() as Row[];
    if (rows.length === 0) return null;
    return rows.map((row) => String(row.form_name));
  }

  tokenActivity(): Record<string, { active: number; lastUsedAt: number | null }> {
    const rows = this.db
      .prepare(
        `SELECT user_id, COUNT(*) AS active, MAX(last_used_at) AS last_used
         FROM api_tokens WHERE revoked_at IS NULL GROUP BY user_id`,
      )
      .all() as Row[];
    return Object.fromEntries(
      rows.map((row) => [
        String(row.user_id),
        {
          active: Number(row.active ?? 0),
          lastUsedAt: row.last_used == null ? null : Number(row.last_used),
        },
      ]),
    );
  }

  setRoleScreen(roleId: string, form: string, allowed: boolean) {
    if (!this.roleById(roleId)) throw new AuthzError(404, 'Role not found.');
    const value = form.trim().toUpperCase();
    if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(value)) {
      throw new AuthzError(400, 'שם המסך לא תקין.');
    }
    this.removeSubjectGrant('role', roleId, 'allow', 'entity', value);
    if (allowed) {
      this.grant({
        subjectType: 'role',
        subjectId: roleId,
        effect: 'allow',
        scope: 'entity',
        value,
      });
    }
  }

  setRoleField(roleId: string, form: string, field: string, hidden: boolean) {
    if (!this.roleById(roleId)) throw new AuthzError(404, 'Role not found.');
    const value = `${form.trim().toUpperCase()}.${field.trim().toUpperCase()}`;
    this.removeSubjectGrant('role', roleId, 'deny', 'field', value);
    if (hidden) {
      this.grant({
        subjectType: 'role',
        subjectId: roleId,
        effect: 'deny',
        scope: 'field',
        value,
      });
    }
  }

  deleteRole(roleId: string) {
    if (!this.roleById(roleId)) throw new AuthzError(404, 'Role not found.');
    this.db.prepare('DELETE FROM user_roles WHERE role_id=?').run(roleId);
    this.db
      .prepare("DELETE FROM permissions WHERE subject_type='role' AND subject_id=?")
      .run(roleId);
    this.db.prepare('DELETE FROM roles WHERE id=?').run(roleId);
  }

  private removeSubjectGrant(
    subjectType: 'role' | 'user',
    subjectId: string,
    effect: 'allow' | 'deny',
    scope: Grant['scope'],
    value: string,
  ) {
    this.db
      .prepare(
        `DELETE FROM permissions
         WHERE subject_type=? AND subject_id=? AND effect=? AND scope=? AND value=?`,
      )
      .run(subjectType, subjectId, effect, scope, value);
  }

  setScreen(userId: string, form: string, allowed: boolean) {
    this.requireUser(userId);
    const value = form.trim().toUpperCase();
    if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(value)) {
      throw new AuthzError(400, 'שם המסך לא תקין.');
    }
    if (allowed) {
      this.removeUserGrant(userId, 'deny', 'entity', value);
      this.grantOrKeep({
        subjectType: 'user',
        subjectId: userId,
        effect: 'allow',
        scope: 'entity',
        value,
      });
      this.ensureReadAccess(userId);
      return;
    }
    this.removeUserGrant(userId, 'allow', 'entity', value);
    this.grantOrKeep({
      subjectType: 'user',
      subjectId: userId,
      effect: 'deny',
      scope: 'entity',
      value,
    });
  }

  setFieldHidden(userId: string, form: string, field: string, hidden: boolean) {
    this.requireUser(userId);
    const screen = form.trim().toUpperCase();
    const column = field.trim().toUpperCase();
    if (screen !== '*' && !/^[A-Z][A-Z0-9_]{0,40}$/.test(screen)) {
      throw new AuthzError(400, 'שם המסך לא תקין.');
    }
    if (!/^[A-Z*][A-Z0-9_*]{1,40}$/.test(column)) {
      throw new AuthzError(400, 'שם העמודה לא תקין.');
    }
    const value = screen === '*' ? column : `${screen}.${column}`;
    const stored = normalizeStoredGrant(hidden ? 'deny' : 'allow', 'field', value).value;
    if (hidden) {
      this.removeUserGrant(userId, 'allow', 'field', stored);
      this.grantOrKeep({
        subjectType: 'user',
        subjectId: userId,
        effect: 'deny',
        scope: 'field',
        value: stored,
      });
      return;
    }
    const user = this.requireUser(userId);
    if (user.ceilingEnforced && ceilingHidesField(this.loadCeiling(user), stored)) {
      throw new AuthzError(400, 'פריוריטי כבר מגביל את העמודה הזו. אי אפשר להציג אותה כאן.');
    }
    this.removeUserGrant(userId, 'deny', 'field', stored);
    const roleHides = this.rolesForUser(userId).some((role) =>
      this.permissionsFor('role', role.id).some(
        (grant) => grant.effect === 'deny' && grant.scope === 'field' && grant.value === stored,
      ),
    );
    if (roleHides) {
      this.grantOrKeep({
        subjectType: 'user',
        subjectId: userId,
        effect: 'allow',
        scope: 'field',
        value: stored,
      });
    }
  }

  allowWithinCeiling(userId: string): number {
    const user = this.requireUser(userId);
    if (!user.ceilingEnforced || !user.formsKnown) {
      throw new AuthzError(400, 'קודם מעדכנים את האדם מפריוריטי.');
    }
    const api = new Set(this.apiFormNames() ?? []);
    let opened = 0;
    for (const form of this.formCeilingFor(userId)) {
      if (!form.form.endsWith('_SUBFORM') && (api.size === 0 || !api.has(form.form))) continue;
      this.setScreen(userId, form.form, true);
      opened += 1;
    }
    return opened;
  }

  copyAccess(fromId: string, toId: string): { copied: number; skipped: string[] } {
    if (fromId === toId) throw new AuthzError(400, 'בחרו אדם אחר.');
    this.requireUser(fromId);
    this.requireUser(toId);
    const skipped: string[] = [];
    let copied = 0;
    const sourceRoles = this.rolesForUser(fromId);
    const sourceIds = new Set(sourceRoles.map((role) => role.id));
    for (const role of this.rolesForUser(toId)) {
      if (!sourceIds.has(role.id)) this.setUserRole(toId, role.id, false);
    }
    for (const role of sourceRoles) {
      this.setUserRole(toId, role.id, true);
      copied += 1;
    }
    this.db.prepare("DELETE FROM permissions WHERE subject_type='user' AND subject_id=?").run(toId);
    for (const grant of this.permissionsFor('user', fromId)) {
      try {
        this.grant({
          subjectType: 'user',
          subjectId: toId,
          effect: grant.effect,
          scope: grant.scope,
          value: grant.value,
        });
        copied += 1;
      } catch (error) {
        if (error instanceof AuthzError && (error.status === 400 || error.status === 409)) {
          skipped.push(grant.value);
          continue;
        }
        throw error;
      }
    }
    return { copied, skipped };
  }

  private grantOrKeep(input: {
    subjectType: 'user';
    subjectId: string;
    effect: 'allow' | 'deny';
    scope: Grant['scope'];
    value: string;
  }) {
    try {
      this.grant(input);
    } catch (error) {
      if (error instanceof AuthzError && error.status === 409) return;
      throw error;
    }
  }

  private removeUserGrant(
    userId: string,
    effect: 'allow' | 'deny',
    scope: Grant['scope'],
    value: string,
  ) {
    this.db
      .prepare(
        `DELETE FROM permissions
         WHERE subject_type='user' AND subject_id=? AND effect=? AND scope=? AND value=?`,
      )
      .run(userId, effect, scope, value);
  }

  private ensureReadAccess(userId: string) {
    const own = this.permissionsFor('user', userId);
    if (
      own.some(
        (grant) => grant.effect === 'deny' && grant.scope === 'access' && grant.value === 'read',
      )
    ) {
      return;
    }
    const grants = [
      ...this.rolesForUser(userId).flatMap((role) => this.permissionsFor('role', role.id)),
      ...own,
    ];
    if (
      grants.some(
        (grant) => grant.effect === 'allow' && grant.scope === 'access' && grant.value === 'read',
      )
    ) {
      return;
    }
    this.grantOrKeep({
      subjectType: 'user',
      subjectId: userId,
      effect: 'allow',
      scope: 'access',
      value: 'read',
    });
  }

  private assertWithinCeiling(userId: string, grant: Grant) {
    const user = this.requireUser(userId);
    if (!user.ceilingEnforced) return;
    const ceiling = this.loadCeiling(user);
    if (grant.scope === 'entity') {
      if (grant.value === '*') {
        throw new AuthzError(400, 'אי אפשר לשמור סימון כוכבית למסך. פתחו כל מסך בשמו.');
      }
      const blocked = ceilingDecision(
        ceiling,
        grant.value,
        'read',
        false,
        false,
        this.manualScreensFor(user),
      );
      if (blocked) {
        throw new AuthzError(400, 'המסך הזה סגור לאדם הזה בפריוריטי, אי אפשר לפתוח אותו כאן.');
      }
    }
    if (grant.scope === 'field') {
      if (grant.value === 'sensitive-cost-price' && ceilingBlocksPreset(ceiling)) {
        throw new AuthzError(400, 'פריוריטי כבר מסתיר עמודת מחיר או עלות. אי אפשר להציג אותה כאן.');
      }
      if (ceilingHidesField(ceiling, grant.value)) {
        throw new AuthzError(400, 'פריוריטי כבר מגביל את העמודה הזו. אי אפשר להציג אותה כאן.');
      }
    }
    if (grant.scope === 'print' && grant.value !== '*') {
      const blocked = ceilingDecision(
        ceiling,
        grant.value,
        'read',
        false,
        false,
        this.manualScreensFor(user),
      );
      if (blocked) {
        throw new AuthzError(400, 'אפשר להדפיס רק מסך שהאדם יכול לפתוח בפריוריטי.');
      }
    }
  }

  /** Drop every active token. Used when a link or promotion would let an old token do more. */
  private revokeUserTokens(userId: string): number {
    const result = this.db
      .prepare('UPDATE api_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL')
      .run(this.now(), userId);
    return Number(result.changes);
  }

  /**
   * Logins that differ only by case cannot both stay linked. Neither row is
   * kept: a guessed survivor would be the wrong person. Both become unlinked.
   */
  private separateCaseCollisions() {
    const rows = this.db
      .prepare("SELECT id, username, priority_login FROM users WHERE priority_login <> ''")
      .all() as Row[];
    const groups = new Map<string, Row[]>();
    for (const row of rows) {
      const key = priorityLoginKey(String(row.priority_login ?? ''));
      if (!key) continue;
      const list = groups.get(key) ?? [];
      list.push(row);
      groups.set(key, list);
    }
    for (const [key, group] of groups) {
      if (group.length === 1) {
        this.db
          .prepare('UPDATE users SET priority_login_key=? WHERE id=?')
          .run(key, String(group[0]?.id));
        continue;
      }
      const ids = group.map((row) => String(row.id));
      for (const row of group) {
        const id = String(row.id);
        this.db
          .prepare(
            `UPDATE users
             SET priority_login='', priority_login_key='', priority_user_id='',
                 ceiling_enforced=0, forms_known=0, fields_known=0, fields_stale=0,
                 sync_status='failed', sync_detail=?
             WHERE id=?`,
          )
          .run(
            'Two accounts were linked to the same Priority login aside from letter case. Both links were removed.',
            id,
          );
        const ceilings = this.db
          .prepare(
            "SELECT 1 AS n FROM sqlite_master WHERE type='table' AND name='priority_form_ceiling'",
          )
          .get();
        if (ceilings) {
          this.db.prepare('DELETE FROM priority_form_ceiling WHERE user_id=?').run(id);
          this.db.prepare('DELETE FROM priority_field_ceiling WHERE user_id=?').run(id);
        }
        this.revokeUserTokens(id);
      }
      this.insertAudit({
        userId: null,
        username: 'system',
        transport: 'system',
        kind: 'admin',
        name: 'priority_login_collision',
        arguments: { loginKey: key, userIds: ids },
        decision: 'deny',
        reason: 'priority_login_collision',
        status: 'ok',
        durationMs: 0,
        detail: 'case-only Priority login collision cleared both links',
      });
    }
  }

  private loadCeiling(user: UserRecord): PriorityCeiling {
    const forms = new Map<string, 'read' | 'write'>();
    for (const form of this.formCeilingFor(user.id)) forms.set(form.form, form.access);
    const names = this.apiFormNames();
    return {
      enforced: true,
      syncStatus: user.syncStatus,
      priorityLogin: user.priorityLogin,
      apiForms: names ? new Set(names) : null,
      forms,
      formsKnown: user.formsKnown,
      rowScopeUnverified: this.mirrorPriorityRead(),
      fields: this.fieldCeilingFor(user.id),
      fieldsKnown: user.fieldsKnown,
    };
  }

  private principalFor(user: UserRecord): Principal {
    const mirrorPriorityRead = this.mirrorPriorityRead();
    const ceiling = user.ceilingEnforced ? this.loadCeiling(user) : undefined;
    if (ceiling && mirrorPriorityRead) {
      // Never add forms to the imported ceiling. A local read only clears a block.
      const filtered = new Map(ceiling.forms);
      for (const [form, choice] of this.screenChoices(user)) {
        if (choice === 'block') filtered.delete(form);
      }
      ceiling.forms = filtered;
      if (!user.priorityActive || this.lastSync()?.status === 'failed')
        ceiling.syncStatus = 'failed';
      if (user.fieldsStale) ceiling.fieldsKnown = false;
    }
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
      priorityLogin: user.priorityLogin,
      ceiling,
      mirrorPriorityRead,
      strictUnlinked: !user.ceilingEnforced,
      allowUnknownFields: !mirrorPriorityRead && this.allowUnknownFields(),
      manualPermissions: !mirrorPriorityRead && this.manualPermissions(),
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
    const status = String(row.sync_status ?? 'legacy');
    const syncStatus =
      status === 'never' || status === 'failed' || status === 'partial' || status === 'ok'
        ? status
        : 'legacy';
    return {
      id: String(row.id),
      username: String(row.username),
      displayName: String(row.display_name ?? ''),
      isAdmin: Number(row.is_admin) === 1,
      disabled: Number(row.disabled) === 1,
      hasPassword: row.password_hash != null && String(row.password_hash) !== '',
      createdAt: Number(row.created_at),
      priorityLogin: String(row.priority_login ?? ''),
      priorityUserId: String(row.priority_user_id ?? ''),
      ceilingEnforced: Number(row.ceiling_enforced ?? 0) === 1,
      syncStatus,
      syncedAt: row.synced_at == null ? null : Number(row.synced_at),
      syncDetail: String(row.sync_detail ?? ''),
      formsKnown: Number(row.forms_known ?? 0) === 1,
      fieldsKnown: Number(row.fields_known ?? 0) === 1,
      fieldsStale: Number(row.fields_stale ?? 0) === 1,
      priorityActive: Number(row.priority_active ?? 1) === 1,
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

function parseForms(value: unknown): { form: string; access: 'read' | 'write' }[] {
  if (typeof value !== 'string') return [];
  try {
    const parsed = JSON.parse(value) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.flatMap((item) => {
      if (!item || typeof item !== 'object') return [];
      const form = String((item as { form?: unknown }).form ?? '').toUpperCase();
      const access = (item as { access?: unknown }).access === 'write' ? 'write' : 'read';
      if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(form)) return [];
      return [{ form, access }];
    });
  } catch {
    return [];
  }
}

function parseFields(value: unknown): FieldCeiling[] {
  if (typeof value !== 'string') return [];
  try {
    const parsed = JSON.parse(value) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.flatMap((item) => {
      if (!item || typeof item !== 'object') return [];
      const form = String((item as { form?: unknown }).form ?? '').toUpperCase();
      const field = String((item as { field?: unknown }).field ?? '').toUpperCase();
      const restriction =
        (item as { restriction?: unknown }).restriction === 'readonly' ? 'readonly' : 'hidden';
      if (form !== '*' && !/^[A-Z][A-Z0-9_]{0,40}$/.test(form)) return [];
      if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(field)) return [];
      return [{ form, field, restriction }];
    });
  } catch {
    return [];
  }
}

function cleanPriorityLogin(value: string): string {
  const trimmed = normalizeText(value).trim();
  if ([...trimmed].length < 1 || [...trimmed].length > 64) return '';
  if (FORBIDDEN_TEXT.test(trimmed) || BLANK_LOOKALIKES.test(trimmed)) return '';
  return trimmed;
}

function usernameForLogin(login: string): string {
  if (USERNAME.test(login)) return login;
  let mapped = '';
  for (const char of login) {
    mapped += /[a-zA-Z0-9_.-]/.test(char) ? char : '_';
    if (mapped.length >= 64) break;
  }
  while (mapped.startsWith('_')) mapped = mapped.slice(1);
  while (mapped.endsWith('_')) mapped = mapped.slice(0, -1);
  if (USERNAME.test(mapped)) return mapped;
  return `u_${hashToken(login).slice(0, 16)}`;
}

function safeDisplay(value: string, fallback: string): string {
  try {
    return requireLabel(value, 'Display name');
  } catch {
    try {
      return requireLabel(fallback, 'Display name');
    } catch {
      return 'User';
    }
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
