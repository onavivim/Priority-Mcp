/** One grant. User grants replace role grants for the same scope and value. */
export type PriorityMenuType = 'M' | 'F' | 'P' | 'R';

export interface PriorityMenuEntry {
  code: string;
  type: PriorityMenuType;
  title: string;
  parent: string;
  parentType: PriorityMenuType;
  access: 'read' | 'write';
}

export interface Grant {
  effect: 'allow' | 'deny';
  scope: 'tool' | 'access' | 'entity' | 'field' | 'print';
  value: string;
}

/** How much of a Priority user's own access was read over OData. */
export type CeilingSyncStatus = 'legacy' | 'never' | 'failed' | 'partial' | 'ok';

export interface FormCeiling {
  form: string;
  /** `write` includes reading. */
  access: 'read' | 'write';
}

export interface FieldCeiling {
  /** `*` when the restriction is not tied to one screen. */
  form: string;
  field: string;
  restriction: 'hidden' | 'readonly';
}

/**
 * What this person may do in Priority. The MCP treats it as a ceiling:
 * an admin allow cannot widen it. Missing when the user was never linked.
 */
export interface PriorityCeiling {
  rowScopeUnverified?: boolean;
  enforced: boolean;
  syncStatus: CeilingSyncStatus;
  priorityLogin: string;
  /** Entity sets from the OData service document. Null when that list was not read. */
  apiForms: ReadonlySet<string> | null;
  forms: ReadonlyMap<string, 'read' | 'write'>;
  /** False when no privilege form could be read. Every screen then stays denied. */
  formsKnown: boolean;
  fields: readonly FieldCeiling[];
  /**
   * False when a column-privilege form was not readable. True when it was read,
   * including a successful empty list (no Priority column hides).
   */
  fieldsKnown: boolean;
}

export interface Principal {
  id: string;
  username: string;
  displayName: string;
  isAdmin: boolean;
  disabled: boolean;
  roleGrants: Grant[];
  userGrants: Grant[];
  /** Priority login this token acts for. Empty when the user was never linked. */
  priorityLogin?: string;
  /** Set only when this user is bound to a Priority login. Legacy users omit it. */
  ceiling?: PriorityCeiling;
  /**
   * Non-admin who was never linked to a Priority user. Strict mode denies their
   * MCP calls until an admin links them. Omitted on principals built in tests.
   */
  strictUnlinked?: boolean;
  /**
   * Server-wide. When true, a person whose column list was never read is treated
   * as having no Priority column hides. Local grants and the form ceiling still apply.
   * Omitted means off.
   */
  allowUnknownFields?: boolean;
  /**
   * Server-wide. When true, a linked person whose screen list was never imported
   * is limited by explicit admin grants instead of that missing list.
   * Omitted means off.
   */
  manualPermissions?: boolean;
  mirrorPriorityRead?: boolean;
}

export interface Decision {
  allow: boolean;
  /** Stable code: allow, default_deny, tool_denied, access_denied, entity_denied, entity_required, user_disabled. */
  reason: string;
  detail?: string;
}

export type AccessOperation = 'read' | 'write' | 'irreversible';
export type AccessCategory = 'general' | 'accounting' | 'import';

export interface ToolClass {
  name: string;
  known: boolean;
  operation: AccessOperation;
  category: AccessCategory;
  /** Generic OData tools: the call must name an allowed entity. */
  entityScoped: boolean;
  entityFields: string[];
  /** Curated tools: an entity deny on any of these forms blocks the tool. */
  requiredForms: string[];
}

export interface AuditInput {
  userId: string | null;
  username: string;
  transport: string;
  kind: string;
  name: string;
  arguments: unknown;
  decision: 'allow' | 'deny';
  reason: string;
  status: string;
  durationMs: number | null;
  detail?: string;
  /** Socket address, or the forwarded client only when the peer is a trusted proxy. */
  ip?: string;
  /** Priority login the action was for. Empty for system rows and unbound users. */
  priorityLogin?: string;
}

export class AuthzError extends Error {
  constructor(
    public readonly status: 400 | 401 | 403 | 404 | 409 | 429 | 500,
    message: string,
  ) {
    super(message);
    this.name = 'AuthzError';
  }
}
