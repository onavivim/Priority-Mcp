/** One grant. User grants replace role grants for the same scope and value. */
export interface Grant {
  effect: 'allow' | 'deny';
  scope: 'tool' | 'access' | 'entity' | 'field' | 'print';
  value: string;
}

export interface Principal {
  id: string;
  username: string;
  displayName: string;
  isAdmin: boolean;
  disabled: boolean;
  roleGrants: Grant[];
  userGrants: Grant[];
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
