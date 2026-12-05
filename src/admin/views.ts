import { catalogSummary } from '../authz/catalog.js';
import type {
  AuditRecord,
  PermissionRecord,
  RoleRecord,
  TokenRecord,
  UserRecord,
} from '../authz/store.js';

const NOTICES: Record<string, string> = {
  saved: 'Saved.',
  created: 'Created.',
  revoked: 'Token revoked.',
  'user-created': 'User created.',
};

export function esc(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function notice(code: string | undefined): string {
  if (!code || !NOTICES[code]) return '';
  return `<p class="ok">${esc(NOTICES[code])}</p>`;
}

export function page(title: string, body: string) {
  return `<!doctype html><html lang="en" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="strict-origin"><title>${esc(title)}</title><link rel="stylesheet" href="/assets/app.css"></head><body>${body}</body></html>`;
}

function link(href: string, label: string, current?: string) {
  const aria = current === href ? ' aria-current="page"' : '';
  return `<a href="${href}"${aria}>${esc(label)}</a>`;
}

export function shell(
  title: string,
  body: string,
  session: { username: string; csrf: string },
  current: string,
  flash?: string,
) {
  const nav = `<div class="shell"><aside><strong>Priority MCP</strong><p class="muted he" lang="he">ניהול משתמשים והרשאות</p><nav>
      ${link('/', 'Overview', current)}
      ${link('/users', 'Users', current)}
      ${link('/roles', 'Roles', current)}
      ${link('/audit', 'Audit log', current)}
    </nav><p class="muted">Default deny. The Priority API user stays on this server.</p></aside>
    <main><div class="actions"><span class="muted">${esc(session.username)}</span>
      <form method="post" action="/logout"><input type="hidden" name="csrf" value="${esc(session.csrf)}"><button class="secondary" type="submit">Sign out</button></form>
    </div>${notice(flash)}${body}</main></div>`;
  return `<!doctype html><html lang="en" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="strict-origin"><title>${esc(title)}</title><link rel="stylesheet" href="/assets/app.css"></head><body>${nav}</body></html>`;
}

export function loginPage(csrf: string, error?: string) {
  return page(
    'Admin sign in',
    `<main class="login"><h1>Admin sign in</h1><p class="muted he" lang="he">כניסה לניהול ההרשאות של שרת Priority MCP</p>
    ${error ? `<p class="error">${esc(error)}</p>` : ''}
    <form method="post" action="/login"><input type="hidden" name="csrf" value="${esc(csrf)}">
      <p><label>Username</label><input name="username" autocomplete="username" required></p>
      <p><label>Password</label><input name="password" type="password" autocomplete="current-password" required></p>
      <button type="submit">Sign in</button>
    </form>
    <p class="muted">This password is only for the admin UI. It is not the Priority API user.</p></main>`,
  );
}

export function dashboard(
  session: { username: string; csrf: string },
  counts: { users: number; tokens: number; admins: number },
  recent: AuditRecord[],
  flash?: string,
) {
  return shell(
    'Overview',
    `<h1>Permissions</h1><p class="muted">HTTP clients use a per-user token. stdio uses <span class="ltr">PRIORITY_AUTHZ_STDIO_USER</span>. <span class="ltr">PRIORITY_READ_ONLY</span>, dry-run, and approval codes still apply after a grant.</p>
    <div class="row">
      <div class="card"><h2>Users</h2><p>${counts.users}</p></div>
      <div class="card"><h2>Active tokens</h2><p>${counts.tokens}</p></div>
      <div class="card"><h2>Admins</h2><p>${counts.admins}</p></div>
    </div>
    <section class="card"><h2>Recent audit</h2>${auditTable(recent)}</section>`,
    session,
    '/',
    flash,
  );
}

export function usersPage(
  session: { username: string; csrf: string },
  users: UserRecord[],
  flash?: string,
) {
  const rows = users
    .map(
      (user) => `<tr><td><a href="/users/${esc(user.id)}">${esc(user.username)}</a></td>
        <td>${esc(user.displayName)}</td>
        <td>${user.isAdmin ? '<span class="badge">admin</span>' : ''}</td>
        <td>${user.disabled ? '<span class="badge off">disabled</span>' : '<span class="badge">active</span>'}</td></tr>`,
    )
    .join('');
  return shell(
    'Users',
    `<h1>Users</h1>
    <section class="card"><h2>New user</h2>
      <form method="post" action="/users"><input type="hidden" name="csrf" value="${esc(session.csrf)}">
        <div class="row"><p><label>Username</label><input name="username" required></p>
        <p><label>Display name</label><input name="displayName"></p>
        <p><label>Admin password</label><input name="password" type="password" autocomplete="new-password"></p></div>
        <label><input type="checkbox" name="isAdmin" value="1"> Can sign in to this admin UI</label>
        <p class="actions"><button type="submit">Create user</button></p>
        <p class="muted">Leave the password empty for an MCP-only user. Admin sign-in needs 16 or more characters. MCP access is a separate token.</p>
      </form>
    </section>
    <section class="card"><table><thead><tr><th>Username</th><th>Name</th><th></th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="4">No users yet.</td></tr>'}</tbody></table></section>`,
    session,
    '/users',
    flash,
  );
}

export function userPage(
  session: { username: string; csrf: string },
  user: UserRecord,
  roles: RoleRecord[],
  allRoles: RoleRecord[],
  permissions: PermissionRecord[],
  tokens: TokenRecord[],
  picker: GrantPicker,
  issuedToken?: string,
  flash?: string,
  error?: string,
) {
  const assigned = new Set(roles.map((role) => role.id));
  const roleRows = allRoles
    .map((role) => {
      const on = assigned.has(role.id);
      return `<form method="post" action="/users/${esc(user.id)}/roles" class="actions">
        <input type="hidden" name="csrf" value="${esc(session.csrf)}">
        <input type="hidden" name="roleId" value="${esc(role.id)}">
        <input type="hidden" name="assigned" value="${on ? '0' : '1'}">
        <span>${esc(role.name)}</span>
        <button class="secondary" type="submit">${on ? 'Remove' : 'Assign'}</button>
      </form>`;
    })
    .join('');
  const permRows = permissions
    .map(
      (
        perm,
      ) => `<tr><td>${esc(perm.effect)}</td><td>${esc(perm.scope)}</td><td class="ltr">${esc(perm.value)}</td>
        <td><form method="post" action="/permissions/${perm.id}/delete"><input type="hidden" name="csrf" value="${esc(session.csrf)}"><button class="secondary" type="submit">Remove</button></form></td></tr>`,
    )
    .join('');
  const tokenRows = tokens
    .map(
      (token) => `<tr><td>${esc(token.label)}</td><td class="ltr">${esc(token.prefix)}…</td>
        <td class="ltr">${token.expiresAt ? esc(new Date(token.expiresAt).toISOString()) : 'none'}</td>
        <td>${token.revokedAt ? '<span class="badge off">revoked</span>' : '<span class="badge">active</span>'}</td>
        <td>${
          token.revokedAt
            ? ''
            : `<form method="post" action="/tokens/${esc(token.id)}/revoke"><input type="hidden" name="csrf" value="${esc(session.csrf)}"><button class="warn" type="submit">Revoke</button></form>`
        }</td></tr>`,
    )
    .join('');
  return shell(
    user.username,
    `<p><a href="/users">Users</a></p><h1>${esc(user.username)}</h1>
    <p>${esc(user.displayName)} ${user.disabled ? '<span class="badge off">disabled</span>' : '<span class="badge">active</span>'} ${user.isAdmin ? '<span class="badge">admin</span>' : ''}</p>
    ${error ? `<p class="error">${esc(error)}</p>` : ''}
    ${
      issuedToken
        ? `<section class="card"><h2>Copy this token now</h2><p>It is stored only as a hash and will not be shown again.</p><p class="token ltr">${esc(issuedToken)}</p><p class="muted">Send it as <span class="ltr">Authorization: Bearer …</span></p></section>`
        : ''
    }
    <section class="card"><h2>Account</h2>
      <form method="post" action="/users/${esc(user.id)}/state" class="actions">
        <input type="hidden" name="csrf" value="${esc(session.csrf)}">
        <input type="hidden" name="disabled" value="${user.disabled ? '0' : '1'}">
        <button class="secondary" type="submit">${user.disabled ? 'Enable user' : 'Disable user'}</button>
      </form>
      <form method="post" action="/users/${esc(user.id)}/admin">
        <input type="hidden" name="csrf" value="${esc(session.csrf)}">
        <label><input type="checkbox" name="isAdmin" value="1" ${user.isAdmin ? 'checked' : ''}> Admin UI access</label>
        <p><label>New password (required when turning admin on without one)</label><input name="password" type="password" autocomplete="new-password"></p>
        <button type="submit">Save admin access</button>
      </form>
    </section>
    <section class="card"><h2>Roles</h2>${roleRows || '<p class="muted">No roles yet. Create one first.</p>'}</section>
    <section class="card"><h2>User overrides</h2><p class="muted">These replace role grants for the same scope and value. An explicit deny wins over an allow.</p>
      ${permissionForm(session.csrf, `/users/${user.id}/permissions`, picker)}
      <table><thead><tr><th>Effect</th><th>Scope</th><th>Value</th><th></th></tr></thead><tbody>${permRows || '<tr><td colspan="4">No overrides.</td></tr>'}</tbody></table>
    </section>
    <section class="card"><h2>API tokens</h2>
      <form method="post" action="/users/${esc(user.id)}/tokens">
        <input type="hidden" name="csrf" value="${esc(session.csrf)}">
        <div class="row"><p><label>Label</label><input name="label" required></p>
        <p><label>Expires in days (empty = no expiry)</label><input name="days" inputmode="numeric"></p></div>
        <button type="submit">Issue token</button>
      </form>
      <table><thead><tr><th>Label</th><th>Prefix</th><th>Expires</th><th></th><th></th></tr></thead><tbody>${tokenRows || '<tr><td colspan="5">No tokens.</td></tr>'}</tbody></table>
    </section>
    ${catalogDetails()}`,
    session,
    '/users',
    flash,
  );
}

export function rolesPage(
  session: { username: string; csrf: string },
  roles: RoleRecord[],
  flash?: string,
  error?: string,
) {
  const rows = roles
    .map(
      (role) =>
        `<tr><td><a href="/roles/${esc(role.id)}">${esc(role.name)}</a></td><td>${esc(role.description)}</td></tr>`,
    )
    .join('');
  return shell(
    'Roles',
    `<h1>Roles</h1>${error ? `<p class="error">${esc(error)}</p>` : ''}
    <section class="card"><h2>New role</h2>
      <form method="post" action="/roles"><input type="hidden" name="csrf" value="${esc(session.csrf)}">
        <div class="row"><p><label>Name</label><input name="name" required></p>
        <p><label>Description</label><input name="description"></p></div>
        <button type="submit">Create role</button>
      </form>
    </section>
    <section class="card"><table><thead><tr><th>Role</th><th>Description</th></tr></thead><tbody>${rows || '<tr><td colspan="2">No roles yet.</td></tr>'}</tbody></table></section>`,
    session,
    '/roles',
    flash,
  );
}

export function rolePage(
  session: { username: string; csrf: string },
  role: RoleRecord,
  permissions: PermissionRecord[],
  picker: GrantPicker,
  flash?: string,
  error?: string,
) {
  const rows = permissions
    .map(
      (
        perm,
      ) => `<tr><td>${esc(perm.effect)}</td><td>${esc(perm.scope)}</td><td class="ltr">${esc(perm.value)}</td>
        <td><form method="post" action="/permissions/${perm.id}/delete"><input type="hidden" name="csrf" value="${esc(session.csrf)}"><button class="secondary" type="submit">Remove</button></form></td></tr>`,
    )
    .join('');
  return shell(
    role.name,
    `<p><a href="/roles">Roles</a></p><h1>${esc(role.name)}</h1><p class="muted">${esc(role.description)}</p>
    ${error ? `<p class="error">${esc(error)}</p>` : ''}
    <section class="card"><h2>Grants</h2>
      <p class="muted">Access levels: read, write, irreversible, accounting, import. Generic tools such as <span class="ltr">priority_query</span> also need an entity allow (<span class="ltr">CUSTOMERS</span> or <span class="ltr">*</span>). Field pattern <span class="ltr">sensitive-cost-price</span> hides price and cost values.</p>
      ${permissionForm(session.csrf, `/roles/${role.id}/permissions`, picker)}
      <table><thead><tr><th>Effect</th><th>Scope</th><th>Value</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="4">No grants. Members of this role are denied everything.</td></tr>'}</tbody></table>
    </section>
    ${catalogDetails()}`,
    session,
    '/roles',
    flash,
  );
}

export function auditPage(
  session: { username: string; csrf: string },
  rows: AuditRecord[],
  filter: { username: string; name: string; decision: string },
  flash?: string,
) {
  return shell(
    'Audit log',
    `<h1>Audit log</h1><p class="muted">Append-only. Arguments are stored with secrets removed.</p>
    <form method="get" action="/audit" class="row">
      <p><label>Username</label><input name="username" value="${esc(filter.username)}"></p>
      <p><label>Tool or action</label><input name="name" value="${esc(filter.name)}" class="ltr"></p>
      <p><label>Decision</label><select name="decision"><option value="">any</option>
        <option value="allow" ${filter.decision === 'allow' ? 'selected' : ''}>allow</option>
        <option value="deny" ${filter.decision === 'deny' ? 'selected' : ''}>deny</option></select></p>
      <p class="actions"><button type="submit">Filter</button></p>
    </form>
    <section class="card">${auditTable(rows)}</section>`,
    session,
    '/audit',
    flash,
  );
}

export interface GrantPicker {
  forms: string[];
  fields: string[];
  fieldsFor?: string;
  fieldNote?: string;
}

function permissionForm(csrf: string, action: string, picker: GrantPicker) {
  const forms = picker.forms.map((form) => `<option value="${esc(form)}"></option>`).join('');
  const fields = picker.fields
    .map((field) => {
      const value = picker.fieldsFor ? `${picker.fieldsFor}.${field}` : field;
      return `<option value="${esc(value)}"></option>`;
    })
    .join('');
  return `<form method="get" class="row">
      <p><label>Screen to look up</label><input name="fieldsFor" class="ltr" list="known-forms" value="${esc(picker.fieldsFor ?? '')}" placeholder="LOGPART"></p>
      <p class="actions"><button class="secondary" type="submit">Show fields</button></p>
    </form>
    ${picker.fieldNote ? `<p class="muted">${esc(picker.fieldNote)}</p>` : ''}
    <form method="post" action="${esc(action)}">
    <input type="hidden" name="csrf" value="${esc(csrf)}">
    <div class="row">
      <p><label>Effect</label><select name="effect"><option value="allow">allow</option><option value="deny">deny</option></select></p>
      <p><label>Scope</label><select name="scope"><option value="entity">screen / form</option><option value="field">field</option><option value="print">print</option><option value="access">access level</option><option value="tool">tool</option></select></p>
      <p><label>Value</label><input name="value" class="ltr" list="grant-values" required placeholder="CUSTOMERS, LOGPART.PRICE, read"></p>
    </div>
    <datalist id="known-forms">${forms}</datalist>
    <datalist id="grant-values">${forms}${fields}<option value="*"></option><option value="read"></option><option value="write"></option><option value="irreversible"></option><option value="accounting"></option><option value="import"></option><option value="*PRICE"></option><option value="sensitive-cost-price"></option></datalist>
    <button type="submit">Add permission</button>
    <p class="muted">A screen grant is the form or expanded subform (CUSTOMERS, PARTBALANCE_SUBFORM). A field grant is global (*PRICE) or one screen (LOGPART.PRICE). Every tool that reads a screen needs that screen granted. Line subforms are separate grants.</p>
  </form>`;
}

function auditTable(rows: AuditRecord[]) {
  const body = rows
    .map(
      (
        row,
      ) => `<tr><td class="ltr">${esc(new Date(row.at).toISOString())}</td><td>${esc(row.username)}</td>
        <td class="ltr">${esc(row.name)}</td><td>${esc(row.decision)}</td><td>${esc(row.status)}</td><td>${esc(row.reason)}</td>
        <td class="ltr">${esc(row.argumentsJson.slice(0, 240))}</td></tr>`,
    )
    .join('');
  return `<div class="scroll"><table><thead><tr><th>When</th><th>User</th><th>Name</th><th>Decision</th><th>Status</th><th>Reason</th><th>Arguments</th></tr></thead><tbody>${body || '<tr><td colspan="7">No events.</td></tr>'}</tbody></table></div>`;
}

function catalogDetails() {
  const rows = catalogSummary()
    .map(
      (tool) =>
        `<tr><td class="ltr">${esc(tool.name)}</td><td>${esc(tool.operation)}</td><td>${esc(tool.category)}</td><td>${tool.entityScoped ? 'entity' : ''}</td></tr>`,
    )
    .join('');
  return `<details class="card"><summary>Tool catalog</summary><table><thead><tr><th>Tool</th><th>Operation</th><th>Category</th><th></th></tr></thead><tbody>${rows}</tbody></table></details>`;
}
