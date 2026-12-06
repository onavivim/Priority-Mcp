import { catalogSummary } from '../authz/catalog.js';
import { effectiveGrants } from '../authz/evaluate.js';
import type {
  AuditRecord,
  PermissionRecord,
  RoleRecord,
  TokenRecord,
  UserRecord,
} from '../authz/store.js';
import type { Grant } from '../authz/types.js';
import {
  ACCESS_LEVELS,
  COMMON_FORMS,
  STARTERS,
  accessCopy,
  auditResult,
  auditWhat,
  describeOutcome,
  fieldChoice,
  formChoice,
  formLabel,
  humanizeTool,
} from './copy.js';

const NOTICES: Record<string, string> = {
  saved: 'Saved.',
  created: 'Role created. Choose what this role can do, or use a suggested setup.',
  revoked: 'Token revoked. Anything still using it can no longer connect.',
  'user-created': 'Person added. Give them a role, then issue a token and copy it once.',
  starter: 'Suggested setup saved. Permissions that were already there were left as they are.',
};

const KINDS = [
  {
    id: 'access',
    title: 'Kind of work',
    detail: 'Look up, change, accounting, import, or actions that cannot be undone.',
  },
  {
    id: 'entity',
    title: 'A Priority form',
    detail: 'Which screens they can open, such as Customers or Parts.',
  },
  {
    id: 'field',
    title: 'Hide a column',
    detail: 'Hide price, cost, or one column on a form.',
  },
  {
    id: 'print',
    title: 'Printing',
    detail:
      'Printed files are not filtered. Allow this only when a hidden column may appear on paper.',
  },
  {
    id: 'tool',
    title: 'One specific tool',
    detail: 'Most jobs do not need this. Use it to block one tool.',
  },
] as const;

export interface GrantPicker {
  forms: string[];
  fields: string[];
  fieldsFor?: string;
  fieldNote?: string;
  kind?: string;
  query?: string;
}

export interface ConfirmRequest {
  kind: string;
  id: string;
}

export function esc(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function text(value: unknown): string {
  return `<bdi dir="auto">${esc(value)}</bdi>`;
}

function notice(code: string | undefined): string {
  if (!code || !NOTICES[code]) return '';
  return `<p class="ok" role="status">${esc(NOTICES[code])}</p>`;
}

function csrfField(csrf: string): string {
  return `<input type="hidden" name="csrf" value="${esc(csrf)}">`;
}

function document(title: string, body: string): string {
  return `<!doctype html><html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="same-origin"><title>${esc(title)} · Priority access</title><link rel="stylesheet" href="/assets/app.css"></head><body><a class="skip" href="#main">Skip to content</a>${body}<script src="/assets/app.js"></script></body></html>`;
}

function link(href: string, label: string, current?: string) {
  const aria = current === href ? ' aria-current="page"' : '';
  return `<a href="${esc(href)}"${aria}>${esc(label)}</a>`;
}

export function shell(
  title: string,
  body: string,
  session: { username: string; csrf: string },
  current: string,
  flash?: string,
) {
  const nav = `<div class="shell"><aside><div class="brand">Priority access<span>Who can use company data</span></div><nav>
      ${link('/', 'Overview', current)}
      ${link('/users', 'People', current)}
      ${link('/roles', 'Roles', current)}
      ${link('/audit', 'Activity log', current)}
    </nav><p class="side-note">Nothing is allowed until you allow it. People get a token. The Priority password stays on this server.</p></aside>
    <main id="main"><div class="topbar"><span class="muted">${esc(session.username)}</span>
      <form method="post" action="/logout">${csrfField(session.csrf)}<button class="secondary" type="submit">Sign out</button></form>
    </div>${notice(flash)}${body}</main></div>`;
  return document(title, nav);
}

export function loginPage(csrf: string, error?: string) {
  return document(
    'Sign in',
    `<main class="login" id="main"><p class="brand">Priority access</p><h1>Sign in</h1>
    <p class="lede">Manage who can look up and change company data. This password is only for this page.</p>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    <form method="post" action="/login">${csrfField(csrf)}
      <p><label class="field" for="username">Username</label><input id="username" name="username" autocomplete="username" required></p>
      <p><label class="field" for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required></p>
      <button type="submit">Sign in</button>
    </form>
    <p class="muted">It is not the Priority connection, and it is not a person’s token.</p></main>`,
  );
}

export function errorPage(message: string, backHref: string) {
  return document(
    'Something needs attention',
    `<main class="login" id="main"><h1>Something needs attention</h1>
    <p class="error" role="alert">${esc(message)}</p>
    <p><a class="btn secondary" href="${esc(backHref)}">Back</a></p></main>`,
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
    `<h1>Overview</h1>
    <p class="lede">Decide what each job can do, give that job to a person, and copy their token once. People start with no access.</p>
    <div class="steps">
      <a class="step" href="/roles"><b>1 · Role</b>Create a job such as Warehouse or Accounting.</a>
      <a class="step" href="/roles"><b>2 · Permissions</b>Choose what that job can look up, change, and hide.</a>
      <a class="step" href="/users"><b>3 · Person</b>Add someone and give them the role.</a>
      <a class="step" href="/users"><b>4 · Token</b>Issue a token and copy it into their AI client.</a>
    </div>
    <div class="counts">
      <a class="card count" href="/users"><h2>People</h2><strong>${counts.users}</strong></a>
      <a class="card count" href="/users"><h2>Active tokens</h2><strong>${counts.tokens}</strong></a>
      <a class="card count" href="/users"><h2>Can open this page</h2><strong>${counts.admins}</strong></a>
    </div>
    <p class="muted">Allowing something here does not bypass read-only mode, a dry-run, or an approval code. Those still apply on the server.</p>
    <section class="card"><h2>Recent activity</h2>${auditTable(recent)}</section>`,
    session,
    '/',
    flash,
  );
}

export function usersPage(
  session: { username: string; csrf: string },
  users: UserRecord[],
  assignments: Record<string, string[]>,
  flash?: string,
  error?: string,
) {
  const rows = users
    .map((user) => {
      const roles = assignments[user.id] ?? [];
      return `<tr>
        <td data-label="Person"><a href="/users/${esc(user.id)}">${text(user.displayName || user.username)}</a>
          <div class="muted code">${esc(user.username)}</div></td>
        <td data-label="Roles">${roles.length ? roles.map((name) => text(name)).join(', ') : '<span class="muted">No role yet</span>'}</td>
        <td data-label="Status">${badges(user)}</td>
      </tr>`;
    })
    .join('');
  return shell(
    'People',
    `<h1>People</h1>
    <p class="lede">A person gets one or more roles, then a token for their AI client. The display name can be Hebrew or English. The username stays in Latin letters.</p>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    <section class="card"><h2>Add a person</h2>
      <p class="muted">Leave the password empty if they will only use a token. A password is for signing in to this page, and it needs 16 or more characters.</p>
      <form method="post" action="/users">${csrfField(session.csrf)}
        <div class="row">
          <p><label class="field" for="username">Username</label><input id="username" name="username" required autocomplete="off"></p>
          <p><label class="field" for="displayName">Display name</label><input id="displayName" name="displayName" autocomplete="off"></p>
          <p><label class="field" for="password">Password for this page</label><input id="password" name="password" type="password" autocomplete="new-password"></p>
        </div>
        <label class="choice"><input type="checkbox" name="isAdmin" value="1"><span><strong>Can sign in to this settings page</strong><small>Separate from what they can do in Priority.</small></span></label>
        <p class="actions"><button type="submit">Add person</button></p>
      </form>
    </section>
    <section class="card"><h2>Everyone</h2>
      ${
        rows
          ? `<table><thead><tr><th>Person</th><th>Roles</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table>`
          : '<p class="empty">No one yet. Add a person, give them a role, then issue a token.</p>'
      }
    </section>`,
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
  roleGrants: Grant[],
  issuedToken?: string,
  flash?: string,
  error?: string,
  confirm?: ConfirmRequest,
) {
  const path = `/users/${user.id}`;
  const outcome = describeOutcome(mergeGrants(roleGrants, permissions));
  return shell(
    user.displayName || user.username,
    `<p class="crumbs"><a href="/users">People</a></p>
    <h1>${text(user.displayName || user.username)}</h1>
    <div class="who"><span class="code">${esc(user.username)}</span>${badges(user)}</div>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    ${issuedBlock(issuedToken)}
    ${userConfirm(session.csrf, user, roles, permissions, tokens, confirm)}
    ${
      user.disabled
        ? '<section class="outcome"><h2>Disabled — cannot use any tool</h2><p>Their token does not work until you enable them. The permissions below are kept and apply again after that.</p></section>'
        : outcomeBlock(
            'What this person can do',
            'Roles and personal exceptions are combined. A personal exception replaces the role for that exact item. A block wins over an allow of the same item.',
            outcome,
          )
    }
    <section class="card"><h2>Roles</h2>
      <p class="muted">A role is a job. This person can have more than one. Removing a role does not delete the role, and it does not delete personal exceptions.</p>
      ${roleAssignment(session.csrf, user, roles, allRoles)}
    </section>
    <section class="card"><h2>Connection token</h2>
      <p class="muted">Paste the token into the AI client as a bearer token. It is shown once, then only a short prefix is kept. Anyone with the token can do what this person is allowed to do.</p>
      <form method="post" action="${esc(path)}/tokens">${csrfField(session.csrf)}
        <div class="row">
          <p><label class="field" for="label">What is this token for?</label><input id="label" name="label" required placeholder="Dana’s laptop"></p>
          <p><label class="field" for="days">Stop working after (days)</label><input id="days" name="days" inputmode="numeric" placeholder="Empty keeps it until you revoke it"></p>
        </div>
        <button type="submit">Issue token</button>
      </form>
      ${tokenTable(session.csrf, path, tokens)}
    </section>
    <section class="card"><h2>Personal exceptions</h2>
      <p class="muted">Use this when one person should differ from their role. An allow here replaces the role’s rule for that exact item, which is how you let one person see a column their role hides. A block here replaces the role’s allow for that exact item.</p>
      ${permissionBuilder(session.csrf, `${path}/permissions`, path, picker)}
      ${grantTable(path, permissions)}
    </section>
    <section class="card"><h2>This settings page</h2>
      <p class="muted">Signing in here is separate from Priority. Leave the password empty to keep the current one. Turning admin on with no password stored asks for a new password of 16 or more characters.</p>
      <form method="post" action="${esc(path)}/admin">${csrfField(session.csrf)}
        <label class="choice"><input type="checkbox" name="isAdmin" value="1" ${user.isAdmin ? 'checked' : ''}><span><strong>Can sign in to this settings page</strong><small>They will see every person, role, and token.</small></span></label>
        <p><label class="field" for="new-password">New password</label><input id="new-password" name="password" type="password" autocomplete="new-password"></p>
        <button type="submit">Save settings access</button>
      </form>
      ${
        user.disabled
          ? `<form method="post" action="${esc(path)}/state" class="actions">${csrfField(session.csrf)}<input type="hidden" name="disabled" value="0"><button class="secondary" type="submit">Enable person</button></form>`
          : `<p class="actions"><a class="btn warn" href="${esc(path)}?confirm=disable">Disable person</a></p>`
      }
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
  summaries: Record<string, string>,
  flash?: string,
  error?: string,
) {
  const rows = roles
    .map(
      (role) => `<tr>
        <td data-label="Role"><a href="/roles/${esc(role.id)}">${text(role.name)}</a></td>
        <td data-label="What they can do">${esc(summaries[role.id] ?? 'Nothing is allowed yet.')}</td>
        <td data-label="Description">${role.description ? text(role.description) : '<span class="muted">No description</span>'}</td>
      </tr>`,
    )
    .join('');
  return shell(
    'Roles',
    `<h1>Roles</h1>
    <p class="lede">A role is a job, such as Warehouse or Accounting. You choose what the job can do, then give it to people. The name can be Hebrew or English.</p>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    <section class="card"><h2>New role</h2>
      <form method="post" action="/roles">${csrfField(session.csrf)}
        <div class="row">
          <p><label class="field" for="name">Name</label><input id="name" name="name" required placeholder="Warehouse"></p>
          <p><label class="field" for="description">What this job is for</label><input id="description" name="description" placeholder="Looks up stock, cannot see prices"></p>
        </div>
        <p class="muted">1–64 characters: Hebrew or unaccented Latin letters, digits, spaces, hyphens, or underscores.</p>
        <button type="submit">Create role</button>
      </form>
    </section>
    <section class="card"><h2>Roles</h2>
      ${
        rows
          ? `<table><thead><tr><th>Role</th><th>What they can do</th><th>Description</th></tr></thead><tbody>${rows}</tbody></table>`
          : '<p class="empty">No roles yet. Create Warehouse or Accounting, then open it and choose what that job can do.</p>'
      }
    </section>`,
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
  confirm?: ConfirmRequest,
) {
  const path = `/roles/${role.id}`;
  const outcome = describeOutcome(permissions);
  return shell(
    role.name,
    `<p class="crumbs"><a href="/roles">Roles</a></p>
    <h1>${text(role.name)}</h1>
    <p class="lede">${role.description ? text(role.description) : 'No description yet.'}</p>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    ${grantConfirm(session.csrf, path, permissions, confirm)}
    ${outcomeBlock(
      'What people with this role can do',
      permissions.length === 0
        ? 'Nothing is allowed until you add a permission. A personal exception on one person replaces a rule here for that exact item.'
        : 'A personal exception on one person replaces a rule here for that exact item. A block wins over an allow of the same item.',
      outcome,
    )}
    ${starterBlock(session.csrf, path, permissions.length === 0)}
    <section class="card"><h2>Add a permission</h2>
      <p class="muted">Pick one kind, then one item. A block wins over an allow of the same item. Line lists, such as stock by warehouse, are separate from the form they sit on.</p>
      ${permissionBuilder(session.csrf, `${path}/permissions`, path, picker)}
    </section>
    <section class="card"><h2>Permissions on this role</h2>${grantTable(path, permissions)}</section>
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
    'Activity log',
    `<h1>Activity log</h1>
    <p class="lede">Who did what, and whether it was allowed. Rows are added and are not edited. Passwords and tokens are not stored.</p>
    <form method="get" action="/audit" class="row">
      <p><label class="field" for="filter-user">Person</label><input id="filter-user" name="username" value="${esc(filter.username)}"></p>
      <p><label class="field" for="filter-name">Tool or change</label><input id="filter-name" name="name" value="${esc(filter.name)}" class="ltr" placeholder="Leave blank for all"></p>
      <p><label class="field" for="filter-decision">Result</label><select id="filter-decision" name="decision">
        <option value="">Any</option>
        <option value="allow" ${filter.decision === 'allow' ? 'selected' : ''}>Allowed</option>
        <option value="deny" ${filter.decision === 'deny' ? 'selected' : ''}>Blocked</option>
      </select></p>
      <p class="actions"><button type="submit">Filter</button></p>
    </form>
    <section class="card">${auditTable(rows)}</section>`,
    session,
    '/audit',
    flash,
  );
}

function badges(user: UserRecord): string {
  const status = user.disabled
    ? '<span class="badge off">Disabled</span>'
    : '<span class="badge">Active</span>';
  const admin = user.isAdmin ? '<span class="badge">Can open this page</span>' : '';
  return `${status}${admin}`;
}

function issuedBlock(token: string | undefined): string {
  if (!token) return '';
  return `<section class="card"><h2>Copy this token now</h2>
    <p>This is the only time it is shown. It will not be shown again. Store it somewhere safe, then paste it into the AI client as <span class="code">Authorization: Bearer</span> followed by the token.</p>
    <p class="token" id="issued-token">${esc(token)}</p>
    <p class="actions"><button type="button" class="secondary" data-copy="issued-token">Copy token</button></p>
  </section>`;
}

function outcomeBlock(
  title: string,
  intro: string,
  outcome: ReturnType<typeof describeOutcome>,
): string {
  const can =
    outcome.can.length > 0
      ? `<ul>${outcome.can.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>`
      : '<p class="muted">Nothing is allowed yet.</p>';
  const cannot = `<ul>${outcome.cannot.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>`;
  const notes =
    outcome.notes.length > 0
      ? `<ul class="notes">${outcome.notes.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>`
      : '';
  return `<section class="outcome"><h2>${esc(title)}</h2><p>${esc(outcome.headline)}</p>
    <p class="muted">${esc(intro)}</p>
    <div class="split"><div><h3>Can</h3>${can}</div><div><h3>Cannot</h3>${cannot}</div></div>
    ${notes}</section>`;
}

function starterBlock(csrf: string, path: string, open: boolean): string {
  const cards = STARTERS.map(
    (pack) => `<form method="post" action="${esc(path)}/permissions" class="card">${csrfField(csrf)}
      <input type="hidden" name="starter" value="${esc(pack.id)}">
      <h3>${esc(pack.title)}</h3><p class="muted">${esc(pack.detail)}</p>
      <button type="submit">Use this setup</button></form>`,
  ).join('');
  if (open) {
    return `<section><h2>Start from a common job</h2><p class="muted">This adds the permissions that are not already on the role. You can remove any of them afterwards.</p><div class="starters">${cards}</div></section>`;
  }
  return `<details class="card"><summary>Suggested setups</summary><p class="muted">Adds only the permissions that are missing.</p><div class="starters">${cards}</div></details>`;
}

function roleAssignment(
  csrf: string,
  user: UserRecord,
  roles: RoleRecord[],
  allRoles: RoleRecord[],
): string {
  if (allRoles.length === 0) {
    return '<p class="empty">No roles yet. <a href="/roles">Create a role</a> first.</p>';
  }
  const assigned = new Set(roles.map((role) => role.id));
  return allRoles
    .map((role) => {
      const on = assigned.has(role.id);
      if (on) {
        return `<div class="choice"><span><strong>${text(role.name)}</strong><small>${role.description ? text(role.description) : 'Assigned'}</small></span>
          <a class="btn secondary" href="/users/${esc(user.id)}?confirm=role&amp;id=${esc(role.id)}">Remove</a></div>`;
      }
      return `<form method="post" action="/users/${esc(user.id)}/roles" class="choice">${csrfField(csrf)}
        <input type="hidden" name="roleId" value="${esc(role.id)}">
        <input type="hidden" name="assigned" value="1">
        <span><strong>${text(role.name)}</strong><small>${role.description ? text(role.description) : 'Not assigned'}</small></span>
        <button class="secondary" type="submit">Give this role</button></form>`;
    })
    .join('');
}

function tokenTable(csrf: string, path: string, tokens: TokenRecord[]): string {
  if (tokens.length === 0) {
    return '<p class="empty">No tokens yet. Issue one, copy it once, and send it to this person.</p>';
  }
  const rows = tokens
    .map((token) => {
      const when = token.expiresAt ? formatWhen(token.expiresAt) : 'Until you revoke it';
      const state = token.revokedAt
        ? '<span class="badge off">Revoked</span>'
        : '<span class="badge">Active</span>';
      const action = token.revokedAt
        ? ''
        : `<a class="btn warn" href="${esc(path)}?confirm=token&amp;id=${esc(token.id)}">Revoke</a>`;
      return `<tr>
        <td data-label="What it is for">${text(token.label)}</td>
        <td data-label="Starts with" class="code">${esc(token.prefix)}…</td>
        <td data-label="Stops">${esc(when)}</td>
        <td data-label="Status">${state}</td>
        <td data-label="">${action}</td>
      </tr>`;
    })
    .join('');
  return `<table><thead><tr><th>What it is for</th><th>Starts with</th><th>Stops</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function grantTable(path: string, permissions: PermissionRecord[]): string {
  if (permissions.length === 0) {
    return '<p class="empty">No permissions yet. Nothing is allowed until you add one.</p>';
  }
  const rows = permissions
    .map((perm) => {
      const described = describeGrant(perm);
      return `<tr>
        <td data-label="Permission"><strong>${esc(described.title)}</strong><div class="muted">${esc(described.detail)}</div></td>
        <td data-label="Stored as"><span class="code">${esc(perm.effect)} ${esc(perm.scope)} ${esc(perm.value)}</span></td>
        <td data-label=""><a class="btn secondary" href="${esc(path)}?confirm=grant&amp;id=${esc(String(perm.id))}">Remove</a></td>
      </tr>`;
    })
    .join('');
  return `<table><thead><tr><th>Permission</th><th>Stored as</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function permissionBuilder(
  csrf: string,
  action: string,
  pagePath: string,
  picker: GrantPicker,
): string {
  const kind = KINDS.some((item) => item.id === picker.kind) ? (picker.kind ?? '') : '';
  const nav = `<div class="kinds">${KINDS.map((item) => {
    const current = kind === item.id ? ' aria-current="page"' : '';
    return `<a href="${esc(pagePath)}?kind=${item.id}"${current}><strong>${esc(item.title)}</strong><span class="muted">${esc(item.detail)}</span></a>`;
  }).join('')}</div>`;
  if (!kind) {
    return `${nav}<p class="muted">Choose what you want to add. You do not need to type a Priority code from memory.</p>`;
  }
  return `${nav}${kindForm(csrf, action, pagePath, kind, picker)}`;
}

function kindForm(
  csrf: string,
  action: string,
  pagePath: string,
  kind: string,
  picker: GrantPicker,
): string {
  if (kind === 'access') {
    return `<form method="post" action="${esc(action)}">${csrfField(csrf)}
      <input type="hidden" name="scope" value="access">
      ${effectFields('allow')}
      <div class="choices" id="access-choices">${ACCESS_LEVELS.map(
        (
          level,
        ) => `<label class="choice${level.risk ? ' risk' : ''}" data-label="${esc(`${level.title} ${level.value}`)}">
          <input type="radio" name="value" value="${esc(level.value)}" required>
          <span><strong>${esc(level.title)}</strong><small>${esc(level.detail)} <span class="code">${esc(level.value)}</span></small>${level.risk ? '<small><span class="badge warn">Be careful</span></small>' : ''}</span>
        </label>`,
      ).join('')}</div>
      <p class="actions"><button type="submit">Add this permission</button> <a class="btn secondary" href="${esc(pagePath)}">Cancel</a></p>
    </form>`;
  }
  if (kind === 'entity' || kind === 'print')
    return recordPicker(csrf, action, pagePath, kind, picker);
  if (kind === 'field') return fieldPicker(csrf, action, pagePath, picker);
  return toolPicker(csrf, action, pagePath, picker);
}

function recordPicker(
  csrf: string,
  action: string,
  pagePath: string,
  kind: 'entity' | 'print',
  picker: GrantPicker,
): string {
  const query = picker.query ?? '';
  const matches = picker.forms.filter((form) => formMatches(form, query));
  const intro =
    kind === 'print'
      ? 'Printing is refused when a hidden column is on that form, unless you allow print for the form. The file is a finished document, so hidden columns are not removed from it.'
      : 'A form is a Priority screen, such as Customers. Tools that read a screen need that screen allowed. A line list, such as stock by warehouse, is its own form.';
  const choices = formChoices(matches, query, kind === 'entity');
  return `<p class="muted">${esc(intro)}</p>
    ${searchForm(pagePath, kind, 'Find a form', query, 'form-choices', 'Customers, parts, LOGPART')}
    <form method="post" action="${esc(action)}">${csrfField(csrf)}
      <input type="hidden" name="scope" value="${kind}">
      ${effectFields('allow')}
      ${choices}
      <p class="actions"><button type="submit">Add this permission</button> <a class="btn secondary" href="${esc(pagePath)}">Cancel</a></p>
    </form>
    ${customForm(csrf, action, kind, kind === 'print' ? 'Form code' : 'Form code not in the list', 'LOGPART')}`;
}

function fieldPicker(csrf: string, action: string, pagePath: string, picker: GrantPicker): string {
  const presets = [
    [
      'sensitive-cost-price',
      'All price and cost columns',
      'Hides price, cost, and cost quantity on every form.',
    ],
    ['*PRICE', 'Any column ending in PRICE', 'Hides PRICE, TOTPRICE, QPRICE, and similar names.'],
    ['*COST', 'Any column ending in COST', 'Hides COST, UCOST, and similar names.'],
    ['COSTQUANT', 'Cost quantity', 'Hides the COSTQUANT column on every form.'],
  ];
  const columns = picker.fields.filter((field) => !field.endsWith('_SUBFORM'));
  const scoped = picker.fieldsFor
    ? columns.map((field) => [
        `${picker.fieldsFor}.${field}`,
        fieldChoice(`${picker.fieldsFor}.${field}`),
      ])
    : [];
  const noteClass =
    picker.fieldNote && /not |fail|HTTP/i.test(picker.fieldNote) ? 'error' : 'muted';
  return `<p class="muted">Blocking a column hides it. Allowing a column does not reveal extra data by itself. On a person, an allow replaces the role’s block of that exact column.</p>
    <form method="get" action="${esc(pagePath)}" class="row">
      <input type="hidden" name="kind" value="field">
      <p><label class="field" for="fieldsFor">Look up columns on a form</label>
        <input id="fieldsFor" name="fieldsFor" class="ltr" list="known-forms" value="${esc(picker.fieldsFor ?? '')}" placeholder="LOGPART"></p>
      <p class="actions"><button class="secondary" type="submit">Show columns</button></p>
    </form>
    <datalist id="known-forms">${picker.forms.map((form) => `<option value="${esc(form)}">${esc(formChoice(form))}</option>`).join('')}</datalist>
    ${picker.fieldNote ? `<p class="${noteClass}">${esc(picker.fieldNote)}</p>` : ''}
    <form method="post" action="${esc(action)}">${csrfField(csrf)}
      <input type="hidden" name="scope" value="field">
      ${effectFields('deny')}
      <div class="choices" id="field-choices">
        ${presets
          .map(
            ([
              value,
              title,
              detail,
            ]) => `<label class="choice" data-label="${esc(`${title} ${value}`)}">
            <input type="radio" name="value" value="${esc(value)}" required>
            <span><strong>${esc(title)}</strong><small>${esc(detail)} <span class="code">${esc(value)}</span></small></span>
          </label>`,
          )
          .join('')}
        ${scoped
          .map(
            ([value, title]) => `<label class="choice" data-label="${esc(`${title} ${value}`)}">
            <input type="radio" name="value" value="${esc(value)}">
            <span><strong>${esc(title)}</strong><small>This form only.</small></span>
          </label>`,
          )
          .join('')}
      </div>
      <p class="actions"><button type="submit">Add this permission</button> <a class="btn secondary" href="${esc(pagePath)}">Cancel</a></p>
    </form>
    ${customForm(csrf, action, 'field', 'A column pattern not in the list', 'LOGPART.PRICE')}`;
}

function toolPicker(csrf: string, action: string, pagePath: string, picker: GrantPicker): string {
  const query = (picker.query ?? '').toLowerCase();
  const tools = catalogSummary().filter((tool) => {
    if (!query) return true;
    return `${tool.name} ${humanizeTool(tool.name)} ${tool.operation} ${tool.category}`
      .toLowerCase()
      .includes(query);
  });
  const choices =
    tools.length === 0
      ? '<p class="empty">No tools match. Try stock, customer, or priority_query.</p>'
      : `<div class="choices" id="tool-choices">${tools
          .map((tool) => {
            const needs =
              tool.operation === 'read'
                ? 'Looks up data.'
                : tool.operation === 'write'
                  ? 'Changes records.'
                  : 'Does something that cannot be undone.';
            const area =
              tool.category === 'accounting'
                ? ' Needs accounting tools.'
                : tool.category === 'import'
                  ? ' Needs import-file tools.'
                  : '';
            const named = tool.entityScoped ? ' The call must also name an allowed form.' : '';
            return `<label class="choice" data-label="${esc(`${humanizeTool(tool.name)} ${tool.name}`)}">
              <input type="radio" name="value" value="${esc(tool.name)}" required>
              <span><strong>${esc(humanizeTool(tool.name))}</strong><small>${esc(`${needs}${area}${named}`)} <span class="code">${esc(tool.name)}</span></small></span>
            </label>`;
          })
          .join('')}</div>`;
  return `<p class="muted">A named tool still needs the matching kind of work and the forms it uses. A block stops that tool even when the kind of work would allow it.</p>
    ${searchForm(pagePath, 'tool', 'Find a tool', picker.query ?? '', 'tool-choices', 'stock, customers, priority_query')}
    <form method="post" action="${esc(action)}">${csrfField(csrf)}
      <input type="hidden" name="scope" value="tool">
      ${effectFields('deny')}
      ${choices}
      <p class="actions"><button type="submit">Add this permission</button> <a class="btn secondary" href="${esc(pagePath)}">Cancel</a></p>
    </form>
    ${customForm(csrf, action, 'tool', 'Tool name', 'priority_query')}`;
}

function formChoices(matches: string[], query: string, includeStar: boolean): string {
  if (query && matches.length === 0) {
    return '<p class="empty">No forms match. Clear the search, or type a code in the box below.</p>';
  }
  const star = includeStar
    ? `<label class="choice risk" data-label="every form *">
        <input type="radio" name="value" value="*" required>
        <span><strong>Every form</strong><small>Current and future forms. Prefer naming the forms this job needs. <span class="code">*</span></small></span>
      </label>`
    : '';
  const common = new Set(COMMON_FORMS);
  const featured = query ? matches : matches.filter((form) => common.has(form));
  const rest = query ? [] : matches.filter((form) => !common.has(form));
  const shown = featured.length > 0 ? featured : matches;
  const more =
    featured.length > 0 && rest.length > 0
      ? `<details><summary>Other forms this server knows (${rest.length})</summary><div class="choices">${rest.map((form) => formOption(form, false)).join('')}</div></details>`
      : '';
  return `<div id="form-choices"><div class="choices">${star}${shown.map((form) => formOption(form)).join('')}</div>${more}</div>`;
}

function formOption(code: string, required = true): string {
  const label = formChoice(code);
  return `<label class="choice" data-label="${esc(`${label} ${formLabel(code)} ${code}`)}">
    <input type="radio" name="value" value="${esc(code)}" ${required ? 'required' : ''}>
    <span><strong>${esc(formLabel(code))}</strong><small class="code">${esc(code.toUpperCase())}</small></span>
  </label>`;
}

function effectFields(defaultEffect: 'allow' | 'deny'): string {
  return `<fieldset><legend>Allow or block</legend><div class="choices">
    <label class="choice"><input type="radio" name="effect" value="allow" ${defaultEffect === 'allow' ? 'checked' : ''}><span><strong>Allow</strong><small>They may do this.</small></span></label>
    <label class="choice"><input type="radio" name="effect" value="deny" ${defaultEffect === 'deny' ? 'checked' : ''}><span><strong>Block</strong><small>This wins over an allow of the same item. For a column, block means hide it.</small></span></label>
  </div></fieldset>`;
}

function searchForm(
  pagePath: string,
  kind: string,
  label: string,
  query: string,
  filterId: string,
  placeholder: string,
): string {
  return `<form method="get" action="${esc(pagePath)}" class="row">
    <input type="hidden" name="kind" value="${esc(kind)}">
    <p><label class="field" for="q">${esc(label)}</label>
      <input id="q" name="q" value="${esc(query)}" data-filter="${esc(filterId)}" placeholder="${esc(placeholder)}"></p>
    <p class="actions"><button class="secondary" type="submit">Search</button></p>
  </form>`;
}

function customForm(
  csrf: string,
  action: string,
  scope: string,
  label: string,
  placeholder: string,
): string {
  const effect = scope === 'field' || scope === 'tool' ? 'deny' : 'allow';
  return `<form method="post" action="${esc(action)}">${csrfField(csrf)}
    <input type="hidden" name="scope" value="${esc(scope)}">
    ${effectFields(effect)}
    <p><label class="field" for="custom-${esc(scope)}">${esc(label)}</label>
      <input id="custom-${esc(scope)}" name="value" class="ltr" placeholder="${esc(placeholder)}" required></p>
    <button class="secondary" type="submit">Add typed code</button>
  </form>`;
}

function userConfirm(
  csrf: string,
  user: UserRecord,
  roles: RoleRecord[],
  permissions: PermissionRecord[],
  tokens: TokenRecord[],
  confirm: ConfirmRequest | undefined,
): string {
  if (!confirm) return '';
  const path = `/users/${user.id}`;
  if (confirm.kind === 'disable' && !user.disabled) {
    return confirmBox(
      'Disable this person?',
      `${text(user.displayName || user.username)} will not be able to use a token or sign in until you enable them. Tokens are kept and can be revoked separately.`,
      `<form method="post" action="${esc(path)}/state">${csrfField(csrf)}<input type="hidden" name="disabled" value="1"><button class="warn" type="submit">Disable person</button></form>`,
      path,
    );
  }
  if (confirm.kind === 'token') {
    const token = tokens.find((item) => item.id === confirm.id && !item.revokedAt);
    if (!token) return '';
    return confirmBox(
      'Revoke this token?',
      `${text(token.label)} (starts with <span class="code">${esc(token.prefix)}</span>) will stop working immediately. Issue a new token if they still need access. This does not delete the person.`,
      `<form method="post" action="/tokens/${esc(token.id)}/revoke">${csrfField(csrf)}<button class="warn" type="submit">Revoke token</button></form>`,
      path,
    );
  }
  if (confirm.kind === 'role') {
    const role = roles.find((item) => item.id === confirm.id);
    if (!role) return '';
    return confirmBox(
      'Remove this role?',
      `${text(role.name)} will be removed from ${text(user.displayName || user.username)}. Other roles and personal exceptions stay. The role itself is not deleted.`,
      `<form method="post" action="${esc(path)}/roles">${csrfField(csrf)}<input type="hidden" name="roleId" value="${esc(role.id)}"><input type="hidden" name="assigned" value="0"><button class="warn" type="submit">Remove role</button></form>`,
      path,
    );
  }
  if (confirm.kind === 'grant') return grantConfirm(csrf, path, permissions, confirm);
  return '';
}

function grantConfirm(
  csrf: string,
  path: string,
  permissions: PermissionRecord[],
  confirm: ConfirmRequest | undefined,
): string {
  if (!confirm || confirm.kind !== 'grant') return '';
  const perm = permissions.find((item) => String(item.id) === confirm.id);
  if (!perm) return '';
  const described = describeGrant(perm);
  return confirmBox(
    'Remove this permission?',
    `${esc(described.title)}. ${esc(described.detail)}`,
    `<form method="post" action="/permissions/${esc(String(perm.id))}/delete">${csrfField(csrf)}<button class="warn" type="submit">Remove permission</button></form>`,
    path,
  );
}

function confirmBox(title: string, bodyHtml: string, form: string, cancel: string): string {
  return `<section class="confirm"><h2>${esc(title)}</h2><p>${bodyHtml}</p><div class="actions">${form}<a class="btn secondary" href="${esc(cancel)}">Cancel</a></div></section>`;
}

function describeGrant(perm: Grant): { title: string; detail: string } {
  const verb = perm.effect === 'allow' ? 'Allow' : 'Block';
  if (perm.scope === 'access') {
    const copy = accessCopy(perm.value);
    return {
      title: `${verb} — ${copy?.title ?? perm.value}`,
      detail: copy?.detail ?? 'Kind of work.',
    };
  }
  if (perm.scope === 'entity') {
    return {
      title: `${verb} — ${formChoice(perm.value)}`,
      detail:
        perm.effect === 'allow'
          ? 'Can open this form, including from tools that read it.'
          : 'Cannot open this form, even if another rule would allow it.',
    };
  }
  if (perm.scope === 'field') {
    return {
      title: `${verb} — ${fieldChoice(perm.value)}`,
      detail:
        perm.effect === 'deny'
          ? 'Hidden in results. Cannot be filtered, sorted, selected, or written.'
          : 'Replaces a block of this exact column. Does not reveal other columns.',
    };
  }
  if (perm.scope === 'print') {
    return {
      title: `${verb} — print ${formChoice(perm.value)}`,
      detail:
        'Printed files are not filtered. An allow is what lets a hidden column appear on paper.',
    };
  }
  return {
    title: `${verb} — ${humanizeTool(perm.value)}`,
    detail: `Technical name ${perm.value}. Naming a tool does not skip the kind of work or the forms it uses.`,
  };
}

function auditTable(rows: AuditRecord[]): string {
  if (rows.length === 0) {
    return '<p class="empty">No activity matches. Sign-ins, permission changes, and tool calls will appear here.</p>';
  }
  const body = rows
    .map((row) => {
      const args = row.argumentsJson.slice(0, 240);
      const details =
        args && args !== '{}'
          ? `<details><summary>Technical details</summary><pre class="detail">${esc(args)}</pre></details>`
          : '<span class="muted">No extra detail</span>';
      return `<tr>
        <td data-label="When"><time datetime="${esc(new Date(row.at).toISOString())}">${esc(formatWhen(row.at))}</time></td>
        <td data-label="Who">${row.username === 'anonymous' ? 'No valid sign-in' : text(row.username)}</td>
        <td data-label="What happened"><strong>${esc(auditWhat(row.name))}</strong><div class="code">${esc(row.name)}</div></td>
        <td data-label="Result">${esc(auditResult(row.decision, row.reason))}</td>
        <td data-label="Details">${details}</td>
      </tr>`;
    })
    .join('');
  return `<div class="scroll"><table><thead><tr><th>When</th><th>Who</th><th>What happened</th><th>Result</th><th>Details</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

function catalogDetails(): string {
  const rows = catalogSummary()
    .map((tool) => {
      const needs =
        tool.operation === 'read'
          ? 'Looks up'
          : tool.operation === 'write'
            ? 'Changes records'
            : 'Cannot be undone';
      const area =
        tool.category === 'general'
          ? ''
          : tool.category === 'accounting'
            ? ' · Accounting'
            : ' · Import';
      return `<tr><td class="code" data-label="Tool">${esc(tool.name)}</td><td data-label="In plain words">${esc(humanizeTool(tool.name))}</td><td data-label="Needs">${esc(needs + area)}${tool.entityScoped ? '. The call must name an allowed form.' : ''}</td></tr>`;
    })
    .join('');
  return `<details class="card"><summary>Technical tool list</summary>
    <p class="muted">You rarely need this. Kind of work and forms already decide which tools a person can run. Naming a tool does not skip those checks.</p>
    <div class="scroll"><table><thead><tr><th>Tool</th><th>In plain words</th><th>Needs</th></tr></thead><tbody>${rows}</tbody></table></div></details>`;
}

function mergeGrants(roleGrants: Grant[], userGrants: Grant[]): Grant[] {
  return effectiveGrants({
    id: '',
    username: '',
    displayName: '',
    isAdmin: false,
    disabled: false,
    roleGrants,
    userGrants,
  });
}

function formMatches(code: string, query: string): boolean {
  if (!query.trim()) return true;
  const hay = `${code} ${formLabel(code)} ${formChoice(code)}`.toLowerCase();
  return hay.includes(query.trim().toLowerCase());
}

function formatWhen(ms: number): string {
  const date = new Date(ms);
  const months = [
    'Jan',
    'Feb',
    'Mar',
    'Apr',
    'May',
    'Jun',
    'Jul',
    'Aug',
    'Sep',
    'Oct',
    'Nov',
    'Dec',
  ];
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getUTCDate()} ${months[date.getUTCMonth()]} ${date.getUTCFullYear()}, ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())} UTC`;
}
