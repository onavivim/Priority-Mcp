import { randomBytes } from 'node:crypto';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { knownFields, knownForms } from '../authz/entities.js';
import { effectiveGrants } from '../authz/evaluate.js';
import { ipInNetwork, isIpAddress } from '../authz/ip.js';
import { hashPassword } from '../authz/password.js';
import type { ODataSource } from '../authz/priority-directory.js';
import { type SyncApplyResult, syncPriorityDirectory } from '../authz/priority-sync.js';
import type { AdminSession, AuthzStore, UserRecord } from '../authz/store.js';
import type { Grant } from '../authz/types.js';
import { AuthzError } from '../authz/types.js';
import { AdminAuth, equalSecret } from './auth.js';
import { clientScript } from './client.js';
import {
  COLUMN_PICKS,
  COMMON_FORMS,
  SCREEN_GROUPS,
  heFieldChoice,
  heFormChoice,
  heRoleSummary,
  starterById,
} from './copy.js';
import { fetchFieldNames } from './metadata.js';
import { prioritySourceFromEnv } from './priority-source.js';
import {
  accessAllowsWrite,
  buildPriorityMenu,
  buildPrivilegeTree,
  nestScreenToggles,
} from './screen-tree.js';
import { styles } from './styles.js';
import * as views from './views.js';

export interface AdminOptions {
  secureCookie: boolean;
  trustedProxies?: readonly string[];
  readOnly?: boolean;
  /** When omitted, the home page says Priority is not configured and does not call the network. */
  probe?: () => Promise<{ state: 'ok' | 'down' | 'unconfigured'; detail: string }>;
  /** When omitted, sync uses PRIORITY_PAT / PRIORITY_SERVICE_ROOT from the environment. */
  directory?: ODataSource;
}

const SESSION = 'priority_admin_session';
const LOGIN_CSRF = 'priority_admin_login_csrf';

export function createAdminApp(store: AuthzStore, options: AdminOptions) {
  const auth = new AdminAuth(store);
  const app = new Hono<{ Variables: { session?: AdminSession; form: Record<string, string> } }>();
  const cookieBase = {
    httpOnly: true,
    sameSite: 'Strict' as const,
    path: '/',
    secure: options.secureCookie,
  };

  app.onError((error, c) => {
    if (error instanceof AuthzError) {
      const session = c.get('session');
      const back =
        session && c.req.path.startsWith('/users/') ? c.req.path.split('?')[0] || '/users' : '/';
      return c.html(views.errorPage(error.message, back), error.status);
    }
    console.error('Admin request failed');
    return c.text('Internal error', 500);
  });

  app.use('*', async (c, next) => {
    c.header(
      'Content-Security-Policy',
      [
        "default-src 'none'",
        "style-src 'self'",
        "img-src 'self'",
        "script-src 'self'",
        // Same-origin fetch for in-place screen and column toggles. Forms still post without it.
        "connect-src 'self'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
      ].join('; '),
    );
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('X-Frame-Options', 'DENY');
    c.header('Referrer-Policy', 'same-origin');
    c.header('Cache-Control', 'no-store');
    await next();
  });
  app.use(
    '*',
    bodyLimit({
      maxSize: 32 * 1024,
      onError: () => {
        throw new AuthzError(400, 'הטופס גדול מדי.');
      },
    }),
  );
  app.use('*', async (c, next) => {
    const session = store.adminSession(getCookie(c, SESSION) ?? '');
    if (session) c.set('session', session);
    if (c.req.method === 'GET' || c.req.method === 'HEAD') {
      await next();
      return;
    }
    if (c.req.method !== 'POST') throw new AuthzError(403, 'אי אפשר לשלוח את הטופס ככה.');
    if (!sameOriginSubmission(c)) {
      throw new AuthzError(403, 'השליחה נחסמה כי היא לא הגיעה מהדף הזה.');
    }
    if (
      c.req.header('content-type')?.split(';')[0]?.trim() !== 'application/x-www-form-urlencoded'
    ) {
      throw new AuthzError(400, 'שלחו את הטופס מהדף הזה.');
    }
    const form: Record<string, string> = Object.create(null);
    for (const [key, value] of new URLSearchParams(await c.req.text())) {
      if (key === 'userId' && Object.hasOwn(form, key)) {
        form[key] = `${form[key]},${value}`;
        continue;
      }
      if (Object.hasOwn(form, key)) throw new AuthzError(400, 'שדה בטופס הופיע פעמיים.');
      form[key] = value;
    }
    const csrf = c.req.path === '/login' ? getCookie(c, LOGIN_CSRF) : session?.csrf;
    if (!csrf || !form.csrf || !equalSecret(form.csrf, csrf)) {
      throw new AuthzError(403, 'הטופס פג. רעננו את הדף ונסו שוב.');
    }
    c.set('form', form);
    await next();
  });

  app.get('/assets/app.css', (c) =>
    c.body(styles, 200, { 'Content-Type': 'text/css; charset=utf-8' }),
  );
  app.get('/assets/app.js', (c) =>
    c.body(clientScript, 200, { 'Content-Type': 'application/javascript; charset=utf-8' }),
  );
  app.get('/favicon.ico', (c) => c.body(null, 204));
  app.get('/health', (c) => c.json({ status: 'ok', service: 'priority-mcp-admin' }));

  app.get('/login', (c) => {
    if (c.get('session')) return c.redirect('/');
    const csrf = randomBytes(32).toString('base64url');
    setCookie(c, LOGIN_CSRF, csrf, { ...cookieBase, maxAge: 600 });
    return c.html(views.loginPage(csrf));
  });
  app.post('/login', async (c) => {
    const form = c.get('form');
    if (
      !/^[a-zA-Z0-9_.-]{1,64}$/.test(form.username ?? '') ||
      !form.password ||
      form.password.length > 128
    ) {
      return c.html(views.loginPage(form.csrf, 'הקלידו שם משתמש וסיסמה תקינים.'), 400);
    }
    try {
      const peer = (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)
        ?.incoming?.socket?.remoteAddress;
      const session = await auth.login(
        form.username,
        form.password,
        clientAddress(peer, c.req.header('x-forwarded-for'), options.trustedProxies ?? []),
      );
      setCookie(c, SESSION, session.token, { ...cookieBase, maxAge: 8 * 60 * 60 });
      deleteCookie(c, LOGIN_CSRF, cookieBase);
      return c.redirect('/', 303);
    } catch (error) {
      if (!(error instanceof AuthzError) || ![401, 429].includes(error.status)) throw error;
      if (error.status === 429) c.header('Retry-After', '900');
      return c.html(views.loginPage(form.csrf, loginError(error.message)), error.status);
    }
  });

  app.use('*', async (c, next) => {
    if (
      c.req.path === '/login' ||
      c.req.path === '/health' ||
      c.req.path === '/assets/app.css' ||
      c.req.path === '/assets/app.js'
    ) {
      await next();
      return;
    }
    if (!c.get('session')) return c.redirect('/login', 303);
    await next();
  });

  app.post('/logout', (c) => {
    store.deleteAdminSession(getCookie(c, SESSION) ?? '');
    deleteCookie(c, SESSION, cookieBase);
    return c.redirect('/login', 303);
  });

  app.get('/', async (c) => {
    const session = required(c);
    const probed = options.probe
      ? await options.probe().catch(() => ({ state: 'down' as const, detail: '' }))
      : undefined;
    return c.html(
      views.dashboard(
        session,
        store.counts(),
        store.listAudit({ limit: 8 }),
        c.req.query('notice'),
        {
          connection: probed?.state ?? 'unconfigured',
          connectionDetail: probed?.detail ?? '',
          readOnly: options.readOnly !== false,
          syncDetail: store.lastSync()?.detail ?? '',
          confirmSync: c.req.query('confirm') === 'sync',
          allowUnknownFields: store.allowUnknownFields(),
          manualPermissions: store.manualPermissions(),
          starScreens: store.starScreenGrants(),
          mirrorPriorityRead: store.mirrorPriorityRead(),
        },
      ),
    );
  });

  app.post('/sync', async (c) => {
    const session = required(c);
    const source = options.directory ?? prioritySourceFromEnv();
    if (!source) throw new AuthzError(400, 'החיבור לפריוריטי לא הוגדר בשרת.');
    let result: SyncApplyResult;
    try {
      result = await syncPriorityDirectory(store, source);
    } catch (error) {
      if (error instanceof AuthzError) throw error;
      throw new AuthzError(500, 'העדכון מפריוריטי נכשל. נסו שוב בעוד רגע.');
    }
    record(store, session, 'priority_sync', {
      status: result.status,
      created: result.created,
      updated: result.updated,
      skipped: result.skipped.length,
    });
    return c.redirect('/?notice=synced', 303);
  });

  app.get('/users', (c) => {
    const session = required(c);
    return c.html(
      views.usersPage(
        session,
        store.listSelectableUsers(),
        roleNamesByUser(store),
        c.req.query('notice'),
        undefined,
        store.tokenActivity(),
      ),
    );
  });
  app.post('/users', async (c) => {
    const session = required(c);
    const form = c.get('form');
    const isAdmin = form.isAdmin === '1';
    try {
      const passwordHash = form.password ? await hashPassword(form.password) : null;
      const user = store.createUser({
        username: form.username ?? '',
        displayName: form.displayName ?? '',
        isAdmin,
        passwordHash,
      });
      record(store, session, 'user_created', { username: user.username, isAdmin });
      return c.redirect(`/users/${user.id}?notice=user-created`, 303);
    } catch (error) {
      if (!(error instanceof AuthzError)) throw error;
      return c.html(
        views.usersPage(
          session,
          store.listSelectableUsers(),
          roleNamesByUser(store),
          undefined,
          error.message,
          store.tokenActivity(),
        ),
        error.status,
      );
    }
  });

  app.get('/users/:id', async (c) => {
    const session = required(c);
    const user = store.userById(c.req.param('id'));
    if (!user) throw new AuthzError(404, 'User not found.');
    return c.html(await showUser(store, session, user, c, options.readOnly !== false));
  });
  app.post('/users/:id/state', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    store.setDisabled(id, c.get('form').disabled === '1');
    record(store, session, 'user_disabled', {
      userId: id,
      disabled: c.get('form').disabled === '1',
    });
    return c.redirect(`/users/${id}?notice=saved`, 303);
  });
  app.post('/users/:id/admin', async (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    const passwordHash = form.password ? await hashPassword(form.password) : null;
    const revoked = store.setAdmin(id, form.isAdmin === '1', passwordHash);
    record(store, session, 'admin_access', {
      userId: id,
      isAdmin: form.isAdmin === '1',
      revoked,
    });
    return c.redirect(`/users/${id}?notice=saved`, 303);
  });
  app.post('/users/:id/roles', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    store.setUserRole(id, form.roleId ?? '', form.assigned === '1');
    record(store, session, 'role_assignment', {
      userId: id,
      roleId: form.roleId,
      assigned: form.assigned === '1',
    });
    return c.redirect(`/users/${id}?notice=saved`, 303);
  });
  app.post('/users/:id/permissions', async (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const user = store.userById(id);
    if (!user) throw new AuthzError(404, 'User not found.');
    try {
      const noticeName = saveGrant(store, session, 'user', id, c.get('form'));
      return c.redirect(`/users/${id}?notice=${noticeName}`, 303);
    } catch (error) {
      if (!(error instanceof AuthzError)) throw error;
      return c.html(
        await showUser(
          store,
          session,
          user,
          c,
          options.readOnly !== false,
          undefined,
          error.message,
        ),
        error.status,
      );
    }
  });
  app.post('/users/:id/tokens', async (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const user = store.userById(id);
    if (!user) throw new AuthzError(404, 'User not found.');
    const form = c.get('form');
    const days = (form.days ?? '').trim();
    let expiresAt: number | null = null;
    if (days) {
      const count = Number(days);
      if (!Number.isInteger(count) || count < 1 || count > 3650) {
        throw new AuthzError(
          400,
          'Expiry must be a whole number of days from 1 to 3650, or empty.',
        );
      }
      expiresAt = Date.now() + count * 24 * 60 * 60 * 1000;
    }
    let issued: ReturnType<AuthzStore['issueToken']>;
    try {
      issued = store.issueToken(id, form.label ?? '', expiresAt);
    } catch (error) {
      if (!(error instanceof AuthzError)) throw error;
      return c.html(
        await showUser(
          store,
          session,
          user,
          c,
          options.readOnly !== false,
          undefined,
          error.message,
        ),
        error.status,
      );
    }
    record(store, session, 'token_issued', {
      userId: id,
      tokenId: issued.id,
      prefix: issued.prefix,
    });
    return c.html(
      await showUser(store, session, user, c, options.readOnly !== false, issued.token),
    );
  });
  app.post('/users/:id/branch', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const { action, index, revision } = c.get('form');
    if (action !== 'read' && action !== 'block' && action !== 'reset')
      throw new AuthzError(400, 'פעולה לא תקינה');
    store.transaction(() => {
      const user = store.userById(id);
      if (!user) throw new AuthzError(404, 'משתמש לא נמצא');
      const roles = store.rolesForUser(id).flatMap((role) => store.permissionsFor('role', role.id));
      const access = personAccess(
        store,
        user,
        roles,
        store.permissionsFor('user', id),
        options.readOnly !== false,
      );
      if (!access.branchReady) throw new AuthzError(403, 'נדרש סנכרון מסכים תקין');
      const model = views.branchModel(user, access);
      if (model.revision !== revision)
        throw new AuthzError(409, 'העץ השתנה. רעננו את הדף ונסו שוב.');
      const branch = model.nodes[Number(index)];
      if (!branch || String(Number(index)) !== index) throw new AuthzError(400, 'ענף לא תקין');
      const forms = new Set<string>();
      function collect(node: typeof model.root) {
        if (!node.menu && node.ceilingAccess && !node.locked) forms.add(node.form);
        node.children?.forEach(collect);
      }
      collect(branch);
      if (!forms.size) throw new AuthzError(400, 'אין מסכים מורשים בענף');
      store.setScreenChoices(user, [...forms], action);
      record(store, session, 'screen_branch', {
        userId: id,
        action,
        branch: branch.label,
        count: forms.size,
        revision,
      });
    });
    return c.redirect(`/users/${id}?notice=saved#branch-${index}`, 303);
  });
  app.post('/users/:id/screens', async (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    store.setScreen(id, form.form ?? '', form.allowed === '1');
    record(store, session, 'screen_set', {
      userId: id,
      form: form.form,
      allowed: form.allowed === '1',
    });
    return c.redirect(`/users/${id}?notice=saved`, 303);
  });
  app.post('/users/:id/fields', async (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    store.setFieldHidden(id, form.form ?? '', form.field ?? '', form.hidden !== '0');
    record(store, session, 'field_set', {
      userId: id,
      form: form.form,
      field: form.field,
      hidden: form.hidden !== '0',
    });
    return c.redirect(`/users/${id}?notice=saved`, 303);
  });
  app.post('/users/:id/copy', async (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const copied = store.copyAccess(c.get('form').fromUser ?? '', id);
    record(store, session, 'access_copied', {
      userId: id,
      fromUser: c.get('form').fromUser,
      copied: copied.copied,
      skipped: copied.skipped.length,
    });
    return c.redirect(`/users/${id}?notice=copied`, 303);
  });
  app.post('/users/:id/link', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    if (form.confirm !== 'yes') {
      throw new AuthzError(400, 'סמנו את האישור לפני הקישור.');
    }
    const linked = store.linkPriorityUser(id, form.priorityLogin ?? '');
    record(store, session, 'priority_user_linked', {
      userId: id,
      previousLogin: linked.previousLogin,
      priorityLogin: linked.login,
      revoked: linked.revoked,
    });
    return c.redirect(`/users/${id}?notice=saved`, 303);
  });
  app.post('/users/:id/clear-stale-fields', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    if (c.get('form').confirm !== 'yes') {
      throw new AuthzError(400, 'סמנו את האישור לפני ניקוי הרשימה הישנה.');
    }
    store.clearStaleFields(id);
    record(store, session, 'stale_fields_cleared', { userId: id });
    return c.redirect(`/users/${id}?notice=cleared`, 303);
  });
  app.post('/settings/unknown-fields', (c) => {
    const session = required(c);
    const form = c.get('form');
    if (form.confirm !== 'yes') {
      throw new AuthzError(400, 'סמנו את האישור לפני שינוי ההגדרה הזו.');
    }
    const previous = store.allowUnknownFields();
    const enabled = form.enabled === '1';
    store.setAllowUnknownFields(enabled);
    record(store, session, 'unknown_fields_policy', { old: previous, new: enabled });
    return c.redirect('/?notice=unknown-fields', 303);
  });
  app.post('/settings/manual-permissions', (c) => {
    const session = required(c);
    const form = c.get('form');
    if (form.confirm !== 'yes') {
      throw new AuthzError(400, 'סמנו את האישור לפני שינוי מצב ההרשאות הידני.');
    }
    const previous = store.manualPermissions();
    const enabled = form.enabled === '1';
    store.setManualPermissions(enabled);
    record(store, session, 'manual_permissions', {
      old: previous,
      new: enabled,
      username: session.username,
    });
    return c.redirect('/?notice=manual-permissions', 303);
  });
  app.post('/users/:id/open-ceiling', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const opened = store.allowWithinCeiling(id);
    record(store, session, 'ceiling_opened', { userId: id, opened });
    return c.redirect(`/users/${id}?notice=opened`, 303);
  });

  app.post('/tokens/:id/revoke', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const token = store.tokenById(id);
    store.revokeToken(id);
    record(store, session, 'token_revoked', { tokenId: id, userId: token?.userId ?? '' });
    return c.redirect(
      token ? `/users/${token.userId}?notice=revoked` : '/users?notice=revoked',
      303,
    );
  });
  app.post('/permissions/:id/delete', (c) => {
    const session = required(c);
    const id = Number(c.req.param('id'));
    const permission = store.permissionById(id);
    store.revokePermission(id);
    record(store, session, 'permission_revoked', { permissionId: id });
    const back = permission
      ? permission.subjectType === 'user'
        ? `/users/${permission.subjectId}?notice=saved`
        : `/roles/${permission.subjectId}?notice=saved`
      : '/roles?notice=saved';
    return c.redirect(back, 303);
  });

  app.get('/roles', (c) => {
    const session = required(c);
    return c.html(
      views.rolesPage(session, store.listRoles(), roleSummaries(store), c.req.query('notice')),
    );
  });
  app.post('/roles', (c) => {
    const session = required(c);
    const form = c.get('form');
    try {
      const role = store.createRole(form.name ?? '', form.description ?? '');
      record(store, session, 'role_created', { roleId: role.id, name: role.name });
      return c.redirect(`/roles/${role.id}?notice=created`, 303);
    } catch (error) {
      if (!(error instanceof AuthzError)) throw error;
      return c.html(
        views.rolesPage(session, store.listRoles(), roleSummaries(store), undefined, error.message),
        error.status,
      );
    }
  });
  app.get('/roles/:id', async (c) => {
    const session = required(c);
    const role = store.roleById(c.req.param('id'));
    if (!role) throw new AuthzError(404, 'Role not found.');
    return c.html(await showRole(store, session, role, c));
  });
  app.post('/roles/:id/permissions', async (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const role = store.roleById(id);
    if (!role) throw new AuthzError(404, 'Role not found.');
    try {
      const noticeName = saveGrant(store, session, 'role', id, c.get('form'));
      return c.redirect(`/roles/${id}?notice=${noticeName}`, 303);
    } catch (error) {
      if (!(error instanceof AuthzError)) throw error;
      return c.html(await showRole(store, session, role, c, error.message), error.status);
    }
  });

  app.post('/roles/:id/screens', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    store.setRoleScreen(id, form.form ?? '', form.allowed === '1');
    record(store, session, 'template_screen', {
      roleId: id,
      form: form.form,
      allowed: form.allowed === '1',
    });
    return c.redirect(`/roles/${id}?notice=saved`, 303);
  });
  app.post('/roles/:id/fields', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    store.setRoleField(id, form.form ?? '', form.field ?? '', form.hidden === '1');
    record(store, session, 'template_field', {
      roleId: id,
      form: form.form,
      field: form.field,
      hidden: form.hidden === '1',
    });
    return c.redirect(`/roles/${id}?notice=saved`, 303);
  });
  app.post('/roles/:id/assign', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    if (!store.roleById(id)) throw new AuthzError(404, 'Role not found.');
    const selected = new Set(c.get('form').userId?.split(',').filter(Boolean) ?? []);
    const chosen = [...selected];
    let assigned = 0;
    let removed = 0;
    const selectable = new Set(store.listSelectableUsers().map((user) => user.id));
    for (const user of store.listUsers()) {
      if (!selectable.has(user.id)) continue;
      const has = store.rolesForUser(user.id).some((role) => role.id === id);
      const want = selected.has(user.id);
      if (want && !has) {
        store.setUserRole(user.id, id, true);
        assigned += 1;
      } else if (!want && has) {
        store.setUserRole(user.id, id, false);
        removed += 1;
      }
    }
    record(store, session, 'template_assigned', { roleId: id, userIds: chosen, assigned, removed });
    return c.redirect(`/roles/${id}?notice=saved`, 303);
  });
  app.post('/roles/:id/delete', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    if (c.get('form').confirm !== 'yes') {
      throw new AuthzError(400, 'סמנו את האישור לפני מחיקת התבנית.');
    }
    const role = store.roleById(id);
    if (!role) throw new AuthzError(404, 'Role not found.');
    store.deleteRole(id);
    record(store, session, 'template_deleted', { roleId: id, name: role.name });
    return c.redirect('/roles?notice=saved', 303);
  });

  app.get('/audit', (c) => {
    const session = required(c);
    const decisionQuery = c.req.query('decision');
    const day = /^\d{4}-\d{2}-\d{2}$/.test(c.req.query('day') ?? '')
      ? (c.req.query('day') ?? '')
      : '';
    const from = day ? Date.parse(`${day}T00:00:00.000Z`) : 0;
    const filter = {
      username: (c.req.query('username') ?? '').slice(0, 64),
      name: (c.req.query('name') ?? '').slice(0, 80),
      decision: decisionQuery === 'allow' || decisionQuery === 'deny' ? decisionQuery : '',
      day,
    };
    return c.html(
      views.auditPage(
        session,
        store.listAudit({
          username: filter.username,
          name: filter.name,
          decision: filter.decision,
          from: Number.isFinite(from) ? from : 0,
          until: Number.isFinite(from) && from > 0 ? from + 86_400_000 : 0,
          limit: 100,
        }),
        filter,
        c.req.query('notice'),
      ),
    );
  });

  return app;
}

async function pickerFor(
  fieldsFor: string | undefined,
  kind?: string,
  query?: string,
): Promise<views.GrantPicker> {
  const forms = knownForms();
  const base = {
    forms,
    kind: kind ?? '',
    query: (query ?? '').slice(0, 40),
  };
  const screen = fieldsFor?.trim().toUpperCase() ?? '';
  if (!screen) return { ...base, fields: knownFields() };
  if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(screen)) {
    return {
      ...base,
      fields: knownFields(),
      fieldsFor: screen,
      fieldNote:
        'That form code is not valid. Use letters, digits, and underscores, for example LOGPART.',
    };
  }
  try {
    const live = await fetchFieldNames(screen);
    const fields = [...new Set([...knownFields(screen), ...live])].sort();
    return {
      ...base,
      fields,
      fieldsFor: screen,
      fieldNote:
        live.length > 0
          ? `Loaded ${live.length} columns for ${screen} from Priority.`
          : `No columns came back for ${screen}. Showing names this server already knows.`,
    };
  } catch (error) {
    return {
      ...base,
      fields: knownFields(screen),
      fieldsFor: screen,
      fieldNote: error instanceof Error ? error.message : 'Column lookup failed.',
    };
  }
}

function roleNamesByUser(store: AuthzStore): Record<string, string[]> {
  return Object.fromEntries(
    store
      .listUsers()
      .map((user) => [user.id, store.rolesForUser(user.id).map((role) => role.name)]),
  );
}

function roleSummaries(store: AuthzStore): Record<string, string> {
  return Object.fromEntries(
    store
      .listRoles()
      .map((role) => [role.id, heRoleSummary(store.permissionsFor('role', role.id))]),
  );
}

type QueryContext = {
  req: { query: (name: string) => string | undefined };
};

async function showUser(
  store: AuthzStore,
  session: AdminSession,
  user: UserRecord,
  c: QueryContext,
  readOnly: boolean,
  issuedToken?: string,
  error?: string,
) {
  const roles = store.rolesForUser(user.id);
  const roleGrants = roles.flatMap((role) => store.permissionsFor('role', role.id));
  const permissions = store.permissionsFor('user', user.id);
  return views.userPage(
    session,
    user,
    roles,
    store.listRoles(),
    permissions,
    store.listTokens(user.id),
    await pickerFor(c.req.query('fieldsFor'), c.req.query('kind'), c.req.query('q')),
    roleGrants,
    issuedToken,
    issuedToken ? undefined : c.req.query('notice'),
    error,
    confirmFrom(c),
    personAccess(store, user, roleGrants, permissions, readOnly),
  );
}

async function showRole(
  store: AuthzStore,
  session: AdminSession,
  role: { id: string; name: string; description: string },
  c: QueryContext,
  error?: string,
) {
  const permissions = store.permissionsFor('role', role.id);
  const allowed = new Set(
    permissions
      .filter((grant) => grant.effect === 'allow' && grant.scope === 'entity')
      .map((grant) => grant.value),
  );
  const hidden = new Set(
    permissions
      .filter((grant) => grant.effect === 'deny' && grant.scope === 'field')
      .map((grant) => grant.value),
  );
  const canWrite = accessAllowsWrite(permissions);
  const tree = buildPrivilegeTree(
    SCREEN_GROUPS.map((group) => ({
      form: group.form,
      label: heFormChoice(group.form),
      allowed: allowed.has(group.form),
      locked: false,
      note: allowed.has(group.form) ? 'פתוח בתבנית. תת-מסך נפרד.' : 'סגור עד שמסמנים. תת-מסך נפרד.',
      ceilingAccess: '' as const,
      lockKind: '' as const,
      children: group.children.map((child) => ({
        form: child,
        label: heFormChoice(child),
        allowed: allowed.has(child),
        locked: false,
        note: allowed.has(child) ? 'פתוח בתבנית' : 'לא נפתח עם המסך הראשי',
        ceilingAccess: '' as const,
        lockKind: '' as const,
      })),
      columns: (COLUMN_PICKS[group.form] ?? []).map((field) => ({
        form: group.form,
        field,
        label: heFieldChoice(`${group.form}.${field}`),
        hidden:
          hidden.has(`${group.form}.${field}`) ||
          hidden.has(field) ||
          hidden.has('sensitive-cost-price'),
        locked: false,
      })),
    })),
    { readOnly: false, canWrite },
  ).screens;
  const people = store.listSelectableUsers().map((user) => ({
    id: user.id,
    label: user.displayName || user.username,
    assigned: store.rolesForUser(user.id).some((item) => item.id === role.id),
  }));
  return views.rolePage(
    session,
    role,
    permissions,
    await pickerFor(c.req.query('fieldsFor'), c.req.query('kind'), c.req.query('q')),
    error ? undefined : c.req.query('notice'),
    error,
    confirmFrom(c),
    tree,
    people,
  );
}

function confirmFrom(c: QueryContext): views.ConfirmRequest | undefined {
  const kind = c.req.query('confirm') ?? '';
  const id = (c.req.query('id') ?? '').slice(0, 80);
  if (!/^[a-z-]{1,32}$/.test(kind)) return undefined;
  if (id && !/^[A-Za-z0-9_-]{1,80}$/.test(id)) return undefined;
  return { kind, id };
}

function saveGrant(
  store: AuthzStore,
  session: AdminSession,
  subjectType: 'user' | 'role',
  subjectId: string,
  form: Record<string, string>,
): 'saved' | 'starter' {
  if (form.starter) {
    if (subjectType !== 'role') {
      throw new AuthzError(400, 'אפשר להחיל הגדרה מוכנה רק על תבנית.');
    }
    const pack = starterById(form.starter);
    if (!pack) throw new AuthzError(400, 'That setup is not available.');
    const added: Array<{ scope: string; value: string }> = [];
    store.transaction(() => {
      for (const grant of pack.grants) {
        try {
          store.grant({
            subjectType,
            subjectId,
            effect: grant.effect,
            scope: grant.scope,
            value: grant.value,
          });
          added.push({ scope: grant.scope, value: grant.value });
        } catch (error) {
          if (error instanceof AuthzError && error.status === 409) continue;
          throw error;
        }
      }
    });
    for (const grant of added) {
      record(store, session, 'permission_granted', {
        ...(subjectType === 'role' ? { roleId: subjectId } : { subject: subjectId }),
        scope: grant.scope,
        value: grant.value,
        starter: pack.id,
      });
    }
    return 'starter';
  }
  store.grant({
    subjectType,
    subjectId,
    effect: form.effect === 'deny' ? 'deny' : 'allow',
    scope: scopeOf(form.scope),
    value: form.value ?? '',
  });
  record(store, session, 'permission_granted', {
    ...(subjectType === 'role' ? { roleId: subjectId } : { subject: subjectId }),
    scope: form.scope,
    value: form.value,
  });
  return 'saved';
}

/**
 * Same-origin form posts. `Origin: null` (sandboxed iframes and data: pages) is
 * rejected. The cookies are SameSite=Strict and the body must carry the CSRF token.
 */
function sameOriginSubmission(c: {
  req: { url: string; header: (name: string) => string | undefined };
}): boolean {
  const hostHeader = c.req.header('host');
  const requestHost = new URL(c.req.url).host;
  if (hostHeader && hostHeader !== requestHost) return false;
  const site = c.req.header('sec-fetch-site');
  if (site === 'cross-site' || site === 'same-site') return false;
  const origin = c.req.header('origin');
  if (!origin || origin === 'null') return false;
  try {
    return new URL(origin).host === requestHost;
  } catch {
    return false;
  }
}

function trustedPeer(ip: string, trusted: readonly string[]): boolean {
  return isIpAddress(ip) && trusted.some((rule) => ipInNetwork(ip, rule));
}

/**
 * The socket peer is the client unless it is a trusted proxy. Then the client is
 * the rightmost X-Forwarded-For hop that is not itself a trusted proxy. nginx's
 * `proxy_add_x_forwarded_for` appends, so the left side is the original client
 * and the proxies sit on the right.
 */
export function clientAddress(
  peer: string | undefined,
  forwarded: string | undefined,
  trusted: readonly string[],
): string {
  const normalized = (peer || 'unknown').trim().replace(/^::ffff:/i, '');
  if (!forwarded || !trustedPeer(normalized, trusted)) return normalized || 'unknown';
  const hops = forwarded
    .split(',')
    .map((hop) => hop.trim().replace(/^::ffff:/i, ''))
    .filter(Boolean);
  for (let index = hops.length - 1; index >= 0; index--) {
    const hop = hops[index];
    if (!hop || !isIpAddress(hop)) continue;
    if (!trustedPeer(hop, trusted)) return hop;
  }
  return normalized;
}

function loginError(message: string): string {
  if (/unknown username or password/i.test(message)) return 'שם המשתמש או הסיסמה לא נכונים.';
  const wait = /retry in (\d+) seconds/i.exec(message);
  if (wait) return `יותר מדי ניסיונות כניסה. נסו שוב בעוד ${wait[1]} שניות.`;
  return message;
}

function required(c: { get: (key: 'session') => AdminSession | undefined }): AdminSession {
  const session = c.get('session');
  if (!session) throw new AuthzError(401, 'Sign in required.');
  return session;
}

function scopeOf(value: string | undefined): 'tool' | 'access' | 'entity' | 'field' | 'print' {
  if (
    value === 'tool' ||
    value === 'access' ||
    value === 'entity' ||
    value === 'field' ||
    value === 'print'
  )
    return value;
  throw new AuthzError(400, 'Unknown permission scope.');
}

function record(
  store: AuthzStore,
  session: AdminSession,
  name: string,
  args: Record<string, unknown>,
) {
  const userId = typeof args.userId === 'string' ? args.userId : '';
  store.audit({
    userId: session.userId,
    username: session.username,
    priorityLogin: userId ? (store.userById(userId)?.priorityLogin ?? '') : '',
    transport: 'admin',
    kind: 'admin',
    name,
    arguments: args,
    decision: 'allow',
    reason: 'admin',
    status: 'ok',
    durationMs: 0,
  });
}

function personAccess(
  store: AuthzStore,
  user: UserRecord,
  roleGrants: Grant[],
  permissions: Grant[],
  readOnly: boolean,
): views.PersonAccess {
  const replaced = permissions.some(
    (grant) =>
      grant.effect === 'allow' &&
      roleGrants.some(
        (role) =>
          role.effect === 'deny' &&
          role.scope === grant.scope &&
          role.value.toUpperCase() === grant.value.toUpperCase(),
      ),
  );
  const merged = effectiveGrants({
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    isAdmin: user.isAdmin,
    disabled: false,
    roleGrants,
    userGrants: permissions,
  });
  const allowed = new Set(
    merged
      .filter((grant) => grant.scope === 'entity' && grant.effect === 'allow')
      .map((grant) => grant.value),
  );
  const denied = new Set(
    merged
      .filter((grant) => grant.scope === 'entity' && grant.effect === 'deny')
      .map((grant) => grant.value),
  );
  const ceilingForms = user.ceilingEnforced ? store.formCeilingFor(user.id) : [];
  const ceilingFields = user.ceilingEnforced
    ? store.fieldCeilingFor(user.id).filter((f) => f.restriction === 'hidden')
    : [];
  const mirrored = store.mirrorPriorityRead();
  const choices = mirrored ? store.screenChoices(user) : new Map<string, string>();
  const mirrorReady =
    mirrored &&
    user.priorityActive &&
    user.formsKnown &&
    user.syncStatus !== 'failed' &&
    user.syncStatus !== 'never' &&
    store.lastSync()?.status !== 'failed';
  const manual = !mirrored && store.manualPermissions() && user.ceilingEnforced && !user.formsKnown;
  const apiForms = new Set(store.apiFormNames() ?? []);
  const names = manual
    ? SCREEN_GROUPS.flatMap((group) => [group.form, ...group.children])
    : [...new Set([...ceilingForms.map((form) => form.form), ...COMMON_FORMS])];
  const canWrite = !mirrored && accessAllowsWrite(merged);
  const deniedRead = merged.some(
    (grant) => grant.scope === 'access' && grant.effect === 'deny' && grant.value === 'read',
  );
  const ceilingByForm = new Map(ceilingForms.map((item) => [item.form, item]));
  const flat = names.map((form) => {
    const cap = ceilingByForm.get(form);
    const locked = manual
      ? !(form.endsWith('_SUBFORM') || apiForms.has(form))
      : user.ceilingEnforced && (!user.formsKnown || !cap);
    const lockKind: views.ScreenToggle['lockKind'] = !user.ceilingEnforced
      ? 'unlinked'
      : locked && manual
        ? 'priority'
        : locked && !user.formsKnown
          ? 'unimported'
          : locked
            ? 'priority'
            : '';
    const open = mirrored
      ? choices.get(form) !== 'block' &&
        mirrorReady &&
        !deniedRead &&
        !!cap &&
        (form.endsWith('_SUBFORM') || apiForms.has(form))
      : allowed.has(form) && !denied.has(form) && !denied.has('*');
    const allowedHere = open && !locked;
    const note = !user.ceilingEnforced
      ? 'לא מקושר לפריוריטי'
      : locked && !user.formsKnown && !manual
        ? 'פריוריטי לא שיתף אילו מסכים פתוחים'
        : locked
          ? 'אין גישה בפריוריטי'
          : allowedHere
            ? readOnly || cap?.access === 'read' || !canWrite
              ? 'פתוח לקריאה בלבד'
              : 'פתוח לקריאה ולשינוי'
            : manual
              ? 'סגור עד שתפתחו אותו כאן. תת-מסך נפתח בנפרד.'
              : mirrored
                ? 'המסך סגור לקריאה בחיבור. נדרשים סנכרון תקין וגישה דרך ממשק פריוריטי.'
                : 'כבוי ידנית כאן. פריוריטי עדיין מתיר את המסך.';
    return {
      form,
      label: heFormChoice(form),
      allowed: allowedHere,
      managed: mirrored,
      locked,
      note:
        choices.get(form) === 'block' && cap
          ? 'חסום ידנית בחיבור'
          : choices.get(form) === 'read' && allowedHere
            ? 'פתוח לקריאה בלבד לפי בחירה ידנית'
            : note,
      ceilingAccess: cap?.access ?? ('' as const),
      lockKind,
    };
  });
  const columnToggle = (form: string, field: string): views.FieldToggle => {
    const hiddenByGrant = merged.some(
      (grant) =>
        grant.scope === 'field' &&
        grant.effect === 'deny' &&
        (grant.value === `${form}.${field}` ||
          grant.value === field ||
          grant.value === 'sensitive-cost-price'),
    );
    const cap = ceilingFields.find(
      (item) => item.field === field && (item.form === form || item.form === '*'),
    );
    return {
      form,
      field,
      label: heFieldChoice(`${form}.${field}`),
      hidden: Boolean(cap) || hiddenByGrant,
      locked: Boolean(cap) && !manual,
    };
  };
  const nested = nestScreenToggles(flat).map((screen) => {
    const extraFields = ceilingFields
      .filter((field) => field.form === screen.form)
      .map((field) => field.field);
    const columnNames = [...new Set([...(COLUMN_PICKS[screen.form] ?? []), ...extraFields])];
    return {
      ...screen,
      columns: columnNames.map((field) => columnToggle(screen.form, field)),
    };
  });
  const screens = buildPrivilegeTree(nested, { readOnly, canWrite }).screens;
  const columns = new Map<string, { form: string; field: string }>();
  const customerFields = manual
    ? ['PRICE', 'COST', 'CUSTBALANCE', 'MAX_CREDIT']
    : ['PRICE', 'COST'];
  for (const field of customerFields) {
    columns.set(`CUSTOMERS.${field}`, { form: 'CUSTOMERS', field });
  }
  for (const field of ['PRICE', 'COST']) {
    columns.set(`LOGPART.${field}`, { form: 'LOGPART', field });
  }
  for (const field of ceilingFields) {
    if (field.form === '*') continue;
    columns.set(`${field.form}.${field.field}`, { form: field.form, field: field.field });
  }
  const fields = [...columns.values()].map((item) => {
    const cap = ceilingFields.find(
      (field) => field.field === item.field && (field.form === item.form || field.form === '*'),
    );
    const locked = Boolean(cap);
    const hiddenByGrant = merged.some(
      (grant) =>
        grant.scope === 'field' &&
        grant.effect === 'deny' &&
        (grant.value === `${item.form}.${item.field}` ||
          grant.value === item.field ||
          grant.value === 'sensitive-cost-price'),
    );
    return {
      form: item.form,
      field: item.field,
      label: heFieldChoice(`${item.form}.${item.field}`),
      hidden: locked || hiddenByGrant,
      locked,
    };
  });
  const syncLine = !user.ceilingEnforced
    ? 'האדם הזה לא מקושר לפריוריטי. אי אפשר להנפיק מפתח, וכל קריאה חוץ מבדיקת החיבור המקומית נחסמת, גם למנהל הדף.'
    : manual
      ? 'מצב הרשאות ידני: פריוריטי לא שיתף את המסכים. סמנו כאן כל מסך וכל תת-מסך בנפרד.'
      : user.syncStatus === 'failed' || user.syncStatus === 'never' || !user.formsKnown
        ? 'אין תמונה מלאה של ההרשאות בפריוריטי, ולכן המסכים נשארים סגורים.'
        : ceilingForms.length === 0
          ? 'בפריוריטי לא נמצאה לאדם הזה גישה לאף מסך, ולכן אי אפשר לפתוח כלום.'
          : user.syncDetail || 'ההרשאות הוגבלו לפי מה שפתוח בפריוריטי.';
  return {
    readOnly: readOnly || mirrored,
    canWrite,
    branchReady: mirrorReady && user.ceilingEnforced && !!user.priorityLogin,
    mirrorPriorityRead: mirrored,
    screens: user.ceilingEnforced ? screens : [],
    priorityMenu: user.ceilingEnforced
      ? buildPriorityMenu(screens, store.priorityMenuFor(user))
      : [],
    fields: user.ceilingEnforced ? fields : [],
    others: store
      .listSelectableUsers()
      .filter((item) => item.id !== user.id)
      .map((item) => ({ id: item.id, label: item.displayName || item.username })),
    pending: store.listPendingLinks(),
    fieldsNotice: !user.ceilingEnforced
      ? ''
      : !user.fieldsKnown || (mirrored && user.fieldsStale)
        ? 'unknown'
        : user.fieldsStale
          ? 'stale'
          : '',
    allowUnknownFields: !mirrored && store.allowUnknownFields(),
    manualPermissions: manual,
    syncLine,
    replacedRoleRule: replaced,
  };
}
