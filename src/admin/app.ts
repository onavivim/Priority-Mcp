import { randomBytes } from 'node:crypto';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { knownFields, knownForms } from '../authz/entities.js';
import { hashPassword } from '../authz/password.js';
import type { AdminSession, AuthzStore } from '../authz/store.js';
import { AuthzError } from '../authz/types.js';
import { AdminAuth, equalSecret } from './auth.js';
import { fetchFieldNames } from './metadata.js';
import { styles } from './styles.js';
import * as views from './views.js';

export interface AdminOptions {
  secureCookie: boolean;
  trustedProxies?: readonly string[];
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
      if (session && c.req.path.startsWith('/users/')) {
        return c.html(
          views.page(
            'Error',
            `<main class="login"><p class="error">${views.esc(error.message)}</p><p><a href="${views.esc(c.req.path)}">Back</a></p></main>`,
          ),
          error.status,
        );
      }
      return c.html(
        views.page(
          'Error',
          `<main class="login"><p class="error">${views.esc(error.message)}</p><p><a href="/">Back</a></p></main>`,
        ),
        error.status,
      );
    }
    console.error('Admin request failed');
    return c.text('Internal error', 500);
  });

  app.use('*', async (c, next) => {
    c.header(
      'Content-Security-Policy',
      "default-src 'none'; style-src 'self'; img-src 'self'; script-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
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
        throw new AuthzError(400, 'Form is too large.');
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
    if (c.req.method !== 'POST') throw new AuthzError(403, 'Method not allowed.');
    if (!sameOriginSubmission(c)) {
      throw new AuthzError(403, 'Cross-site submission blocked.');
    }
    if (
      c.req.header('content-type')?.split(';')[0]?.trim() !== 'application/x-www-form-urlencoded'
    ) {
      throw new AuthzError(400, 'Submit the form from this site.');
    }
    const form: Record<string, string> = Object.create(null);
    for (const [key, value] of new URLSearchParams(await c.req.text())) {
      if (Object.hasOwn(form, key)) throw new AuthzError(400, 'Duplicate form field.');
      form[key] = value;
    }
    const csrf = c.req.path === '/login' ? getCookie(c, LOGIN_CSRF) : session?.csrf;
    if (!csrf || !form.csrf || !equalSecret(form.csrf, csrf)) {
      throw new AuthzError(403, 'Form expired. Reload the page and try again.');
    }
    c.set('form', form);
    await next();
  });

  app.get('/assets/app.css', (c) =>
    c.body(styles, 200, { 'Content-Type': 'text/css; charset=utf-8' }),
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
      return c.html(views.loginPage(form.csrf, 'Enter a valid username and password.'), 400);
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
      return c.html(views.loginPage(form.csrf, error.message), error.status);
    }
  });

  app.use('*', async (c, next) => {
    if (c.req.path === '/login' || c.req.path === '/health' || c.req.path === '/assets/app.css') {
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

  app.get('/', (c) => {
    const session = required(c);
    return c.html(
      views.dashboard(
        session,
        store.counts(),
        store.listAudit({ limit: 8 }),
        c.req.query('notice'),
      ),
    );
  });

  app.get('/users', (c) => {
    const session = required(c);
    return c.html(views.usersPage(session, store.listUsers(), c.req.query('notice')));
  });
  app.post('/users', async (c) => {
    const session = required(c);
    const form = c.get('form');
    const isAdmin = form.isAdmin === '1';
    const passwordHash = form.password ? await hashPassword(form.password) : null;
    const user = store.createUser({
      username: form.username ?? '',
      displayName: form.displayName ?? '',
      isAdmin,
      passwordHash,
    });
    record(store, session, 'user_created', { username: user.username, isAdmin });
    return c.redirect(`/users/${user.id}?notice=user-created`, 303);
  });

  app.get('/users/:id', async (c) => {
    const session = required(c);
    const user = store.userById(c.req.param('id'));
    if (!user) throw new AuthzError(404, 'User not found.');
    return c.html(
      views.userPage(
        session,
        user,
        store.rolesForUser(user.id),
        store.listRoles(),
        store.permissionsFor('user', user.id),
        store.listTokens(user.id),
        await pickerFor(c.req.query('fieldsFor')),
        undefined,
        c.req.query('notice'),
      ),
    );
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
    store.setAdmin(id, form.isAdmin === '1', passwordHash);
    record(store, session, 'admin_access', { userId: id, isAdmin: form.isAdmin === '1' });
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
  app.post('/users/:id/permissions', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    store.grant({
      subjectType: 'user',
      subjectId: id,
      effect: form.effect === 'deny' ? 'deny' : 'allow',
      scope: scopeOf(form.scope),
      value: form.value ?? '',
    });
    record(store, session, 'permission_granted', {
      subject: id,
      scope: form.scope,
      value: form.value,
    });
    return c.redirect(`/users/${id}?notice=saved`, 303);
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
    const issued = store.issueToken(id, form.label ?? '', expiresAt);
    record(store, session, 'token_issued', {
      userId: id,
      tokenId: issued.id,
      prefix: issued.prefix,
    });
    return c.html(
      views.userPage(
        session,
        user,
        store.rolesForUser(user.id),
        store.listRoles(),
        store.permissionsFor('user', user.id),
        store.listTokens(user.id),
        await pickerFor(undefined),
        issued.token,
      ),
    );
  });

  app.post('/tokens/:id/revoke', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const token = store.tokenById(id);
    store.revokeToken(id);
    record(store, session, 'token_revoked', { tokenId: id });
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
    return c.html(views.rolesPage(session, store.listRoles(), c.req.query('notice')));
  });
  app.post('/roles', (c) => {
    const session = required(c);
    const form = c.get('form');
    const role = store.createRole(form.name ?? '', form.description ?? '');
    record(store, session, 'role_created', { roleId: role.id, name: role.name });
    return c.redirect(`/roles/${role.id}?notice=created`, 303);
  });
  app.get('/roles/:id', async (c) => {
    const session = required(c);
    const role = store.roleById(c.req.param('id'));
    if (!role) throw new AuthzError(404, 'Role not found.');
    return c.html(
      views.rolePage(
        session,
        role,
        store.permissionsFor('role', role.id),
        await pickerFor(c.req.query('fieldsFor')),
        c.req.query('notice'),
      ),
    );
  });
  app.post('/roles/:id/permissions', (c) => {
    const session = required(c);
    const id = c.req.param('id');
    const form = c.get('form');
    store.grant({
      subjectType: 'role',
      subjectId: id,
      effect: form.effect === 'deny' ? 'deny' : 'allow',
      scope: scopeOf(form.scope),
      value: form.value ?? '',
    });
    record(store, session, 'permission_granted', {
      roleId: id,
      scope: form.scope,
      value: form.value,
    });
    return c.redirect(`/roles/${id}?notice=saved`, 303);
  });

  app.get('/audit', (c) => {
    const session = required(c);
    const decisionQuery = c.req.query('decision');
    const filter = {
      username: (c.req.query('username') ?? '').slice(0, 64),
      name: (c.req.query('name') ?? '').slice(0, 80),
      decision: decisionQuery === 'allow' || decisionQuery === 'deny' ? decisionQuery : '',
    };
    return c.html(
      views.auditPage(
        session,
        store.listAudit({ ...filter, limit: 100 }),
        filter,
        c.req.query('notice'),
      ),
    );
  });

  return app;
}

async function pickerFor(fieldsFor: string | undefined): Promise<views.GrantPicker> {
  const forms = knownForms();
  const screen = fieldsFor?.trim().toUpperCase() ?? '';
  if (!screen) return { forms, fields: knownFields() };
  if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(screen)) {
    return {
      forms,
      fields: knownFields(),
      fieldsFor: screen,
      fieldNote: 'Form name is not valid.',
    };
  }
  try {
    const live = await fetchFieldNames(screen);
    const fields = [...new Set([...knownFields(screen), ...live])].sort();
    return {
      forms,
      fields,
      fieldsFor: screen,
      fieldNote:
        live.length > 0
          ? `Loaded ${live.length} fields for ${screen} from Priority metadata.`
          : `No metadata fields for ${screen}. Showing names this server already knows.`,
    };
  } catch (error) {
    return {
      forms,
      fields: knownFields(screen),
      fieldsFor: screen,
      fieldNote: error instanceof Error ? error.message : 'Field lookup failed.',
    };
  }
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

function ipv4ToInt(ip: string): number | null {
  const match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return null;
  const parts = match.slice(1).map((part) => Number(part));
  if (parts.some((part) => part > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function trustedPeer(ip: string, trusted: readonly string[]): boolean {
  return trusted.some((rule) => {
    if (!rule.includes('/')) return ip === rule;
    const [base, bitsText] = rule.split('/');
    const bits = Number(bitsText);
    const ipInt = ipv4ToInt(ip);
    const baseInt = base ? ipv4ToInt(base) : null;
    if (ipInt == null || baseInt == null || !Number.isInteger(bits) || bits < 0 || bits > 32) {
      return false;
    }
    if (bits === 0) return true;
    const mask = bits === 32 ? 0xffffffff : (~0 << (32 - bits)) >>> 0;
    return (ipInt & mask) === (baseInt & mask);
  });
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
  const normalized = (peer || 'unknown').replace(/^::ffff:/, '');
  if (!forwarded || !trustedPeer(normalized, trusted)) return normalized || 'unknown';
  const hops = forwarded
    .split(',')
    .map((hop) => hop.trim().replace(/^::ffff:/, ''))
    .filter(Boolean);
  for (let index = hops.length - 1; index >= 0; index--) {
    const hop = hops[index];
    if (hop && !trustedPeer(hop, trusted)) return hop;
  }
  return hops[0] || normalized;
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
  store.audit({
    userId: session.userId,
    username: session.username,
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
