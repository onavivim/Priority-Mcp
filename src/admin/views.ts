import { createHash } from 'node:crypto';
import type {
  AuditRecord,
  PermissionRecord,
  RoleRecord,
  TokenRecord,
  UserRecord,
} from '../authz/store.js';
import type { Grant } from '../authz/types.js';
import { STARTERS, heFieldChoice, heFormChoice } from './copy.js';
import {
  type PrivilegeMark,
  type ScreenModule,
  type TreeScreen,
  accessAllowsWrite,
  buildPrivilegeTree,
  decorateScreenTree,
  descendantMarks,
  rollupMarks,
} from './screen-tree.js';

const NOTICES: Record<string, string> = {
  saved: 'נשמר.',
  created: 'התבנית נוצרה. בחרו מה היא יכולה לעשות, או התחילו מהגדרה מוכנה.',
  revoked: 'המפתח בוטל. מי שעדיין משתמש בו לא יוכל להתחבר.',
  'user-created': 'האדם נוסף. הנפיקו לו מפתח והעתיקו אותו פעם אחת.',
  starter: 'ההגדרה נשמרה. מה שכבר היה שם נשאר כמו שהיה.',
  synced: 'העדכון מפריוריטי הסתיים. הפרטים למטה.',
  copied: 'ההגדרות הועתקו. מסכים שפריוריטי לא מרשה לא הועתקו.',
  opened: 'נפתחו המסכים שפריוריטי כבר מרשה.',
  cleared: 'רשימת העמודות הישנה נמחקה. העמודות לא ידועות עד עדכון שיצליח לקרוא אותן.',
  'unknown-fields': 'ההגדרה של עמודות שלא נקראו נשמרה.',
  'manual-permissions': 'מצב ההרשאות הידני נשמר.',
};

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

export interface ScreenToggle extends TreeScreen {
  children?: ScreenToggle[];
  columns?: FieldToggle[];
}

export interface FieldToggle {
  form: string;
  field: string;
  label: string;
  hidden: boolean;
  locked: boolean;
}

export interface PersonAccess {
  branchReady?: boolean;
  readOnly: boolean;
  canWrite: boolean;
  screens: ScreenToggle[];
  priorityMenu?: TreeScreen[];
  mirrorPriorityRead?: boolean;
  fields: FieldToggle[];
  others: { id: string; label: string }[];
  pending: { login: string; displayName: string }[];
  fieldsNotice: '' | 'unknown' | 'stale';
  allowUnknownFields: boolean;
  manualPermissions: boolean;
  syncLine: string;
  replacedRoleRule: boolean;
}

export interface HomeInfo {
  connection: 'ok' | 'down' | 'unconfigured';
  connectionDetail: string;
  readOnly: boolean;
  syncDetail: string;
  confirmSync: boolean;
  allowUnknownFields: boolean;
  manualPermissions: boolean;
  mirrorPriorityRead?: boolean;
  starScreens?: { kind: 'template' | 'person'; name: string }[];
}

export interface TokenActivity {
  active: number;
  lastUsedAt: number | null;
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
  return `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="same-origin"><title>${esc(title)} · גישה לפריוריטי</title><link rel="stylesheet" href="/assets/app.css"></head><body><a class="skip" href="#main">דילוג לתוכן</a>${body}<script src="/assets/app.js"></script></body></html>`;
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
  const nav = `<div class="shell"><aside><div class="brand">גישה לפריוריטי<span>מי יכול לראות את הנתונים</span></div><nav>
      ${link('/', 'בית', current)}
      ${link('/users', 'אנשים', current)}
      ${link('/roles', 'תבניות', current)}
      ${link('/audit', 'יומן', current)}
    </nav><p class="side-note">כל אדם מקבל מפתח משלו. הסיסמה של פריוריטי נשארת בשרת.</p></aside>
    <main id="main"><div class="topbar"><span class="muted">${esc(session.username)}</span>
      <form method="post" action="/logout">${csrfField(session.csrf)}<button class="secondary" type="submit">יציאה</button></form>
    </div>${notice(flash)}${body}</main></div>`;
  return document(title, nav);
}

export function loginPage(csrf: string, error?: string) {
  return document(
    'כניסה',
    `<main class="login" id="main"><p class="brand">גישה לפריוריטי</p><h1>כניסה</h1>
    <p class="lede">כאן מחליטים מי יכול לראות ולשנות נתונים. הסיסמה הזו היא רק לדף הזה.</p>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    <form method="post" action="/login">${csrfField(csrf)}
      <p><label class="field" for="username">שם משתמש</label><input id="username" name="username" autocomplete="username" required class="ltr"></p>
      <p><label class="field" for="password">סיסמה</label><input id="password" name="password" type="password" autocomplete="current-password" required></p>
      <button type="submit">כניסה</button>
    </form>
    <p class="muted">זו לא הסיסמה של פריוריטי, וזה לא המפתח של עובד.</p></main>`,
  );
}

export function errorPage(message: string, backHref: string) {
  return document(
    'צריך לשים לב',
    `<main class="login" id="main"><h1>צריך לשים לב</h1>
    <p class="error" role="alert">${esc(message)}</p>
    <p><a class="btn secondary" href="${esc(backHref)}">חזרה</a></p></main>`,
  );
}

export function dashboard(
  session: { username: string; csrf: string },
  counts: { users: number; tokens: number; admins: number },
  recent: AuditRecord[],
  flash?: string,
  home: HomeInfo = {
    connection: 'unconfigured',
    connectionDetail: '',
    readOnly: true,
    syncDetail: '',
    confirmSync: false,
    allowUnknownFields: false,
    manualPermissions: false,
  },
) {
  const connection =
    home.connection === 'ok'
      ? 'החיבור לפריוריטי פעיל'
      : home.connection === 'down'
        ? 'אין כרגע חיבור לפריוריטי'
        : 'החיבור לפריוריטי לא הוגדר בשרת';
  const syncBox = home.confirmSync
    ? confirmBox(
        'לעדכן עכשיו את האנשים מפריוריטי?',
        'לאחר ייבוא תקין של ההרשאות האפקטיביות, המסכים המורשים יהיו זמינים לקריאה בלבד דרך החיבור, בכפוף להרשאות העמודות.',
        `<form method="post" action="/sync">${csrfField(session.csrf)}<button type="submit">כן, לעדכן</button></form>`,
        '/',
      )
    : `<p class="actions"><a class="btn" href="/?confirm=sync">עדכון אנשים מפריוריטי</a></p>`;
  return shell(
    'בית',
    `<h1>בית</h1>
    <p class="lede">בדקו אם פריוריטי מחובר ועדכנו את האנשים ואת ההרשאות שלהם.</p>
    ${home.readOnly ? '<p class="confirm">השרת במצב קריאה בלבד. אפשר לראות נתונים, אי אפשר לשנות אותם בפריוריטי.</p>' : ''}
    <div class="counts">
      <section class="card count"><h2>חיבור לפריוריטי</h2><strong class="status">${esc(connection)}</strong>
        ${home.connectionDetail ? `<p class="muted">${esc(home.connectionDetail)}</p>` : ''}</section>
      <a class="card count" href="/users"><h2>אנשים</h2><strong>${counts.users}</strong></a>
      <a class="card count" href="/users"><h2>מפתחות פעילים</h2><strong>${counts.tokens}</strong></a>
    </div>
    <section class="card"><h2>עדכון מפריוריטי</h2>
      <p class="muted">השרת נכנס לפריוריטי עם משתמש אחד שכבר הוגדר. אף אחד לא מקליד כאן סיסמה של פריוריטי.</p>
      ${home.syncDetail ? `<p>${esc(home.syncDetail)}</p>` : '<p class="empty">עוד לא עודכן. לחצו על הכפתור כדי למשוך את האנשים.</p>'}
      <p class="muted">מי שלא מקושר לפריוריטי לא יכול לקבל מפתח. מי שכובה כאן נשאר כבוי גם אם מפעילים אותו אחר כך בפריוריטי — ההפעלה נעשית כאן.</p>
      ${syncBox}
    </section>
    ${!home.mirrorPriorityRead && home.manualPermissions ? '<p class="error" role="alert">מצב הרשאות ידני פועל. הרשאות המסכים לא יובאו מפריוריטי. כל מסך וכל תת-מסך נפתח רק אם סימנתם אותו לאדם. עמודה שלא הוסתרה כאן גלויה. שינוי נתונים עדיין חסום כשהשרת במצב קריאה בלבד.</p>' : ''}
    ${starScreenWarning(home.manualPermissions, home.starScreens ?? [])}
    ${home.mirrorPriorityRead ? '<p class="confirm">הרשאות המסכים מסונכרנות מפריוריטי לקריאה בלבד.</p>' : manualPermissionsBox(session.csrf, home.manualPermissions)}
    ${home.mirrorPriorityRead ? '' : unknownFieldsBox(session.csrf, home.allowUnknownFields)}
    <section class="card"><h2>מה קרה לאחרונה</h2>${auditTable(recent)}</section>`,
    session,
    '/',
    flash,
  );
}

function peopleTools(total: number): string {
  return `<div class="people-tools">
      <p><label class="field" for="people-search">חיפוש</label>
        <input id="people-search" type="search" data-people-search placeholder="שם, שם משתמש או משתמש בפריוריטי" autocomplete="off"></p>
      <div class="pills" role="group" aria-label="סינון">
        <button type="button" class="pill on" data-people-filter="all" aria-pressed="true">הכול</button>
        <button type="button" class="pill" data-people-filter="active" aria-pressed="false">פעילים בלבד</button>
        <button type="button" class="pill" data-people-filter="key" aria-pressed="false">יש מפתח</button>
      </div>
      <p class="muted count-line" data-people-count>מציג ${total} מתוך ${total}</p>
    </div>`;
}

export function usersPage(
  session: { username: string; csrf: string },
  users: UserRecord[],
  assignments: Record<string, string[]>,
  flash?: string,
  error?: string,
  activity: Record<string, TokenActivity> = {},
) {
  const rows = users
    .map((user) => {
      const roles = assignments[user.id] ?? [];
      const token = activity[user.id];
      const last = token?.lastUsedAt ? formatWhen(token.lastUsedAt) : 'עדיין לא השתמשו';
      const key = token?.active
        ? `<span class="badge">יש מפתח</span>`
        : '<span class="muted">אין מפתח</span>';
      return `<tr data-person
        data-name="${esc(user.displayName || user.username)}"
        data-user="${esc(user.username)}"
        data-login="${esc(user.priorityLogin || '')}"
        data-active="${user.disabled ? '0' : '1'}"
        data-key="${token?.active ? '1' : '0'}">
        <td data-label="אדם"><a href="/users/${esc(user.id)}">${text(user.displayName || user.username)}</a>
          <div class="muted code">${esc(user.priorityLogin || user.username)}</div></td>
        <td data-label="תבניות">${roles.length ? roles.map((name) => text(name)).join(', ') : '<span class="muted">בלי תבנית</span>'}</td>
        <td data-label="מפתח">${key}<div class="muted">שימוש אחרון: ${esc(last)}</div></td>
        <td data-label="מצב">${badges(user)}</td>
        <td data-label="">${
          user.ceilingEnforced
            ? `<form method="post" action="/users/${esc(user.id)}/tokens">${csrfField(session.csrf)}
          <input type="hidden" name="label" value="מפתח גישה"><button type="submit">הנפקת מפתח</button></form>`
            : '<span class="muted">קודם קישור לפריוריטי</span>'
        }</td>
      </tr>`;
    })
    .join('');
  return shell(
    'אנשים',
    `<h1>אנשים</h1>
    <p class="lede">כל אדם מקבל מפתח אישי. המפתח מוצג פעם אחת, ואפשר לבטל אותו. לא שומרים כאן סיסמה של פריוריטי.</p>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    <section class="card"><h2>הרשימה</h2>
      ${
        rows
          ? `${peopleTools(users.length)}
      <table><thead><tr><th>אדם</th><th>תבניות</th><th>מפתח</th><th>מצב</th><th></th></tr></thead><tbody>${rows}</tbody></table>
      <p class="empty" data-people-empty hidden>אין אנשים שתואמים לחיפוש.</p>`
          : '<p class="empty">עוד אין אנשים. חזרו לבית ולחצו על עדכון מפריוריטי, או הוסיפו אדם ידנית באפשרויות הנוספות.</p>'
      }
    </section>
    <details class="card"><summary>אפשרויות נוספות: הוספת אדם ידנית</summary>
      <p class="muted">רוב האנשים מגיעים מהעדכון. אדם שנוסף כאן בלי קישור לפריוריטי לא יכול לקבל מפתח, וכל קריאה שלו נחסמת.</p>
      <form method="post" action="/users">${csrfField(session.csrf)}
        <div class="row">
          <p><label class="field" for="username">שם משתמש</label><input id="username" name="username" required autocomplete="off" class="ltr"></p>
          <p><label class="field" for="displayName">שם להצגה</label><input id="displayName" name="displayName" autocomplete="off"></p>
          <p><label class="field" for="password">סיסמה לדף הזה</label><input id="password" name="password" type="password" autocomplete="new-password"></p>
        </div>
        <label class="choice"><input type="checkbox" name="isAdmin" value="1"><span><strong>יכול להיכנס לדף הזה</strong><small>זה נפרד ממה שהוא יכול לעשות בפריוריטי.</small></span></label>
        <p class="actions"><button type="submit">הוספת אדם</button></p>
      </form>
    </details>`,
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
  access?: PersonAccess,
) {
  const path = `/users/${user.id}`;
  const person = access ?? emptyAccess(user);
  const screens = user.disabled
    ? '<section class="outcome"><h2>החשבון כבוי — אין גישה</h2><p>המפתח לא עובד עד שמפעילים אותו שוב. ההגדרות נשמרות.</p></section>'
    : screenSection(session.csrf, path, user, person);
  return shell(
    user.displayName || user.username,
    `<p class="crumbs"><a href="/users">אנשים</a></p>
    <h1>${text(user.displayName || user.username)}</h1>
    <div class="who"><span class="code">${esc(user.priorityLogin || user.username)}</span>${badges(user)}</div>
    <p class="muted">${esc(person.syncLine)}</p>
    ${person.readOnly ? '<p class="confirm">השרת במצב קריאה בלבד, גם אם המסך מסומן כפתוח.</p>' : ''}
    ${person.manualPermissions ? '<p class="error" role="alert">מצב הרשאות ידני פועל. סמנו כל מסך וכל תת-מסך בנפרד. תת-מסך לא נפתח יחד עם המסך הראשי.</p>' : ''}
    ${fieldsNotice(person.fieldsNotice, person.allowUnknownFields, person.manualPermissions)}
    ${person.fieldsNotice === 'stale' ? clearStaleForm(session.csrf, path) : ''}
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    ${issuedBlock(issuedToken)}
    ${userConfirm(session.csrf, user, roles, permissions, tokens, confirm)}
    ${person.replacedRoleRule ? '<p class="ok">החריג האישי מחליף את כלל התבנית בפריט הזה.</p>' : ''}
    ${linkForm(session.csrf, path, user, person.pending)}
    ${screens}
    <section class="card"><h2>מפתח אישי</h2>
      ${
        user.ceilingEnforced
          ? `<p class="muted">לוחצים פעם אחת, מעתיקים, ומדביקים אצל העובד. המפתח לא יוצג שוב. אין כאן סיסמה של פריוריטי.</p>
      <form method="post" action="${esc(path)}/tokens">${csrfField(session.csrf)}
        <input type="hidden" name="label" value="מפתח גישה">
        <button type="submit">הנפקת מפתח</button>
      </form>`
          : '<p class="empty">אי אפשר להנפיק מפתח לפני קישור לפריוריטי.</p>'
      }
      ${tokenTable(path, tokens)}
    </section>
    <section class="card"><h2>העתקה ותבניות</h2>
      ${copyForm(session.csrf, path, person.others)}
      ${templateForm(session.csrf, path, user, roles, allRoles)}
    </section>
    <details class="card"><summary>אפשרויות נוספות</summary>
      <p class="muted">כאן משנים סוג עבודה, מסתירים עמודה לפי קוד, או נותנים גישה לדף הזה. ברירת המחדל היא לא לפתוח כלום מעבר למה שסימנתם למעלה.</p>
      ${user.ceilingEnforced ? `<form method="post" action="${esc(path)}/open-ceiling" class="actions">${csrfField(session.csrf)}<button class="secondary" type="submit">פתיחת כל מה שפריוריטי מרשה</button></form>` : ''}
      ${advancedGrant(session.csrf, `${path}/permissions`, path, picker)}
      ${grantTable(path, permissions)}
      <h3>דף ההגדרות</h3>
      <div class="settings-footer">
        <form method="post" action="${esc(path)}/admin" class="access-form">${csrfField(session.csrf)}
          <label class="choice"><input type="checkbox" name="isAdmin" value="1" ${user.isAdmin ? 'checked' : ''}><span><strong>יכול להיכנס לדף הזה</strong><small>יראה את כל האנשים והמפתחות.</small></span></label>
          <p><label class="field" for="new-password">סיסמה חדשה</label><input id="new-password" name="password" type="password" autocomplete="new-password"></p>
          <p class="actions"><button type="submit">שמירת גישה לדף</button></p>
        </form>
        <div class="account-switch">
          ${
            user.disabled
              ? `<form method="post" action="${esc(path)}/state" class="actions">${csrfField(session.csrf)}<input type="hidden" name="disabled" value="0"><button class="secondary" type="submit">הפעלת האדם</button></form>`
              : `<p class="actions"><a class="btn warn" href="${esc(path)}?confirm=disable">כיבוי האדם</a></p>`
          }
        </div>
      </div>
      ${
        user.ceilingEnforced
          ? `<form method="post" action="${esc(path)}/tokens" class="row token-issue">${csrfField(session.csrf)}
        <p><label class="field" for="label">שם למפתח</label><input id="label" name="label" value="מפתח גישה"></p>
        <p><label class="field" for="days">תוקף בימים</label><input id="days" name="days" inputmode="numeric" placeholder="ריק = עד שתבטלו"></p>
        <p class="actions"><button class="secondary" type="submit">הנפקה עם שם אחר</button></p>
      </form>`
          : ''
      }
    </details>`,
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
        <td data-label="תבנית"><a href="/roles/${esc(role.id)}">${text(role.name)}</a></td>
        <td data-label="מה כלול">${esc(summaries[role.id] ?? 'עדיין אין הרשאות')}</td>
        <td data-label="תיאור">${role.description ? text(role.description) : '<span class="muted">בלי תיאור</span>'}</td>
      </tr>`,
    )
    .join('');
  return shell(
    'תבניות',
    `<h1>תבניות</h1>
    <p class="lede">תבנית היא חבילה של מסכים, תת-מסכים והסתרות. משייכים אותה לכמה אנשים. שינוי בתבנית מתעדכן אצל כולם. הסתרת עמודה תמיד גוברת.</p>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    <section class="card"><h2>תבנית חדשה</h2>
      <form method="post" action="/roles">${csrfField(session.csrf)}
        <div class="row">
          <p><label class="field" for="name">שם</label><input id="name" name="name" required placeholder="מחסן"></p>
          <p><label class="field" for="description">למה היא משמשת</label><input id="description" name="description" placeholder="רואה מלאי, בלי מחירים"></p>
        </div>
        <button type="submit">יצירת תבנית</button>
      </form>
    </section>
    <section class="card"><h2>התבניות</h2>
      ${
        rows
          ? `<table><thead><tr><th>תבנית</th><th>מה כלול</th><th>תיאור</th></tr></thead><tbody>${rows}</tbody></table>`
          : '<p class="empty">אין עדיין תבניות. צרו אחת, או פתחו מסכים ישירות אצל האדם.</p>'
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
  tree: ScreenToggle[] = [],
  people: { id: string; label: string; assigned: boolean }[] = [],
) {
  const path = `/roles/${role.id}`;
  return shell(
    role.name,
    `<p class="crumbs"><a href="/roles">תבניות</a></p>
    <h1>${text(role.name)}</h1>
    <p class="lede">${role.description ? text(role.description) : 'בלי תיאור עדיין.'}</p>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ''}
    ${grantConfirm(session.csrf, path, permissions, confirm)}
    ${roleSummary(permissions)}
    ${tree.length ? `<section class="card"><h2>מסכים ועמודות בתבנית</h2><p class="muted">פתיחת מסך לא פותחת את התת-מסכים. הסתרת עמודה חלה על כל מי שהתבנית משויכת אליו, גם אם לאדם יש חריג שמרשה את העמודה.</p>${privilegeTree(session.csrf, path, tree, { readOnly: false, canWrite: accessAllowsWrite(permissions) })}</section>` : ''}
    ${people.length ? applyTemplateForm(session.csrf, path, people) : ''}
    <form method="post" action="${esc(path)}/delete" class="card">${csrfField(session.csrf)}
      <h2>מחיקת התבנית</h2>
      <label class="choice"><input type="checkbox" name="confirm" value="yes" required><span><strong>למחוק את ${text(role.name)}</strong><small>השיוך יוסר. מחיקה תסיר את הסתרות העמודות אצל ${people.filter((person) => person.assigned).length} אנשים, והעמודות שהוסתרו רק בתבנית הזו יחזרו להיות גלויות.</small></span></label>
      <p class="actions"><button class="warn" type="submit">מחיקה</button></p>
    </form>
    ${starterBlock(session.csrf, path, permissions.length === 0)}
    <details class="card"><summary>אפשרויות נוספות</summary>
      ${advancedGrant(session.csrf, `${path}/permissions`, path, picker)}
      ${grantTable(path, permissions)}
    </details>`,
    session,
    '/roles',
    flash,
  );
}

export function auditPage(
  session: { username: string; csrf: string },
  rows: AuditRecord[],
  filter: { username: string; name: string; decision: string; day: string },
  flash?: string,
) {
  return shell(
    'יומן',
    `    <h1>יומן</h1>
    <p class="lede">מי ניסה מה, ומתי. חסימה של חשבונית או של שינוי מופיעה כאן. השורות רק מתווספות.</p>
    <p class="actions"><a class="btn secondary" href="/audit?decision=deny">רק חסימות</a></p>
    <form method="get" action="/audit" class="row">
      <p><label class="field" for="filter-user">אדם</label><input id="filter-user" name="username" value="${esc(filter.username)}"></p>
      <p><label class="field" for="filter-day">תאריך</label><input id="filter-day" name="day" type="date" value="${esc(filter.day)}"></p>
      <p><label class="field" for="filter-name">פעולה</label><input id="filter-name" name="name" value="${esc(filter.name)}" class="ltr" placeholder="השאירו ריק להכל"></p>
      <p><label class="field" for="filter-decision">תוצאה</label><select id="filter-decision" name="decision">
        <option value="">הכל</option>
        <option value="allow" ${filter.decision === 'allow' ? 'selected' : ''}>הותר</option>
        <option value="deny" ${filter.decision === 'deny' ? 'selected' : ''}>נחסם</option>
      </select></p>
      <p class="actions"><button type="submit">סינון</button></p>
    </form>
    <section class="card">${auditTable(rows)}</section>`,
    session,
    '/audit',
    flash,
  );
}

function emptyAccess(user: UserRecord): PersonAccess {
  return {
    readOnly: false,
    canWrite: false,
    screens: [],
    fields: [],
    others: [],
    pending: [],
    fieldsNotice: '',
    allowUnknownFields: false,
    manualPermissions: false,
    syncLine: user.ceilingEnforced
      ? 'מקושר לפריוריטי.'
      : 'האדם הזה לא מקושר לפריוריטי. אי אפשר להנפיק מפתח, וכל קריאה חוץ מבדיקת החיבור המקומית נחסמת, גם למנהל הדף.',
    replacedRoleRule: false,
  };
}

function fieldsNotice(
  kind: '' | 'unknown' | 'stale',
  allowUnknown: boolean,
  manual = false,
): string {
  if (kind === 'unknown' && manual) {
    return '<p class="confirm" role="status">מצב הרשאות ידני: עמודות של מסך שפתחתם גלויות, אלא אם הסתרתם אותן כאן.</p>';
  }
  if (kind === 'unknown') {
    if (allowUnknown) {
      return '<p class="error" role="alert">פריוריטי לא שיתף אילו עמודות מוסתרות. בבית סומן לאפשר בכל זאת, אז אין תקרת עמודות מפריוריטי. המסכים וההסתרות שסומנו כאן עדיין חלים.</p>';
    }
    return '<p class="error" role="alert">פריוריטי לא שיתף אילו עמודות מוסתרות. אי אפשר לשנות נתונים. צפייה בלי רשימת עמודות נחסמת, אלא אם הבקשה בוחרת רק עמודות שסומנו כאן כמותרות.</p>';
  }
  if (kind === 'stale') {
    return '<p class="error" role="alert">העדכון האחרון לא הצליח לקרוא עמודות מוסתרות. נשמרה הרשימה הקודמת, והיא עלולה לחסום עמודה שכבר לא מוסתרת בפריוריטי.</p>';
  }
  return '';
}

function clearStaleForm(csrf: string, path: string): string {
  return `<form method="post" action="${esc(path)}/clear-stale-fields">${csrfField(csrf)}
    <label class="choice"><input type="checkbox" name="confirm" value="yes" required><span><strong>נקה את רשימת העמודות המוסתרות הישנה</strong><small>הרשימה תימחק. העמודות יישארו לא ידועות: אי אפשר לשנות נתונים, וצפייה בלי בחירת עמודות מותרות נחסמת, עד עדכון שיצליח לקרוא אותן.</small></span></label>
    <p class="actions"><button type="submit">ניקוי הרשימה הישנה</button></p>
  </form>`;
}

function starScreenWarning(
  manual: boolean,
  holders: { kind: 'template' | 'person'; name: string }[],
): string {
  if (!manual || holders.length === 0) return '';
  const names = holders
    .map((holder) => `${holder.kind === 'template' ? 'תבנית' : 'אדם'} ${text(holder.name)}`)
    .join(', ');
  return `<p class="error" role="alert">יש הרשאת מסך ישנה עם סימון כוכבית אצל: ${names}. הסימון הזה לא פותח אף מסך ולא אף תת-מסך. פתחו כל מסך בשמו, ואז מחקו את ההרשאה הישנה.</p>`;
}

function manualPermissionsBox(csrf: string, enabled: boolean): string {
  const state = enabled
    ? '<p class="error" role="alert">מצב הרשאות ידני - הרשאות המסכים לא יובאו מפריוריטי. זה פועל עכשיו.</p>'
    : '<p>מצב הרשאות ידני - הרשאות המסכים לא יובאו מפריוריטי. זה כבוי. בלי רשימת מסכים מפריוריטי אי אפשר לפתוח מסך.</p>';
  const next = enabled ? '0' : '1';
  const label = enabled
    ? 'לכבות את מצב ההרשאות הידני'
    : 'להפעיל מצב הרשאות ידני כשפריוריטי לא שיתף את המסכים';
  return `<section class="card"><h2>מצב הרשאות ידני - הרשאות המסכים לא יובאו מפריוריטי</h2>
    ${state}
    <form method="post" action="/settings/manual-permissions">${csrfField(csrf)}
      <input type="hidden" name="enabled" value="${next}">
      <label class="choice"><input type="checkbox" name="confirm" value="yes" required><span><strong>${label}</strong><small>השינוי נרשם ביומן, עם מי שינה ומתי, וחל על כל האנשים המקושרים שפריוריטי לא שיתף עבורם מסכים.</small></span></label>
      <p class="actions"><button type="submit">${enabled ? 'כיבוי' : 'הפעלה'}</button></p>
    </form>
  </section>`;
}

function unknownFieldsBox(csrf: string, enabled: boolean): string {
  const state = enabled
    ? '<p class="error" role="alert">הרשאות עמודות לא יובאו מפריוריטי - לאפשר בכל זאת קריאה וכתיבה לכל האנשים. זה פועל עכשיו: בלי רשימת עמודות מפריוריטי אפשר לקרוא ולשנות נתונים, לכל האנשים. המסכים וההסתרות שסומנו כאן עדיין חלים.</p>'
    : '<p>הרשאות עמודות לא יובאו מפריוריטי - לאפשר בכל זאת קריאה וכתיבה לכל האנשים. זה כבוי. בלי רשימת עמודות מפריוריטי אי אפשר לשנות נתונים, וצפייה בלי בחירת עמודות מותרות נחסמת.</p>';
  const next = enabled ? '0' : '1';
  const label = enabled
    ? 'לכבות קריאה וכתיבה לכל האנשים כשפריוריטי לא שיתף עמודות'
    : 'לאפשר קריאה וכתיבה לכל האנשים גם כשפריוריטי לא שיתף עמודות מוסתרות';
  return `<section class="card"><h2>עמודות שלא נקראו מפריוריטי</h2>
    ${state}
    <form method="post" action="/settings/unknown-fields">${csrfField(csrf)}
      <input type="hidden" name="enabled" value="${next}">
      <label class="choice"><input type="checkbox" name="confirm" value="yes" required><span><strong>${label}</strong><small>השינוי נרשם ביומן וחל על כל האנשים בשרת הזה.</small></span></label>
      <p class="actions"><button type="submit">${enabled ? 'כיבוי' : 'הפעלה'}</button></p>
    </form>
  </section>`;
}

function linkForm(
  csrf: string,
  path: string,
  user: UserRecord,
  pending: { login: string; displayName: string }[],
): string {
  if (pending.length === 0) return '';
  const options = pending
    .map(
      (item) =>
        `<option value="${esc(item.login)}">${esc(item.displayName || item.login)} (${esc(item.login)})</option>`,
    )
    .join('');
  const sides = pending
    .map(
      (item) =>
        `<li>אצלנו: <strong>${text(user.displayName || user.username)}</strong> <span class="code">${esc(user.username)}</span>. בפריוריטי: <strong>${text(item.displayName || item.login)}</strong> <span class="code">${esc(item.login)}</span>.</li>`,
    )
    .join('');
  const current = user.priorityLogin
    ? `<p>הקישור הנוכחי הוא <span class="code">${esc(user.priorityLogin)}</span>.</p>`
    : '';
  return `<section class="card"><h2>קישור לפריוריטי</h2>
    <p>לפני האישור, בדקו ששני הצדדים הם אותו אדם.</p>
    <ul class="plain-list">${sides}</ul>
    ${current}
    <p class="muted">השם שנשמר כאן לא משתנה. המפתחות הקיימים יבוטלו, וצריך להנפיק מפתח חדש. מי שכבוי כאן נשאר כבוי.</p>
    <form method="post" action="${esc(path)}/link">${csrfField(csrf)}
      <p><label class="field" for="priorityLogin">משתמש בפריוריטי</label>
        <select id="priorityLogin" name="priorityLogin" required>${options}</select></p>
      <label class="choice"><input type="checkbox" name="confirm" value="yes" required><span><strong>לקשר עכשיו</strong><small>הגישה תוגבל לפי המשתמש שנבחר בפריוריטי.</small></span></label>
      <p class="actions"><button type="submit">קישור</button></p>
    </form>
  </section>`;
}

function applyTemplateForm(
  csrf: string,
  path: string,
  people: { id: string; label: string; assigned: boolean }[],
): string {
  const boxes = people
    .map(
      (person) =>
        `<label class="choice"><input type="checkbox" name="userId" value="${esc(person.id)}" ${person.assigned ? 'checked' : ''}><span><strong>${text(person.label)}</strong><small>${person.assigned ? 'התבנית כבר משויכת' : 'עדיין בלי התבנית'}</small></span></label>`,
    )
    .join('');
  return `<form method="post" action="${esc(path)}/assign" class="card">${csrfField(csrf)}
    <h2>החלה על כמה אנשים</h2>
    <p class="muted">סימון משייך את התבנית. ביטול הסימון מסיר אותה. שינוי בתבנית אחר כך מתעדכן אצל כולם.</p>
    ${boxes}
    <p class="actions"><button type="submit">שמירת השיוך</button></p>
  </form>`;
}

function privilegeLegend(): string {
  return `<ul class="priv-legend" aria-label="מקרא סימוני גישה">
      <li><span class="priv-mark w" aria-hidden="true">W</span> פתוח בפריוריטי לקריאה ולשינוי</li>
      <li><span class="priv-mark r" aria-hidden="true">R</span> פתוח בפריוריטי לקריאה בלבד</li>
      <li><span class="priv-mark x" aria-hidden="true">X</span> סגור בפריוריטי או חסום</li>
      <li><span class="priv-mark mixed" aria-hidden="true">!</span> חלקי: ערבוב של פתוח וסגור, או של קריאה ושינוי</li>
    </ul>`;
}

function privilegeToolbar(): string {
  return `<div class="priv-tools">
      ${privilegeLegend()}
      <p class="screen-finder"><label class="field" for="screen-search">חיפוש מסך</label>
        <input id="screen-search" type="search" data-screen-search placeholder="שם בעברית או קוד המסך" autocomplete="off" spellcheck="false"></p>
      <div class="priv-actions">
        <div class="pills" role="group" aria-label="סינון מסכים">
          <button type="button" class="pill on" data-screen-filter="all" aria-pressed="true">הכול</button>
          <button type="button" class="pill" data-screen-filter="enabled" aria-pressed="false">פתוחים בלבד</button>
        </div>
        <div class="pills" role="group" aria-label="פתיחת העץ">
          <button type="button" class="pill" data-tree-expand="all">פתיחת הכול</button>
          <button type="button" class="pill" data-tree-expand="none">סגירת הכול</button>
        </div>
      </div>
      <p class="muted count-line" data-screen-count></p>
      <p class="empty" data-screen-empty hidden>אין מסכים שתואמים לחיפוש או לסינון.</p>
    </div>`;
}

function markClass(mark: PrivilegeMark): string {
  if (mark === 'W') return 'w';
  if (mark === 'R') return 'r';
  if (mark === '!') return 'mixed';
  return 'x';
}

function markLabel(mark: PrivilegeMark): string {
  if (mark === 'W') return 'פתוח לקריאה ולשינוי';
  if (mark === 'R') return 'פתוח לקריאה בלבד';
  if (mark === '!') return 'גישה חלקית';
  return 'סגור או חסום';
}

function privilegeMark(mark: PrivilegeMark): string {
  return `<span class="priv-mark ${markClass(mark)}" data-mark="${esc(mark)}" title="${esc(markLabel(mark))}" aria-label="${esc(markLabel(mark))}">${esc(mark)}</span>`;
}

function privilegeTree(
  csrf: string,
  path: string,
  screens: TreeScreen[],
  ctx: { readOnly: boolean; canWrite: boolean; priorityMenu?: TreeScreen[] },
): string {
  const tree = buildPrivilegeTree(screens, ctx);
  const priorityNodes = decorateScreenTree(ctx.priorityMenu ?? [], ctx);
  const mark = priorityNodes.length
    ? rollupMarks(priorityNodes.flatMap(descendantMarks))
    : tree.mark;
  const content = priorityNodes.length
    ? priorityNodes.map((screen) => screenNode(csrf, path, screen)).join('')
    : tree.modules.map((module) => moduleBranch(csrf, path, module)).join('');
  return `${privilegeToolbar()}
    <div class="priv-tree" data-priv-tree data-read-only="${ctx.readOnly ? '1' : '0'}" data-can-write="${ctx.canWrite ? '1' : '0'}">
      <details class="priv-node priv-root" data-tree-node data-tree-kind="root" data-label="תפריט ראשי" data-code="" open>
        <summary class="priv-row">
          ${privilegeMark(mark)}
          <span class="priv-name"><strong>תפריט ראשי</strong></span>
        </summary>
        <div class="priv-children">${content}</div>
      </details>
    </div>`;
}

function moduleBranch(csrf: string, path: string, module: ScreenModule): string {
  return `<details class="priv-node priv-module" data-tree-node data-tree-kind="module" data-label="${esc(module.label)}" data-code="${esc(module.id)}">
      <summary class="priv-row">
        ${privilegeMark(module.mark)}
        <span class="priv-name"><strong>${esc(module.label)}</strong></span>
      </summary>
      <div class="priv-children">${module.screens.map((screen) => screenNode(csrf, path, screen)).join('')}</div>
    </details>`;
}

export function branchModel(user: UserRecord, access: PersonAccess) {
  const children = access.priorityMenu?.length
    ? access.priorityMenu
    : buildPrivilegeTree(access.screens, access).modules.map((m) => ({
        menu: true,
        form: m.id,
        label: m.label,
        allowed: false,
        locked: false,
        note: '',
        children: m.screens,
      }));
  const root: TreeScreen = {
    menu: true,
    form: '',
    label: 'תפריט ראשי',
    allowed: false,
    locked: false,
    note: '',
    children,
  };
  const nodes: TreeScreen[] = [];
  function visit(node: TreeScreen) {
    nodes.push(node);
    node.children?.forEach(visit);
  }
  visit(root);
  const revision = createHash('sha256')
    .update(
      JSON.stringify([
        user.id,
        user.priorityLogin,
        nodes.map((n) => [
          n.menu,
          n.form,
          n.label,
          n.children?.length,
          n.ceilingAccess,
          n.allowed,
          n.note,
        ]),
      ]),
    )
    .digest('hex');
  return { root, nodes, revision };
}

function branchDialog(csrf: string, path: string, user: UserRecord, access: PersonAccess) {
  return `<p class="muted">לחצו לחיצה ימנית על ענף או מסך לשינוי הגישה. במקלדת לחצו Shift + F10.</p>
    <dialog class="branch-dialog" aria-labelledby="branch-title">
      <form method="post" action="${esc(path)}/branch">${csrfField(csrf)}
        <input type="hidden" name="revision" value="${branchModel(user, access).revision}">
        <input type="hidden" name="index">
        <strong id="branch-title"></strong>
        <p class="muted" data-branch-count></p>
        <button type="submit" name="action" value="read">פתח לקריאה</button>
        <button type="submit" name="action" value="block">חסום גישה</button>
        <button type="submit" name="action" value="reset">שחזר לפי פריוריטי</button>
        <button type="button" data-cancel>ביטול</button>
      </form>
    </dialog>`;
}

function screenSection(csrf: string, path: string, user: UserRecord, access: PersonAccess): string {
  const manualNote = access.mirrorPriorityRead
    ? 'מסכים שמורשים בפריוריטי וזמינים לממשק נפתחים כאן לקריאה בלבד. מגבלות העמודות נבדקות בכל קריאה.'
    : access.manualPermissions
      ? 'כל מסך מתחיל סגור. פתיחת מסך לא פותחת את התת-מסכים. הסימון ליד כל שורה הוא הגישה בפועל.'
      : 'אפשר לפתוח רק מסך שכבר פתוח לאדם הזה בפריוריטי. פריוריטי הוא תקרה: מסך נעול שם נשאר סגור גם אם מנסים לאפשר אותו כאן.';
  if (!user.ceilingEnforced) {
    return `<section class="card"><h2>מסכים</h2>
      <p class="empty">קודם מעדכנים את האנשים מפריוריטי. בלי זה אי אפשר לדעת אילו מסכים פתוחים לו שם, ולכן לא פותחים כאן כלום אוטומטית.</p>
      ${access.screens.length ? privilegeTree(csrf, path, access.screens, access) : ''}
    </section>`;
  }
  if (access.screens.length === 0) {
    return `<section class="card"><h2>מסכים</h2>
      <p class="empty">אין מסכים שאפשר לפתוח. או שפריוריטי לא שיתף את ההרשאות, או שלאדם הזה אין שם גישה למסכים.</p>
    </section>`;
  }
  const nestedColumns = access.screens.some(
    (screen) =>
      (screen.columns?.length ?? 0) > 0 ||
      (screen.children ?? []).some((child) => (child.columns?.length ?? 0) > 0),
  );
  const leftover = nestedColumns
    ? access.fields.filter(
        (field) =>
          !access.screens.some(
            (screen) =>
              screen.columns?.some(
                (column) => column.form === field.form && column.field === field.field,
              ) ||
              (screen.children ?? []).some((child) =>
                child.columns?.some(
                  (column) => column.form === field.form && column.field === field.field,
                ),
              ),
          ),
      )
    : access.fields;
  return `<section class="card"><h2>מסכים</h2>
    <p class="muted">${manualNote}</p>
    ${access.branchReady ? branchDialog(csrf, path, user, access) : ''}
    ${access.priorityMenu?.length ? '<p class="muted">המבנה מפריוריטי. הפריטים בכל ענף מסודרים לפי שם.</p>' : ''}
    ${privilegeTree(csrf, path, access.screens, access)}
    ${leftover.length ? fieldForms(csrf, path, leftover) : ''}
  </section>`;
}

function screenNode(csrf: string, path: string, screen: ScreenToggle | TreeScreen): string {
  if ('menu' in screen && screen.menu) {
    if (!screen.children?.length) {
      return `<div class="priv-row" data-tree-node data-tree-kind="module" data-label="${esc(screen.label)}" data-code="${esc(screen.form)}" data-mark="${esc(screen.mark ?? 'X')}">
        ${privilegeMark(screen.mark ?? 'X')}
        <span class="priv-name"><strong>${esc(screen.label)}</strong></span>
      </div>`;
    }
    return `<details class="priv-node priv-module" data-tree-node data-tree-kind="module" data-label="${esc(screen.label)}" data-code="${esc(screen.form)}">
      <summary class="priv-row">
        ${privilegeMark(screen.mark ?? 'X')}
        <span class="priv-name"><strong>${esc(screen.label)}</strong></span>
      </summary>
      <div class="priv-children">${(screen.children ?? []).map((child) => screenNode(csrf, path, child)).join('')}</div>
    </details>`;
  }
  const own =
    screen.ownMark ??
    screen.mark ??
    (screen.locked
      ? 'X'
      : screen.ceilingAccess === 'write'
        ? 'W'
        : screen.ceilingAccess === 'read'
          ? 'R'
          : screen.allowed
            ? 'R'
            : 'X');
  const mark = screen.mark ?? own;
  const locked = screen.locked || ('managed' in screen && screen.managed) ? ' disabled' : '';
  const lockNote = lockCaption(screen);
  const ceilingNote = ceilingCaption(screen);
  const enabled = screen.allowed && !screen.locked ? '1' : '0';
  const toggle = `<form method="post" action="${esc(path)}/screens" class="priv-toggle" data-toggle="screen">${csrfField(csrf)}
        <input type="hidden" name="form" value="${esc(screen.form)}">
        <input type="hidden" name="allowed" value="${screen.allowed ? '0' : '1'}">
        <button class="toggle ${screen.allowed ? 'on' : 'off'}" type="submit" data-state="${
          screen.allowed ? 'open' : 'closed'
        }" aria-pressed="${screen.allowed ? 'true' : 'false'}"${locked}>${
          screen.allowed ? 'פתוח' : 'סגור'
        }</button>
      </form>`;
  const children = screen.children?.length
    ? `<div class="priv-children">${screen.children.map((child) => screenNode(csrf, path, child)).join('')}</div>`
    : '';
  const columns = screen.columns?.length
    ? `<details class="priv-columns"><summary>עמודות</summary>${fieldForms(
        csrf,
        path,
        screen.columns,
        'לחצו כדי להסתיר. עמודה מוסתרת לא תופיע אצל העובד, גם אם המסך פתוח.',
      )}</details>`
    : '';
  const body = `${children}${columns}`;
  const attrs = ` data-tree-node data-tree-kind="screen" data-screen="" data-code="${esc(screen.form)}" data-label="${esc(screen.label)}" data-own-mark="${esc(own)}" data-mark="${esc(mark)}" data-enabled="${enabled}" data-locked="${screen.locked ? '1' : '0'}" data-ceiling="${esc(screen.ceilingAccess ?? '')}"`;
  const identity = `<span class="priv-row-main">
        ${privilegeMark(mark)}
        <span class="priv-name"><strong>${esc(screen.label)}</strong>
          <small>${esc(screen.note)}</small>
          ${ceilingNote}${lockNote}
        </span>
      </span>`;
  if (!body) {
    return `<div class="priv-node priv-leaf"${attrs}><div class="priv-row">${identity}${toggle}</div></div>`;
  }
  return `<div class="priv-head"${attrs}>
      <details class="priv-node priv-screen">
        <summary class="priv-row">${identity}</summary>
        ${body}
      </details>
      ${toggle}
    </div>`;
}

function ceilingCaption(screen: ScreenToggle | TreeScreen): string {
  if (screen.ceilingAccess === 'write') {
    return '<small class="priv-ceiling">תקרת פריוריטי: אפשר גם לשנות</small>';
  }
  if (screen.ceilingAccess === 'read') {
    return '<small class="priv-ceiling">תקרת פריוריטי: קריאה בלבד</small>';
  }
  return '';
}

function lockCaption(screen: ScreenToggle | TreeScreen): string {
  if (screen.lockKind === 'priority') {
    return '<small class="priv-lock">נעול לפי פריוריטי: אין גישה</small>';
  }
  if (screen.lockKind === 'unimported') {
    return '<small class="priv-lock">נעול לפי פריוריטי: התקרה לא יובאה</small>';
  }
  if (screen.lockKind === 'unlinked') {
    return '<small class="priv-lock">נעול: האדם לא מקושר לפריוריטי</small>';
  }
  if (screen.locked) {
    return '<small class="priv-lock">נעול לפי פריוריטי</small>';
  }
  if (!screen.allowed) {
    return '<small class="priv-manual">כבוי ידנית כאן</small>';
  }
  return '';
}

function fieldForms(csrf: string, path: string, fields: FieldToggle[], hint?: string): string {
  const line = hint ?? 'עמודה שפריוריטי מסתיר אי אפשר להציג כאן.';
  return `<h3>עמודות</h3><p class="muted">${line}</p>${fields
    .map((field) => {
      const locked = field.locked ? ' disabled' : '';
      return `<form method="post" action="${esc(path)}/fields" class="choice" data-toggle="field">${csrfField(csrf)}
        <input type="hidden" name="form" value="${esc(field.form)}">
        <input type="hidden" name="field" value="${esc(field.field)}">
        <input type="hidden" name="hidden" value="${field.hidden ? '0' : '1'}">
        <span><strong>${esc(field.label)}</strong><small class="code">${esc(field.form)}.${esc(field.field)}</small></span>
        <button class="toggle ${field.hidden ? 'hidden' : 'shown'}" type="submit" data-state="${
          field.hidden ? 'hidden' : 'shown'
        }" aria-pressed="${field.hidden ? 'true' : 'false'}"${locked}>${
          field.hidden ? 'מוסתר' : 'גלוי'
        }</button>
      </form>`;
    })
    .join('')}`;
}

function copyForm(csrf: string, path: string, others: { id: string; label: string }[]): string {
  if (others.length === 0) return '<p class="muted">אין אדם אחר להעתיק ממנו.</p>';
  const options = others
    .map((person) => `<option value="${esc(person.id)}">${esc(person.label)}</option>`)
    .join('');
  return `<form method="post" action="${esc(path)}/copy" class="row">${csrfField(csrf)}
    <p><label class="field" for="fromUser">העתקת הגדרות מאדם</label><select id="fromUser" name="fromUser" required>${options}</select></p>
    <p class="actions"><button class="secondary" type="submit">העתקה</button></p>
  </form>`;
}

function templateForm(
  csrf: string,
  path: string,
  user: UserRecord,
  roles: RoleRecord[],
  allRoles: RoleRecord[],
): string {
  if (allRoles.length === 0) {
    return '<p class="empty">אין עדיין תבניות. <a href="/roles">צרו תבנית</a> ואז אפשר להחיל אותה.</p>';
  }
  const assigned = new Set(roles.map((role) => role.id));
  return allRoles
    .map((role) => {
      const on = assigned.has(role.id);
      if (on) {
        return `<div class="choice"><span><strong>${text(role.name)}</strong><small>התבנית הזו פעילה</small></span>
          <a class="btn secondary" href="/users/${esc(user.id)}?confirm=role&amp;id=${esc(role.id)}">הסרה</a></div>`;
      }
      return `<form method="post" action="${esc(path)}/roles" class="choice">${csrfField(csrf)}
        <input type="hidden" name="roleId" value="${esc(role.id)}">
        <input type="hidden" name="assigned" value="1">
        <span><strong>${text(role.name)}</strong><small>${role.description ? text(role.description) : 'עדיין לא הוחלה'}</small></span>
        <button class="secondary" type="submit">החלת תבנית</button></form>`;
    })
    .join('');
}

function roleSummary(permissions: PermissionRecord[]): string {
  if (permissions.length === 0) {
    return '<section class="outcome"><h2>עדיין אין הרשאות</h2><p>אפשר להתחיל מהגדרה מוכנה למטה.</p></section>';
  }
  const forms = permissions
    .filter((item) => item.scope === 'entity' && item.effect === 'allow')
    .map((item) => heFormChoice(item.value));
  const hides = permissions
    .filter((item) => item.scope === 'field' && item.effect === 'deny')
    .map((item) => heFieldChoice(item.value));
  const globalHide = permissions.some(
    (item) => item.scope === 'field' && item.effect === 'deny' && !item.value.includes('.'),
  );
  const printAllowed = permissions.some(
    (item) => item.scope === 'print' && item.effect === 'allow',
  );
  const printLine =
    globalHide && !printAllowed
      ? '<p>אי אפשר להדפיס אף מסך. עמודה מוסתרת מופיעה בהדפסה, לכן ההדפסה חסומה.</p>'
      : '';
  return `<section class="outcome"><h2>מה התבנית כוללת</h2>
    ${forms.length ? `<p>מסכים: ${esc(forms.join(', '))}</p>` : '<p>אין מסך פתוח.</p>'}
    ${hides.length ? `<p>${esc(hides.join(', '))}</p>` : ''}
    ${printLine}
  </section>`;
}

function starterBlock(csrf: string, path: string, open: boolean): string {
  const cards = STARTERS.map((pack) => {
    const title =
      pack.id === 'warehouse-reader'
        ? 'מחסן, צפייה בלבד'
        : pack.id === 'accounting-reader'
          ? 'הנהלת חשבונות, צפייה בלבד'
          : 'מכירות, טיוטות בלבד';
    const detail =
      pack.id === 'warehouse-reader'
        ? 'רואה פריטים ומלאי. בלי שינויים, ובלי עמודות מחיר ועלות.'
        : pack.id === 'accounting-reader'
          ? 'רואה לקוחות, חשבוניות וכרטיסים. בלי שינוי ובלי קליטה.'
          : 'יכול לעדכן לקוחות והזמנות שעוד לא נסגרו.';
    return `<form method="post" action="${esc(path)}/permissions" class="card">${csrfField(csrf)}
      <input type="hidden" name="starter" value="${esc(pack.id)}">
      <h3>${esc(title)}</h3><p class="muted">${esc(detail)}</p>
      <button type="submit">השתמשו בהגדרה הזו</button></form>`;
  }).join('');
  if (open) {
    return `<section><h2>התחלה מהגדרה מוכנה</h2><p class="muted">מוסיף רק מה שעדיין אין. אפשר להסיר אחר כך.</p><div class="starters">${cards}</div></section>`;
  }
  return `<details class="card"><summary>הגדרות מוכנות</summary><div class="starters">${cards}</div></details>`;
}

function badges(user: UserRecord): string {
  const status = user.disabled
    ? '<span class="badge off">כבוי</span>'
    : '<span class="badge">פעיל</span>';
  const link = user.ceilingEnforced
    ? '<span class="badge">מקושר לפריוריטי</span>'
    : '<span class="badge warn">לא מקושר</span>';
  const admin = user.isAdmin ? '<span class="badge">נכנס לדף הזה</span>' : '';
  return `${status}${link}${admin}`;
}

function issuedBlock(token: string | undefined): string {
  if (!token) return '';
  return `<section class="card"><h2>העתיקו את המפתח עכשיו</h2>
    <p>זו הפעם היחידה שהוא מוצג. שמרו אותו, והדביקו אותו אצל העובד.</p>
    <p class="token" id="issued-token">${esc(token)}</p>
    <p class="actions"><button type="button" class="secondary" data-copy="issued-token">העתקת המפתח</button></p>
  </section>`;
}

function tokenTable(path: string, tokens: TokenRecord[]): string {
  if (tokens.length === 0) return '<p class="empty">אין עדיין מפתח. הנפיקו אחד והעתיקו אותו.</p>';
  const rows = tokens
    .map((token) => {
      const state = token.revokedAt
        ? '<span class="badge off">בוטל</span>'
        : '<span class="badge">פעיל</span>';
      const used = token.lastUsedAt ? formatWhen(token.lastUsedAt) : 'עדיין לא השתמשו';
      const action = token.revokedAt
        ? ''
        : `<a class="btn warn" href="${esc(path)}?confirm=token&amp;id=${esc(token.id)}">ביטול</a>`;
      return `<tr>
        <td data-label="שם">${text(token.label)}</td>
        <td data-label="מתחיל ב" class="code">${esc(token.prefix)}…</td>
        <td data-label="שימוש אחרון">${esc(used)}</td>
        <td data-label="מצב">${state}</td>
        <td data-label="">${action}</td>
      </tr>`;
    })
    .join('');
  return `<table><thead><tr><th>שם</th><th>מתחיל ב</th><th>שימוש אחרון</th><th>מצב</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function grantTable(path: string, permissions: PermissionRecord[]): string {
  if (permissions.length === 0) return '<p class="empty">אין עדיין שורות בהגדרות הנוספות.</p>';
  const rows = permissions
    .map((perm) => {
      const label =
        perm.scope === 'entity'
          ? heFormChoice(perm.value)
          : perm.scope === 'field'
            ? heFieldChoice(perm.value)
            : perm.value;
      const verb = perm.effect === 'allow' ? 'מותר' : 'חסום';
      return `<tr>
        <td data-label="הרשאה"><strong>${esc(verb)} — ${esc(label)}</strong></td>
        <td data-label=""><a class="btn secondary" href="${esc(path)}?confirm=grant&amp;id=${esc(String(perm.id))}">הסרה</a></td>
      </tr>`;
    })
    .join('');
  return `<table><thead><tr><th>הרשאה</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function advancedGrant(
  csrf: string,
  action: string,
  pagePath: string,
  picker: GrantPicker,
): string {
  const forms = picker.forms.slice(0, 40);
  const options = forms
    .map((form) => `<option value="${esc(form)}">${esc(heFormChoice(form))}</option>`)
    .join('');
  return `<form method="post" action="${esc(action)}">${csrfField(csrf)}
    <div class="row">
      <p><label class="field" for="scope">סוג</label><select id="scope" name="scope">
        <option value="access">סוג עבודה</option>
        <option value="entity">מסך</option>
        <option value="field">עמודה</option>
        <option value="print">הדפסה</option>
        <option value="tool">כלי בודד</option>
      </select></p>
      <p><label class="field" for="effect">פעולה</label><select id="effect" name="effect">
        <option value="allow">לאפשר</option>
        <option value="deny">לחסום</option>
      </select></p>
      <p><label class="field" for="value">ערך</label><input id="value" name="value" list="known-values" class="ltr" required placeholder="CUSTOMERS"></p>
    </div>
    <datalist id="known-values">${options}<option value="read">קריאה</option><option value="write">שינוי</option><option value="sensitive-cost-price">עמודות מחיר ועלות</option></datalist>
    <p class="muted">מסך או עמודה שפריוריטי לא מרשה לא יישמרו, גם אם בוחרים לאפשר.</p>
    <button class="secondary" type="submit">הוספה</button>
    <a class="btn secondary" href="${esc(pagePath)}">ביטול</a>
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
      'לכבות את האדם הזה?',
      `${text(user.displayName || user.username)} לא יוכל להשתמש במפתח עד שתפעילו אותו. המפתחות נשארים ואפשר לבטל אותם בנפרד.`,
      `<form method="post" action="${esc(path)}/state">${csrfField(csrf)}<input type="hidden" name="disabled" value="1"><button class="warn" type="submit">כיבוי</button></form>`,
      path,
    );
  }
  if (confirm.kind === 'token') {
    const token = tokens.find((item) => item.id === confirm.id && !item.revokedAt);
    if (!token) return '';
    return confirmBox(
      'לבטל את המפתח?',
      `${text(token.label)} (מתחיל ב-<span class="code">${esc(token.prefix)}</span>) יפסיק לעבוד מיד. אפשר להנפיק מפתח חדש. האדם עצמו לא נמחק.`,
      `<form method="post" action="/tokens/${esc(token.id)}/revoke">${csrfField(csrf)}<button class="warn" type="submit">ביטול המפתח</button></form>`,
      path,
    );
  }
  if (confirm.kind === 'role') {
    const role = roles.find((item) => item.id === confirm.id);
    if (!role) return '';
    return confirmBox(
      'להסיר את התבנית?',
      `${text(role.name)} תוסר מ-${text(user.displayName || user.username)}. שאר ההגדרות נשארות. התבנית עצמה לא נמחקת.`,
      `<form method="post" action="${esc(path)}/roles">${csrfField(csrf)}<input type="hidden" name="roleId" value="${esc(role.id)}"><input type="hidden" name="assigned" value="0"><button class="warn" type="submit">הסרת התבנית</button></form>`,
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
  const label = perm.scope === 'entity' ? heFormChoice(perm.value) : heFieldChoice(perm.value);
  return confirmBox(
    'להסיר את ההרשאה?',
    esc(label),
    `<form method="post" action="/permissions/${esc(String(perm.id))}/delete">${csrfField(csrf)}<button class="warn" type="submit">הסרה</button></form>`,
    path,
  );
}

function confirmBox(title: string, bodyHtml: string, form: string, cancel: string): string {
  return `<section class="confirm"><h2>${esc(title)}</h2><p>${bodyHtml}</p><div class="actions">${form}<a class="btn secondary" href="${esc(cancel)}">ביטול</a></div></section>`;
}

const AUDIT_ACTIONS: Record<string, string> = {
  login: 'כניסה לדף ההגדרות',
  token_issued: 'הונפק מפתח',
  token_revoked: 'בוטל מפתח',
  user_created: 'נוסף אדם',
  user_disabled: 'שונה מצב של אדם',
  admin_access: 'שונתה גישה לדף הזה',
  role_assignment: 'שויכה או הוסרה תבנית',
  role_created: 'נוצרה תבנית',
  permission_granted: 'נוספה הרשאה',
  permission_revoked: 'הוסרה הרשאה',
  priority_sync: 'עדכון מפריוריטי',
  manual_permissions: 'מצב הרשאות ידני',
  priority_query: 'שאילתה',
  priority_update_record: 'שינוי רשומה',
  screen_set: 'שונה מסך',
  field_set: 'שונתה עמודה',
  template_screen: 'שונה מסך בתבנית',
  template_field: 'שונתה עמודה בתבנית',
  template_assigned: 'הוחלה תבנית על אנשים',
  template_deleted: 'נמחקה תבנית',
  unknown_fields_policy: 'עמודות שלא נקראו',
  stale_fields_cleared: 'נוקתה רשימת עמודות ישנה',
  access_copied: 'הועתקו הגדרות',
  ceiling_opened: 'נפתחו מסכים לפי פריוריטי',
  priority_user_linked: 'קושר אדם לפריוריטי',
  help_auth: 'מפתח שנדחה',
};

const AUDIT_REASONS: Record<string, string> = {
  allow: 'הותר',
  admin: 'שונה כאן',
  login_succeeded: 'נכנס',
  login_failed: 'הכניסה לא הצליחה',
  invalid_token: 'המפתח לא התקבל',
  field_denied: 'עמודה חסומה',
  tool_denied: 'הפעולה חסומה',
  default_deny: 'אין הרשאה',
  access_denied: 'סוג העבודה לא מותר',
  entity_denied: 'המסך לא מותר',
  priority_ceiling: 'חסום לפי פריוריטי',
  priority_unsynced: 'אין תמונת הרשאות עדכנית',
  api_form_disabled: 'המסך לא זמין בחיבור לפריוריטי',
  api_forms_unknown: 'רשימת המסכים מפריוריטי לא נקראה',
  read_only: 'השרת במצב קריאה בלבד',
  user_disabled: 'האדם כבוי',
  fields_unknown: 'העמודות לא ידועות',
  priority_unlinked: 'האדם לא מקושר לפריוריטי',
  query_rejected: 'השאילתה לא נבדקה',
  rate_limited: 'יותר מדי בקשות',
  print_blocked: 'ההדפסה חסומה',
  entity_required: 'הקריאה לא ציינה מסך מותר',
  entity_unmapped: 'הפעולה לא משויכת למסך',
};

const AUDIT_DETAILS: Record<string, string> = {
  write: 'שינוי',
  update: 'שינוי',
  create: 'יצירה',
  delete: 'מחיקה',
  irreversible: 'פעולה שאי אפשר לבטל',
  read: 'צפייה',
  unfiltered: 'בלי בחירת עמודות',
  $search: 'חיפוש חופשי',
};

function auditDetail(detail: string): string {
  const raw = detail.trim();
  if (!raw) return '';
  if (AUDIT_DETAILS[raw]) return AUDIT_DETAILS[raw];
  if (raw.includes('.')) return heFieldChoice(raw);
  if (/^[A-Z][A-Z0-9_]*$/.test(raw)) {
    const form = heFormChoice(raw);
    if (form !== raw) return form;
    const field = heFieldChoice(raw);
    if (field !== raw) return field;
  }
  return raw;
}

function auditWhat(name: string): string {
  return AUDIT_ACTIONS[name] ?? name;
}

function auditResult(decision: string, reason: string): string {
  if (decision === 'allow') return 'הותר';
  return `נחסם — ${AUDIT_REASONS[reason] ?? reason}`;
}

function auditTable(rows: AuditRecord[]): string {
  if (rows.length === 0) {
    return '<p class="empty">אין כאן פעילות עדיין. כניסות, שינויים ופעולות יופיעו כאן.</p>';
  }
  const body = rows
    .map((row) => {
      const label = auditWhat(row.name);
      const who =
        row.username === 'anonymous'
          ? 'בלי כניסה תקינה'
          : row.priorityLogin && row.priorityLogin !== row.username
            ? `${text(row.username)} <span class="muted code">${esc(row.priorityLogin)}</span>`
            : text(row.username);
      return `<tr>
        <td data-label="מתי">${esc(formatWhen(row.at))}</td>
        <td data-label="מי">${who}</td>
        <td data-label="מה קרה"><strong>${esc(label)}</strong></td>
        <td data-label="תוצאה">${esc(auditResult(row.decision, row.reason))}${row.detail ? `<div class="muted"><bdi>${esc(auditDetail(row.detail))}</bdi></div>` : ''}</td>
      </tr>`;
    })
    .join('');
  return `<div class="scroll"><table><thead><tr><th>מתי</th><th>מי</th><th>מה קרה</th><th>תוצאה</th></tr></thead><tbody>${body}</tbody></table></div>`;
}

function formatWhen(ms: number): string {
  const date = new Date(ms);
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${pad(date.getUTCDate())}.${pad(date.getUTCMonth() + 1)}.${date.getUTCFullYear()} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())} UTC`;
}
