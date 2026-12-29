import {
  type DirectoryReport,
  type ODataSource,
  readPriorityDirectory,
} from './priority-directory.js';
import type { AuthzStore } from './store.js';
import { AuthzError } from './types.js';

export interface SyncApplyResult {
  status: 'ok' | 'partial' | 'failed';
  created: number;
  updated: number;
  skipped: string[];
  detail: string;
}

/**
 * Writes a directory snapshot into the local permissions database.
 * People who disappear from a successful user list lose their ceiling and
 * are denied until they show up again. A failed user read does not do that.
 */
export function applyPriorityDirectory(
  store: AuthzStore,
  report: DirectoryReport,
): SyncApplyResult {
  return store.transaction(() => applyInside(store, report));
}

const running = new WeakMap<AuthzStore, Promise<SyncApplyResult>>();

/**
 * Reads Priority and applies the snapshot, one sync per store at a time.
 * A caller that arrives mid-sync shares the running one, so an older snapshot
 * is never applied over a newer one.
 */
export function syncPriorityDirectory(
  store: AuthzStore,
  source: ODataSource,
): Promise<SyncApplyResult> {
  const current = running.get(store);
  if (current) return current;
  const run = readPriorityDirectory(source)
    .then((report) => applyPriorityDirectory(store, report))
    .finally(() => running.delete(store));
  running.set(store, run);
  return run;
}

function applyInside(store: AuthzStore, report: DirectoryReport): SyncApplyResult {
  if (store.hasColumnSchema() && !report.columnSchema) {
    report.coverage.truncated = true;
    report.coverage.fieldPrivileges = 'unavailable';
  }
  const detail = hebrewDetail(report);
  if (report.coverage.users !== 'imported') {
    store.recordSync({
      status: 'failed',
      detail,
      usersImported: 0,
      coverageJson: JSON.stringify(report.coverage),
    });
    return { status: 'failed', created: 0, updated: 0, skipped: [], detail };
  }
  if (report.coverage.apiForms === 'imported' && report.apiForms) {
    store.replaceApiForms(report.apiForms);
  }
  const effective =
    report.coverage.effectiveFormPrivileges === true &&
    report.usersComplete &&
    report.users.length > 0;
  if (effective && !report.coverage.truncated && report.coverage.formPrivileges === 'imported') {
    store.enablePriorityReadMirror();
  }
  const truncated = report.coverage.truncated || (store.mirrorPriorityRead() && !effective);
  const formsKnown = !truncated && report.coverage.formPrivileges === 'imported';
  if (formsKnown && report.columnSchema) store.saveColumnSchema(report.columnSchema);
  const fieldsKnown = !truncated && report.coverage.fieldPrivileges === 'imported';
  const status = truncated
    ? 'failed'
    : formsKnown && fieldsKnown && report.coverage.apiForms === 'imported'
      ? 'ok'
      : 'partial';
  let created = 0;
  let updated = 0;
  const skipped: string[] = [];
  const seen: string[] = [];
  store.clearPendingLinks();
  for (const user of report.users) {
    try {
      const saved = store.importPriorityUser({
        login: user.login,
        priorityUserId: user.priorityId,
        displayName: user.displayName,
        inactive: user.inactive,
        syncStatus: status,
        syncDetail: detail,
        formsKnown,
        fieldsKnown,
        forms: formsKnown ? user.forms : [],
        fields: fieldsKnown ? user.fields : [],
      });
      if (saved.status === 'needs-link') {
        if (!user.inactive) {
          store.savePendingLink({
            login: user.login,
            priorityUserId: user.priorityId,
            displayName: user.displayName,
            inactive: user.inactive,
            syncStatus: status,
            syncDetail: detail,
            formsKnown,
            fieldsKnown,
            forms: formsKnown ? user.forms : [],
            fields: fieldsKnown ? user.fields : [],
          });
        }
        skipped.push(user.login);
        continue;
      }
      if (formsKnown) store.replacePriorityMenu(saved.id, user.login, user.menu ?? []);
      if (saved.created) created += 1;
      else updated += 1;
      seen.push(user.login.trim());
    } catch (error) {
      if (error instanceof AuthzError) {
        skipped.push(user.login);
        continue;
      }
      throw error;
    }
  }
  if (report.usersComplete && report.users.length > 0) {
    store.markLinkedUsersMissing(seen);
  }
  store.recordSync({
    status,
    detail,
    usersImported: report.users.length,
    coverageJson: JSON.stringify(report.coverage),
  });
  return { status, created, updated, skipped, detail };
}

function hebrewDetail(report: DirectoryReport): string {
  const parts: string[] = [];
  if (report.coverage.users === 'imported') {
    const active = report.users.filter((user) => !user.inactive).length;
    parts.push(`נקראו ${report.users.length} אנשים מפריוריטי, מהם ${active} פעילים.`);
  } else if (
    report.coverage.notes.some(
      (note) => note.name === 'PRIVUSERS/ACTIVE' || note.name.endsWith('/USERPRIV_SUBFORM'),
    )
  ) {
    parts.push(
      'לא הצלחנו לקרוא מי פעיל בפריוריטי, ולכן רשימת האנשים לא עודכנה. הרשימה הקודמת נשמרה.',
    );
  } else {
    parts.push('לא הצלחנו לקרוא את רשימת האנשים מפריוריטי.');
  }
  if (report.coverage.formPrivileges !== 'imported') {
    parts.push('לא נמצאו ב-API המסכים שכל אדם רשאי לפתוח, ולכן אי אפשר לפתוח גישה.');
  }
  if (report.coverage.fieldPrivileges !== 'imported') {
    parts.push(
      'לא הצלחנו לקרוא אילו עמודות מוסתרות. רשימה קודמת נשמרת אם הייתה. בלי רשימה אי אפשר לשנות נתונים, וצפייה בלי בחירת עמודות מותרות נחסמת, אלא אם בבית סומן לאפשר בכל זאת.',
    );
  }
  if (report.coverage.apiForms !== 'imported') {
    parts.push('לא נקראה רשימת המסכים הפתוחים ל-API, ולכן מסך שלא אומת נשאר חסום.');
  }
  if (report.coverage.truncated) {
    parts.push(
      'קריאת ההרשאות נקטעה באמצע, ולכן לא נשמרה תקרת גישה. כולם נשארים חסומים עד עדכון מלא.',
    );
  }
  const missing = report.coverage.usersWithoutPrivileges;
  if (missing.length > 0) {
    const shown = missing.slice(0, 12).join(', ');
    const more = missing.length > 12 ? ` ועוד ${missing.length - 12}` : '';
    parts.push(`לאנשים האלה לא נמצאה גישה לאף מסך בפריוריטי, ולכן אין להם גישה: ${shown}${more}.`);
  }
  if (report.columnSchema)
    parts.push('הרשאות העמודות סונכרנו. קריאת נתונים חסומה עד לאימות הרשאות הרשומות.');
  return parts.join(' ');
}
