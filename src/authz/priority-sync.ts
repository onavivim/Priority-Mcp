import type { DirectoryReport } from './priority-directory.js';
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

function applyInside(store: AuthzStore, report: DirectoryReport): SyncApplyResult {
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
  const formsKnown = report.coverage.formPrivileges === 'imported';
  const fieldsKnown = report.coverage.fieldPrivileges === 'imported';
  const status =
    formsKnown && fieldsKnown && report.coverage.apiForms === 'imported' ? 'ok' : 'partial';
  let created = 0;
  let updated = 0;
  const skipped: string[] = [];
  const seen: string[] = [];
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
    parts.push(`נקראו ${report.users.length} אנשים מפריוריטי.`);
  } else {
    parts.push('לא הצלחנו לקרוא את רשימת האנשים מפריוריטי.');
  }
  if (report.coverage.formPrivileges !== 'imported') {
    parts.push('לא נמצאו ב-API המסכים שכל אדם רשאי לפתוח, ולכן אי אפשר לפתוח גישה.');
  }
  if (report.coverage.fieldPrivileges !== 'imported') {
    parts.push('הגבלות על עמודות לא הגיעו מפריוריטי. הסתרה שתעשו כאן נשמרת.');
  }
  if (report.coverage.apiForms !== 'imported') {
    parts.push('לא נקראה רשימת המסכים הפתוחים ל-API, ולכן מסך שלא אומת נשאר חסום.');
  }
  return parts.join(' ');
}
