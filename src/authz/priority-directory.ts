import { readFormColumns } from './form-columns.js';
import { priorityLoginKey } from './login-key.js';
import type { PriorityMenuEntry, PriorityMenuType } from './types.js';

/**
 * Read Priority users and, when the OData service exposes them, the form and
 * column privileges those users already have. The dedicated API user is the
 * only Priority login. People are never asked for a Priority password.
 *
 * When `EXECUSERPRIV` is open, it is the per-user effective privilege list and
 * is paged across all forms with an effective grant. Otherwise
 * the probe tries the form names used by the Windows client and by sites that
 * enable those screens for REST. A 404 or columns we do not recognise is
 * recorded as not imported. A column form that answers 200 with an empty row
 * list is imported as "no column hides". It is never treated as "this person
 * may do everything" when the form could not be read.
 */

export interface ODataSource {
  /** Path relative to the service root, such as `USERS` or `USERS?$top=200`. */
  get(path: string): Promise<{ status: number; body: unknown }>;
}

export type ImportState = 'imported' | 'unavailable';

export interface DirectoryUser {
  login: string;
  priorityId: string;
  displayName: string;
  inactive: boolean;
  forms: { form: string; access: 'read' | 'write' }[];
  menu?: PriorityMenuEntry[];
  fields: { form: string; field: string; restriction: 'hidden' | 'readonly' }[];
}

export interface DirectorySourceNote {
  name: string;
  status: 'used' | 'missing' | 'unrecognized' | 'error';
  note: string;
}

export interface DirectoryReport {
  columnSchema?: Record<string, string[]>;
  apiForms: string[] | null;
  users: DirectoryUser[];
  /** False when paging stopped early. Missing people must not be treated as removed. */
  usersComplete: boolean;
  coverage: {
    users: ImportState;
    formPrivileges: ImportState;
    effectiveFormPrivileges?: boolean;
    fieldPrivileges: ImportState;
    apiForms: ImportState;
    /** A privilege or column read stopped early. The ceiling from that sync is not kept. */
    truncated: boolean;
    /** Logins that were read, while screen privileges were imported, and had no positive grant. */
    usersWithoutPrivileges: string[];
    notes: DirectorySourceNote[];
  };
}

/** User master screens, first readable one wins. */
export const USER_FORMS = ['USERS', 'USERSB', 'SYSTEMUSERS'] as const;

/** System privileges for users. ACTIVE here is the system-user flag, not the employee card. */
export const PRIVUSERS_FORM = 'PRIVUSERS';
export const USERPRIV_SUBFORM = 'USERPRIV_SUBFORM';
const ACTIVE_FILTER = "ACTIVE eq 'Y'";

/** Per-user effective privileges for every form, menu, report, and procedure. */
export const EXECUSERPRIV_FORM = 'EXECUSERPRIV';

/** Direct "this login may open this screen" forms. */
export const DIRECT_FORM_PRIVILEGE_FORMS = [
  'USERFORMPRIV',
  'FORMPRIV',
  'FORMEXEC',
  'PRIVEXEC',
  'EXECFORMS',
  'USEREXEC',
] as const;

/** Login ↔ privilege, then privilege ↔ screen, joined when both are readable. */
export const USER_PRIVILEGE_FORMS = ['USERPRIV', 'PRIVUSERS'] as const;
export const PRIVILEGE_FORM_FORMS = ['PRIVEXEC', 'EXEC', 'FORMPRIV', 'FORMEXEC'] as const;

/** Column hidden / read-only forms. */
export const FIELD_PRIVILEGE_FORMS = [
  'FORMCLMNPRIV',
  'CLMNPRIV',
  'FPRIVCLMN',
  'USERCLMNPRIV',
] as const;

/** Subforms expanded from the user screen when the parent read succeeded. */
export const USER_EXPANDS = [
  'FORMPRIV_SUBFORM',
  'USERPRIV_SUBFORM',
  'EXEC_SUBFORM',
  'PRIV_SUBFORM',
  'CLMNPRIV_SUBFORM',
  'FORMCLMNPRIV_SUBFORM',
] as const;

const PAGE_CAP = 20;
const ROW_CAP = 2000;
const EXEC_PAGE_CAP = 300;
const EXEC_PAGE_SIZE = 1000;

interface RawRow {
  [key: string]: unknown;
}

interface ReadCaps {
  pageCap: number;
  rowCap: number;
}

export async function readPriorityDirectory(source: ODataSource): Promise<DirectoryReport> {
  const notes: DirectorySourceNote[] = [];
  const api = await readApiForms(source, notes);
  const listed = api.forms ? new Set(api.forms) : null;
  const users = await readUsers(source, listed, notes);
  const flagged = await applySystemUserActive(source, listed, notes, users);
  const privileges = await readPrivileges(source, listed, flagged.form, notes);
  let columns: Awaited<ReturnType<typeof readFormColumns>> | undefined;
  // Effective EXECUSERPRIV grants turn on the read mirror. Its columns come only from PRIVFORM.
  const mirrored = privileges.menus !== undefined;
  const privForm = listed?.has('PRIVFORM') === true;
  const nested = mirrored || (privForm && listed?.has(EXECUSERPRIV_FORM));
  if (nested && !privForm) {
    notes.push({
      name: 'PRIVFORM',
      status: 'missing',
      note: 'Not in the API form list. Column privileges were not imported.',
    });
  }
  if (
    nested &&
    privForm &&
    listed &&
    flagged.complete &&
    flagged.imported &&
    privileges.known &&
    !privileges.truncated
  ) {
    try {
      columns = await readFormColumns(source, flagged.users, listed);
      notes.push({
        name: 'PRIVFORM',
        status: 'used',
        note: `${columns.columns} columns, ${columns.rules} rules, ${columns.ambiguous.size} ambiguous login keys, ${columns.conflicts.size} ambiguous forms`,
      });
    } catch {
      notes.push({
        name: 'PRIVFORM',
        status: 'error',
        note: 'Incomplete nested column snapshot. No new grants.',
      });
    }
  }
  const fields: FieldBundle = nested
    ? {
        byLogin: columns?.byLogin ?? new Map(),
        known: !!columns,
        truncated: privForm && !columns,
        readable: !!columns,
        unrecognized: privForm && !columns,
      }
    : await readFields(source, listed, flagged.form, notes);
  let merged = attachPrivileges(flagged.users, privileges, fields);
  if (columns)
    for (const key of columns.ambiguous) {
      const candidates = merged.filter((u) => priorityLoginKey(u.login) === key);
      const active = candidates.filter((u) => columns.active.has(u.login));
      if (active.length !== 1) continue;
      const chosen = active[0];
      if (!chosen) continue;
      const exact = privileges.direct.get(`exact:${chosen.login}`);
      chosen.forms = Array.from(exact ?? new Map(), ([form, access]) => ({ form, access }));
      chosen.menu = privileges.menus?.get(`exact:${chosen.login}`) ?? [];
      chosen.fields = columns.exact.get(chosen.login) ?? [];
      chosen.inactive = false;
      merged = merged.filter((u) => priorityLoginKey(u.login) !== key || u === chosen);
      columns.ambiguous.delete(key);
    }
  if (columns)
    for (const user of merged) {
      user.inactive = !columns.active.has(user.login);
      if (columns.ambiguous.has(priorityLoginKey(user.login))) {
        user.inactive = true;
        user.forms = [];
        user.menu = [];
        continue;
      }
      user.forms = user.forms.filter((f) => !columns.conflicts.has(f.form));
      const granted = new Set(user.forms.map((f) => f.form));
      user.fields = user.fields.filter((f) => granted.has(f.form));
    }
  return {
    columnSchema: columns?.schema,
    apiForms: api.forms,
    users: merged,
    usersComplete: flagged.complete,
    coverage: {
      users: flagged.imported ? 'imported' : 'unavailable',
      formPrivileges: privileges.known && !privileges.truncated ? 'imported' : 'unavailable',
      effectiveFormPrivileges: privileges.menus !== undefined,
      fieldPrivileges: fields.known && !fields.truncated ? 'imported' : 'unavailable',
      apiForms: api.forms ? 'imported' : 'unavailable',
      truncated: privileges.truncated || fields.truncated,
      usersWithoutPrivileges:
        privileges.known && !privileges.truncated
          ? merged.filter((user) => user.forms.length === 0).map((user) => user.login)
          : [],
      notes,
    },
  };
}

async function readApiForms(
  source: ODataSource,
  notes: DirectorySourceNote[],
): Promise<{ forms: string[] | null }> {
  try {
    const response = await source.get('');
    if (response.status === 404 || response.status === 400) {
      notes.push({ name: 'service-document', status: 'missing', note: `HTTP ${response.status}` });
      return { forms: null };
    }
    if (response.status >= 400) {
      notes.push({ name: 'service-document', status: 'error', note: `HTTP ${response.status}` });
      return { forms: null };
    }
    const names = entitySetNames(response.body);
    if (names.length === 0) {
      notes.push({
        name: 'service-document',
        status: 'unrecognized',
        note: 'No entity set names in the service document.',
      });
      return { forms: null };
    }
    notes.push({
      name: 'service-document',
      status: 'used',
      note: `${names.length} API forms`,
    });
    return { forms: names };
  } catch {
    notes.push({ name: 'service-document', status: 'error', note: 'Request failed.' });
    return { forms: null };
  }
}

async function readUsers(
  source: ODataSource,
  listed: Set<string> | null,
  notes: DirectorySourceNote[],
): Promise<{ users: DirectoryUser[]; imported: boolean; form: string; complete: boolean }> {
  for (const form of USER_FORMS) {
    if (listed && !listed.has(form)) {
      notes.push({ name: form, status: 'missing', note: 'Not in the API form list.' });
      continue;
    }
    const page = await readForm(source, form, notes);
    if (!page) continue;
    const users: DirectoryUser[] = [];
    for (const row of page.rows) {
      const user = userFromRow(row);
      if (user) users.push(user);
    }
    if (page.rows.length > 0 && users.length === 0) {
      notes.push({
        name: form,
        status: 'unrecognized',
        note: 'Rows came back without a login column we recognise.',
      });
      continue;
    }
    if (users.length === 0) {
      notes.push({ name: form, status: 'used', note: 'The user list was empty.' });
      continue;
    }
    notes.push({ name: form, status: 'used', note: `${users.length} users` });
    return { users, imported: true, form, complete: page.complete };
  }
  const sawList = notes.some(
    (note) => note.status === 'used' && (USER_FORMS as readonly string[]).includes(note.name),
  );
  return { users: [], imported: sawList, form: '', complete: true };
}

/**
 * A system user is active only when ACTIVE equals `Y`. Null, blank, and any
 * other value are inactive. USERS has no ACTIVE column, and USERSB.EMPINACTIVE
 * is the employee-card flag, so neither is used here.
 */
async function applySystemUserActive(
  source: ODataSource,
  listed: Set<string> | null,
  notes: DirectorySourceNote[],
  users: { users: DirectoryUser[]; imported: boolean; form: string; complete: boolean },
): Promise<{ users: DirectoryUser[]; imported: boolean; form: string; complete: boolean }> {
  if (!users.imported || users.users.length === 0) return users;
  const active = await readActiveSystemUsers(source, listed, notes, users.form);
  if (!active) {
    notes.push({
      name: `${PRIVUSERS_FORM}/ACTIVE`,
      status: 'error',
      note: 'Could not read which system users are active.',
    });
    return { users: [], imported: false, form: users.form, complete: false };
  }
  return {
    ...users,
    users: users.users.map((user) => ({
      ...user,
      inactive: !active.has(priorityLoginKey(user.login)),
    })),
  };
}

async function readActiveSystemUsers(
  source: ODataSource,
  listed: Set<string> | null,
  notes: DirectorySourceNote[],
  userForm: string,
): Promise<Set<string> | undefined> {
  const fromPrivUsers = await readPrivUsersActive(source, listed, notes);
  if (fromPrivUsers) return fromPrivUsers;
  if (!userForm) return undefined;
  return readExpandedActive(source, notes, userForm);
}

async function readPrivUsersActive(
  source: ODataSource,
  listed: Set<string> | null,
  notes: DirectorySourceNote[],
): Promise<Set<string> | undefined> {
  if (listed && !listed.has(PRIVUSERS_FORM)) {
    notes.push({
      name: PRIVUSERS_FORM,
      status: 'missing',
      note: 'Not in the API form list. Trying the form directly.',
    });
  }
  const filtered = await readForm(source, privUsersActivePath(true), notes, PRIVUSERS_FORM);
  if (filtered) return activeLoginsFromPrivUsers(filtered, notes);
  const last = notes.at(-1);
  if (last?.name === PRIVUSERS_FORM && last.note === 'HTTP 400') {
    const unfiltered = await readForm(source, privUsersActivePath(false), notes, PRIVUSERS_FORM);
    if (unfiltered) return activeLoginsFromPrivUsers(unfiltered, notes);
  }
  return undefined;
}

function privUsersActivePath(filtered: boolean): string {
  const select = '$select=USERLOGIN,ACTIVE';
  if (!filtered) return `${PRIVUSERS_FORM}?${select}`;
  const encoded = encodeURIComponent(ACTIVE_FILTER).replaceAll("'", '%27');
  return `${PRIVUSERS_FORM}?${select}&$filter=${encoded}`;
}

function activeLoginsFromPrivUsers(
  page: { rows: RawRow[]; complete: boolean; unreliable: boolean },
  notes: DirectorySourceNote[],
): Set<string> | undefined {
  if (!page.complete || page.unreliable) {
    notes.push({
      name: PRIVUSERS_FORM,
      status: 'error',
      note: 'Stopped early. Active users were not kept.',
    });
    return undefined;
  }
  if (page.rows.length === 0) {
    notes.push({ name: PRIVUSERS_FORM, status: 'used', note: 'No active system users.' });
    return new Set();
  }
  const logins = new Set<string>();
  let sawLogin = false;
  let sawActive = false;
  for (const row of page.rows) {
    const login = loginOf(row);
    if (!login) continue;
    sawLogin = true;
    if (cell(row, 'ACTIVE') !== undefined) sawActive = true;
    if (systemUserActive(cell(row, 'ACTIVE'))) logins.add(priorityLoginKey(login));
  }
  if (!sawLogin || !sawActive) {
    notes.push({
      name: PRIVUSERS_FORM,
      status: 'unrecognized',
      note: 'Rows came back without USERLOGIN and ACTIVE.',
    });
    return undefined;
  }
  notes.push({
    name: PRIVUSERS_FORM,
    status: 'used',
    note: `${logins.size} active system users`,
  });
  return logins;
}

async function readExpandedActive(
  source: ODataSource,
  notes: DirectorySourceNote[],
  userForm: string,
): Promise<Set<string> | undefined> {
  const path = `${userForm}?$select=USERLOGIN,SNAME&$expand=${USERPRIV_SUBFORM}($select=ACTIVE)`;
  const page = await readForm(source, path, notes, `${userForm}/${USERPRIV_SUBFORM}`);
  if (!page) return undefined;
  if (!page.complete || page.unreliable) {
    notes.push({
      name: `${userForm}/${USERPRIV_SUBFORM}`,
      status: 'error',
      note: 'Stopped early. Active users were not kept.',
    });
    return undefined;
  }
  if (page.rows.length === 0) return new Set();
  const logins = new Set<string>();
  let sawLogin = false;
  let sawSubform = false;
  for (const row of page.rows) {
    const login = loginOf(row);
    if (!login) continue;
    sawLogin = true;
    const nested = row[USERPRIV_SUBFORM];
    if (nested === undefined) continue;
    sawSubform = true;
    const children = Array.isArray(nested) ? nested : rowsOf(nested);
    const active = children.some(
      (child) =>
        child && typeof child === 'object' && systemUserActive(cell(child as RawRow, 'ACTIVE')),
    );
    if (active) logins.add(priorityLoginKey(login));
  }
  if (!sawLogin || !sawSubform) {
    notes.push({
      name: `${userForm}/${USERPRIV_SUBFORM}`,
      status: 'unrecognized',
      note: 'Rows came back without USERPRIV_SUBFORM.',
    });
    return undefined;
  }
  notes.push({
    name: `${userForm}/${USERPRIV_SUBFORM}`,
    status: 'used',
    note: `${logins.size} active system users`,
  });
  return logins;
}

/** Live Priority data: only the letter Y means the system user is active. */
function systemUserActive(value: unknown): boolean {
  return typeof value === 'string' && value.trim().toUpperCase() === 'Y';
}

interface PrivilegeBundle {
  menus?: Map<string, PriorityMenuEntry[]>;
  known: boolean;
  truncated: boolean;
  direct: Map<string, Map<string, 'read' | 'write'>>;
  links: { login: string; priv: string }[];
  byPriv: Map<string, Map<string, 'read' | 'write'>>;
}

async function readPrivileges(
  source: ODataSource,
  listed: Set<string> | null,
  userForm: string,
  notes: DirectorySourceNote[],
): Promise<PrivilegeBundle> {
  const bundle: PrivilegeBundle = {
    known: false,
    truncated: false,
    direct: new Map(),
    links: [],
    byPriv: new Map(),
  };
  const exec = await readExecUserPrivileges(source, listed, notes, bundle);
  if (exec === 'imported' || exec === 'truncated') return bundle;
  if (userForm) {
    for (const expand of USER_EXPANDS) {
      if (expand.includes('CLMN')) continue;
      const page = await readForm(
        source,
        `${userForm}?$expand=${expand}`,
        notes,
        `${userForm}/${expand}`,
      );
      if (!page) continue;
      if (!page.complete) {
        bundle.truncated = true;
        notes.push({
          name: `${userForm}/${expand}`,
          status: 'error',
          note: 'Stopped early. Screen privileges were not kept.',
        });
        continue;
      }
      const nested = flattenExpand(page.rows, expand);
      if (applyFormRows(nested, bundle)) {
        notes.push({ name: `${userForm}/${expand}`, status: 'used', note: 'Expanded from users.' });
      }
    }
  }
  for (const form of DIRECT_FORM_PRIVILEGE_FORMS) {
    const page = await maybeRead(source, form, listed, notes);
    if (!page) continue;
    if (!page.complete) {
      bundle.truncated = true;
      notes.push({
        name: form,
        status: 'error',
        note: 'Stopped early. Screen privileges were not kept.',
      });
      continue;
    }
    if (page.rows.length === 0) continue;
    if (applyFormRows(page.rows, bundle)) {
      notes.push({ name: form, status: 'used', note: 'Direct form privileges.' });
    } else {
      notes.push({
        name: form,
        status: 'unrecognized',
        note: 'Rows came back without login and screen columns we recognise.',
      });
    }
  }
  for (const form of USER_PRIVILEGE_FORMS) {
    const page = await maybeRead(source, form, listed, notes);
    if (!page) continue;
    if (!page.complete) {
      bundle.truncated = true;
      notes.push({
        name: form,
        status: 'error',
        note: 'Stopped early. Screen privileges were not kept.',
      });
      continue;
    }
    if (page.rows.length === 0) continue;
    const before = bundle.links.length;
    for (const row of page.rows) {
      const link = linkFromRow(row);
      if (link) bundle.links.push(link);
    }
    if (bundle.links.length > before) {
      notes.push({ name: form, status: 'used', note: 'User to privilege links.' });
    } else {
      notes.push({
        name: form,
        status: 'unrecognized',
        note: 'Rows came back without a login and privilege column we recognise.',
      });
    }
  }
  for (const form of PRIVILEGE_FORM_FORMS) {
    const page = await maybeRead(source, form, listed, notes);
    if (!page) continue;
    if (!page.complete) {
      bundle.truncated = true;
      notes.push({
        name: form,
        status: 'error',
        note: 'Stopped early. Screen privileges were not kept.',
      });
      continue;
    }
    if (page.rows.length === 0) continue;
    const added = applyPrivFormRows(page.rows, bundle);
    if (added) notes.push({ name: form, status: 'used', note: 'Privilege to screen rows.' });
    else {
      notes.push({
        name: form,
        status: 'unrecognized',
        note: 'Rows came back without a privilege and screen column we recognise.',
      });
    }
  }
  if (bundle.links.length > 0 && bundle.byPriv.size > 0) bundle.known = true;
  if (bundle.truncated) {
    bundle.known = false;
    bundle.direct.clear();
    bundle.links = [];
    bundle.byPriv.clear();
  }
  return bundle;
}

/**
 * Read every effective form grant, including forms outside the MCP catalog.
 * Priority can omit nextLink and count even on full pages, so advance through
 * the composite key order until an empty page confirms the end.
 */
async function readExecUserPrivileges(
  source: ODataSource,
  listed: Set<string> | null,
  notes: DirectorySourceNote[],
  bundle: PrivilegeBundle,
): Promise<'imported' | 'truncated' | 'fallback'> {
  if (listed && !listed.has(EXECUSERPRIV_FORM)) {
    notes.push({
      name: EXECUSERPRIV_FORM,
      status: 'missing',
      note: 'Not in the API form list. Trying the form directly.',
    });
  }
  const filter = encodeURIComponent(
    "(TYPE eq 'F' or TYPE eq 'M' or TYPE eq 'P' or TYPE eq 'R') and (PRIV eq 'W' or PRIV eq 'R' or PRIV eq 'Q' or PRIV eq 'V')",
  ).replaceAll("'", '%27');
  const path = `${EXECUSERPRIV_FORM}?$filter=${filter}&$select=ENAME,TYPE,TITLE,FATENAME,FATTYPE,USERLOGIN,PRIV,EXEC,USER,FATEXEC&$orderby=EXEC,USER,FATEXEC&$top=${EXEC_PAGE_SIZE}`;
  const visited = new Set<string>();
  const menus = new Map<string, PriorityMenuEntry[]>();
  let offset = 0;
  for (let page = 0; page < EXEC_PAGE_CAP; page += 1) {
    const result = await readForm(source, `${path}&$skip=${offset}`, notes, EXECUSERPRIV_FORM, {
      pageCap: EXEC_PAGE_CAP,
      rowCap: EXEC_PAGE_SIZE,
    });
    if (!result && page === 0) return 'fallback';
    if (!result?.complete || result.unreliable) break;
    if (result.rows.length === 0) {
      bundle.known = true;
      bundle.menus = menus;
      notes.push({
        name: EXECUSERPRIV_FORM,
        status: 'used',
        note: 'Per-user form privileges for all screens.',
      });
      return 'imported';
    }
    // Refuse a repeated page if a server ignores the offset or repeats a cursor.
    const boundary = JSON.stringify([result.rows[0], result.rows.at(-1)]);
    if (visited.has(boundary)) break;
    visited.add(boundary);
    const formRows = result.rows.filter((row) => !execTypeIgnored(row));
    if (formRows.length > 0 && !applyExecUserPrivRows(formRows, bundle)) break;
    for (const row of result.rows) {
      const entry = priorityMenuEntry(row);
      if (!entry) continue;
      const key = priorityLoginKey(loginOf(row));
      if (!key) continue;
      const entries = menus.get(key) ?? [];
      entries.push(entry);
      menus.set(key, entries);
      const exact = `exact:${loginOf(row)}`;
      const exactMenu = menus.get(exact) ?? [];
      exactMenu.push(entry);
      menus.set(exact, exactMenu);
    }
    offset += result.rows.length;
  }

  bundle.truncated = true;
  bundle.direct.clear();
  notes.push({
    name: EXECUSERPRIV_FORM,
    status: 'error',
    note: 'Screen privilege pagination did not finish. No partial grants were kept.',
  });
  return 'truncated';
}

interface FieldBundle {
  known: boolean;
  truncated: boolean;
  /** A column form answered 200 and was fully read, even if it listed nobody. */
  readable: boolean;
  /** A 200 body had rows we could not interpret. That is not an empty privilege list. */
  unrecognized: boolean;
  byLogin: Map<string, { form: string; field: string; restriction: 'hidden' | 'readonly' }[]>;
}

async function readFields(
  source: ODataSource,
  listed: Set<string> | null,
  userForm: string,
  notes: DirectorySourceNote[],
): Promise<FieldBundle> {
  const bundle: FieldBundle = {
    known: false,
    truncated: false,
    readable: false,
    unrecognized: false,
    byLogin: new Map(),
  };
  if (userForm) {
    for (const expand of USER_EXPANDS) {
      if (!expand.includes('CLMN')) continue;
      const page = await readForm(
        source,
        `${userForm}?$expand=${expand}`,
        notes,
        `${userForm}/${expand}`,
      );
      if (!page) continue;
      if (!page.complete || page.unreliable) {
        if (!page.complete) bundle.truncated = true;
        if (page.unreliable) bundle.unrecognized = true;
        notes.push({
          name: `${userForm}/${expand}`,
          status: 'error',
          note: 'Stopped early. Column restrictions were not kept.',
        });
        continue;
      }
      if (applyFieldRows(flattenExpand(page.rows, expand), bundle)) {
        notes.push({
          name: `${userForm}/${expand}`,
          status: 'used',
          note: 'Expanded column rules.',
        });
      }
    }
  }
  for (const form of FIELD_PRIVILEGE_FORMS) {
    const page = await maybeRead(source, form, listed, notes);
    if (!page) continue;
    if (!page.complete || page.unreliable) {
      if (!page.complete) bundle.truncated = true;
      if (page.unreliable) bundle.unrecognized = true;
      notes.push({
        name: form,
        status: 'error',
        note: 'Column list was incomplete or did not match its count.',
      });
      continue;
    }
    bundle.readable = true;
    if (page.rows.length === 0) {
      notes.push({ name: form, status: 'used', note: 'Column form was empty.' });
      continue;
    }
    if (applyFieldRows(page.rows, bundle)) {
      notes.push({ name: form, status: 'used', note: 'Column restrictions.' });
    } else {
      bundle.unrecognized = true;
      notes.push({
        name: form,
        status: 'unrecognized',
        note: 'Rows came back without a column name we recognise.',
      });
    }
  }
  if (bundle.truncated || bundle.unrecognized) {
    bundle.known = false;
    bundle.byLogin.clear();
  } else if (!bundle.known && bundle.readable) {
    bundle.known = true;
  }
  return bundle;
}

function attachPrivileges(
  users: DirectoryUser[],
  privileges: PrivilegeBundle,
  fields: FieldBundle,
): DirectoryUser[] {
  if (!privileges.known && !fields.known) return users;
  return users.map((user) => {
    const forms = new Map<string, 'read' | 'write'>();
    const key = priorityLoginKey(user.login);
    for (const direct of [
      privileges.direct.get(key),
      privileges.direct.get(userIdKey(user.priorityId)),
    ]) {
      if (!direct) continue;
      for (const [form, access] of direct) widen(forms, form, access);
    }
    for (const link of privileges.links) {
      if (link.login !== key) continue;
      const screens = privileges.byPriv.get(link.priv);
      if (!screens) continue;
      for (const [form, access] of screens) widen(forms, form, access);
    }
    return {
      ...user,
      forms: [...forms.entries()].map(([form, access]) => ({ form, access })),
      menu: privileges.menus?.get(key),
      fields: fields.byLogin.get(key) ?? [],
    };
  });
}

function widen(forms: Map<string, 'read' | 'write'>, form: string, access: 'read' | 'write') {
  const current = forms.get(form);
  if (!current || (current === 'read' && access === 'write')) forms.set(form, access);
}

async function maybeRead(
  source: ODataSource,
  form: string,
  listed: Set<string> | null,
  notes: DirectorySourceNote[],
) {
  if (listed && !listed.has(form)) {
    notes.push({ name: form, status: 'missing', note: 'Not in the API form list.' });
    return undefined;
  }
  return readForm(source, form, notes);
}

async function readForm(
  source: ODataSource,
  path: string,
  notes: DirectorySourceNote[],
  label = path.split('?')[0] ?? path,
  caps: ReadCaps = { pageCap: PAGE_CAP, rowCap: ROW_CAP },
): Promise<{ rows: RawRow[]; complete: boolean; unreliable: boolean } | undefined> {
  const rows: RawRow[] = [];
  let next: string | undefined = path;
  let pages = 0;
  let complete = true;
  let unreliable = false;
  let declaredTotal: number | undefined;
  while (next && pages < caps.pageCap && rows.length < caps.rowCap) {
    pages += 1;
    let response: { status: number; body: unknown };
    try {
      response = await source.get(next);
    } catch {
      notes.push({ name: label, status: 'error', note: 'Request failed.' });
      return undefined;
    }
    if (response.status === 404 || response.status === 400 || response.status === 501) {
      notes.push({ name: label, status: 'missing', note: `HTTP ${response.status}` });
      return undefined;
    }
    if (response.status >= 400) {
      notes.push({ name: label, status: 'error', note: `HTTP ${response.status}` });
      return undefined;
    }
    const parsed = collectionOf(response.body);
    if (!parsed) {
      notes.push({ name: label, status: 'unrecognized', note: 'Response was not a row list.' });
      return undefined;
    }
    if (parsed.rawLength !== parsed.rows.length) unreliable = true;
    if (parsed.declared !== undefined) {
      declaredTotal = Math.max(declaredTotal ?? 0, parsed.declared);
    }
    if (parsed.rows.length === 0 && parsed.next) unreliable = true;
    rows.push(...parsed.rows);
    const link = parsed.next;
    if (rows.length > caps.rowCap) {
      complete = false;
      next = undefined;
      break;
    }
    if (!link) {
      if (declaredTotal !== undefined && declaredTotal > rows.length) unreliable = true;
      next = undefined;
      break;
    }
    const followed = safeContinuation(link, next);
    if (!followed || pages >= caps.pageCap || rows.length >= caps.rowCap) {
      complete = false;
      next = undefined;
      break;
    }
    next = followed;
  }
  return { rows: rows.slice(0, caps.rowCap), complete, unreliable };
}

function applyExecUserPrivRows(rows: RawRow[], bundle: PrivilegeBundle): boolean {
  let recognized = false;
  for (const row of rows) {
    const parsed = execUserPrivFromRow(row);
    if (!parsed) continue;
    recognized = true;
    if (parsed.access === 'none') continue;
    for (const key of [...parsed.keys, `exact:${loginOf(row)}`]) {
      const map = bundle.direct.get(key) ?? new Map();
      widen(map, parsed.form, parsed.access);
      bundle.direct.set(key, map);
    }
  }
  return recognized;
}

function applyFormRows(rows: RawRow[], bundle: PrivilegeBundle): boolean {
  let used = 0;
  for (const row of rows) {
    const parsed = formPrivilegeFromRow(row);
    if (!parsed?.login || !parsed.form || parsed.access === 'none') continue;
    const key = priorityLoginKey(parsed.login);
    const map = bundle.direct.get(key) ?? new Map();
    widen(map, parsed.form, parsed.access);
    bundle.direct.set(key, map);
    used += 1;
  }
  if (used > 0) bundle.known = true;
  return used > 0;
}

function applyPrivFormRows(rows: RawRow[], bundle: PrivilegeBundle): boolean {
  let used = 0;
  for (const row of rows) {
    const parsed = formPrivilegeFromRow(row);
    if (!parsed?.priv || !parsed.form || parsed.access === 'none') continue;
    const key = priorityLoginKey(parsed.priv);
    const map = bundle.byPriv.get(key) ?? new Map();
    widen(map, parsed.form, parsed.access);
    bundle.byPriv.set(key, map);
    used += 1;
  }
  return used > 0;
}

function applyFieldRows(rows: RawRow[], bundle: FieldBundle): boolean {
  let used = 0;
  for (const row of rows) {
    const parsed = fieldFromRow(row);
    if (!parsed) continue;
    const key = priorityLoginKey(parsed.login);
    const list = bundle.byLogin.get(key) ?? [];
    list.push({ form: parsed.form, field: parsed.field, restriction: parsed.restriction });
    bundle.byLogin.set(key, list);
    used += 1;
  }
  if (used > 0) bundle.known = true;
  return used > 0;
}

function flattenExpand(rows: RawRow[], expand: string): RawRow[] {
  const out: RawRow[] = [];
  for (const row of rows) {
    const login = loginOf(row);
    const nested = row[expand];
    const children = Array.isArray(nested) ? nested : rowsOf(nested);
    for (const child of children) {
      if (!child || typeof child !== 'object') continue;
      out.push(login ? { USERLOGIN: login, ...(child as RawRow) } : (child as RawRow));
    }
  }
  return out;
}

function userFromRow(row: RawRow): DirectoryUser | undefined {
  const login = loginOf(row);
  if (!login) return undefined;
  const name = textOf(row, ['SNAME', 'DNAME', 'FULLNAME', 'ENAME', 'NAME', 'USERNAME']);
  const id = textOf(row, ['USERID', 'USER', 'ID']);
  return {
    login,
    priorityId: id || login,
    displayName: name || login,
    // ACTIVE is applied later from PRIVUSERS / USERPRIV_SUBFORM. Until then the
    // row is not treated as an active system user.
    inactive: true,
    forms: [],
    fields: [],
  };
}

function formPrivilegeFromRow(row: RawRow):
  | {
      login: string;
      priv: string;
      form: string;
      access: 'read' | 'write' | 'none';
    }
  | undefined {
  const type = textOf(row, ['TYPE']).toUpperCase();
  if (type && type !== 'F') return undefined;
  const form = formOf(row);
  if (!form) return undefined;
  return {
    login: loginOf(row),
    priv: privOf(row),
    form,
    access: accessOf(row),
  };
}

function isPriorityMenuType(type: string): type is PriorityMenuType {
  return type === 'M' || type === 'F' || type === 'P' || type === 'R';
}

function priorityMenuEntry(row: RawRow): PriorityMenuEntry | undefined {
  const type = textOf(row, ['TYPE']).toUpperCase();
  const parentType = textOf(row, ['FATTYPE']).toUpperCase();
  const code = formOf(row);
  const parent = textOf(row, ['FATENAME']).toUpperCase();
  if (!isPriorityMenuType(type) || !isPriorityMenuType(parentType)) return;
  const access = execPrivAccess(row);
  if (!code || !/^[A-Z][A-Z0-9_]{0,40}$/.test(parent) || access === 'none') return;
  return {
    code,
    type,
    title: textOf(row, ['TITLE']).slice(0, 200) || code,
    parent,
    parentType,
    access,
  };
}

function execTypeIgnored(row: RawRow): boolean {
  const type = textOf(row, ['TYPE']).toUpperCase();
  return Boolean(type) && type !== 'F';
}

function execUserPrivFromRow(
  row: RawRow,
): { keys: string[]; form: string; access: 'read' | 'write' | 'none' } | undefined {
  if (execTypeIgnored(row)) return undefined;
  const login = loginOf(row);
  const userId = textOf(row, ['USER', 'USERID']);
  const form = formOf(row);
  if ((!login && !userId) || !form) return undefined;
  if (!hasPrivColumn(row)) return undefined;
  const keys = [
    ...(login ? [priorityLoginKey(login)] : []),
    ...(userId ? [userIdKey(userId)] : []),
  ];
  return { keys, form, access: execPrivAccess(row) };
}

function userIdKey(id: string): string {
  return `id:${id.trim()}`;
}

function hasPrivColumn(row: RawRow): boolean {
  return cell(row, 'PRIV') !== undefined;
}

/** Map EXECUSERPRIV.PRIV. Empty, X, N, D, and unknown codes deny the form. */
function execPrivAccess(row: RawRow): 'read' | 'write' | 'none' {
  const raw = cell(row, 'PRIV');
  if (raw == null) return 'none';
  const code = String(raw).trim().toUpperCase();
  if (code === 'W') return 'write';
  if (code === 'R' || code === 'Q' || code === 'V') return 'read';
  return 'none';
}

function linkFromRow(row: RawRow): { login: string; priv: string } | undefined {
  const login = loginOf(row);
  const priv = privOf(row);
  if (!login || !priv) return undefined;
  return { login: priorityLoginKey(login), priv: priorityLoginKey(priv) };
}

function fieldFromRow(row: RawRow):
  | {
      login: string;
      form: string;
      field: string;
      restriction: 'hidden' | 'readonly';
    }
  | undefined {
  const login = loginOf(row);
  const field = columnOf(row);
  if (!login || !field) return undefined;
  const hidden = flag(row, ['HIDDEN', 'HIDE', 'COLHIDDEN']);
  const readonly = flag(row, ['READONLY', 'READ_ONLY', 'BROWSEONLY']);
  if (hidden !== true && readonly !== true) return undefined;
  const form = formOf(row) || '*';
  return {
    login,
    form,
    field,
    restriction: hidden === true ? 'hidden' : 'readonly',
  };
}

function loginOf(row: RawRow): string {
  return textOf(row, ['USERLOGIN', 'LOGIN', 'USRLOGIN', 'WUSERLOGIN']).slice(0, 64);
}

function privOf(row: RawRow): string {
  return textOf(row, ['PRIV', 'PRIVNAME', 'PRIVILEGE', 'PRIVCODE']).slice(0, 64);
}

function formOf(row: RawRow): string {
  const raw = textOf(row, [
    'ENAME',
    'FORMNAME',
    'EXECNAME',
    'FORM',
    'ENTNAME',
    'FNAME',
    'SCREENNAME',
  ]);
  const name = raw.toUpperCase();
  if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(name)) return '';
  return name;
}

function columnOf(row: RawRow): string {
  const raw = textOf(row, ['COLUMNNAME', 'FIELDNAME', 'CNAME', 'COLNAME']);
  const name = raw.toUpperCase();
  if (!/^[A-Z][A-Z0-9_]{0,40}$/.test(name)) return '';
  return name;
}

function accessOf(row: RawRow): 'read' | 'write' | 'none' {
  const write = anyFlag(row, [
    'INSERT',
    'CANINSERT',
    'UPDATE',
    'CANUPDATE',
    'DELETE',
    'CANDELETE',
    'WRITE',
    'CANWRITE',
  ]);
  const read = anyFlag(row, ['EXEC', 'CANEXEC', 'QUERY', 'CANQUERY', 'READ', 'CANREAD']);
  if (write === true) return 'write';
  if (read === true) return 'read';
  // PRIV is a privilege-group name on USERPRIV / PRIVUSERS. Treat it as an
  // access code only on EXECUSERPRIV-shaped rows, which carry TYPE.
  if (textOf(row, ['TYPE']) && privLooksLikeAccessCode(row)) return execPrivAccess(row);
  return 'none';
}

function privLooksLikeAccessCode(row: RawRow): boolean {
  const raw = cell(row, 'PRIV');
  if (raw == null) return true;
  return String(raw).trim().length <= 1;
}

function anyFlag(row: RawRow, keys: string[]): boolean | undefined {
  let seen = false;
  for (const key of keys) {
    const value = flag(row, [key]);
    if (value === true) return true;
    if (value === false) seen = true;
  }
  return seen ? false : undefined;
}

function flag(row: RawRow, keys: string[]): boolean | undefined {
  for (const key of keys) {
    const value = cell(row, key);
    if (value == null || value === '') continue;
    if (typeof value === 'boolean') return value;
    if (typeof value === 'number') return value !== 0;
    const text = String(value).trim().toUpperCase();
    if (text === 'Y' || text === 'YES' || text === 'TRUE' || text === '1') return true;
    if (text === 'N' || text === 'NO' || text === 'FALSE' || text === '0') return false;
  }
  return undefined;
}

function textOf(row: RawRow, keys: string[]): string {
  for (const key of keys) {
    const value = cell(row, key);
    if (typeof value === 'string' && value.trim()) return value.trim();
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  }
  return '';
}

function cell(row: RawRow, key: string): unknown {
  if (key in row) return row[key];
  const found = Object.keys(row).find((item) => item.toUpperCase() === key);
  return found ? row[found] : undefined;
}

export function entitySetNames(body: unknown): string[] {
  const names = new Set<string>();
  const record = asRecord(body);
  const value = record?.value ?? record?.d;
  if (Array.isArray(value)) {
    for (const item of value) addEntityName(names, item);
  } else if (value && typeof value === 'object') {
    const sets = (value as { EntitySets?: unknown }).EntitySets;
    if (Array.isArray(sets)) {
      for (const item of sets) addEntityName(names, item);
    }
  }
  return [...names].sort();
}

function addEntityName(names: Set<string>, item: unknown) {
  if (typeof item === 'string') {
    const name = item.trim().toUpperCase();
    if (/^[A-Z][A-Z0-9_]{0,40}$/.test(name)) names.add(name);
    return;
  }
  const record = asRecord(item);
  if (!record) return;
  const raw = record.name ?? record.url ?? record.Name;
  if (typeof raw !== 'string') return;
  const cut = raw.split('?')[0]?.split('/').pop() ?? '';
  const name = cut.trim().toUpperCase();
  if (/^[A-Z][A-Z0-9_]{0,40}$/.test(name)) names.add(name);
}

function collectionOf(
  body: unknown,
): { rows: RawRow[]; rawLength: number; declared?: number; next: string } | undefined {
  if (!isODataCollection(body)) return undefined;
  const raw = rawItems(body);
  const declared = declaredCount(body);
  return {
    rows: raw.filter(isRow),
    rawLength: raw.length,
    ...(declared === undefined ? {} : { declared }),
    next: nextLink(body),
  };
}

function rawItems(body: unknown): unknown[] {
  if (Array.isArray(body)) return body;
  const record = asRecord(body);
  if (!record) return [];
  if (Array.isArray(record.value)) return record.value;
  const nested = asRecord(record.d);
  if (nested && Array.isArray(nested.results)) return nested.results;
  return [];
}

function declaredCount(body: unknown): number | undefined {
  const record = asRecord(body);
  if (!record) return undefined;
  const count = record['@odata.count'] ?? record['odata.count'];
  if (typeof count === 'number' && Number.isFinite(count)) return count;
  if (typeof count === 'string' && /^\d+$/.test(count)) return Number(count);
  return undefined;
}

function isODataCollection(body: unknown): boolean {
  if (Array.isArray(body)) return true;
  const record = asRecord(body);
  if (!record) return false;
  if (Array.isArray(record.value)) return true;
  const nested = asRecord(record.d);
  return Boolean(nested && Array.isArray(nested.results));
}

function rowsOf(body: unknown): RawRow[] {
  if (Array.isArray(body)) return body.filter(isRow);
  const record = asRecord(body);
  if (!record) return [];
  if (Array.isArray(record.value)) return record.value.filter(isRow);
  const d = asRecord(record.d);
  if (d && Array.isArray(d.results)) return d.results.filter(isRow);
  return [];
}

function nextLink(body: unknown): string {
  const record = asRecord(body);
  if (!record) return '';
  const link = record['@odata.nextLink'] ?? record['odata.nextLink'];
  return typeof link === 'string' ? link : '';
}

/** Keep paging on the same form. Rejects other hosts, paths, and odd characters. */
export function safeContinuation(link: string, currentPath: string): string | undefined {
  const form = currentPath.split('?')[0] ?? '';
  if (!/^[A-Z][A-Z0-9_]*$/.test(form)) return undefined;
  const trimmed = link.trim();
  if (trimmed.length > 2000 || trimmed.includes('..') || trimmed.includes('\\')) {
    return undefined;
  }
  if (/[\s<>]/.test(trimmed)) return undefined;
  const marker = `${form}?`;
  const index = trimmed.lastIndexOf(marker);
  if (index < 0) return undefined;
  const head = trimmed.slice(0, index);
  if (head.includes('@') || head.includes('\\')) return undefined;
  let query = trimmed.slice(index + marker.length);
  if (!query || query.length > 1800) return undefined;
  const currentQuery = currentPath.includes('?') ? (currentPath.split('?')[1] ?? '') : '';
  const currentFilter = new URLSearchParams(currentQuery).get('$filter');
  const nextFilter = new URLSearchParams(query).get('$filter');
  if (currentFilter && !nextFilter) {
    query = `${query}&$filter=${encodeURIComponent(currentFilter).replaceAll("'", '%27')}`;
  }
  if (query.length > 1800) return undefined;
  return `${form}?${query}`;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

function isRow(value: unknown): value is RawRow {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}
