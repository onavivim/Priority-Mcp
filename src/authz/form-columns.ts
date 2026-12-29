import { priorityLoginKey } from './login-key.js';
import type { DirectoryUser, ODataSource } from './priority-directory.js';

type Row = Record<string, unknown>;
function check(ok: unknown): asserts ok {
  if (!ok) throw new Error('Incomplete Priority column permissions');
}
function row(value: unknown): Row {
  check(value && typeof value === 'object' && !Array.isArray(value));
  const item = value as Row;
  check(!Object.keys(item).some((k) => k.toLowerCase().includes('nextlink')));
  return item;
}
function children(value: unknown) {
  check(Array.isArray(value));
  return value.map(row);
}
function login(value: unknown) {
  check(typeof value === 'string' && value.trim());
  return value.trim();
}
function name(value: unknown) {
  check(typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,40}$/i.test(value));
  return value.toUpperCase();
}

// CLMNPRIV is a data-value restriction, not a form-column permission.
export async function readFormColumns(
  source: ODataSource,
  users: DirectoryUser[],
  listed: Set<string>,
) {
  async function get(path: string) {
    const res = await source.get(path);
    check(res.status === 200);
    const body = row(res.body);
    const list = children(body.value);
    check(body['@odata.count'] === undefined || Number(body['@odata.count']) === list.length);
    return list;
  }
  const groups = new Map<string, string>();
  const active = new Set<string>();
  for (const item of await get('PRIVUSERS?$select=USERLOGIN,GROUPNAME,ACTIVE&$top=1000')) {
    check(Object.hasOwn(item, 'ACTIVE'));
    if (item.ACTIVE === 'Y') active.add(login(item.USERLOGIN));
    const key = login(item.USERLOGIN);
    check(!groups.has(key) && Object.hasOwn(item, 'GROUPNAME'));
    groups.set(key, item.GROUPNAME === null || item.GROUPNAME === '' ? '' : login(item.GROUPNAME));
  }
  check(groups.size === users.length && groups.size > 0 && groups.size < 1000);
  const profiles = new Set<string>();
  for (const item of await get(
    'USERS?$select=USERLOGIN&$expand=USERPROFILES_SUBFORM($select=PROFILE)&$top=1000',
  )) {
    const key = login(item.USERLOGIN);
    check(
      groups.has(key) && !profiles.has(key) && children(item.USERPROFILES_SUBFORM).length === 0,
    );
    profiles.add(key);
  }
  check(profiles.size === groups.size);
  const members = new Map<string, Set<string>>();
  for (const user of users) {
    const key = login(user.login);
    check(groups.has(key) && !members.has(key));
    const chain = new Set<string>();
    for (let owner = key; owner; owner = groups.get(owner) ?? '') {
      check(groups.has(owner) && !chain.has(owner));
      chain.add(owner);
    }
    members.set(key, chain);
  }
  const ignored = new Set([
    'GETCOMPANIES',
    'GETPRIORITYVERSION',
    'GETODATAVERSION',
    'GETBINVERSION',
    'NULL',
  ]);
  const raw = (await get('')).map((x) => {
    check(typeof x.name === 'string');
    name(x.name);
    return x.name;
  });
  const canonical = new Set(raw.map(name));
  check(canonical.size === listed.size && [...listed].every((f) => canonical.has(f)));
  const conflicts = new Set(
    raw.filter((f) => raw.some((g) => g !== f && name(f) === name(g))).map(name),
  );
  const forms = raw.filter((f) => !ignored.has(name(f)) && !conflicts.has(name(f)));
  check(forms.length > 0);
  const seen = new Set<string>();
  const schema: Record<string, string[]> = Object.create(null);
  const byLogin = new Map<string, DirectoryUser['fields']>();
  for (const key of members.keys()) byLogin.set(key, []);
  let columns = 0,
    rules = 0;
  for (let i = 0; i < forms.length; i += 40) {
    const batch = forms.slice(i, i + 40);
    const filter = batch.map((f) => "ENAME eq '" + f + "'").join(' or ');
    const page = await get(
      'PRIVFORM?$select=ENAME,TYPE&$filter=(' +
        filter +
        ')&$expand=PRIVFORMCL_SUBFORM($select=NAME,READONLY;$expand=FORMCLPRIV_SUBFORM($select=USERLOGIN,READONLY))&$top=50',
    );
    check(page.length === batch.length);
    for (const entry of page) {
      const form = name(entry.ENAME);
      check(batch.includes(String(entry.ENAME)) && entry.TYPE === 'F' && !seen.has(form));
      seen.add(form);
      const fields = new Set<string>();
      for (const col of children(entry.PRIVFORMCL_SUBFORM)) {
        const field = name(col.NAME);
        check(!fields.has(field) && Object.hasOwn(col, 'READONLY'));
        fields.add(field);
        const overrides = children(col.FORMCLPRIV_SUBFORM);
        rules += overrides.length;
        const specific = overrides.map((o) => {
          const owner = login(o.USERLOGIN);
          check(groups.has(owner) && typeof o.READONLY === 'string');
          return { owner, mode: o.READONLY };
        });
        if (col.READONLY === null && specific.length === 0) continue;
        for (const [key, chain] of members) {
          const flags = [
            col.READONLY,
            ...specific.filter((x) => chain.has(x.owner)).map((x) => x.mode),
          ];
          // Mandatory does not confer write access. Unknown values and conflicts fail closed.
          const hidden = flags.some((v) => v !== null && v !== 'M' && v !== 'R');
          if (hidden || flags.includes('R'))
            byLogin.get(key)?.push({ form, field, restriction: hidden ? 'hidden' : 'readonly' });
        }
      }
      check(fields.size > 0);
      schema[form] = [...fields];
      columns += fields.size;
    }
  }
  check(seen.size === forms.length);
  const folded = new Map<string, DirectoryUser['fields']>();
  const ambiguous = new Set<string>();
  for (const [login, fields] of byLogin) {
    const key = priorityLoginKey(login);
    if (folded.has(key)) ambiguous.add(key);
    folded.set(key, fields);
  }
  for (const key of ambiguous) folded.delete(key);
  return { byLogin: folded, exact: byLogin, active, schema, columns, rules, ambiguous, conflicts };
}
