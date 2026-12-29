import { describe, it, expect } from 'vitest';
import { readFormColumns } from '../src/authz/form-columns.js';
import type { DirectoryUser } from '../src/authz/priority-directory.js';

function run(mode = 'R', group: string | null = 'head', missing = false, profile = false) {
  const users: DirectoryUser[] = ['alice', 'head', 'bob'].map((login) => ({
    login,
    priorityId: login,
    displayName: login,
    inactive: false,
    fields: [],
    forms: [],
  }));
  const list = users.map((x) => ({
    USERLOGIN: x.login,
    ACTIVE: 'Y',
    GROUPNAME: x.login === 'alice' ? group : null,
    USERPROFILES_SUBFORM: profile ? [{}] : [],
  }));
  const cols = [
    { NAME: 'VISIBLE', READONLY: null, FORMCLPRIV_SUBFORM: [] },
    {
      NAME: 'PRIVATE',
      READONLY: null,
      FORMCLPRIV_SUBFORM: [
        { USERLOGIN: 'head', READONLY: 'H' },
        { USERLOGIN: 'alice', READONLY: mode },
      ],
    },
    { NAME: 'GLOBAL', READONLY: 'B', FORMCLPRIV_SUBFORM: [] },
  ];
  return readFormColumns(
    {
      async get(q) {
        return {
          status: 200,
          body: {
            value: !q
              ? [{ name: 'CUSTOMERS' }]
              : q.startsWith('PRIVFORM?')
                ? missing
                  ? []
                  : [{ ENAME: 'CUSTOMERS', TYPE: 'F', PRIVFORMCL_SUBFORM: cols }]
                : list,
          },
        };
      },
    },
    users,
    new Set(['CUSTOMERS']),
  );
}
describe('Priority column hierarchy', () => {
  it('inherits hides, resolves conflicts conservatively, isolates unrelated users', async () => {
    const data = await run();
    expect(data.byLogin.get('ALICE')?.map((x) => x.restriction)).toEqual(['hidden', 'hidden']);
    expect(data.byLogin.get('BOB')?.map((x) => x.field)).toEqual(['GLOBAL']);
    expect(data.schema.CUSTOMERS).toContain('VISIBLE');
  });
  it('keeps read-only distinct from hidden', async () =>
    expect((await run('R', null)).byLogin.get('ALICE')?.[0]?.restriction).toBe('readonly'));
  it('rejects incomplete batches', async () => expect(run('R', null, true)).rejects.toThrow());
  it('rejects broken group chains', async () => expect(run('R', 'missing')).rejects.toThrow());
  it('rejects cyclic groups', async () => expect(run('R', 'alice')).rejects.toThrow());
  it('does not assume a profile grants access', async () =>
    expect(run('R', null, false, true)).rejects.toThrow());
});
