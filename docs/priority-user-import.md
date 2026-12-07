# Importing Priority users and privileges

The admin UI syncs people from the on-prem Priority company using the **one** API user already configured on the server (`PRIORITY_PAT`, sent as Basic `<token>:PAT`, or `PRIORITY_USERNAME` / `PRIORITY_PASSWORD`). Nobody types a Priority password into this server, and end users never log in to Priority. Each of them gets a `pmcp_` token instead.

Priority does not offer one privilege API. The sync probes a fixed list of OData forms. A form that is missing, empty of recognised columns, or not in the service document is recorded as **not imported**. It is never treated as "this person may do everything".

## What can be imported

| Data | How | When it counts as imported |
| --- | --- | --- |
| API-enabled forms | OData service document (`GET` the service root). Entity set `name` / `url` values. | The document returns at least one form name. A top-level screen not in this list is denied (`api_form_disabled`). Subforms (`*_SUBFORM`) are not entity sets, so they are not looked up here. |
| People | First readable form among `USERS`, `USERSB`, `SYSTEMUSERS`. | A row has a login in `USERLOGIN`, `LOGIN`, `USRLOGIN`, or `WUSERLOGIN`. Name comes from `SNAME`, `DNAME`, `FULLNAME`, `ENAME`, `NAME`, or `USERNAME`. `INACTIVE` / `EXPIRED` / `DISABLED` = `Y` turns the local user off (an admin account is left on). |
| Screens a person may open | Direct rows, or a join of user→privilege and privilege→screen. | See the form list below. `EXEC` / `QUERY` / `READ` = `Y` is read. `INSERT` / `UPDATE` / `DELETE` / `WRITE` = `Y` is write (which includes read). A row with a screen and no flag columns is stored as read. |
| Columns Priority hides or locks | Direct rows, or an expand of a column subform. | A row names `COLUMNNAME` / `FIELDNAME` / `CNAME` / `COLNAME` and `HIDDEN` or `READONLY` is `Y`. |

Direct screen forms, tried in order: `USERFORMPRIV`, `FORMPRIV`, `FORMEXEC`, `PRIVEXEC`, `EXECFORMS`, `USEREXEC`.

Join, when no direct form yields rows: `USERPRIV` or `PRIVUSERS` (login + `PRIV` / `PRIVNAME` / `PRIVILEGE`) together with `PRIVEXEC`, `EXEC`, `FORMPRIV`, or `FORMEXEC`.

Column forms: `FORMCLMNPRIV`, `CLMNPRIV`, `FPRIVCLMN`, `USERCLMNPRIV`.

If the user form itself was read, the sync also tries these expands: `FORMPRIV_SUBFORM`, `USERPRIV_SUBFORM`, `EXEC_SUBFORM`, `PRIV_SUBFORM`, `CLMNPRIV_SUBFORM`, `FORMCLMNPRIV_SUBFORM`.

A form is requested only when the service document listed it, except those expands, which are attempted on the user form that already responded. `404`, `400`, and `501` mean "not available". Rows that come back without a login and a screen (or a column name) are **unrecognized**, not an empty privilege set.

## What cannot be imported

These stay outside the ceiling. The safe behaviour is deny, not a guess.

- **Per-user data privileges inside a screen** (for example "this user sees only their own customers"). The REST API does not apply the Windows client's data privileges, and those filters are not exposed as OData rows. The call still runs as the single API user. Scope that user tightly.
- **Column and form rights that are not enabled for the API.** On a default company the privilege screens are not in the OData service. The sync then reports that screen privileges were not imported, and every screen stays closed until a later sync can read them. An admin toggle cannot open one.
- **The logged-in user's `formStart` privileges from the Web SDK.** That call describes only the user who authenticated. Signing in as each person would need a paid API license per person, which this server does not do.
- **Write vs read, when the privilege row has no flag columns.** The row is stored as read. A later sync that returns `UPDATE=Y` can raise it to write.
- **Anything not in the snapshot.** An unknown screen, a failed sync, or a linked user who disappeared from a complete user list is denied. Paging that stops early does not mark missing people as removed.

## How the ceiling is applied

Local grants are unchanged in shape (`allow` / `deny` on access, screen, column, print, tool). For a user linked to Priority:

1. Legacy users created before this migration stay unbound (`ceiling_enforced=0`) and keep their current grants until a sync links them by Priority login, or by an equal username that is not already linked.
2. After a link, `decide()` still requires an explicit allow (default deny), and then refuses the call when the ceiling does not include that screen at the needed level.
3. A column Priority marks hidden is removed from results and cannot be filtered or written, even if a role or user grant allows it. A readonly column stays visible and cannot be written.
4. `PRIORITY_READ_ONLY` (the default) denies write and irreversible tools inside `decide()` as well as in the tool itself.
5. Templates (stored roles) and "copy settings from another person" may contain broader allows. Copy skips allows the target ceiling rejects. A template allow that is wider than the ceiling simply has no effect for that person.

The audit row stores `priority_login` for the person the MCP call or the admin change was for.
