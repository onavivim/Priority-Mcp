# Importing Priority users and privileges

The admin UI syncs people from the on-prem Priority company using the **one** API user already configured on the server (`PRIORITY_PAT`, sent as Basic `<token>:PAT`, or `PRIORITY_USERNAME` / `PRIORITY_PASSWORD`). Nobody types a Priority password into this server, and end users never log in to Priority. Each of them gets a `pmcp_` token instead.

When `EXECUSERPRIV` is open, the sync reads that per-user privilege list first, including when the service document omitted that form. Otherwise it probes a fixed list of OData forms. A form that is missing, empty of recognised columns, or not in the service document is recorded as **not imported**. It is never treated as "this person may do everything".

## What can be imported

| Data | How | When it counts as imported |
| --- | --- | --- |
| API-enabled forms | OData service document (`GET` the service root). Entity set `name` / `url` values. | The document returns at least one form name. A top-level screen not in this list is denied (`api_form_disabled`). Subforms (`*_SUBFORM`) are not entity sets, so they are not looked up here. |
| People | First readable form among `USERS`, `USERSB`, `SYSTEMUSERS`. | A row has a login in `USERLOGIN`, `LOGIN`, `USRLOGIN`, or `WUSERLOGIN`. Name comes from `SNAME`, `DNAME`, `FULLNAME`, `ENAME`, `NAME`, or `USERNAME`. `INACTIVE` / `EXPIRED` / `DISABLED` = `Y` turns the local user off (an admin account is left on). |
| Screens a person may open | `EXECUSERPRIV` when that form is listed (or the service document could not be read), otherwise direct rows or a join of user→privilege and privilege→screen. | `EXECUSERPRIV` rows are kept only when `TYPE` is `F`. `PRIV` `W` is write. `R`, `Q`, and `V` are read. `X`, `N`, `D`, empty, and unknown codes grant nothing. The query is batched by the MCP catalog form names so an unfiltered read cannot hit the row cap. A successful `EXECUSERPRIV` read is imported even when every row for a person is `X`. Fallback forms: `EXEC` / `QUERY` / `READ` = `Y` is read. `INSERT` / `UPDATE` / `DELETE` / `WRITE` = `Y` is write (which includes read). A screen is stored only when a recognised flag is explicitly yes: `EXEC`, `QUERY`, or `READ` for read, and `INSERT`, `UPDATE`, `DELETE`, or `WRITE` for write. A row that only names the screen, or that uses some other column such as `PERMISSION: NONE` or `LEVEL: 0`, does not grant access. If no fallback row has an explicit yes, screen privileges stay not imported and every screen stays closed. |
| Columns Priority hides or locks | Direct rows, or an expand of a column subform. | A row names `COLUMNNAME` / `FIELDNAME` / `CNAME` / `COLNAME` and `HIDDEN` or `READONLY` is `Y`. |

Preferred screen form: `EXECUSERPRIV`, requested as `TYPE eq 'F'` plus a short `ENAME` batch. If that combined filter returns `400`, the sync retries one form at a time and then `TYPE eq 'F'`. `404` and `501`, or a retry that still fails, fall back to the older probes. A later batch that still cannot be read discards the ceiling.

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
- **Anything not in the snapshot.** An unknown screen, a failed sync, or a linked user who disappeared from a complete user list is denied. Paging that stops early does not mark missing people as removed. If a privilege or column read itself stops early (more than 2000 rows or 20 pages on the fallback forms, or more than 5000 rows or 150 pages in one `EXECUSERPRIV` batch), the whole ceiling from that sync is discarded and access stays closed. A `CLMNPRIV` list of protected columns without `USERLOGIN` is not a per-user hide list; that leaves column privileges unavailable and does not by itself discard an imported screen ceiling.
- **Turning someone back on.** If Priority marks a person inactive, the local account is switched off (an admin account is left on). A later sync that shows them active again does not switch them back on. An admin turns them on from this page.

## Manual permissions

Some licenses do not expose `FORMPRIV` (404) or the other privilege forms (400). The sync then has users and the API form list, but no per-person screen list, so every screen stays denied. The home page switch **מצב הרשאות ידני - הרשאות המסכים לא יובאו מפריוריטי** replaces that missing list with grants an admin sets here. It is off by default. Turning it on or off is written to the audit log with the admin username, the time, and the previous and new value.

While it is on, for a linked person with no imported screen list, effective access is the template grants plus that person's own grants, minus every hide. A hide always wins, including a hide on the template when the person is also allowed that column. Anything not granted stays closed.

1. On the person page each screen starts closed. Open the name to see its subforms and the columns that can be hidden, then turn on only the screens they need, and each subform separately. `ORDERS` does not include `ORDERITEMS_SUBFORM`. Or build a template (תבנית) with those screens and hides and apply it to several people from **החלה על כמה אנשים**. Creating, editing, deleting, and assigning a template are audited. Editing the template updates everyone who has it.
2. A screen the API user cannot read stays locked. Priority still enforces the API user's own access.
3. Columns on a granted screen are returned unless you hide them on the person page or on the template. A hidden column is removed from results and cannot be selected. On the customer card the picker includes יתרת לקוח (`CUSTBALANCE`), מסגרת אשראי (`MAX_CREDIT`), and מחיר (`PRICE`).
4. `PRIORITY_READ_ONLY` still denies every write. An unlinked person is still denied. When the switch is on and this person has no imported screen list, Priority also did not share which columns are read-only, so a write to a granted screen is allowed unless the server is read-only or an admin hide names that column. A hide still blocks selecting, filtering, and writing the column. The personal `pmcp_` key is issued from **מפתח אישי** on the person's page, shown once, revocable, and the page shows when it was last used. A stored screen grant of `*` is not deleted by this upgrade. While manual mode is covering that person it opens nothing, including subforms, and the home page names every template and person that still has one. New screen grants must name one screen.
5. Denials (a screen that was not granted, a write, a hidden column) are appended to the audit log and shown under **יומן**. **רק חסימות** keeps the denied rows. Filter by person and date. The row names who, when, the tool, the screen or column, and the reason in Hebrew.

Encoded query keys, duplicate options, `$search` against a hidden column, and `$apply` that names a hidden column stay denied.

## How the ceiling is applied

Local grants are unchanged in shape (`allow` / `deny` on access, screen, column, print, tool). For a user linked to Priority:

1. Legacy users created before this migration stay unbound (`ceiling_enforced=0`). Strict mode is always on for every MCP caller who is not linked, including an admin of this page. The only call still allowed is a local `priority_healthcheck` (no `checkBackend`, no `diagnostics`). A token cannot be issued until the person is linked. Linking shows both names, asks for confirmation, revokes existing tokens, and records the previous and new Priority login. Promoting an unlinked account to admin also revokes its tokens. A sync links a local user only when that account is not an admin, has no password, and has no token. Logins match case-insensitively. People who were imported while screen privileges were read, and who had no positive screen grant, are named in the sync result. A finished sync that found no screens also denies tools that do not name a screen, and `tools/list` hides write tools when the server is read-only or the ceiling has no writable screen.
2. After a link, `decide()` still requires an explicit allow (default deny), and then refuses the call when the ceiling does not include that screen at the needed level.
3. A column Priority marks hidden is removed from results and cannot be filtered or written, even if a role or user grant allows it. A readonly column stays visible and cannot be written. A column-privilege form that answers successfully with an empty row list means there are no Priority column hides (`fields_known=1`, no hide rows) only when this person had no stored hides. If a previous sync stored any hide, a later read with zero rows for that person keeps the list and marks it stale. Clearing that list is the explicit **ניקוי הרשימה הישנה** action. A count that says rows exist while the page is empty, a page of non-object values, an empty page that continues, a 404, a 500, a truncated read, or rows this server does not recognise is not an empty list. If a later sync cannot read the form, the previous hide list is kept and marked stale. That list can be stricter than Priority is now. The person's page has **ניקוי הרשימה הישנה**, which deletes that list and returns the person to "columns unknown". The action is audited (`stale_fields_cleared`). Re-linking the same local person to a different Priority login does not keep the previous person's hides: the new login's column list is used, and if that list was not read the columns are unknown. Re-confirming the same login still keeps the previous list when the new read failed. If no list was ever read, changes are denied (`fields_unknown`). Reads that would return every column are also denied, unless the call names only columns an admin has explicitly allowed for that person and form (a field allow such as `ORDERS.EMAIL`). Curated tools that cannot name columns stay hidden. The home page shows **הרשאות עמודות לא יובאו מפריוריטי - לאפשר בכל זאת**. It is off by default. Turning it on is audited (`unknown_fields_policy`) and applies to every person: reads and writes then behave as if Priority published no column hides. Screen ceilings, local field hides, and read-only mode still apply. A later column read that returns rows replaces the stored list.
4. `PRIORITY_READ_ONLY` (the default) denies write and irreversible tools inside `decide()` as well as in the tool itself.
5. Templates (stored roles) and "copy settings from another person" may contain broader allows. Copy skips allows the target ceiling rejects. A template allow that is wider than the ceiling simply has no effect for that person.

The audit row stores `priority_login` for the person the MCP call or the admin change was for.
