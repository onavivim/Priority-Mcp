# Multi-user permissions

This server can sit on an office LAN in front of **one** Priority API user (Basic auth or a PAT). That account stays in the server's environment. People and AI clients never see it. Each of them gets their own revocable token, and the server decides what that token may do before any Priority request is sent.

The permissions layer is **off** until `PRIORITY_AUTHZ=on`. Existing single-token HTTP deployments keep working with `MCP_HTTP_AUTH_TOKEN`.

`PRIORITY_READ_ONLY`, tool `dryRun` / `confirm`, and approval codes are unchanged. They run **after** a grant. A user allowed to write still cannot write while the server is read-only, and an irreversible import step still needs its approval code.

## What is enforced

Checked on every tool call, resource read, and prompt fetch:

| Scope | Values | Effect |
| --- | --- | --- |
| Access level | `read`, `write`, `irreversible`, `accounting`, `import` | A general reader does not get accounting or import tools. `write` does not include post, approve, close, void, delete-line, VAT export, or company costing. Those need `irreversible` as well. |
| Tool | registered tool name | Allow one tool, or deny one tool that an access level would otherwise permit. A tool allow does not skip the entity check. |
| Screen | `CUSTOMERS`, `PARTBALANCE_SUBFORM` | Every tool that reads or writes Priority is checked against the forms and expanded subforms it touches. `priority_list_customers` needs `CUSTOMERS`. `priority_get_stock_levels` needs `LOGPART` and `PARTBALANCE_SUBFORM`. A `LOGPART` grant cannot read customers. A subform is allowed only when that exact name is granted. Generic tools also need the form named in the call, plus any `$expand` or deep-insert subform. A tool with no declared screen is denied. A screen value of `*` is rejected. Rows saved earlier are left in the database and do not open screens while manual mode is covering a person whose screen list was never imported. The home page lists each template and person that still has one. |
| Field | `*PRICE`, `LOGPART.PRICE`, `sensitive-cost-price` | Hidden on the Priority response before a tool renames the column, and again on the tool result. A hidden field cannot be filtered, sorted, selected, or written, including through a renamed argument such as `salesRep` for `AGENTNAME`. `LOGPART.PRICE` hides that screen only. |

Default is **deny**. A user grant replaces role grants for the same scope and value, except a column hide: a hide on a template or on the person always stays, even if the other side allows that column. A template is a named bundle of screens, subforms, and column hides. Assigning it to several people, editing it, or deleting it is audited, and an edit applies to everyone who still has that template. A parent screen grant does not open its subforms. An explicit tool deny wins over an access allow. An entity deny wins over a tool allow. `tools/list` is rebuilt from the database on each request, so a revoke hides the tool on the next list. A call is checked again even if the client still has the name.

stdio is one configured person (`PRIORITY_AUTHZ_STDIO_USER`), not a login. Multi-user tokens apply to HTTP.

Invalid, expired, revoked, and disabled-user tokens are rejected. The shared `MCP_HTTP_AUTH_TOKEN` is ignored while permissions are on.

Screen names are decoded and canonicalized before the check. Encoded names (`%43USTOMERS`), mixed case, resource paths (`CUSTOMERS('X')/SUBFORM`), `$ref`/`$value`/`$count`, and comma-joined expands are not treated as a different screen. A name that is not a Priority form (`A`–`Z`, digits, underscore) is rejected. Raw `priority_execute_odata_query` strings are parsed (`$expand`, including nested options, `$select`, `$filter`, `$orderby`, `$apply`, `$search`) and rebuilt. A query that cannot be parsed is denied.

## Shared Priority API user

Every granted call still runs as the one Priority API user configured on the server (`PRIORITY_PAT` or `PRIORITY_USERNAME` / `PRIORITY_PASSWORD`). People do not log in to Priority, and their passwords are never stored. The admin UI can import the user list, and whatever form and column privileges that API user can read, and treat them as a ceiling: an allow in this UI cannot open a screen or column Priority did not grant. A screen that was not in the sync, or a sync that did not return privileges, stays denied. See [what the import can and cannot read](priority-user-import.md).

Give that Priority user only the forms, fields, and actions the most privileged MCP role needs. Keep it out of Priority's administrator group. Leave `PRIORITY_READ_ONLY=true` until a role actually needs writes. Treat the API password like a master key: file mode `0600`, not in git, not in the admin UI.

## Print and PDF output

`priority_print_document` and `priority_customer_ledger` (when it builds a PDF) do not pass through field redaction, because the document is a rendered file. If the caller has any hidden field on the forms being printed (or a global field rule), the print is denied unless the role or user has an explicit **print** grant for each of those forms, or `print` `*`. `priority_customer_ledger` with `pdf: false` stays a JSON read and is redacted as usual.

## Rate limits and the audit log

MCP tool calls are limited per user (default 120 per minute, `PRIORITY_AUTHZ_CALLS_PER_MINUTE`). Further calls are denied. Audit writes for a signed-in user are capped at least as high as that call cap (`PRIORITY_AUDIT_PER_MINUTE`). Login rows and rows with no user do not spend that budget; anonymous rows are capped per client address instead. Past the cap, further events become one counted summary row rather than disappearing. Arguments are truncated (`PRIORITY_AUDIT_MAX_ARG_CHARS`, default 4000).

The log is append-only. A row cannot be updated. A row cannot be deleted unless a positive retention cutoff is already in the past and the row is older than that cutoff, or keep-forever retention lets the row cap below remove a row older than 7 days. The settings row in `audit_retention` cannot be deleted, inserted again, or replaced. `INSERT OR REPLACE`, `REPLACE INTO`, `INSERT OR IGNORE`, `INSERT OR ABORT`, `INSERT OR FAIL`, `INSERT OR ROLLBACK`, and `ON CONFLICT DO UPDATE` / `DO NOTHING` are rejected. Opening this database installs those triggers. A process from the previous release still runs `INSERT OR IGNORE INTO audit_retention` at startup, and that statement now aborts, so the process does not start. This permissions-database upgrade is one-way: rolling back to that release needs a database backup taken before this version opened the file. The retention cutoff only moves forward, and it cannot be set beyond now minus the retention being written. A positive retention cannot shrink or be cleared to zero through SQL. Changing `PRIORITY_AUDIT_RETAIN_DAYS` from `0` (keep forever) to a positive number will purge audit rows older than that window on the next write. A configured value the log refuses, whether shorter or longer than the stored one, is ignored: startup keeps purging with the stored value, logs which way the configuration differed, and appends one `audit_retention_ignored` row. The same ignore is not written again on the next restart. If the configured value is `0` and the stored window is longer, rows older than the stored window are still purged.

`PRIORITY_AUDIT_MAX_ROWS` (default 100000) is the row cap. A missing, blank, non-numeric, `NaN`, `Infinity`, zero, or negative value stays at that default, and a value that was set is logged. A positive finite value below 10000 is raised to 10000 and logged. A finite value above the largest safe integer (2^53−1) is stored as that integer, and the log names the configured value. The stored cap can only be raised: a lower setting is ignored, logged, and recorded once as `audit_cap_ignored`. The cap only deletes rows when retention is keep-forever (`PRIORITY_AUDIT_RETAIN_DAYS=0` or a stored retention of 0). It then deletes the oldest rows past the cap, at most 500 per write, and only rows older than 7 days. With a positive retention, the retention window already removes old rows, and the cap does not shorten that window. Padding the log with new rows does not make a row inside the window deletable. Each batch appends an `audit_rows_capped` row with the count and id range.

Admin sign-in checks the backoff before it verifies the password. A username and source that is inside its window is rejected with the same response whether or not the password is correct, so a guess cannot skip the wait. One IPv4 address does not block a different address. Addresses inside one IPv6 /64 share a backoff, so rotating within that prefix does not reset it. Failure counts reset after 15 minutes. Across that window, an account-wide cap counts distinct failing sources (one IPv4 address, or one IPv6 /64). From the eighth source, the next unknown source waits one second and then the password is checked on that same attempt. It does not answer 429 for that pause, it does not lock the account, and an address that signed in during the window is not slowed. `npm run admin:unlock -- <username>` runs `dist/admin/unlock.js` and clears that user's backoff. Build first with `npm run build`; the unlock command does not compile the project. The address is the socket peer. `X-Forwarded-For` is read only when that peer is a trusted proxy. `PRIORITY_ADMIN_TRUSTED_PROXY` is a comma-separated list of IPv4 or IPv6 addresses or CIDR prefixes. IPv4 prefixes must be /8 or longer and IPv6 prefixes /16 or longer. `::ffff:10.0.0.1` is the same address as `10.0.0.1`. A malformed or overly broad rule stops the admin process at startup. Each forwarded hop must be an IP; anything else is ignored. nginx `proxy_add_x_forwarded_for` appends, so the client is the rightmost valid hop that is not itself a trusted proxy.

## Audit log

Every tool call, resource read, prompt fetch, rejected HTTP bearer token, and admin change is appended to `audit_log`: who, when, name, arguments (passwords, tokens, app keys, cookies, and `pmcp_…` values removed), allow or deny, and status. Updates are rejected. Deletes are rejected unless the row is already older than a positive retention cutoff. The row cap is a separate exception that only applies while retention is keep-forever, and then only to rows older than 7 days. The settings row itself cannot be removed or replaced. Upgrading a database to this version is one-way for the previous release, which cannot open the file again.

## Admin UI

A second process, its own port, its own login. The pages are Hebrew and right to left (`lang="he"` `dir="rtl"`). Grants are stored locally. A sync reads Priority with the same env vars; it never shows the API password and never asks for anyone else's.

```sh
npm ci --ignore-scripts
npm run admin:setup
npm run admin:start
```

`admin:setup` creates the first admin in `data/authz.sqlite` (mode `0600` on Linux). If `PRIORITY_ADMIN_PASSWORD` is unset it prints a generated password once. The username defaults to `admin` (`PRIORITY_ADMIN_USER`).

The UI listens on `127.0.0.1:8787` unless you set `PRIORITY_ADMIN_HOST` and `PRIORITY_ADMIN_PORT`. Labels, help, and errors on the pages are Hebrew. Display names may still mix Hebrew and Latin; those values keep their own direction. The home page shows whether this process can reach Priority, how many people exist, and the latest audit rows. **עדכון אנשים מפריוריטי** reads users through the service account. Selection lists show only people whose Priority system-user `ACTIVE` flag is `Y`. Anyone who is not linked to a Priority login is denied on MCP calls, including an admin of this page. Admin status only opens this page. Sync does not attach that login to an admin, to an account with a password, or to an account that already has a token; those links are confirmed on the person's page, which shows both names before the confirm, and existing tokens are revoked. Promoting an unlinked account to admin also revokes its tokens. After this upgrade, every unlinked account — including admins of this page and tokens issued before the upgrade — is denied on MCP calls until that person is linked and a new token is issued. Column hides stay in force when a later sync cannot read them. A successful empty column form is "no hides" only when that person had none stored; a later empty read keeps a previous hide list until an admin clears it. If they were never read, changes stay denied and a read that does not name allowed columns stays denied, unless the home page switch **הרשאות עמודות לא יובאו מפריוריטי - לאפשר בכל זאת** is on. That switch is off by default, is audited, and is shown on the home page. When the Priority license does not expose screen privileges (the privilege forms answer 404 or 400), turn on **מצב הרשאות ידני - הרשאות המסכים לא יובאו מפריוריטי**. It is off by default and audited with the previous value, the new value, and who changed it. For a linked person whose screen list was never imported, each screen starts closed on that person's page; opening the name shows the subforms and the columns that can be hidden. Each screen and each subform must be granted. A parent screen does not open its subforms. Columns on a granted screen are visible unless an admin hides them. A template bundles screens, subforms, and column hides, and can be applied to several people. Effective access is the template grants plus the person's own grants, minus every hide. A hide always wins. Editing a template updates everyone assigned to it. Those changes are audited. **יומן** filters by person and date; **רק חסימות** lists denied calls with the Hebrew reason and the screen or column. The personal `pmcp_` key is issued from **מפתח אישי** on the person's page, shown once, with last-used time and revoke. `PRIORITY_READ_ONLY` still blocks every write. For a person whose screens were never imported, manual mode also has no Priority read-only column list, so a write to a granted screen is allowed unless the server is read-only or an admin hide names that column. A hide still blocks selecting, filtering, and writing it. A screen grant of `*` is rejected; older rows stay stored, open nothing in this mode, and are listed on the home page. People who are not linked stay denied. A stale hide list can be cleared from the person's page; that returns the person to unknown columns rather than pretending Priority has no hides. Each linked person gets a Hebrew privilege tree modeled on Priority's Privileges Manager: **תפריט ראשי** → module (`כספים`, `קשרי לקוחות`, `מכירות`, `רכש`, `ניהול מלאי`, `יבוא`) → screen → subform. Every branch and leaf shows `W` (Priority allows read and write), `R` (Priority allows read only), `X` (Priority closed the screen, or the ceiling was never imported), or `!` (mixed descendants). The MCP on/off toggle stays the local switch and does not hide that Priority mark. The tree cannot exceed the imported ceiling. A locked row says whether Priority blocked it or the ceiling was never imported; a closed unlocked row is a manual MCP toggle. `PRIORITY_READ_ONLY` still blocks writes on the server. Search, expand/collapse, and an enabled-only filter sit above the tree. **פתוחים בלבד** keeps screens whose Priority mark is `W`, `R`, or a mixed `!` with an open descendant, including when the local MCP toggle is still off. Screens marked `X` stay hidden. Each person also gets a one-click `pmcp_` token (shown once, revocable, with last-used time), and copy-from-another-person / apply-template actions. A person whose Priority `ACTIVE` flag is not `Y` leaves the selection lists. The sync does not switch the local account off for that reason. An admin disable stays in force until someone turns the account on here. Access levels, print, and single-tool grants stay under **אפשרויות נוספות**. Suggested setups are applied to templates (the stored roles) only. Revoking a token, removing a permission, removing a template, disabling a person, and running a sync each ask for a second confirmation. Sign-in uses a scrypt password, an HttpOnly cookie, CSRF, and a login rate limit. Styles and the small page script are served by this process (`/assets/app.css`, `/assets/app.js`); the content security policy allows `script-src 'self'` and no other script host. Set `PRIORITY_ADMIN_SECURE=1` when a TLS proxy terminates HTTPS in front of it. `PRIORITY_SYNC_MINUTES` (5–1440, unset means off) repeats the same sync from the admin process.

Suggested first use:

1. Open the home page and run **עדכון אנשים מפריוריטי**.
2. Open a person, turn on only the screens they need, and issue a token. Copy it once.
3. Point the MCP client at HTTP with `Authorization: Bearer pmcp_…`.

A bookkeeping role allows `read`, `accounting`, and, only for the person who posts, `irreversible`, plus each form those tools read. An accounting or import tool needs that category and its own operation (`read`, `write`, or `irreversible`). Look up records is not required for a tool whose operation is change. An import clerk allows `read`, `write`, and `import`. Closing a file also needs `irreversible`. Lowering `PRIORITY_AUDIT_RETAIN_DAYS`, or setting it to `0`, on a database that already has a longer retention does not shorten that retention and does not stop startup. The process logs that it is keeping the stored value.

Field hiding applies to every tool result, including nested subform rows. The Priority value is replaced before a curated tool copies it to another name, so `AGENTNAME` does not come back as `salesRep`. Deny `sensitive-cost-price` (global `*PRICE`, `*COST`, `COSTQUANT`) or one screen, such as `LOGPART.PRICE`. A hidden field cannot be filtered, sorted, selected, or written. The admin UI lists known screens, with a plain label where this server has one, and can load field names from Priority metadata when the admin process has the same Priority env vars. Display names may use letters from any language, up to 64 characters. The length is checked before the shape. A Hebrew letter may be followed by at most four Hebrew points, and those points cannot follow a Latin letter, a digit, or a space. Maqaf, geresh, gershayim, and apostrophes are allowed. Role names are Hebrew or unaccented Latin letters (A–Z), digits, spaces, hyphens, or underscores. Accented Latin letters, such as é, are rejected.

## Run both services

The MCP process and the admin UI share one SQLite file. Keep that file on a local disk, not a network share.

### Linux (office server)

```sh
sudo useradd --system --create-home --home-dir /var/lib/priority-mcp priority
sudo -u priority mkdir -p /var/lib/priority-mcp
# copy the built app to /opt/priority-mcp and put the Priority credentials in
# /etc/priority-mcp.env (root:priority, mode 0640). Do not commit that file.
```

`/etc/priority-mcp.env` (names only):

```sh
PRIORITY_BASE_URL=https://priority.example.invalid/odata/Priority/tabula.ini
PRIORITY_COMPANY=demo
PRIORITY_USERNAME=apiuser
PRIORITY_PASSWORD=replace-me
PRIORITY_READ_ONLY=true
MCP_TRANSPORT=http
# Bind to this server's LAN address. 192.168.1.10 is an example; use the address
# of the office app server. Do not use 0.0.0.0 if the machine also has a public NIC.
MCP_HTTP_HOST=192.168.1.10
MCP_HTTP_PORT=3000
PRIORITY_AUTHZ=on
PRIORITY_AUTHZ_DB=/var/lib/priority-mcp/authz.sqlite
PRIORITY_AUTHZ_STDIO_USER=local-agent
PRIORITY_ADMIN_HOST=192.168.1.10
PRIORITY_ADMIN_PORT=8787
# Set when a TLS proxy terminates HTTPS in front of the admin UI.
PRIORITY_ADMIN_SECURE=1
```

`/etc/systemd/system/priority-mcp.service`:

```ini
[Unit]
Description=Priority MCP server
After=network.target

[Service]
User=priority
WorkingDirectory=/opt/priority-mcp
EnvironmentFile=/etc/priority-mcp.env
ExecStart=/usr/bin/node dist/index.js
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/priority-mcp-admin.service`:

```ini
[Unit]
Description=Priority MCP admin UI
After=network.target

[Service]
User=priority
WorkingDirectory=/opt/priority-mcp
EnvironmentFile=/etc/priority-mcp.env
ExecStart=/usr/bin/node dist/admin/index.js
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Bind both processes to the server's LAN address (the example above uses `192.168.1.10`). Open TCP 3000 and 8787 only from the office subnet in the host firewall. Do not publish either port to the internet.

Put TLS in front if browsers or MCP clients should use HTTPS. A reverse proxy on the same machine can listen on `192.168.1.10:443` for MCP and on `192.168.1.10:8443` for the admin UI, and forward to `127.0.0.1:3000` and `127.0.0.1:8787`. In that setup bind the two Node processes to `127.0.0.1` and set `PRIORITY_ADMIN_SECURE=1` so the admin cookie is marked Secure. The admin app serves its own site from `/` (`/login`, `/users`, `/roles`, `/audit`). It does not live under an `/admin` prefix, so the proxy must forward the whole admin host or port, not a path on the MCP site. Example Caddy snippet, still using the example LAN address:

```caddy
https://192.168.1.10 {
  reverse_proxy 127.0.0.1:3000
}

https://192.168.1.10:8443 {
  reverse_proxy 127.0.0.1:8787
}
```

The admin UI always requires its own login. MCP calls always require a per-user token. The proxy does not replace either check. Open the admin UI at `https://192.168.1.10:8443/login`. If the proxy adds `X-Forwarded-For` (nginx `proxy_add_x_forwarded_for` appends the previous hop), set `PRIORITY_ADMIN_TRUSTED_PROXY` to the proxy addresses the admin process sees as the socket peer, for example `127.0.0.1` or `10.0.0.0/8`. The client is the rightmost hop that is not in that list. Otherwise the header is ignored. `PRIORITY_AUDIT_RETAIN_DAYS=0` keeps the audit log forever; a positive value below 7 is raised to 7 days.

stdio on a workstation (Cursor, Claude Desktop) uses the same database only if that process can read the file. Otherwise run stdio **without** `PRIORITY_AUTHZ` for a single local operator, or set `PRIORITY_AUTHZ_STDIO_USER` to a user that already exists in a database the workstation can open.

### Windows (office server)

1. Install Node.js 22.13 or newer.
2. Build: `npm ci --ignore-scripts` then `npm run build`.
3. Put secrets in a file that is not in git, for example `C:\PriorityMCP\priority-mcp.env`, and load it with `node --env-file=C:\PriorityMCP\priority-mcp.env`.
4. Create the admin once:

```bat
set PRIORITY_AUTHZ_DB=C:\PriorityMCP\data\authz.sqlite
npm run admin:setup
```

5. Start the two processes (two scheduled tasks, or two services via NSSM / WinSW), both as the same Windows account that can read the env file and the SQLite file:

```bat
node --env-file=C:\PriorityMCP\priority-mcp.env dist\index.js
node --env-file=C:\PriorityMCP\priority-mcp.env dist\admin\index.js
```

6. Bind `MCP_HTTP_HOST` and `PRIORITY_ADMIN_HOST` to the server's LAN address (example `192.168.1.10`), not to every interface. In Windows Firewall, allow inbound TCP 3000 and 8787 from the office subnet only. Prefer a TLS reverse proxy and `PRIORITY_ADMIN_SECURE=1`, as in the Linux section.

`PRIORITY_ATTACHMENT_DIR`, if you use `localPath` uploads, must be an absolute directory such as `C:\PriorityMCP\inbox`. Paths outside it are rejected. Leave it unset to disable `localPath` (base64 `fileContent` still works, subject to the tool grant).

## Client configuration

```json
{
  "mcpServers": {
    "priority": {
      "url": "https://192.168.1.10/mcp",
      "headers": { "Authorization": "Bearer pmcp_paste_the_issued_token" }
    }
  }
}
```

`/health` stays unauthenticated and returns no business data. `/mcp` does not.

## Later

- TLS is left to a reverse proxy; the admin UI can mark its cookie Secure but does not terminate TLS itself.
- Field hiding covers result values, not a guarantee that every code path omits a price from a sentence of prose.
- `tools/list` updates on the next list request. A session created before a grant can call a newly granted tool immediately; a revoked tool fails closed on the next call.
- The demo request portal under `src/web` is a separate SQLite database and is not the permissions admin.
