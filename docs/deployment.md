# Run and upgrade Priority MCP

Requires **Node 22.13+**. Version 0.2.0 preserves stdio and session-based Streamable HTTP; use the protocol negotiated by the installed SDK. No live service restart or deployment is performed by the local update.

## Local stdio

```sh
npm ci --ignore-scripts
npm run build
npm test
npm run test:mcp
node --env-file=.env dist/index.js
```

The environment file must supply either `PRIORITY_SERVICE_ROOT`, or `PRIORITY_BASE_URL` (through the `.ini` segment) plus company, or `PRIORITY_API_URL` (through `/odata/Priority`) plus environment and company. Precedence is in that order. Authentication prefers `PRIORITY_PAT`; the documented classic and legacy PAT forms also work. Read-only is on by default.

Read results stay within `PRIORITY_MAX_OUTPUT_CHARS` characters of pretty-printed JSON (default `24000`). `PRIORITY_MAX_OUTPUT_CHARS_CEILING` (default `1500000`) is the hard cap. Both must be from 1000 to 4000000; the ceiling cannot exceed 4000000. Put both in the same process environment as the other server variables and restart after a change. A read call can pass `maxOutputChars` (1000–4000000, clamped to the ceiling) or `rawMode: true` (use the ceiling) without a restart. Setting the default above the ceiling, below 1000, or the ceiling above 4000000 fails startup. Accounting write previews stay at 24000. The cap does not enable writes and does not change form grants.

Per-user tokens, the admin UI, and an office-LAN layout for Linux and Windows are in [permissions.md](permissions.md). Leave `PRIORITY_AUTHZ` unset to keep the single `MCP_HTTP_AUTH_TOKEN` behavior.

## Hosts that wipe `dist` (self-building start)

`dist` and `node_modules` are git-ignored. On a host that resets ignored files, after a fresh clone,
or after a `git pull`, start the server with:

```sh
node scripts/start.mjs
```

It installs from the lockfile when the dependencies are gone (`npm ci --ignore-scripts`), builds
when `dist/index.js` is missing or older than `src/`, `package.json` or `tsconfig.json`, and then
loads `dist/index.js` in the same process. Everything it prints goes to stderr, so the MCP stdio
stream stays clean. A failed install or build ends the start with exit code 1; it never falls back
to an old build. Concurrent starts wait for one build (`.build.lock`).

Use the script directly for a stdio server. `npm start` runs the same script, but npm prints its own
banner to stdout, which corrupts the stdio protocol. A pull followed by a restart is therefore a
deployment: the next start builds and runs the pulled code.

## Remote access and approvals

Bind both MCP and admin to 127.0.0.1. Direct LAN listeners now refuse startup, including 0.0.0.0 in Docker. Run an HTTPS reverse proxy in the same network namespace and publish only its TLS port. Set PRIORITY_ADMIN_SECURE=1 behind HTTPS, restrict trusted proxies and allowed origins, and keep per-user authentication enabled. Test both services in read-only mode before switching clients. Each user has five sessions by default (PRIORITY_MCP_MAX_SESSIONS_PER_USER). The global cap is 100.

Invoice close requires approval. On HTTP, configure an external issuer and PRIORITY_ACCOUNTING_STATE_KEY even when accounting is off. With accounting off, stdio requests interactive confirmation from the client. Out-of-band delivery requires an injected private notifier. No plaintext approval file is produced. Without a notifier use issuer delivery for accounting writes. Do not give agents access to issuer secrets or server state.

`GET /health` checks process liveness only. Call `priority_healthcheck({checkBackend:true})` for an explicit read-only backend probe. `priority_get_capabilities({refresh:true,domain:"invoices"})` checks the forms on that page; it does not prove write permissions or procedure execution.

## Upgrade and rollback

1. Keep the previous built artifact, package lock and private configuration available locally.
2. Run clean install, unit tests, build, lint, stdio/HTTP protocol checks and dependency audit.
3. Restart only the intended MCP host once deployment is authorized. Confirm the advertised version, policy and tool count, then perform read-only smoke checks.
4. Validate new mutations only in an authorized test company/document and record readback separately.
5. For a software rollback restore the previous artifact/lock/config and restart that host. This does not reverse ERP transactions.

Cloud Run/Railway or other deployments require explicit host, port, token and TLS/ingress configuration. No public deployment is implied by these examples.

## Unreleased runtime update

See [rollout and rollback](performance-rollout.md) before activating the new runtime. The default account attempt budget is90/minute, with 4 active and 100 pending. `PRIORITY_TOOL_PROFILE=operations` is opt-in; full legacy discovery is default. Account-scope rate sharing never merges credential-specific caches. No live deployment is implied by local tests.

## Independent approval test and cutover

The optional operator channel is disabled unless PRIORITY_APPROVAL_REQUEST_DIR is an absolute path. Use a dedicated directory outside the checkout, mode 0700, and limit access to the service and the independently authenticated operator. Do not give an agent shell access to this identity. Use a private runtime directory with a ten minute cleanup policy. Pending requests contain business data. They expire after ten minutes and new previews also remove expired files.

Set PRIORITY_ACCOUNTING_STATE_KEY through protected service configuration and supply the same high entropy key to the separate operator terminal. Never pass it on the command line. Keep PRIORITY_READ_ONLY=true until separately approved for writes. The operator command is for a trusted terminal on a host with the protected request directory and a trusted build.

    node dist/lib/accounting/operator.js REQUEST_UUID

Compare the displayed company, tool, document, amounts, inputs and fingerprint with the original business request. Abort on any mismatch. Confirming consumes the request and displays one short-lived token. Provide it only to the intended action over TLS. The server checks the live data and spends the token before dispatch. Never record the token in logs. A missing or expired request requires a new preview.

For a staged proxy migration, first verify HTTPS health, authentication refusal and the admin login page. At cutover set both service hosts to loopback, set PRIORITY_ADMIN_SECURE=1, trust only the local admin proxy, and change both upstreams to loopback together. Block the old plaintext ports after checking clients. Keep a rollback copy of the proxy configuration and service environment.
