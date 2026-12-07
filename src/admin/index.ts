import type { Server } from 'node:http';
import { serve } from '@hono/node-server';
import { readPriorityDirectory } from '../authz/priority-directory.js';
import { applyPriorityDirectory } from '../authz/priority-sync.js';
import { AuthzStore, authzLimitsFromEnv } from '../authz/store.js';
import { parseReadOnly } from '../config.js';
import { createAdminApp } from './app.js';
import { adminConfig } from './config.js';
import { prioritySourceFromEnv, probePriority } from './priority-source.js';

process.umask(0o077);
const config = adminConfig();
const store = new AuthzStore(config.dbPath, Date.now, authzLimitsFromEnv());
const readOnly = parseReadOnly(process.env.PRIORITY_READ_ONLY);
const app = createAdminApp(store, {
  secureCookie: config.secureCookie,
  trustedProxies: config.trustedProxies,
  readOnly,
  probe: () => probePriority(),
});
const syncMinutes = Number(process.env.PRIORITY_SYNC_MINUTES ?? '');
const syncTimer =
  Number.isInteger(syncMinutes) && syncMinutes >= 5 && syncMinutes <= 1440
    ? setInterval(() => {
        void runScheduledSync(store);
      }, syncMinutes * 60_000)
    : undefined;
syncTimer?.unref();
const server = serve({ fetch: app.fetch, hostname: config.host, port: config.port }, (info) => {
  console.info(`Priority MCP admin UI: http://${info.address}:${info.port}`);
  if (config.host !== '127.0.0.1' && config.host !== '::1' && config.host !== 'localhost') {
    console.info(
      'Admin UI is reachable beyond loopback. Keep it on the office LAN and put TLS in front (PRIORITY_ADMIN_SECURE=1).',
    );
  }
  if (store.counts().admins === 0) {
    console.info('No admin account yet. Run npm run admin:setup in another terminal.');
  }
}) as Server;
server.requestTimeout = 20_000;
server.headersTimeout = 15_000;
server.on('error', () => {
  console.error('Admin UI could not listen. Check that the port is free.');
  store.close();
  process.exitCode = 1;
});
async function runScheduledSync(store: AuthzStore) {
  const source = prioritySourceFromEnv();
  if (!source) return;
  try {
    const result = applyPriorityDirectory(store, await readPriorityDirectory(source));
    store.audit({
      userId: null,
      username: 'system',
      priorityLogin: '',
      transport: 'admin',
      kind: 'admin',
      name: 'priority_sync',
      arguments: {
        status: result.status,
        created: result.created,
        updated: result.updated,
        scheduled: true,
      },
      decision: 'allow',
      reason: 'admin',
      status: 'ok',
      durationMs: 0,
    });
  } catch {
    console.error('Scheduled Priority sync failed.');
  }
}

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    if (syncTimer) clearInterval(syncTimer);
    server.close(() => {
      store.close();
      process.exit(0);
    });
    server.closeIdleConnections?.();
  });
}
