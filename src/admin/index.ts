import type { Server } from 'node:http';
import { serve } from '@hono/node-server';
import { AuthzStore, authzLimitsFromEnv } from '../authz/store.js';
import { createAdminApp } from './app.js';
import { adminConfig } from './config.js';

process.umask(0o077);
const config = adminConfig();
const store = new AuthzStore(config.dbPath, Date.now, authzLimitsFromEnv());
const app = createAdminApp(store, {
  secureCookie: config.secureCookie,
  trustedProxies: config.trustedProxies,
});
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
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    server.close(() => {
      store.close();
      process.exit(0);
    });
    server.closeIdleConnections?.();
  });
}
