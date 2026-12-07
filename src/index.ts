#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { AuthzStore, authzLimitsFromEnv } from './authz/store.js';
import { stdioSession } from './authz/surface.js';
import { isDemoRequested, loadConfig } from './config.js';
import { startHttpServer } from './http.js';
import { createLogger } from './logger.js';
import { createServer } from './server.js';

const demoMode = isDemoRequested(process.env, process.argv);
if (!demoMode) {
  const envFile = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), '.env');
  if (existsSync(envFile) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(envFile);
  }
}

const config = loadConfig(process.env, process.argv);
if (config.priorityDemo) {
  process.stderr.write(
    `[demo] Priority MCP Sandbox active (in-memory company "${config.priorityCompany}" — no live ERP connection).\n`,
  );
}
const logger = createLogger(config);
let authzStore: AuthzStore | undefined;
if (config.priorityAuthz) {
  try {
    authzStore = new AuthzStore(
      config.priorityAuthzDb ?? 'data/authz.sqlite',
      Date.now,
      authzLimitsFromEnv(),
    );
  } catch (error) {
    logger.error(
      { message: error instanceof Error ? error.message : 'open failed' },
      'Could not open the permissions database',
    );
    process.exit(1);
  }
}
let close: () => Promise<void>;
if (config.mcpTransport === 'stdio') {
  let sessionAuth: ReturnType<typeof stdioSession> | undefined;
  if (authzStore) {
    try {
      sessionAuth = stdioSession(
        authzStore,
        config.priorityAuthzStdioUser,
        config.priorityReadOnly,
      );
    } catch (error) {
      logger.error(error instanceof Error ? error.message : 'stdio identity rejected');
      authzStore.close();
      process.exit(1);
    }
  }
  const server = createServer(config, logger, undefined, sessionAuth);
  await server.connect(new StdioServerTransport());
  close = async () => {
    await server.close();
    authzStore?.close();
  };
  logger.info(
    config.priorityAuthz
      ? 'Priority MCP server running on stdio with permissions enabled'
      : 'Priority MCP server running on stdio',
  );
} else {
  try {
    const runtime = await startHttpServer(config, logger, { authz: authzStore });
    close = async () => {
      await runtime.close();
      authzStore?.close();
    };
  } catch {
    authzStore?.close();
    logger.error('HTTP startup failed. Check bind address, port and bearer token configuration.');
    process.exit(1);
  }
}
let shuttingDown = false;
async function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    await close();
  } catch {
    logger.error('Server shutdown failed');
    process.exitCode = 1;
  }
}
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);
