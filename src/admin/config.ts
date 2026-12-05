export interface AdminConfig {
  dbPath: string;
  host: string;
  port: number;
  secureCookie: boolean;
  trustedProxies: string[];
}

export function adminConfig(env: NodeJS.ProcessEnv = process.env): AdminConfig {
  const port = Number(env.PRIORITY_ADMIN_PORT ?? 8787);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PRIORITY_ADMIN_PORT must be a TCP port.');
  }
  const host = (env.PRIORITY_ADMIN_HOST ?? '127.0.0.1').trim() || '127.0.0.1';
  return {
    dbPath: (env.PRIORITY_AUTHZ_DB ?? 'data/authz.sqlite').trim() || 'data/authz.sqlite',
    host,
    port,
    secureCookie: ['1', 'true', 'yes', 'on'].includes(
      (env.PRIORITY_ADMIN_SECURE ?? '').trim().toLowerCase(),
    ),
    trustedProxies: (env.PRIORITY_ADMIN_TRUSTED_PROXY ?? '')
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean),
  };
}
