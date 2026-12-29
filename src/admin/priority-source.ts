import type { ODataSource } from '../authz/priority-directory.js';
import { serviceRoot } from './metadata.js';

export function priorityAuthHeaders(env: NodeJS.ProcessEnv): Record<string, string> | undefined {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (env.PRIORITY_PAT?.trim()) {
    headers.Authorization = `Basic ${Buffer.from(`${env.PRIORITY_PAT.trim()}:PAT`).toString('base64')}`;
    return headers;
  }
  if (env.PRIORITY_USERNAME && env.PRIORITY_PASSWORD) {
    headers.Authorization = `Basic ${Buffer.from(`${env.PRIORITY_USERNAME}:${env.PRIORITY_PASSWORD}`).toString('base64')}`;
    return headers;
  }
  return undefined;
}

/** OData reads for sync. Paths stay on the configured service root. */
export function prioritySourceFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  fetchImpl: typeof fetch = fetch,
): ODataSource | undefined {
  const root = serviceRoot(env);
  const headers = priorityAuthHeaders(env);
  if (!root || !headers) return undefined;
  const base = new URL(`${root}/`);
  return {
    async get(path: string) {
      const cut = path.indexOf('?');
      const head = cut < 0 ? path : path.slice(0, cut);
      const query = cut < 0 ? '' : path.slice(cut + 1);
      if (
        path.includes('..') ||
        path.includes('\\') ||
        head.includes('@') ||
        head.includes('://') ||
        query.includes('://')
      ) {
        throw new Error('Rejected Priority path.');
      }
      const url = path ? new URL(path.replace(/^\//, ''), base) : new URL(base);
      if (url.origin !== base.origin || !url.pathname.startsWith(base.pathname)) {
        throw new Error('Rejected Priority URL.');
      }
      const response = await fetchImpl(url, {
        headers,
        // Effective screen privileges can take longer at late paging offsets.
        signal: AbortSignal.timeout(
          head === 'PRIVFORM' ? 35000 : head === 'EXECUSERPRIV' ? 20000 : 8000,
        ),
      });
      const text = await response.text();
      let body: unknown = null;
      if (text) {
        try {
          body = JSON.parse(text) as unknown;
        } catch {
          body = null;
        }
      }
      return { status: response.status, body };
    },
  };
}

export async function probePriority(
  env: NodeJS.ProcessEnv = process.env,
): Promise<{ state: 'ok' | 'down' | 'unconfigured'; detail: string }> {
  if (!prioritySourceFromEnv(env)) return { state: 'unconfigured', detail: '' };
  try {
    const source = prioritySourceFromEnv(env);
    const response = await source?.get('');
    if (response && response.status >= 200 && response.status < 300)
      return { state: 'ok', detail: '' };
    return { state: 'down', detail: '' };
  } catch {
    return { state: 'down', detail: '' };
  }
}
