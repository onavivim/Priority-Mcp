/**
 * Optional field lookup for the admin UI. Uses the same Priority env as the MCP process
 * when it is present. The password is never returned or logged.
 */

export function fieldNamesInMetadata(body: unknown): string[] {
  const names = new Set<string>();
  walk(body, names, 0);
  return [...names].sort();
}

function walk(value: unknown, names: Set<string>, depth: number) {
  if (depth > 8 || !value || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) walk(item, names, depth + 1);
    return;
  }
  const record = value as Record<string, unknown>;
  const name = record.Name ?? record.name;
  const type = record.Type ?? record.type ?? record.TypeName;
  if (typeof name === 'string' && /^[A-Z][A-Z0-9_]{1,40}$/.test(name) && type) names.add(name);
  for (const item of Object.values(record)) walk(item, names, depth + 1);
}

export function serviceRoot(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const explicit = env.PRIORITY_SERVICE_ROOT?.trim();
  if (explicit) return explicit.replace(/\/$/, '');
  const base = env.PRIORITY_BASE_URL?.trim();
  const company = env.PRIORITY_COMPANY?.trim();
  if (base && company) return `${base.replace(/\/$/, '')}/${company}`;
  return undefined;
}

export async function fetchFieldNames(
  form: string,
  env: NodeJS.ProcessEnv = process.env,
  fetchImpl: typeof fetch = fetch,
): Promise<string[]> {
  if (!/^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(form)) {
    throw new Error('Form name is not valid.');
  }
  const root = serviceRoot(env);
  if (!root)
    throw new Error('Priority is not configured on the admin server. Type the field name.');
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (env.PRIORITY_PAT) {
    headers.Authorization = `Basic ${Buffer.from(`${env.PRIORITY_PAT}:PAT`).toString('base64')}`;
  } else if (env.PRIORITY_USERNAME && env.PRIORITY_PASSWORD) {
    headers.Authorization = `Basic ${Buffer.from(`${env.PRIORITY_USERNAME}:${env.PRIORITY_PASSWORD}`).toString('base64')}`;
  } else {
    throw new Error('Priority is not configured on the admin server. Type the field name.');
  }
  const response = await fetchImpl(`${root}/GetMetadataFor(entity='${form}')`, {
    headers,
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) throw new Error(`Priority metadata returned HTTP ${response.status}.`);
  return fieldNamesInMetadata(await response.json());
}
