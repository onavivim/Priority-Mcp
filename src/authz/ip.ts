const IPV4 = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export interface IpNetwork {
  version: 4 | 6;
  base: bigint;
  bits: number;
}

/** A trusted-proxy rule: one IPv4 or IPv6 address, or a CIDR prefix of that address. */
export function parseTrustedProxy(rule: string): IpNetwork {
  const text = rule.trim();
  const slash = text.indexOf('/');
  const host = slash === -1 ? text : text.slice(0, slash);
  const prefix = slash === -1 ? undefined : text.slice(slash + 1);
  if (slash !== -1 && (prefix === '' || !/^\d+$/.test(prefix ?? ''))) {
    throw new Error(`Malformed trusted proxy "${rule}".`);
  }
  const v4 = parseIpv4(host);
  if (v4 != null) {
    const bits = prefix === undefined ? 32 : Number(prefix);
    if (!Number.isInteger(bits) || bits < 1 || bits > 32) {
      throw new Error(`Malformed trusted proxy "${rule}".`);
    }
    assertPrefixWidth(rule, 4, bits);
    return { version: 4, base: BigInt(v4), bits };
  }
  const v6 = parseIpv6(host);
  if (v6 == null) throw new Error(`Malformed trusted proxy "${rule}".`);
  const bits = prefix === undefined ? 128 : Number(prefix);
  if (!Number.isInteger(bits) || bits < 1 || bits > 128) {
    throw new Error(`Malformed trusted proxy "${rule}".`);
  }
  const mapped = ipv4Mapped(v6, bits);
  if (mapped) {
    assertPrefixWidth(rule, 4, mapped.bits);
    return { version: 4, base: mapped.base, bits: mapped.bits };
  }
  assertPrefixWidth(rule, 6, bits);
  return { version: 6, base: v6, bits };
}

export function parseTrustedProxies(value: string | undefined): string[] {
  const rules = (value ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  for (const rule of rules) parseTrustedProxy(rule);
  return rules;
}

export function isIpAddress(value: string): boolean {
  const host = value.trim().replace(/^::ffff:/i, '');
  return parseIpv4(host) != null || parseIpv6(value.trim()) != null;
}

export function ipInNetwork(ip: string, rule: string): boolean {
  let network: IpNetwork;
  try {
    network = parseTrustedProxy(rule);
  } catch {
    return false;
  }
  const host = parseHost(ip);
  if (!host || host.version !== network.version) return false;
  return (
    networkPrefix(host.value, network.bits, host.version === 4 ? 32 : 128) ===
    networkPrefix(network.base, network.bits, network.version === 4 ? 32 : 128)
  );
}

/** IPv4 stays /32. IPv6 collapses to /64 so one subnet is one sign-in source. */
export function loginSourceKey(ip: string): string {
  const trimmed = ip.trim();
  const mapped = trimmed.replace(/^::ffff:/i, '');
  const v4 = parseIpv4(mapped);
  if (v4 != null) return `4:${mapped}`;
  const v6 = parseIpv6(trimmed);
  if (v6 == null) return `x:${trimmed.toLowerCase()}`;
  return `6:${(v6 >> 64n).toString(16)}`;
}

function parseHost(ip: string): { version: 4 | 6; value: bigint } | null {
  const mapped = ip.trim().replace(/^::ffff:/i, '');
  const v4 = parseIpv4(mapped);
  if (v4 != null) return { version: 4, value: BigInt(v4) };
  const v6 = parseIpv6(ip.trim());
  if (v6 == null) return null;
  return { version: 6, value: v6 };
}

function parseIpv4(value: string): number | null {
  if (!IPV4.test(value)) return null;
  const parts = value.split('.').map((part) => Number(part));
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function parseIpv6(value: string): bigint | null {
  let text = value.toLowerCase();
  const tail = text.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (tail) {
    const v4 = parseIpv4(tail[2] ?? '');
    if (v4 == null) return null;
    text = `${tail[1]}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (halves.length === 2 && halves[1] === '') {
    /* trailing :: */
  }
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 0) return null;
  const groups = [...left, ...Array.from({ length: missing }, () => '0'), ...right];
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return groups.reduce((acc, group) => (acc << 16n) + BigInt(Number.parseInt(group, 16)), 0n);
}

function assertPrefixWidth(rule: string, version: 4 | 6, bits: number) {
  const minimum = version === 4 ? 8 : 16;
  if (bits < minimum) {
    throw new Error(
      `Trusted proxy "${rule}" is too broad. IPv4 prefixes must be /8 or longer, and IPv6 prefixes /16 or longer.`,
    );
  }
}

/** ::ffff:0:0/96 plus an IPv4 prefix. A prefix wider than that stays IPv6. */
function ipv4Mapped(value: bigint, bits: number): { base: bigint; bits: number } | null {
  if (bits < 96 || value >> 32n !== 0xffffn) return null;
  return { base: value & 0xffffffffn, bits: bits - 96 };
}

function networkPrefix(value: bigint, bits: number, width: number): bigint {
  if (bits >= width) return value;
  const shift = BigInt(width - bits);
  return (value >> shift) << shift;
}
