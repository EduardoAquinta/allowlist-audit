// IPv4/IPv6 CIDR maths with BigInt. No dependencies.

function parseV4(addr) {
  const parts = addr.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = (n << 8n) + BigInt(Number(p));
  }
  return n;
}

function parseV6(addr) {
  let a = addr.toLowerCase();
  let tail = [];
  // embedded IPv4 (::ffff:1.2.3.4)
  const lastColon = a.lastIndexOf(':');
  if (a.slice(lastColon + 1).includes('.')) {
    const v4 = parseV4(a.slice(lastColon + 1));
    if (v4 === null) return null;
    tail = [Number(v4 >> 16n), Number(v4 & 0xffffn)].map((x) => x.toString(16));
    a = a.slice(0, lastColon + 1) + tail.join(':');
  }
  const halves = a.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 ? (halves[1] ? halves[1].split(':') : []) : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0) return null;
  const groups = [...head, ...Array(fill).fill('0'), ...rest];
  if (groups.length !== 8) return null;
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    n = (n << 16n) + BigInt(parseInt(g, 16));
  }
  return n;
}

export function parseCidr(input) {
  const text = String(input ?? '').trim();
  const [addr, pfx, extra] = text.split('/');
  if (extra !== undefined || !addr) return null;
  const v6 = addr.includes(':');
  const bits = v6 ? 128 : 32;
  const prefix = pfx === undefined ? bits : Number(pfx);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) return null;
  const n = v6 ? parseV6(addr) : parseV4(addr);
  if (n === null) return null;
  const size = 1n << BigInt(bits - prefix);
  const start = (n / size) * size;
  return { input: text, version: v6 ? 6 : 4, prefix, start, end: start + size - 1n, size };
}

export const contains = (outer, inner) =>
  outer && inner && outer.version === inner.version && outer.start <= inner.start && inner.end <= outer.end;

export const overlaps = (a, b) => a && b && a.version === b.version && a.start <= b.end && b.start <= a.end;

export function addressCount(c) {
  return c.size;
}

export function networkAddress(c) {
  if (c.version === 4) {
    const n = c.start;
    return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join('.');
  }
  const groups = [];
  for (let i = 7; i >= 0; i--) groups.push(((c.start >> BigInt(i * 16)) & 0xffffn).toString(16));
  return groups.join(':');
}

const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', 'fc00::/7', 'fe80::/10', '::1/128'].map(parseCidr);

export const isPrivate = (c) => PRIVATE.some((p) => contains(p, c));
