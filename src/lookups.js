// Optional outside lookups, run from your machine:
//  - published cloud provider IP ranges (AWS, Google Cloud)
//  - RDAP (the modern WHOIS) for who owns each allowlisted address
// Results are cached in .cache/ so re-runs are quick and polite.

import { mkdirSync, readFileSync, writeFileSync, existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { parseCidr, overlaps, networkAddress } from './cidr.js';

const CACHE = '.cache';
const DAY = 86400 * 1000;

function cached(name, maxAgeMs) {
  const f = join(CACHE, name);
  if (existsSync(f) && Date.now() - statSync(f).mtimeMs < maxAgeMs) return JSON.parse(readFileSync(f, 'utf8'));
  return null;
}
function save(name, data) {
  mkdirSync(CACHE, { recursive: true });
  writeFileSync(join(CACHE, name), JSON.stringify(data));
}

async function getJson(url) {
  const res = await fetch(url, { headers: { accept: 'application/json, application/rdap+json' }, redirect: 'follow' });
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return res.json();
}

/** Returns [{ provider, service, region, cidr: parsed }] */
export async function loadCloudRanges({ log = () => {} } = {}) {
  let data = cached('cloud-ranges.json', DAY);
  if (!data) {
    data = [];
    try {
      const aws = await getJson('https://ip-ranges.amazonaws.com/ip-ranges.json');
      for (const p of aws.prefixes ?? []) data.push({ provider: 'AWS', service: p.service, region: p.region, cidr: p.ip_prefix });
      for (const p of aws.ipv6_prefixes ?? []) data.push({ provider: 'AWS', service: p.service, region: p.region, cidr: p.ipv6_prefix });
    } catch (e) {
      log(`warning: could not load AWS IP ranges (${e.message})`);
    }
    try {
      const gcp = await getJson('https://www.gstatic.com/ipranges/cloud.json');
      for (const p of gcp.prefixes ?? []) data.push({ provider: 'GoogleCloud', service: p.service, region: p.scope, cidr: p.ipv4Prefix ?? p.ipv6Prefix });
    } catch (e) {
      log(`warning: could not load Google Cloud IP ranges (${e.message})`);
    }
    if (data.length) save('cloud-ranges.json', data);
  }
  return parseRanges(data);
}

export function parseRanges(data) {
  // AWS lists the same block under several services ("AMAZON" + "EC2"); keep the most specific service name.
  return data.map((d) => ({ ...d, cidr: parseCidr(d.cidr) })).filter((d) => d.cidr);
}

export function cloudMatches(entryCidr, ranges) {
  const hits = ranges.filter((r) => overlaps(r.cidr, entryCidr));
  if (!hits.length) return [];
  const byProvider = new Map();
  for (const h of hits) {
    const cur = byProvider.get(h.provider);
    if (!cur || cur.service === 'AMAZON') byProvider.set(h.provider, h);
  }
  return [...byProvider.values()].map((h) => ({ provider: h.provider, service: h.service, region: h.region }));
}

/** RDAP owner lookup for the network address of a CIDR. Throttled, cached for 30 days. */
export async function rdapOwner(cidr, { log = () => {} } = {}) {
  const ip = networkAddress(cidr);
  const key = `rdap-${ip.replace(/[:.]/g, '_')}.json`;
  const hit = cached(key, 30 * DAY);
  if (hit) return hit;
  await new Promise((r) => setTimeout(r, 1100));
  try {
    const d = await getJson(`https://rdap.org/ip/${ip}`);
    const orgs = [];
    for (const e of d.entities ?? []) {
      const fn = (e.vcardArray?.[1] ?? []).find((v) => v[0] === 'fn')?.[3];
      if (fn && (e.roles ?? []).some((r) => ['registrant', 'administrative'].includes(r))) orgs.push(fn);
    }
    const owner = {
      network: d.name ?? null,
      org: orgs[0] ?? null,
      country: d.country ?? null,
      range: d.startAddress && d.endAddress ? `${d.startAddress} - ${d.endAddress}` : null,
    };
    save(key, owner);
    return owner;
  } catch (e) {
    log(`warning: RDAP lookup failed for ${ip} (${e.message})`);
    return null;
  }
}

// Heuristic only: names that usually mean consumer broadband or mobile (dynamic IPs).
const CONSUMER_ISP = /broadband|residential|dsl|cable|dynamic|dhcp|pool|virgin\s*media|\bbt\b|british telecom|sky\b|talktalk|plusnet|vodafone|\bee\b|everything everywhere|hutchison|three|\bo2\b|telefonica|mobile|cellular|hyperoptic|community fibre|zen internet/i;

export const looksConsumer = (owner) => !!owner && CONSUMER_ISP.test(`${owner.network ?? ''} ${owner.org ?? ''}`);
