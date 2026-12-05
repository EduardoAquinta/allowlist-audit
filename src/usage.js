// Which client IPs actually reached you, how often, and when last.
// Sources: CloudWatch Logs Insights over WAF / API Gateway access log groups,
// or exported log files (JSON lines, optionally .gz).

import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';

export class Usage {
  constructor({ days = null, sources = [] } = {}) {
    this.ips = new Map(); // ip -> { requests, blocked, lastSeen (ms) }
    this.days = days;
    this.sources = sources;
  }
  add(ip, { requests = 1, blocked = 0, lastSeen = 0 } = {}) {
    if (!ip) return;
    const u = this.ips.get(ip) ?? { requests: 0, blocked: 0, lastSeen: 0 };
    u.requests += requests;
    u.blocked += blocked;
    u.lastSeen = Math.max(u.lastSeen, lastSeen || 0);
    this.ips.set(ip, u);
  }
  get available() {
    return this.sources.length > 0;
  }
}

function recordIp(r) {
  if (r?.httpRequest?.clientIp) {
    return { ip: r.httpRequest.clientIp, ts: Number(r.timestamp) || 0, blocked: r.action === 'BLOCK' ? 1 : 0 };
  }
  const ip = r?.ip ?? r?.sourceIp ?? r?.identity?.sourceIp;
  if (ip) {
    const ts = Number(r.requestTimeEpoch) || Date.parse(r.requestTime ?? '') || 0;
    return { ip, ts, blocked: 0 };
  }
  return null;
}

export function addLogFile(usage, file) {
  let buf = readFileSync(file);
  if (file.endsWith('.gz')) buf = gunzipSync(buf);
  const text = buf.toString('utf8').trim();
  const records = [];
  if (text.startsWith('[')) records.push(...JSON.parse(text));
  else {
    for (const line of text.split('\n')) {
      const i = line.indexOf('{');
      if (i < 0) continue;
      try {
        records.push(JSON.parse(line.slice(i)));
      } catch {
        /* skip */
      }
    }
  }
  let n = 0;
  for (const r of records) {
    const x = recordIp(r);
    if (!x) continue;
    usage.add(x.ip, { requests: 1, blocked: x.blocked, lastSeen: x.ts });
    n++;
  }
  usage.sources.push({ type: 'file', name: file, records: n });
  return n;
}

const QUERIES = {
  waf: 'fields httpRequest.clientIp as ip | stats count(*) as requests, max(@timestamp) as lastSeen by ip, action | limit 10000',
  access: 'stats count(*) as requests, max(@timestamp) as lastSeen by ip | limit 10000',
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Runs a Logs Insights query; Insights returns at most 10,000 rows, which is plenty here. */
export async function addLogGroup(usage, aws, { logGroup, kind, days, pollMs = 1500, timeoutMs = 5 * 60 * 1000 }) {
  const end = Math.floor(Date.now() / 1000);
  const start = end - days * 86400;
  const { queryId } = await aws(['logs', 'start-query', '--log-group-name', logGroup, '--start-time', String(start), '--end-time', String(end), '--query-string', QUERIES[kind]]);
  const deadline = Date.now() + timeoutMs;
  let res;
  do {
    await sleep(pollMs);
    res = await aws(['logs', 'get-query-results', '--query-id', queryId]);
  } while (['Scheduled', 'Running'].includes(res.status) && Date.now() < deadline);
  if (res.status !== 'Complete') throw new Error(`Logs Insights query on ${logGroup} ended with status ${res.status}`);

  let rows = 0;
  for (const row of res.results ?? []) {
    const f = Object.fromEntries(row.map((c) => [c.field, c.value]));
    const requests = Number(f.requests) || 0;
    usage.add(f.ip, {
      requests,
      blocked: f.action === 'BLOCK' ? requests : 0,
      lastSeen: Date.parse(String(f.lastSeen ?? '').replace(' ', 'T') + 'Z') || 0,
    });
    rows++;
  }
  usage.sources.push({ type: 'log-group', name: logGroup, kind, days, rows, truncated: rows >= 10000 });
  return rows;
}
