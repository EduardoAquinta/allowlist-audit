import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { gzipSync } from 'node:zlib';
import { DEMO_ENVS, DEMO_CLOUD_RANGES, DEMO_OWNERS, demoRunner } from '../demo/fixtures.js';
import { collectAccount } from '../src/collect.js';
import { analyseAccount, consistency } from '../src/analyse.js';
import { parseRanges } from '../src/lookups.js';
import { Usage, addLogFile, addLogGroup } from '../src/usage.js';
import { csvWorksheet, markdownReport } from '../src/report.js';

const env = (label) => DEMO_ENVS.find((e) => e.label === label);

async function audit(label, { withUsage = true } = {}) {
  const e = env(label);
  const account = await collectAccount({ aws: demoRunner(e), label, region: 'eu-west-2' });
  const usage = new Usage({ days: 90 });
  if (withUsage && e.logs) {
    for (const r of e.logs()) usage.add(r.httpRequest.clientIp, { blocked: r.action === 'BLOCK' ? 1 : 0, lastSeen: r.timestamp });
    usage.sources.push({ type: 'file', name: 'demo' });
  }
  return analyseAccount(account, { usage, cloudRanges: parseRanges(DEMO_CLOUD_RANGES), owners: DEMO_OWNERS });
}

const flagsOf = (r, cidr, where = '') => r.entries.filter((e) => e.cidr === cidr && e.location.includes(where)).flatMap((e) => e.flags.map((f) => f.code));
const codes = (r) => r.findings.map((f) => f.code);

test('Allow rule on a default-Allow web ACL is reported as not enforcing anything', async () => {
  const r = await audit('live');
  assert.ok(codes(r).includes('ALLOWLIST_NOT_ENFORCED'));
});

test('"Block if NOT in set" is recognised as an allowlist, with spoofable-header warning', async () => {
  const r = await audit('preprod');
  assert.ok(!codes(r).includes('ALLOWLIST_NOT_ENFORCED'));
  assert.ok(codes(r).includes('FORWARDED_IP'));
  assert.ok(r.entries.every((e) => e.role === 'allowlist'));
  assert.deepEqual(flagsOf(r, '0.0.0.0/0'), ['ANY']);
});

test('allowlisted clients skipping later rules is flagged; ALLOW rules without IP check too', async () => {
  const r = await audit('dev');
  assert.ok(codes(r).includes('ALLOWLIST_SKIPS_RULES'));
  assert.ok(codes(r).includes('ALLOW_WITHOUT_IP'));
  assert.ok(codes(r).includes('ACL_UNATTACHED'));
});

test('stage without WAF: high when the default execute-api URL is on, medium when off', async () => {
  const live = (await audit('live')).findings.find((f) => f.code === 'STAGE_WITHOUT_WAF');
  const dev = (await audit('dev')).findings.find((f) => f.code === 'STAGE_WITHOUT_WAF');
  assert.equal(live.severity, 'high');
  assert.match(live.text, /execute-api/);
  assert.equal(dev.severity, 'medium');
});

test('entry flags: cloud range, own IP suppression, consumer ISP, unused, redundant, unreferenced, blocklist', async () => {
  const r = await audit('live');
  assert.deepEqual(flagsOf(r, '35.176.0.0/15').sort(), ['CLOUD_RANGE', 'UNUSED', 'VERY_WIDE']);
  assert.deepEqual(flagsOf(r, '3.10.20.30/32'), ['OWN_IP']); // in an AWS range, but it is ours
  assert.ok(flagsOf(r, '81.2.69.142/32', 'WAF').includes('CONSUMER_ISP'));
  assert.ok(flagsOf(r, '203.0.113.5/32').includes('REDUNDANT'));
  assert.ok(flagsOf(r, '192.0.2.50/32').includes('UNREFERENCED_SET'));
  assert.deepEqual(flagsOf(r, '45.155.205.233/32'), ['BLOCKLIST']);
  assert.deepEqual(flagsOf(r, '203.0.113.0/28'), []);
});

test('security groups: SSH to the world is critical, public 443 is info, private DB range is quiet', async () => {
  const r = await audit('live');
  const ssh = r.entries.find((e) => e.location.includes('tcp/22'));
  assert.equal(ssh.severity, 'critical');
  assert.deepEqual(flagsOf(r, '0.0.0.0/0', 'tcp/443'), ['PUBLIC_WEB']);
  assert.deepEqual(flagsOf(r, '10.0.0.0/16', 'tcp/5432'), []);
  assert.ok(flagsOf(r, '81.2.69.142/32', 'old-jumpbox').includes('SG_UNATTACHED'));
});

test('unused checks are skipped without traffic data', async () => {
  const r = await audit('live', { withUsage: false });
  assert.ok(r.entries.every((e) => !e.flags.some((f) => f.code === 'UNUSED')));
});

test('traffic from non-allowlisted addresses is listed with blocked counts', async () => {
  const r = await audit('live');
  const ips = r.unknown.map((u) => u.ip);
  assert.ok(ips.includes('185.220.101.4'));
  assert.ok(!ips.includes('203.0.113.4'));
  assert.equal(r.unknown.find((u) => u.ip === '45.155.205.233').blocked, 30);
});

test('consistency matrix lists ranges missing from some environments', async () => {
  const results = [await audit('live'), await audit('preprod'), await audit('dev')];
  const c = consistency(results);
  assert.deepEqual(c.envs, ['live', 'preprod', 'dev']);
  assert.ok(!c.differing.some((d) => d.cidr === '203.0.113.0/28')); // everywhere
  assert.ok(c.differing.some((d) => d.cidr === '86.150.1.77/32'));
});

test('one failing section does not stop the audit', async () => {
  const base = demoRunner(env('live'));
  const aws = async (args) => {
    if (args[0] === 'ec2') throw Object.assign(new Error('UnauthorizedOperation'), { code: 'AccessDenied' });
    return base(args);
  };
  const account = await collectAccount({ aws, label: 'live', region: 'eu-west-2' });
  assert.ok(account.ipSets.length > 0);
  assert.ok(account.errors.some((e) => e.section.startsWith('ec2')));
  const r = analyseAccount(account, {});
  assert.ok(!r.entries.some((e) => e.flags.some((f) => f.code === 'SG_UNATTACHED')));
});

test('expired credentials stop that environment cleanly', async () => {
  const aws = async () => {
    throw Object.assign(new Error('Token has expired'), { code: 'ExpiredCredentials' });
  };
  const account = await collectAccount({ aws, label: 'x', region: 'eu-west-2' });
  assert.equal(account.fatal.code, 'ExpiredCredentials');
});

test('log files: WAF JSON lines (gzipped) and API Gateway access logs', () => {
  const dir = mkdtempSync(join(tmpdir(), 'aa-'));
  const waf = [{ timestamp: 1000, action: 'BLOCK', httpRequest: { clientIp: '1.2.3.4' } }, { timestamp: 2000, action: 'ALLOW', httpRequest: { clientIp: '1.2.3.4' } }];
  writeFileSync(join(dir, 'waf.log.gz'), gzipSync(waf.map((r) => JSON.stringify(r)).join('\n')));
  writeFileSync(join(dir, 'access.jsonl'), JSON.stringify({ ip: '5.6.7.8', requestTimeEpoch: '3000', status: '200' }) + '\n');
  const u = new Usage({ days: 90 });
  addLogFile(u, join(dir, 'waf.log.gz'));
  addLogFile(u, join(dir, 'access.jsonl'));
  assert.deepEqual(u.ips.get('1.2.3.4'), { requests: 2, blocked: 1, lastSeen: 2000 });
  assert.equal(u.ips.get('5.6.7.8').requests, 1);
});

test('Logs Insights results are parsed per IP and action', async () => {
  const calls = [];
  const aws = async (args) => {
    calls.push(args[1]);
    if (args[1] === 'start-query') return { queryId: 'q1' };
    return {
      status: 'Complete',
      results: [
        [{ field: 'ip', value: '1.2.3.4' }, { field: 'action', value: 'ALLOW' }, { field: 'requests', value: '7' }, { field: 'lastSeen', value: '2026-11-20 10:00:00.000' }],
        [{ field: 'ip', value: '1.2.3.4' }, { field: 'action', value: 'BLOCK' }, { field: 'requests', value: '3' }, { field: 'lastSeen', value: '2026-11-21 10:00:00.000' }],
      ],
    };
  };
  const u = new Usage({ days: 30 });
  await addLogGroup(u, aws, { logGroup: 'aws-waf-logs-x', kind: 'waf', days: 30, pollMs: 1 });
  assert.deepEqual(u.ips.get('1.2.3.4'), { requests: 10, blocked: 3, lastSeen: Date.parse('2026-11-21T10:00:00Z') });
  assert.deepEqual(calls, ['start-query', 'get-query-results']);
});

test('reports render; CSV has review columns and escapes commas', async () => {
  const results = [await audit('live')];
  const csv = csvWorksheet(results);
  assert.match(csv.split('\n')[0], /owner_name,purpose,decision_keep_remove_narrow,review_date$/);
  assert.match(csv, /CLOUD_RANGE: AWS AMAZON eu-west-2; UNUSED: 90 days/);
  const r = results[0];
  r.entries[0].description = 'Dave, home, temporary';
  assert.match(csvWorksheet(results), /"Dave, home, temporary"/);
  const md = markdownReport(results, { consistency: null, options: {} });
  assert.match(md, /ALLOWLIST_NOT_ENFORCED/);
});

test('CLI --demo runs end to end', () => {
  const out = mkdtempSync(join(tmpdir(), 'aa-out-'));
  const stdout = execFileSync(process.execPath, ['bin/audit.js', '--demo', '--out', out], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  assert.match(stdout, /Reports written/);
  const json = JSON.parse(readFileSync(join(out, 'allowlist-audit.json'), 'utf8'));
  assert.equal(json.environments.length, 3);
});
