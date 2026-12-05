#!/usr/bin/env node
// Read-only IP allowlist audit across AWS WAF, security groups and API Gateway.
// See README.md for permissions and examples. Run with --demo to see a sample report.

import { cliRunner } from '../src/aws.js';
import { collectAccount } from '../src/collect.js';
import { Usage, addLogFile, addLogGroup } from '../src/usage.js';
import { loadCloudRanges, parseRanges, rdapOwner } from '../src/lookups.js';
import { analyseAccount, consistency } from '../src/analyse.js';
import { consoleSummary, writeReports } from '../src/report.js';
import { isPrivate } from '../src/cidr.js';

const HELP = `Usage:
  node bin/audit.js [global options] [--env NAME [env options]]...

Global options:
  --region R              default region (default eu-west-2)
  --days N                traffic window for log groups (default 90)
  --rdap                  look up the owner of each allowlisted range (RDAP)
  --no-cloud-ranges       skip the AWS / Google Cloud published-range check
  --include-cloudfront    also audit CLOUDFRONT-scope WAF (us-east-1)
  --out DIR               report folder (default ./allowlist-audit-YYYY-MM-DD)
  --demo                  run against built-in fake accounts, no AWS needed

Environment options (repeat --env for each environment; without --env one
environment is audited using the options given):
  --env NAME              label for this environment (e.g. live, preprod, dev)
  --profile P             AWS CLI profile for this environment
  --region R              region for this environment
  --waf-log-group G       CloudWatch log group with WAF logs (repeatable)
  --access-log-group G    API Gateway access log group (repeatable)
  --logs FILE             exported WAF/access log file, .jsonl or .gz (repeatable)

Example:
  node bin/audit.js --rdap \\
    --env live    --profile client-live    --waf-log-group aws-waf-logs-live \\
    --env preprod --profile client-preprod --waf-log-group aws-waf-logs-preprod \\
    --env dev     --profile client-dev
`;

function parseArgs(argv) {
  const g = { region: 'eu-west-2', days: 90, rdap: false, cloud: true, includeCloudFront: false, out: null, demo: false };
  const base = { label: null, profile: null, region: null, wafLogGroups: [], accessLogGroups: [], logFiles: [] };
  const envs = [];
  let cur = base;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      const v = argv[++i];
      if (v === undefined || v.startsWith('--')) throw new Error(`${a} needs a value`);
      return v;
    };
    switch (a) {
      case '-h': case '--help': console.log(HELP); process.exit(0);
      case '--days': g.days = Number(next()); break;
      case '--rdap': g.rdap = true; break;
      case '--no-cloud-ranges': g.cloud = false; break;
      case '--include-cloudfront': g.includeCloudFront = true; break;
      case '--out': g.out = next(); break;
      case '--demo': g.demo = true; break;
      case '--env': cur = { ...base, wafLogGroups: [], accessLogGroups: [], logFiles: [], label: next() }; envs.push(cur); break;
      case '--profile': cur.profile = next(); break;
      case '--region': (cur === base ? g : cur).region = next(); break;
      case '--waf-log-group': cur.wafLogGroups.push(next()); break;
      case '--access-log-group': cur.accessLogGroups.push(next()); break;
      case '--logs': cur.logFiles.push(next()); break;
      default: throw new Error(`Unknown option ${a} (see --help)`);
    }
  }
  if (!envs.length) envs.push({ ...base, label: base.profile ?? 'default' });
  for (const e of envs) e.region ??= g.region;
  return { g, envs };
}

const log = (...m) => console.error(...m);

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (e) {
    log(e.message);
    process.exit(1);
  }
  const { g } = parsed;
  let { envs } = parsed;

  let demo = null;
  if (g.demo) {
    demo = await import('../demo/fixtures.js');
    envs = demo.DEMO_ENVS.map((d) => ({ label: d.label, region: 'eu-west-2', wafLogGroups: [], accessLogGroups: [], logFiles: [], demo: d }));
  }

  let cloudRanges = null;
  if (g.cloud) {
    cloudRanges = demo ? parseRanges(demo.DEMO_CLOUD_RANGES) : await loadCloudRanges({ log });
    if (!demo) log(`loaded ${cloudRanges.length} cloud provider ranges`);
  }

  const results = [];
  for (const env of envs) {
    log(`auditing ${env.label}${env.profile ? ` (profile ${env.profile})` : ''} in ${env.region}...`);
    const aws = demo ? demo.demoRunner(env.demo) : cliRunner({ profile: env.profile, region: env.region });
    const account = await collectAccount({ aws, label: env.label, region: env.region, includeCloudFront: g.includeCloudFront });
    if (account.fatal) {
      log(`  ${env.label}: ${account.fatal.message}`);
      if (account.fatal.code === 'ExpiredCredentials') log('  hint: aws sso login --profile ' + (env.profile ?? '<profile>'));
      results.push({ account, entries: [], findings: [], unknown: [] });
      continue;
    }

    const usage = new Usage({ days: g.days });
    if (demo?.DEMO_ENVS && env.demo.logs) {
      for (const r of env.demo.logs()) usage.add(r.httpRequest.clientIp, { requests: 1, blocked: r.action === 'BLOCK' ? 1 : 0, lastSeen: r.timestamp });
      usage.sources.push({ type: 'file', name: 'demo traffic', records: env.demo.logs().length });
    }
    for (const lg of env.wafLogGroups) {
      try {
        log(`  querying ${lg} (last ${g.days} days)...`);
        await addLogGroup(usage, aws, { logGroup: lg, kind: 'waf', days: g.days });
      } catch (e) {
        account.errors.push({ section: `logs ${lg}`, code: e.code ?? 'Error', message: e.message });
      }
    }
    for (const lg of env.accessLogGroups) {
      try {
        log(`  querying ${lg} (last ${g.days} days)...`);
        await addLogGroup(usage, aws, { logGroup: lg, kind: 'access', days: g.days });
      } catch (e) {
        account.errors.push({ section: `logs ${lg}`, code: e.code ?? 'Error', message: e.message });
      }
    }
    for (const f of env.logFiles) {
      try {
        addLogFile(usage, f);
      } catch (e) {
        account.errors.push({ section: `log file ${f}`, code: 'Error', message: e.message });
      }
    }

    let owners = null;
    if (g.rdap || demo) {
      owners = new Map();
      const first = analyseAccount(account, {});
      const cidrs = [...new Set(first.entries.filter((e) => e.parsed && e.role !== 'blocklist' && e.parsed.prefix > 0 && !isPrivate(e.parsed)).map((e) => e.cidr))];
      if (demo) for (const c of cidrs) owners.set(c, demo.DEMO_OWNERS.get(c) ?? null);
      else {
        log(`  RDAP lookups for ${cidrs.length} ranges...`);
        for (const c of cidrs) owners.set(c, await rdapOwner(first.entries.find((e) => e.cidr === c).parsed, { log }));
      }
    }

    results.push(analyseAccount(account, { usage, cloudRanges, owners }));
  }

  const cons = consistency(results.filter((r) => !r.account.fatal));
  const outDir = g.out ?? `allowlist-audit-${new Date().toISOString().slice(0, 10)}`;
  const files = writeReports(outDir, results, cons, { cloud: g.cloud, rdap: g.rdap || !!demo, usage: results.some((r) => r.usage?.available) });
  console.log(consoleSummary(results, cons));
  console.log(`\nReports written:\n  ${files.join('\n  ')}`);
}

main().catch((e) => {
  log(e.stack ?? e.message);
  process.exit(1);
});
