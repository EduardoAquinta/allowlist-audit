// Console summary, Markdown report (for the client), CSV worksheet (for the
// review meeting) and JSON (for diffing future audits).

import { writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { FLAGS, SEVERITY } from './analyse.js';

const order = (s) => SEVERITY.length - SEVERITY.indexOf(s);
const sortEntries = (a, b) => order(a.severity) - order(b.severity) || a.env.localeCompare(b.env) || a.location.localeCompare(b.location);
const fmtDate = (ms) => (ms ? new Date(ms).toISOString().slice(0, 10) : '');
const flagCodes = (e) => e.flags.map((f) => f.code).join(' ');
const mdEscape = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
const SEV_ICON = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵', info: '⚪' };

function counts(entries) {
  const c = Object.fromEntries(SEVERITY.map((s) => [s, 0]));
  for (const e of entries) c[e.severity]++;
  return c;
}

export function consoleSummary(results, consistencyResult) {
  const lines = [];
  for (const r of results) {
    const a = r.account;
    lines.push(`\n== ${a.label} (account ${a.account ?? '?'}, ${a.region}) ==`);
    if (a.fatal) {
      lines.push(`  could not audit: ${a.fatal.message}`);
      continue;
    }
    lines.push(`  ${a.ipSets.length} IP sets, ${a.acls.length} web ACLs, ${a.securityGroups.length} security groups, ${a.restApis.length} REST APIs`);
    const c = counts(r.entries);
    lines.push(`  ${r.entries.length} entries: ${SEVERITY.slice().reverse().map((s) => `${c[s]} ${s}`).join(', ')}`);
    const top = r.findings.filter((f) => SEVERITY.indexOf(f.severity) >= 2);
    for (const f of top) lines.push(`  [${f.severity}] ${f.code}: ${f.where}`);
    const worst = r.entries.filter((e) => SEVERITY.indexOf(e.severity) >= 3).sort(sortEntries).slice(0, 10);
    for (const e of worst) lines.push(`  [${e.severity}] ${e.cidr.padEnd(20)} ${e.location} -> ${flagCodes(e)}`);
    if (r.errors?.length || a.errors?.length) lines.push(`  ${a.errors.length} section(s) could not be read (see report)`);
  }
  if (consistencyResult?.differing.length) {
    lines.push(`\n${consistencyResult.differing.length} allowlist ranges are not in every environment (see report).`);
  }
  return lines.join('\n');
}

export function markdownReport(results, { consistency: cons, generatedAt = new Date(), options = {} } = {}) {
  const md = [];
  md.push('# IP allowlist audit', '');
  md.push(`Generated ${generatedAt.toISOString().replace('T', ' ').slice(0, 16)} UTC. Read-only audit; nothing was changed.`, '');

  md.push('## Summary', '');
  md.push('| Environment | Account | Entries | 🔴 Critical | 🟠 High | 🟡 Medium | 🔵 Low | Config findings (medium+) |', '|---|---|---|---|---|---|---|---|');
  for (const r of results) {
    const c = counts(r.entries);
    const f = r.findings.filter((x) => SEVERITY.indexOf(x.severity) >= 2).length;
    md.push(`| ${r.account.label} | ${r.account.account ?? '?'} | ${r.entries.length} | ${c.critical} | ${c.high} | ${c.medium} | ${c.low} | ${f} |`);
  }
  md.push('');

  for (const r of results) {
    const a = r.account;
    md.push(`## ${a.label}`, '');
    if (a.fatal) {
      md.push(`Could not audit this environment: ${a.fatal.message}`, '');
      continue;
    }
    md.push(`Account ${a.account ?? '?'}, region ${a.region}. ${a.ipSets.length} WAF IP sets, ${a.acls.length} web ACLs, ${a.securityGroups.length} security groups, ${a.restApis.length} REST APIs.`, '');
    if (r.usage?.available) {
      md.push(`Traffic data: ${r.usage.sources.map((s) => (s.type === 'file' ? `${s.name} (${s.records} records)` : `${s.name} (last ${s.days} days${s.truncated ? ', TRUNCATED at 10,000 rows' : ''})`)).join('; ')}.`, '');
    } else {
      md.push('_No traffic data supplied, so unused-entry checks were skipped._', '');
    }

    md.push('### Configuration findings', '');
    if (!r.findings.length) md.push('None.', '');
    else {
      md.push('| | Finding | Where | Detail |', '|---|---|---|---|');
      for (const f of r.findings) md.push(`| ${SEV_ICON[f.severity]} ${f.severity} | ${f.code} | ${mdEscape(f.where)} | ${mdEscape(f.text)} |`);
      md.push('');
    }

    md.push('### Allowlist entries', '');
    const rows = r.entries.slice().sort(sortEntries);
    if (!rows.length) md.push('No IP-based entries found.', '');
    else {
      md.push('| | Range | Where | Role | Requests | Last seen | Owner | Flags |', '|---|---|---|---|---|---|---|---|');
      for (const e of rows) {
        const flags = e.flags.map((f) => (f.detail ? `**${f.code}** (${mdEscape(f.detail)})` : `**${f.code}**`)).join('<br>');
        const owner = e.owner ? mdEscape([e.owner.org, e.owner.network].filter(Boolean).join(' / ')) : '';
        md.push(`| ${SEV_ICON[e.severity]} | \`${mdEscape(e.cidr)}\` | ${mdEscape(e.location)}${e.description ? `<br>_${mdEscape(e.description)}_` : ''} | ${e.role} | ${e.usage ? e.usage.requests : ''} | ${fmtDate(e.usage?.lastSeen)} | ${owner} | ${flags} |`);
      }
      md.push('');
    }

    if (r.unknown?.length) {
      md.push('### Traffic from addresses not on any allowlist', '');
      md.push('Top clients by request count. A high blocked share means the allowlist is doing its job. Allowed requests from here mean something lets them through.', '');
      md.push('| Client IP | Requests | Blocked | Last seen |', '|---|---|---|---|');
      for (const u of r.unknown) md.push(`| \`${u.ip}\` | ${u.requests} | ${u.blocked} | ${fmtDate(u.lastSeen)} |`);
      md.push('');
    }

    if (a.errors?.length) {
      md.push('### Sections that could not be read', '');
      for (const e of a.errors) md.push(`- ${e.section}: ${e.code}, ${mdEscape(e.message)}`);
      md.push('');
    }
  }

  if (cons) {
    md.push('## Consistency across environments', '');
    md.push(`${cons.total} distinct allowlist ranges across ${cons.envs.join(', ')}. ${cons.differing.length} are not present everywhere. Some differences are deliberate (e.g. developers only on dev), so this is a list to confirm, not a list of faults.`, '');
    if (cons.differing.length) {
      md.push(`| Range | ${cons.envs.join(' | ')} |`, `|---|${cons.envs.map(() => '---').join('|')}|`);
      for (const d of cons.differing) md.push(`| \`${d.cidr}\` | ${d.present.map((p) => (p ? '✓' : '')).join(' | ')} |`);
      md.push('');
    }
  }

  md.push('## Flag reference', '');
  md.push('| Flag | Severity | Meaning |', '|---|---|---|');
  for (const [code, f] of Object.entries(FLAGS)) md.push(`| ${code} | ${f.severity} | ${f.text} |`);
  md.push('');
  md.push('## Method and limits', '');
  md.push('- Read-only AWS CLI calls: WAFv2 (IP sets, web ACLs, associations), EC2 (security groups, interfaces, Elastic IPs, NAT gateways), API Gateway (REST APIs, stages, resource policies)' + (options.usage ? ', CloudWatch Logs Insights.' : '.'));
  md.push('- "Requests" and "Last seen" only cover the traffic data listed for each environment. Security group entries are not checked against traffic.');
  md.push(`- Cloud range check: ${options.cloud ? 'AWS and Google Cloud published ranges.' : 'not run.'} Azure is not checked.`);
  md.push(`- Owner lookup: ${options.rdap ? 'RDAP; consumer-ISP detection is a name-based heuristic and needs confirming.' : 'not run (use --rdap).'}`);
  md.push('- Rule groups (managed or your own) are not opened, so IP sets referenced only inside a rule group show as unreferenced.');
  md.push('');
  return md.join('\n');
}

const csvCell = (v) => {
  const s = String(v ?? '');
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

/** One row per entry, with blank columns for the review meeting to fill in. */
export function csvWorksheet(results) {
  const header = ['severity', 'environment', 'type', 'where', 'role', 'range', 'addresses', 'description', 'used_by', 'requests', 'blocked', 'last_seen', 'distinct_ips', 'rdap_owner', 'flags', 'flag_details', 'owner_name', 'purpose', 'decision_keep_remove_narrow', 'review_date'];
  const rows = [header.join(',')];
  for (const r of results) {
    for (const e of r.entries.slice().sort(sortEntries)) {
      rows.push([
        e.severity, e.env, e.kind, e.location, e.role, e.cidr, e.addresses ?? '', e.description, e.usedBy.join('; '),
        e.usage?.requests ?? '', e.usage?.blocked ?? '', fmtDate(e.usage?.lastSeen), e.usage?.distinctIps ?? '',
        e.owner ? [e.owner.org, e.owner.network, e.owner.country].filter(Boolean).join(' / ') : '',
        flagCodes(e), e.flags.filter((f) => f.detail).map((f) => `${f.code}: ${f.detail}`).join('; '), '', '', '', '',
      ].map(csvCell).join(','));
    }
  }
  return rows.join('\n') + '\n';
}

export function jsonReport(results, cons) {
  return JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      environments: results.map((r) => ({
        label: r.account.label, account: r.account.account, region: r.account.region, errors: r.account.errors,
        findings: r.findings,
        entries: r.entries.map(({ parsed, ...e }) => e),
        unknownClients: r.unknown,
      })),
      consistency: cons,
    },
    (k, v) => (typeof v === 'bigint' ? v.toString() : v instanceof Set ? [...v] : v),
    2,
  );
}

export function writeReports(dir, results, cons, options) {
  mkdirSync(dir, { recursive: true });
  const files = {
    'allowlist-audit.md': markdownReport(results, { consistency: cons, options }),
    'allowlist-worksheet.csv': csvWorksheet(results),
    'allowlist-audit.json': jsonReport(results, cons),
  };
  for (const [name, content] of Object.entries(files)) writeFileSync(join(dir, name), content);
  return Object.keys(files).map((f) => join(dir, f));
}
