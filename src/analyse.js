// Turns collected config + traffic into entry-level flags and config-level findings.

import { parseCidr, contains, isPrivate } from './cidr.js';
import { cloudMatches, looksConsumer } from './lookups.js';

export const SEVERITY = ['info', 'low', 'medium', 'high', 'critical'];
const rank = (s) => SEVERITY.indexOf(s);

const ADMIN_PORTS = new Map([
  [22, 'SSH'], [3389, 'RDP'], [23, 'Telnet'], [21, 'FTP'], [445, 'SMB'], [5900, 'VNC'],
  [3306, 'MySQL'], [5432, 'PostgreSQL'], [1433, 'SQL Server'], [1521, 'Oracle'], [27017, 'MongoDB'],
  [6379, 'Redis'], [9200, 'Elasticsearch'], [5601, 'Kibana'], [2375, 'Docker API'], [2376, 'Docker API'], [11211, 'Memcached'],
]);
const WEB_PORTS = new Set([80, 443]);

export const FLAGS = {
  ANY: { severity: 'critical', text: 'Matches every address on the internet' },
  VERY_WIDE: { severity: 'critical', text: 'Very wide range (IPv4 broader than /16, IPv6 broader than /32)' },
  WIDE: { severity: 'high', text: 'Wide range (IPv4 broader than /24, IPv6 broader than /48)' },
  ADMIN_PORT_WORLD: { severity: 'critical', text: 'Admin or database port open to the whole internet' },
  ADMIN_PORT_WIDE: { severity: 'high', text: 'Admin or database port open to a wide range' },
  OPEN_WORLD: { severity: 'high', text: 'Non-web port open to the whole internet' },
  PUBLIC_WEB: { severity: 'info', text: 'Web port open to all (normal for a public load balancer, check it is one)' },
  CLOUD_RANGE: { severity: 'high', text: 'Inside a public cloud range. Anyone can rent addresses there, so keep it only if it is a known supplier static IP' },
  CONSUMER_ISP: { severity: 'medium', text: 'Owner looks like consumer broadband or mobile (heuristic): probably a dynamic home IP that may now belong to someone else' },
  UNUSED: { severity: 'medium', text: 'No traffic from this entry in the log window' },
  UNREFERENCED_SET: { severity: 'medium', text: 'IP set is not used by any web ACL rule' },
  PRIVATE_IN_WAF: { severity: 'low', text: 'Private range in an internet-facing allowlist, so it never matches public traffic' },
  INVALID: { severity: 'medium', text: 'Could not parse this address' },
  REDUNDANT: { severity: 'low', text: 'Already covered by a wider entry in the same list' },
  DUPLICATE: { severity: 'info', text: 'Same range also appears in another list in this environment' },
  OWN_IP: { severity: 'info', text: "One of this account's own Elastic IP / NAT gateway addresses" },
  SG_UNATTACHED: { severity: 'info', text: 'Security group is not attached to anything' },
  BLOCKLIST: { severity: 'info', text: 'Part of a blocklist, not an allowlist' },
};

const finding = (severity, code, where, text) => ({ severity, code, where, text });

function walk(stmt, negated, scoped, cb) {
  if (!stmt || typeof stmt !== 'object') return;
  if (stmt.IPSetReferenceStatement) cb(stmt.IPSetReferenceStatement, negated, scoped);
  if (stmt.NotStatement) walk(stmt.NotStatement.Statement, !negated, scoped, cb);
  for (const k of ['AndStatement', 'OrStatement']) for (const s of stmt[k]?.Statements ?? []) walk(s, negated, scoped, cb);
  if (stmt.RateBasedStatement?.ScopeDownStatement) walk(stmt.RateBasedStatement.ScopeDownStatement, negated, true, cb);
  if (stmt.ManagedRuleGroupStatement?.ScopeDownStatement) walk(stmt.ManagedRuleGroupStatement.ScopeDownStatement, negated, true, cb);
}

const ruleAction = (rule) => (rule.Action ? Object.keys(rule.Action)[0] : rule.OverrideAction ? 'RuleGroup' : 'Unknown');

export function analyseAcls(account) {
  const refs = new Map();
  const findings = [];
  for (const acl of account.acls ?? []) {
    const def = Object.keys(acl.DefaultAction ?? {})[0] ?? 'Unknown';
    const rules = [...(acl.Rules ?? [])].sort((a, b) => a.Priority - b.Priority);
    let allowlistRules = 0;

    rules.forEach((rule, idx) => {
      const action = ruleAction(rule);
      let referencesSet = false;
      walk(rule.Statement, false, false, (ref, negated, scoped) => {
        referencesSet = true;
        let role = 'other';
        if (!scoped) {
          if ((action === 'Allow' && !negated) || (action === 'Block' && negated)) role = 'allowlist';
          else if (action === 'Block' && !negated) role = 'blocklist';
        }
        const r = { acl: acl.Name, rule: rule.Name, priority: rule.Priority, action, negated, role, defaultAction: def, forwardedHeader: ref.IPSetForwardedIPConfig?.HeaderName ?? null };
        if (!refs.has(ref.ARN)) refs.set(ref.ARN, []);
        refs.get(ref.ARN).push(r);
        if (role !== 'allowlist') return;
        allowlistRules++;
        const where = `${account.label}: ${acl.Name} / ${rule.Name}`;
        if (r.forwardedHeader) {
          findings.push(finding('medium', 'FORWARDED_IP', where,
            `Allowlist is matched against the ${r.forwardedHeader} header. Clients can set that header themselves unless a trusted proxy in front (e.g. CloudFront) overwrites it.`));
        }
        if (action === 'Allow' && def === 'Allow') {
          findings.push(finding('high', 'ALLOWLIST_NOT_ENFORCED', where,
            'The web ACL default action is Allow, so this Allow rule restricts nobody. Set the default action to Block, or change the rule to "Block if NOT in IP set".'));
        }
        if (action === 'Allow') {
          const later = rules.slice(idx + 1).map((x) => x.Name);
          if (later.length) {
            findings.push(finding('medium', 'ALLOWLIST_SKIPS_RULES', where,
              `Allowlisted clients skip every later rule (${later.join(', ')}). A compromised allowlisted machine would bypass them. "Block if NOT in IP set" restricts access the same way and still runs later rules.`));
          }
        }
      });
      if (action === 'Allow' && !referencesSet && def === 'Block') {
        findings.push(finding('medium', 'ALLOW_WITHOUT_IP', `${account.label}: ${acl.Name} / ${rule.Name}`,
          `Rule (priority ${rule.Priority}) allows traffic without checking the allowlist. Fine for e.g. health checks, but confirm it is meant to bypass it.`));
      }
    });

    if (!acl.Resources?.length) {
      findings.push(finding('low', 'ACL_UNATTACHED', `${account.label}: ${acl.Name}`, 'Web ACL is not attached to any resource, so none of its rules apply.'));
    }
    if (!allowlistRules) {
      findings.push(finding('info', 'NO_ALLOWLIST', `${account.label}: ${acl.Name}`, `No IP allowlist rule (default action ${def}).`));
    } else {
      findings.push(finding('info', 'ALLOWLIST_PRESENT', `${account.label}: ${acl.Name}`,
        `${allowlistRules} allowlist rule(s), default action ${def}. Attached to: ${(acl.Resources ?? []).map((r) => r.arn.split(/[:/]/).slice(-3).join('/')).join(', ') || 'nothing'}.`));
    }
  }
  return { refs, findings };
}

function parsePolicy(policy) {
  if (!policy) return null;
  for (const candidate of [policy, policy.replace(/\\"/g, '"').replace(/\\\\/g, '\\')]) {
    try {
      return JSON.parse(candidate);
    } catch {
      /* try next */
    }
  }
  return null;
}

export function analyseApiGateway(account) {
  const findings = [];
  for (const api of account.restApis ?? []) {
    const isPrivateApi = (api.endpointConfiguration?.types ?? []).includes('PRIVATE');
    if (isPrivateApi) continue;
    const policy = parsePolicy(api.policy);
    const hasIpPolicy = !!policy && JSON.stringify(policy).includes('aws:SourceIp');
    const defaultEndpoint = !api.disableExecuteApiEndpoint;
    for (const stage of api.stages ?? []) {
      const where = `${account.label}: API ${api.name} / stage ${stage.stageName}`;
      if (!stage.webAclArn) {
        const sev = defaultEndpoint && !hasIpPolicy ? 'high' : 'medium';
        findings.push(finding(sev, 'STAGE_WITHOUT_WAF', where,
          [
            'No WAF attached to this stage.',
            defaultEndpoint
              ? `The default URL https://${api.id}.execute-api.${account.region}.amazonaws.com/${stage.stageName} is enabled, so it can be reached without passing any WAF in front of the custom domain.`
              : 'Only a WAF in front of the custom domain (e.g. on CloudFront) can protect it; check there is one.',
            hasIpPolicy ? 'A resource policy with IP conditions does restrict it.' : '',
          ].filter(Boolean).join(' ')));
      }
    }
    if (defaultEndpoint && (api.stages ?? []).length && (api.stages ?? []).every((s) => s.webAclArn)) {
      findings.push(finding('info', 'DEFAULT_ENDPOINT_ENABLED', `${account.label}: API ${api.name}`,
        'The default execute-api URL is enabled. The stage WAF covers it, but if every client uses the custom domain, disabling it removes one more way in.'));
    }
  }
  return findings;
}

function portLabel(perm) {
  if (perm.IpProtocol === '-1') return { text: 'all traffic', ports: null };
  const from = perm.FromPort;
  const to = perm.ToPort;
  return { text: `${perm.IpProtocol}/${from === to ? from : `${from}-${to}`}`, ports: [from, to] };
}

function adminPortsIn(range) {
  if (!range) return [...new Set(ADMIN_PORTS.values())];
  const [from, to] = range;
  return [...ADMIN_PORTS].filter(([p]) => p >= from && p <= to).map(([, n]) => n);
}

export function buildEntries(account, aclRefs) {
  const entries = [];
  for (const set of account.ipSets ?? []) {
    const refs = aclRefs.get(set.ARN) ?? [];
    const role = refs.some((r) => r.role === 'allowlist') ? 'allowlist' : refs.some((r) => r.role === 'blocklist') ? 'blocklist' : refs.length ? 'other' : 'unreferenced';
    for (const addr of set.Addresses ?? []) {
      entries.push({
        env: account.label, kind: 'waf', list: set.ARN, location: `WAF IP set ${set.Name}${set.Scope === 'CLOUDFRONT' ? ' (CloudFront)' : ''}`,
        role, cidr: addr, description: set.Description ?? '', usedBy: [...new Set(refs.map((r) => `${r.acl}/${r.rule}`))],
      });
    }
  }
  for (const sg of account.securityGroups ?? []) {
    for (const perm of sg.IpPermissions ?? []) {
      const { text, ports } = portLabel(perm);
      const ranges = [
        ...(perm.IpRanges ?? []).map((r) => ({ cidr: r.CidrIp, d: r.Description })),
        ...(perm.Ipv6Ranges ?? []).map((r) => ({ cidr: r.CidrIpv6, d: r.Description })),
      ];
      for (const r of ranges) {
        entries.push({
          env: account.label, kind: 'sg', list: sg.GroupId, location: `SG ${sg.GroupId} (${sg.GroupName}) ${text}`,
          role: 'sg-ingress', cidr: r.cidr, description: r.d ?? '', usedBy: [], sgId: sg.GroupId,
          adminPorts: adminPortsIn(ports), webOnly: !!ports && ports[0] === ports[1] && WEB_PORTS.has(ports[0]),
        });
      }
    }
  }
  for (const api of account.restApis ?? []) {
    const policy = parsePolicy(api.policy);
    for (const st of [].concat(policy?.Statement ?? [])) {
      for (const op of ['IpAddress', 'NotIpAddress']) {
        const v = st.Condition?.[op]?.['aws:SourceIp'];
        for (const cidr of [].concat(v ?? [])) {
          const allow = (st.Effect === 'Allow' && op === 'IpAddress') || (st.Effect === 'Deny' && op === 'NotIpAddress');
          entries.push({
            env: account.label, kind: 'apigw-policy', list: `policy:${api.id}`, location: `API GW policy ${api.name} (${st.Effect} ${op})`,
            role: allow ? 'allowlist' : 'blocklist', cidr, description: '', usedBy: [],
          });
        }
      }
    }
  }
  return entries;
}

function usageFor(parsed, usage) {
  let requests = 0, blocked = 0, lastSeen = 0, distinctIps = 0;
  for (const [ip, u] of usage.ips) {
    const p = parseCidr(ip);
    if (p && contains(parsed, p)) {
      requests += u.requests;
      blocked += u.blocked;
      lastSeen = Math.max(lastSeen, u.lastSeen);
      distinctIps++;
    }
  }
  return { requests, blocked, lastSeen: lastSeen || null, distinctIps };
}

const addFlag = (e, code, detail) => e.flags.push(detail ? { code, detail } : { code });

export function flagEntries(entries, account, { usage, cloudRanges, owners } = {}) {
  const ownIps = [...(account.ownIps ?? [])].map(parseCidr).filter(Boolean);
  for (const e of entries) {
    e.flags = [];
    e.parsed = parseCidr(e.cidr);
    if (!e.parsed) {
      addFlag(e, 'INVALID');
      continue;
    }
    const p = e.parsed;
    e.addresses = p.size <= 2n ** 53n ? Number(p.size) : `2^${(p.version === 4 ? 32 : 128) - p.prefix}`;
    if (e.role === 'blocklist') {
      addFlag(e, 'BLOCKLIST');
      continue;
    }
    const any = p.prefix === 0;
    const veryWide = p.version === 4 ? p.prefix < 16 : p.prefix < 32;
    const wide = p.version === 4 ? p.prefix < 24 : p.prefix < 48;

    if (e.kind === 'sg') {
      const admin = e.adminPorts?.length;
      if (isPrivate(p)) {
        // internal VPC traffic: width is normal here
      } else if (any) addFlag(e, admin ? 'ADMIN_PORT_WORLD' : e.webOnly ? 'PUBLIC_WEB' : 'OPEN_WORLD', admin ? e.adminPorts.join(', ') : undefined);
      else if (wide && admin) addFlag(e, 'ADMIN_PORT_WIDE', e.adminPorts.join(', '));
      else if (veryWide) addFlag(e, 'VERY_WIDE');
      else if (wide) addFlag(e, 'WIDE');
      if (account.attachedSgIds && !account.attachedSgIds.has(e.sgId)) addFlag(e, 'SG_UNATTACHED');
    } else {
      if (any) addFlag(e, 'ANY');
      else if (veryWide) addFlag(e, 'VERY_WIDE');
      else if (wide) addFlag(e, 'WIDE');
      if (isPrivate(p)) addFlag(e, 'PRIVATE_IN_WAF');
      if (e.role === 'unreferenced') addFlag(e, 'UNREFERENCED_SET');
    }

    if (any || isPrivate(p)) continue;
    const own = ownIps.some((o) => contains(p, o) || contains(o, p));
    if (own) addFlag(e, 'OWN_IP');
    if (!own && cloudRanges?.length) {
      const hits = cloudMatches(p, cloudRanges);
      if (hits.length) addFlag(e, 'CLOUD_RANGE', hits.map((h) => `${h.provider} ${h.service ?? ''} ${h.region ?? ''}`.replace(/\s+/g, ' ').trim()).join('; '));
    }
    if (owners) {
      e.owner = owners.get(e.cidr) ?? null;
      if (looksConsumer(e.owner)) addFlag(e, 'CONSUMER_ISP', e.owner.network ?? e.owner.org);
    }
    if (usage?.available && e.kind !== 'sg') {
      e.usage = usageFor(p, usage);
      if (e.usage.requests === 0) addFlag(e, 'UNUSED', `${usage.days ?? '?'} days`);
    }
  }

  // Duplicates across lists and redundancy within a list.
  const valid = entries.filter((e) => e.parsed);
  for (const e of valid) {
    if (e.role === 'blocklist') continue;
    const sameRange = valid.filter((o) => o !== e && o.list !== e.list && o.parsed.version === e.parsed.version && o.parsed.start === e.parsed.start && o.parsed.prefix === e.parsed.prefix);
    if (sameRange.length) addFlag(e, 'DUPLICATE', sameRange.map((o) => o.location).slice(0, 3).join('; '));
    const wider = valid.find((o) => o !== e && o.list === e.list && o.location === e.location && o.parsed.prefix < e.parsed.prefix && contains(o.parsed, e.parsed));
    if (wider) addFlag(e, 'REDUNDANT', wider.cidr);
  }

  for (const e of entries) {
    e.severity = e.flags.reduce((s, f) => (rank(FLAGS[f.code].severity) > rank(s) ? FLAGS[f.code].severity : s), 'info');
  }
  return entries;
}

/** Client IPs seen in traffic that match no allowlist entry in this environment. */
export function unknownClients(entries, usage, limit = 25) {
  if (!usage?.available) return [];
  const allow = entries.filter((e) => e.parsed && e.kind !== 'sg' && e.role === 'allowlist').map((e) => e.parsed);
  const out = [];
  for (const [ip, u] of usage.ips) {
    const p = parseCidr(ip);
    if (!p || allow.some((a) => contains(a, p))) continue;
    out.push({ ip, ...u });
  }
  return out.sort((a, b) => b.requests - a.requests).slice(0, limit);
}

/** Which allowlist ranges exist in which environments (only meaningful with 2+ envs). */
export function consistency(results) {
  if (results.length < 2) return null;
  const envs = results.map((r) => r.account.label);
  const rows = new Map();
  for (const r of results) {
    for (const e of r.entries) {
      if (!e.parsed || e.kind === 'sg' || e.role !== 'allowlist') continue;
      const key = `${e.parsed.version}|${e.parsed.start}|${e.parsed.prefix}`;
      if (!rows.has(key)) rows.set(key, { cidr: e.cidr, envs: new Set() });
      rows.get(key).envs.add(r.account.label);
    }
  }
  const differing = [...rows.values()].filter((x) => x.envs.size < envs.length);
  return { envs, total: rows.size, differing: differing.map((x) => ({ cidr: x.cidr, present: envs.map((env) => x.envs.has(env)) })) };
}

export function analyseAccount(account, ctx = {}) {
  const { refs, findings: aclFindings } = analyseAcls(account);
  const entries = flagEntries(buildEntries(account, refs), account, ctx);
  const findings = [...aclFindings, ...analyseApiGateway(account)].sort((a, b) => rank(b.severity) - rank(a.severity));
  return { account, entries, findings, unknown: unknownClients(entries, ctx.usage), usage: ctx.usage ?? null };
}
