// Gathers everything that can act as an IP allowlist in one AWS account/region.
// A failure in one section (e.g. no permission for EC2) is recorded and the
// rest of the audit carries on.

import { listAllWafv2 } from './aws.js';

async function section(errors, name, fn, fallback) {
  try {
    return await fn();
  } catch (err) {
    errors.push({ section: name, code: err.code ?? 'Error', message: err.message });
    return fallback;
  }
}

async function collectWaf(aws, scope, errors) {
  const opts = scope === 'CLOUDFRONT' ? { region: 'us-east-1' } : undefined;
  const ipSets = [];
  const list = await section(errors, `wafv2 list-ip-sets (${scope})`, () => listAllWafv2(aws, ['wafv2', 'list-ip-sets', '--scope', scope], 'IPSets', opts), []);
  for (const s of list) {
    const res = await section(errors, `wafv2 get-ip-set ${s.Name}`, () => aws(['wafv2', 'get-ip-set', '--scope', scope, '--name', s.Name, '--id', s.Id], opts), null);
    if (res?.IPSet) ipSets.push({ ...res.IPSet, Scope: scope });
  }

  const acls = [];
  const aclList = await section(errors, `wafv2 list-web-acls (${scope})`, () => listAllWafv2(aws, ['wafv2', 'list-web-acls', '--scope', scope], 'WebACLs', opts), []);
  for (const a of aclList) {
    const res = await section(errors, `wafv2 get-web-acl ${a.Name}`, () => aws(['wafv2', 'get-web-acl', '--scope', scope, '--name', a.Name, '--id', a.Id], opts), null);
    if (!res?.WebACL) continue;
    const acl = { ...res.WebACL, Scope: scope, Resources: [] };
    if (scope === 'REGIONAL') {
      for (const type of ['API_GATEWAY', 'APPLICATION_LOAD_BALANCER']) {
        const r = await section(errors, `wafv2 list-resources-for-web-acl ${a.Name} ${type}`, () =>
          aws(['wafv2', 'list-resources-for-web-acl', '--web-acl-arn', acl.ARN, '--resource-type', type]), { ResourceArns: [] });
        acl.Resources.push(...(r.ResourceArns ?? []).map((arn) => ({ type, arn })));
      }
    } else {
      const r = await section(errors, `cloudfront list-distributions-by-web-acl-id ${a.Name}`, () =>
        aws(['cloudfront', 'list-distributions-by-web-acl-id', '--web-acl-id', acl.ARN]), {});
      acl.Resources.push(...(r.DistributionList?.Items ?? []).map((d) => ({ type: 'CLOUDFRONT', arn: d.ARN ?? d.Id })));
    }
    acls.push(acl);
  }
  return { ipSets, acls };
}

async function collectEc2(aws, errors) {
  const sgs = await section(errors, 'ec2 describe-security-groups', () => aws(['ec2', 'describe-security-groups']), {});
  const enis = await section(errors, 'ec2 describe-network-interfaces', () => aws(['ec2', 'describe-network-interfaces']), null);
  const addrs = await section(errors, 'ec2 describe-addresses', () => aws(['ec2', 'describe-addresses']), {});
  const nats = await section(errors, 'ec2 describe-nat-gateways', () => aws(['ec2', 'describe-nat-gateways']), {});

  const attachedSgIds = enis
    ? new Set((enis.NetworkInterfaces ?? []).flatMap((n) => (n.Groups ?? []).map((g) => g.GroupId)))
    : null; // null = unknown (no permission), don't flag unattached
  const ownIps = new Set([
    ...(addrs.Addresses ?? []).map((a) => a.PublicIp).filter(Boolean),
    ...(nats.NatGateways ?? []).flatMap((n) => (n.NatGatewayAddresses ?? []).map((a) => a.PublicIp)).filter(Boolean),
  ]);
  return { securityGroups: sgs.SecurityGroups ?? [], attachedSgIds, ownIps };
}

async function collectApiGateway(aws, errors) {
  const res = await section(errors, 'apigateway get-rest-apis', () => aws(['apigateway', 'get-rest-apis']), {});
  const apis = [];
  for (const api of res.items ?? []) {
    const stages = await section(errors, `apigateway get-stages ${api.name}`, () => aws(['apigateway', 'get-stages', '--rest-api-id', api.id]), {});
    apis.push({ ...api, stages: stages.item ?? [] });
  }
  return apis;
}

export async function collectAccount({ aws, label, region, includeCloudFront = false }) {
  const errors = [];
  const identity = await section(errors, 'sts get-caller-identity', () => aws(['sts', 'get-caller-identity']), {});
  if (errors.some((e) => e.code === 'ExpiredCredentials' || e.code === 'NoCli')) {
    return { label, region, fatal: errors[0], errors };
  }
  const scopes = includeCloudFront ? ['REGIONAL', 'CLOUDFRONT'] : ['REGIONAL'];
  const ipSets = [];
  const acls = [];
  for (const scope of scopes) {
    const w = await collectWaf(aws, scope, errors);
    ipSets.push(...w.ipSets);
    acls.push(...w.acls);
  }
  const ec2 = await collectEc2(aws, errors);
  const restApis = await collectApiGateway(aws, errors);
  return { label, region, account: identity.Account ?? null, ipSets, acls, ...ec2, restApis, errors };
}
