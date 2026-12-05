// Fake AWS accounts for --demo and the tests. Three environments with a set of
// realistic problems seeded in, so you can see every kind of finding.

const REGION = 'eu-west-2';
const arn = (acct, kind, name) => `arn:aws:wafv2:${REGION}:${acct}:regional/${kind}/${name}/${name}-id`;
const stageArn = (acct, api, stage) => `arn:aws:apigateway:${REGION}::/restapis/${api}/stages/${stage}`;
const ipSetRef = (a) => ({ IPSetReferenceStatement: { ARN: a } });
const managed = (name, priority) => ({ Name: name, Priority: priority, OverrideAction: { None: {} }, Statement: { ManagedRuleGroupStatement: { VendorName: 'AWS', Name: name } } });

function account({ acct, ipSets, acls, sgs = [], attached = [], ownIps = [], apis = [] }) {
  return { acct, ipSets, acls, sgs, attached, ownIps, apis };
}

const LIVE = '111111111111';
const PRE = '222222222222';
const DEV = '333333333333';

export const DEMO_ENVS = [
  {
    label: 'live',
    data: account({
      acct: LIVE,
      ipSets: [
        { Name: 'office-allowlist', Id: 'office-allowlist-id', ARN: arn(LIVE, 'ipset', 'office-allowlist'), Description: 'Client office + supplier', IPAddressVersion: 'IPV4',
          Addresses: ['203.0.113.0/28', '203.0.113.5/32', '198.51.100.10/32', '81.2.69.142/32', '52.56.10.20/32', '35.176.0.0/15', '3.10.20.30/32'] },
        { Name: 'old-contractors', Id: 'old-contractors-id', ARN: arn(LIVE, 'ipset', 'old-contractors'), Description: 'Contractors 2023', IPAddressVersion: 'IPV4', Addresses: ['192.0.2.50/32'] },
        { Name: 'blocked-scanners', Id: 'blocked-scanners-id', ARN: arn(LIVE, 'ipset', 'blocked-scanners'), Description: '', IPAddressVersion: 'IPV4', Addresses: ['45.155.205.233/32'] },
      ],
      acls: [
        {
          Name: 'live-api-acl', Id: 'live-api-acl-id', ARN: arn(LIVE, 'webacl', 'live-api-acl'), DefaultAction: { Allow: {} },
          Rules: [
            { Name: 'AllowOffice', Priority: 0, Action: { Allow: {} }, Statement: ipSetRef(arn(LIVE, 'ipset', 'office-allowlist')) },
            { Name: 'BlockScanners', Priority: 1, Action: { Block: {} }, Statement: ipSetRef(arn(LIVE, 'ipset', 'blocked-scanners')) },
            managed('AWSManagedRulesCommonRuleSet', 2),
            managed('AWSManagedRulesSQLiRuleSet', 3),
          ],
          resources: [stageArn(LIVE, 'abc123', 'prod')],
        },
      ],
      sgs: [
        { GroupId: 'sg-0web', GroupName: 'live-web', IpPermissions: [
          { IpProtocol: 'tcp', FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: '0.0.0.0/0', Description: 'public HTTPS' }] },
          { IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0', Description: 'temp - remove' }] },
        ] },
        { GroupId: 'sg-0db', GroupName: 'live-db', IpPermissions: [
          { IpProtocol: 'tcp', FromPort: 5432, ToPort: 5432, IpRanges: [{ CidrIp: '10.0.0.0/16', Description: 'VPC' }] },
        ] },
        { GroupId: 'sg-0old', GroupName: 'old-jumpbox', IpPermissions: [
          { IpProtocol: 'tcp', FromPort: 3389, ToPort: 3389, IpRanges: [{ CidrIp: '81.2.69.142/32', Description: 'Dave home' }] },
        ] },
      ],
      attached: ['sg-0web', 'sg-0db'],
      ownIps: ['3.10.20.30'],
      apis: [
        { id: 'abc123', name: 'client-api', disableExecuteApiEndpoint: false, endpointConfiguration: { types: ['REGIONAL'] },
          stages: [{ stageName: 'prod', webAclArn: arn(LIVE, 'webacl', 'live-api-acl') }] },
        { id: 'def456', name: 'legacy-reports-api', disableExecuteApiEndpoint: false, endpointConfiguration: { types: ['REGIONAL'] },
          stages: [{ stageName: 'v1' }] },
      ],
    }),
    logs: () => {
      const t = Date.parse('2026-11-20T10:00:00Z');
      const rec = (ip, n, offsetDays = 0, action = 'ALLOW') =>
        Array.from({ length: n }, (_, i) => ({ timestamp: t - offsetDays * 86400000 + i * 60000, action, httpRequest: { clientIp: ip } }));
      return [
        ...rec('203.0.113.4', 120), ...rec('203.0.113.9', 40), ...rec('198.51.100.10', 25, 3),
        ...rec('3.10.20.30', 300), // own NAT (scheduled jobs)
        ...rec('185.220.101.4', 60), ...rec('45.155.205.233', 30, 1, 'BLOCK'), ...rec('104.28.9.1', 12),
      ];
    },
  },
  {
    label: 'preprod',
    data: account({
      acct: PRE,
      ipSets: [
        { Name: 'office-allowlist', Id: 'office-allowlist-id', ARN: arn(PRE, 'ipset', 'office-allowlist'), Description: 'Client office + supplier', IPAddressVersion: 'IPV4',
          Addresses: ['203.0.113.0/28', '198.51.100.10/32', '81.2.69.142/32', '0.0.0.0/0'] },
      ],
      acls: [
        {
          Name: 'preprod-acl', Id: 'preprod-acl-id', ARN: arn(PRE, 'webacl', 'preprod-acl'), DefaultAction: { Allow: {} },
          Rules: [
            { Name: 'BlockNotAllowlisted', Priority: 0, Action: { Block: {} },
              Statement: { NotStatement: { Statement: { IPSetReferenceStatement: { ARN: arn(PRE, 'ipset', 'office-allowlist'), IPSetForwardedIPConfig: { HeaderName: 'X-Forwarded-For', FallbackBehavior: 'MATCH', Position: 'FIRST' } } } } } },
            managed('AWSManagedRulesCommonRuleSet', 1),
          ],
          resources: [stageArn(PRE, 'pre123', 'preprod')],
        },
      ],
      apis: [
        { id: 'pre123', name: 'client-api', disableExecuteApiEndpoint: false, endpointConfiguration: { types: ['REGIONAL'] },
          stages: [{ stageName: 'preprod', webAclArn: arn(PRE, 'webacl', 'preprod-acl') }] },
      ],
    }),
  },
  {
    label: 'dev',
    data: account({
      acct: DEV,
      ipSets: [
        { Name: 'dev-team', Id: 'dev-team-id', ARN: arn(DEV, 'ipset', 'dev-team'), Description: 'Dev team', IPAddressVersion: 'IPV4',
          Addresses: ['203.0.113.0/28', '86.150.1.77/32', '198.51.100.10/32'] },
      ],
      acls: [
        {
          Name: 'dev-acl', Id: 'dev-acl-id', ARN: arn(DEV, 'webacl', 'dev-acl'), DefaultAction: { Block: {} },
          Rules: [
            { Name: 'AllowDevTeam', Priority: 0, Action: { Allow: {} }, Statement: ipSetRef(arn(DEV, 'ipset', 'dev-team')) },
            { Name: 'AllowHealthCheck', Priority: 1, Action: { Allow: {} }, Statement: { ByteMatchStatement: { SearchString: '/health', PositionalConstraint: 'EXACTLY' } } },
            managed('AWSManagedRulesCommonRuleSet', 2),
          ],
          resources: [],
        },
      ],
      apis: [
        { id: 'dev123', name: 'client-api', disableExecuteApiEndpoint: true, endpointConfiguration: { types: ['REGIONAL'] }, stages: [{ stageName: 'dev' }] },
      ],
    }),
  },
];

export const DEMO_CLOUD_RANGES = [
  { provider: 'AWS', service: 'EC2', region: 'eu-west-2', cidr: '52.56.0.0/16' },
  { provider: 'AWS', service: 'AMAZON', region: 'eu-west-2', cidr: '35.176.0.0/15' },
  { provider: 'AWS', service: 'EC2', region: 'eu-west-2', cidr: '3.8.0.0/14' },
];

export const DEMO_OWNERS = new Map([
  ['203.0.113.0/28', { network: 'CLIENT-OFFICE-NET', org: 'Example Department', country: 'GB' }],
  ['198.51.100.10/32', { network: 'SUPPLIER-VPN', org: 'Example Supplier Ltd', country: 'GB' }],
  ['81.2.69.142/32', { network: 'BT-CENTRAL-PLUS', org: 'British Telecommunications PLC', country: 'GB' }],
  ['86.150.1.77/32', { network: 'VIRGIN-MEDIA-DYNAMIC', org: 'Virgin Media Limited', country: 'GB' }],
]);

/** A stand-in for the AWS CLI that answers from the fixture above. */
export function demoRunner(env) {
  const d = env.data;
  const opt = (args, name) => args[args.indexOf(name) + 1];
  return async function aws(args) {
    const cmd = `${args[0]} ${args[1]}`;
    switch (cmd) {
      case 'sts get-caller-identity':
        return { Account: d.acct, Arn: `arn:aws:iam::${d.acct}:role/ReadOnly` };
      case 'wafv2 list-ip-sets':
        return { IPSets: d.ipSets.map(({ Name, Id, ARN }) => ({ Name, Id, ARN })) };
      case 'wafv2 get-ip-set':
        return { IPSet: d.ipSets.find((s) => s.Name === opt(args, '--name')) };
      case 'wafv2 list-web-acls':
        return { WebACLs: d.acls.map(({ Name, Id, ARN }) => ({ Name, Id, ARN })) };
      case 'wafv2 get-web-acl': {
        const { resources, ...acl } = d.acls.find((a) => a.Name === opt(args, '--name'));
        return { WebACL: acl };
      }
      case 'wafv2 list-resources-for-web-acl': {
        const acl = d.acls.find((a) => a.ARN === opt(args, '--web-acl-arn'));
        return { ResourceArns: opt(args, '--resource-type') === 'API_GATEWAY' ? acl.resources : [] };
      }
      case 'ec2 describe-security-groups':
        return { SecurityGroups: d.sgs };
      case 'ec2 describe-network-interfaces':
        return { NetworkInterfaces: d.attached.map((g) => ({ Groups: [{ GroupId: g }] })) };
      case 'ec2 describe-addresses':
        return { Addresses: d.ownIps.map((PublicIp) => ({ PublicIp })) };
      case 'ec2 describe-nat-gateways':
        return { NatGateways: [] };
      case 'apigateway get-rest-apis':
        return { items: d.apis.map(({ stages, ...a }) => a) };
      case 'apigateway get-stages':
        return { item: d.apis.find((a) => a.id === opt(args, '--rest-api-id')).stages };
      default:
        throw Object.assign(new Error(`demo: no fixture for ${cmd}`), { code: 'CliError' });
    }
  };
}
