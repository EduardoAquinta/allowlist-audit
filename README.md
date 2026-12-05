# allowlist-audit

A **read-only** audit of every IP allowlist in an AWS account (WAF IP sets,
security groups, API Gateway resource policies), cross-checked against real
traffic, so you can see what each entry is, whether it's used, and whether the
allowlist is actually enforced.

Node.js 20+, no npm dependencies. It calls the AWS CLI you already have, using
your existing profiles and SSO, and changes nothing.

## Try it first (no AWS needed)

```bash
node bin/audit.js --demo --out demo-report
```

Three fake environments with typical problems seeded in. `demo-report/` holds the
output you'd get from a real run.

## Run it for real

```bash
aws sso login --profile client-live        # or however you normally authenticate

node bin/audit.js --rdap \
  --env live    --profile client-live    --waf-log-group aws-waf-logs-live    --access-log-group /aws/apigateway/live-access \
  --env preprod --profile client-preprod --waf-log-group aws-waf-logs-preprod \
  --env dev     --profile client-dev
```

- One `--env` per environment. Options after it apply to that environment.
  If the environments share an account, use the same profile for each and
  separate them with labels.
- `--waf-log-group` / `--access-log-group` use **CloudWatch Logs Insights** over the
  last `--days` (default 90) to count requests and last-seen per client IP. If
  logs go to S3 instead, download them and pass `--logs file.gz` (repeatable).
- `--rdap` looks up the owner of each allowlisted range (rdap.org). That's how
  consumer broadband IPs ("Dave's home") get spotted. It's slow by design (one
  lookup a second) and cached in `.cache/`.
- Cloud-range checking (AWS and Google Cloud published ranges) is on by default;
  `--no-cloud-ranges` turns it off.
- `--include-cloudfront` also audits CloudFront-scope WAF (us-east-1).
- Default region is `eu-west-2`; override with `--region`.

### Permissions needed (read-only)

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "sts:GetCallerIdentity",
      "wafv2:ListIPSets", "wafv2:GetIPSet", "wafv2:ListWebACLs", "wafv2:GetWebACL", "wafv2:ListResourcesForWebACL",
      "cloudfront:ListDistributionsByWebACLId",
      "ec2:DescribeSecurityGroups", "ec2:DescribeNetworkInterfaces", "ec2:DescribeAddresses", "ec2:DescribeNatGateways",
      "apigateway:GET",
      "logs:StartQuery", "logs:GetQueryResults"
    ],
    "Resource": "*"
  }]
}
```

The AWS managed `ReadOnlyAccess` or `SecurityAudit` policies cover nearly all of
this. If a permission is missing, that section is skipped and listed in the
report; the rest still runs.

## Output

| File | For |
|---|---|
| `allowlist-audit.md` | The report: summary, configuration findings, every entry with flags, unknown traffic, cross-environment consistency |
| `allowlist-worksheet.csv` | Review meeting: one row per entry with blank **owner_name / purpose / decision / review_date** columns to fill in |
| `allowlist-audit.json` | Machine-readable. Keep it and diff against the next quarterly audit |

## What it checks

**Is the allowlist enforced?** (configuration findings)
- `ALLOWLIST_NOT_ENFORCED`: an Allow-IP-set rule on a web ACL whose default action is also Allow, so it restricts nobody
- `ALLOWLIST_SKIPS_RULES`: allowlisted clients skip all later rules (managed rule sets etc.); "Block if NOT in set" avoids this
- `FORWARDED_IP`: allowlist matched on `X-Forwarded-For`, which clients can fake unless a trusted proxy sets it
- `ALLOW_WITHOUT_IP`: another Allow rule lets traffic in without the allowlist
- `STAGE_WITHOUT_WAF`: a REST API stage with no WAF, worse if the default `execute-api` URL is enabled
- `ACL_UNATTACHED`, `DEFAULT_ENDPOINT_ENABLED`, `NO_ALLOWLIST`

**Is each entry still right?** (entry flags)
- Breadth: `ANY` (0.0.0.0/0), `VERY_WIDE`, `WIDE`
- Who it belongs to: `CLOUD_RANGE` (anyone can rent those, unless it's a supplier's static IP), `CONSUMER_ISP` (likely a dynamic home IP), `OWN_IP` (your own Elastic IP/NAT, which suppresses the cloud flag)
- Is it used: `UNUSED` (no traffic in the window), `UNREFERENCED_SET` (IP set not used by any rule)
- Tidiness: `REDUNDANT`, `DUPLICATE`, `PRIVATE_IN_WAF`, `INVALID`
- Security groups: `ADMIN_PORT_WORLD` / `ADMIN_PORT_WIDE` (SSH, RDP, databases...), `OPEN_WORLD`, `PUBLIC_WEB` (info), `SG_UNATTACHED`

**Who else is knocking?** The top client IPs in your logs that match no
allowlist, with blocked counts. Lots of *allowed* requests from them means
something is letting them through.

**Do environments match?** A matrix of allowlist ranges that aren't in every environment.

## Limits

- `UNUSED` only means "not seen in the logs you supplied". Something used
  quarterly (e.g. a pen-test supplier) can look unused, so confirm before removing.
- `CONSUMER_ISP` is a name-based heuristic on RDAP data, so treat it as a question to ask.
- Rule groups aren't opened, so an IP set referenced only inside a rule group shows as unreferenced.
- Security group entries aren't checked against traffic (that would need VPC Flow Logs).
- Azure ranges aren't checked.
- Logs Insights returns at most 10,000 rows per query. Fine at your traffic
  levels; the report marks it if a query was truncated.

## Tests

```bash
npm test
```
