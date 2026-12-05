# IP allowlist audit

Generated 2026-12-04 22:12 UTC. Read-only audit; nothing was changed.

## Summary

| Environment | Account | Entries | 🔴 Critical | 🟠 High | 🟡 Medium | 🔵 Low | Config findings (medium+) |
|---|---|---|---|---|---|---|---|
| live | 111111111111 | 13 | 2 | 1 | 4 | 0 | 3 |
| preprod | 222222222222 | 4 | 1 | 0 | 1 | 2 | 1 |
| dev | 333333333333 | 3 | 0 | 0 | 1 | 0 | 3 |

## live

Account 111111111111, region eu-west-2. 3 WAF IP sets, 1 web ACLs, 3 security groups, 2 REST APIs.

Traffic data: demo traffic (587 records).

### Configuration findings

| | Finding | Where | Detail |
|---|---|---|---|
| 🟠 high | ALLOWLIST_NOT_ENFORCED | live: live-api-acl / AllowOffice | The web ACL default action is Allow, so this Allow rule restricts nobody. Set the default action to Block, or change the rule to "Block if NOT in IP set". |
| 🟠 high | STAGE_WITHOUT_WAF | live: API legacy-reports-api / stage v1 | No WAF attached to this stage. The default URL https://def456.execute-api.eu-west-2.amazonaws.com/v1 is enabled, so it can be reached without passing any WAF in front of the custom domain. |
| 🟡 medium | ALLOWLIST_SKIPS_RULES | live: live-api-acl / AllowOffice | Allowlisted clients skip every later rule (BlockScanners, AWSManagedRulesCommonRuleSet, AWSManagedRulesSQLiRuleSet). A compromised allowlisted machine would bypass them. "Block if NOT in IP set" restricts access the same way and still runs later rules. |
| ⚪ info | ALLOWLIST_PRESENT | live: live-api-acl | 1 allowlist rule(s), default action Allow. Attached to: abc123/stages/prod. |
| ⚪ info | DEFAULT_ENDPOINT_ENABLED | live: API client-api | The default execute-api URL is enabled. The stage WAF covers it, but if every client uses the custom domain, disabling it removes one more way in. |

### Allowlist entries

| | Range | Where | Role | Requests | Last seen | Owner | Flags |
|---|---|---|---|---|---|---|---|
| 🔴 | `0.0.0.0/0` | SG sg-0web (live-web) tcp/22<br>_temp - remove_ | sg-ingress |  |  |  | **ADMIN_PORT_WORLD** (SSH) |
| 🔴 | `35.176.0.0/15` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist | 0 |  |  | **VERY_WIDE**<br>**CLOUD_RANGE** (AWS AMAZON eu-west-2)<br>**UNUSED** (90 days) |
| 🟠 | `52.56.10.20/32` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist | 0 |  |  | **CLOUD_RANGE** (AWS EC2 eu-west-2)<br>**UNUSED** (90 days) |
| 🟡 | `81.2.69.142/32` | SG sg-0old (old-jumpbox) tcp/3389<br>_Dave home_ | sg-ingress |  |  | British Telecommunications PLC / BT-CENTRAL-PLUS | **SG_UNATTACHED**<br>**CONSUMER_ISP** (BT-CENTRAL-PLUS)<br>**DUPLICATE** (WAF IP set office-allowlist) |
| 🟡 | `203.0.113.5/32` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist | 0 |  |  | **UNUSED** (90 days)<br>**REDUNDANT** (203.0.113.0/28) |
| 🟡 | `81.2.69.142/32` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist | 0 |  | British Telecommunications PLC / BT-CENTRAL-PLUS | **CONSUMER_ISP** (BT-CENTRAL-PLUS)<br>**UNUSED** (90 days)<br>**DUPLICATE** (SG sg-0old (old-jumpbox) tcp/3389) |
| 🟡 | `192.0.2.50/32` | WAF IP set old-contractors<br>_Contractors 2023_ | unreferenced | 0 |  |  | **UNREFERENCED_SET**<br>**UNUSED** (90 days) |
| ⚪ | `10.0.0.0/16` | SG sg-0db (live-db) tcp/5432<br>_VPC_ | sg-ingress |  |  |  |  |
| ⚪ | `0.0.0.0/0` | SG sg-0web (live-web) tcp/443<br>_public HTTPS_ | sg-ingress |  |  |  | **PUBLIC_WEB** |
| ⚪ | `45.155.205.233/32` | WAF IP set blocked-scanners | blocklist |  |  |  | **BLOCKLIST** |
| ⚪ | `203.0.113.0/28` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist | 160 | 2026-11-20 | Example Department / CLIENT-OFFICE-NET |  |
| ⚪ | `198.51.100.10/32` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist | 25 | 2026-11-17 | Example Supplier Ltd / SUPPLIER-VPN |  |
| ⚪ | `3.10.20.30/32` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist | 300 | 2026-11-20 |  | **OWN_IP** |

### Traffic from addresses not on any allowlist

Top clients by request count. A high blocked share means the allowlist is doing its job. Allowed requests from here mean something lets them through.

| Client IP | Requests | Blocked | Last seen |
|---|---|---|---|
| `185.220.101.4` | 60 | 0 | 2026-11-20 |
| `45.155.205.233` | 30 | 30 | 2026-11-19 |
| `104.28.9.1` | 12 | 0 | 2026-11-20 |

## preprod

Account 222222222222, region eu-west-2. 1 WAF IP sets, 1 web ACLs, 0 security groups, 1 REST APIs.

_No traffic data supplied, so unused-entry checks were skipped._

### Configuration findings

| | Finding | Where | Detail |
|---|---|---|---|
| 🟡 medium | FORWARDED_IP | preprod: preprod-acl / BlockNotAllowlisted | Allowlist is matched against the X-Forwarded-For header. Clients can set that header themselves unless a trusted proxy in front (e.g. CloudFront) overwrites it. |
| ⚪ info | ALLOWLIST_PRESENT | preprod: preprod-acl | 1 allowlist rule(s), default action Allow. Attached to: pre123/stages/preprod. |
| ⚪ info | DEFAULT_ENDPOINT_ENABLED | preprod: API client-api | The default execute-api URL is enabled. The stage WAF covers it, but if every client uses the custom domain, disabling it removes one more way in. |

### Allowlist entries

| | Range | Where | Role | Requests | Last seen | Owner | Flags |
|---|---|---|---|---|---|---|---|
| 🔴 | `0.0.0.0/0` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist |  |  |  | **ANY** |
| 🟡 | `81.2.69.142/32` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist |  |  | British Telecommunications PLC / BT-CENTRAL-PLUS | **CONSUMER_ISP** (BT-CENTRAL-PLUS)<br>**REDUNDANT** (0.0.0.0/0) |
| 🔵 | `203.0.113.0/28` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist |  |  | Example Department / CLIENT-OFFICE-NET | **REDUNDANT** (0.0.0.0/0) |
| 🔵 | `198.51.100.10/32` | WAF IP set office-allowlist<br>_Client office + supplier_ | allowlist |  |  | Example Supplier Ltd / SUPPLIER-VPN | **REDUNDANT** (0.0.0.0/0) |

## dev

Account 333333333333, region eu-west-2. 1 WAF IP sets, 1 web ACLs, 0 security groups, 1 REST APIs.

_No traffic data supplied, so unused-entry checks were skipped._

### Configuration findings

| | Finding | Where | Detail |
|---|---|---|---|
| 🟡 medium | ALLOWLIST_SKIPS_RULES | dev: dev-acl / AllowDevTeam | Allowlisted clients skip every later rule (AllowHealthCheck, AWSManagedRulesCommonRuleSet). A compromised allowlisted machine would bypass them. "Block if NOT in IP set" restricts access the same way and still runs later rules. |
| 🟡 medium | ALLOW_WITHOUT_IP | dev: dev-acl / AllowHealthCheck | Rule (priority 1) allows traffic without checking the allowlist. Fine for e.g. health checks, but confirm it is meant to bypass it. |
| 🟡 medium | STAGE_WITHOUT_WAF | dev: API client-api / stage dev | No WAF attached to this stage. Only a WAF in front of the custom domain (e.g. on CloudFront) can protect it; check there is one. |
| 🔵 low | ACL_UNATTACHED | dev: dev-acl | Web ACL is not attached to any resource, so none of its rules apply. |
| ⚪ info | ALLOWLIST_PRESENT | dev: dev-acl | 1 allowlist rule(s), default action Block. Attached to: nothing. |

### Allowlist entries

| | Range | Where | Role | Requests | Last seen | Owner | Flags |
|---|---|---|---|---|---|---|---|
| 🟡 | `86.150.1.77/32` | WAF IP set dev-team<br>_Dev team_ | allowlist |  |  | Virgin Media Limited / VIRGIN-MEDIA-DYNAMIC | **CONSUMER_ISP** (VIRGIN-MEDIA-DYNAMIC) |
| ⚪ | `203.0.113.0/28` | WAF IP set dev-team<br>_Dev team_ | allowlist |  |  | Example Department / CLIENT-OFFICE-NET |  |
| ⚪ | `198.51.100.10/32` | WAF IP set dev-team<br>_Dev team_ | allowlist |  |  | Example Supplier Ltd / SUPPLIER-VPN |  |

## Consistency across environments

9 distinct allowlist ranges across live, preprod, dev. 7 are not present everywhere. Some differences are deliberate (e.g. developers only on dev), so this is a list to confirm, not a list of faults.

| Range | live | preprod | dev |
|---|---|---|---|
| `203.0.113.5/32` | ✓ |  |  |
| `81.2.69.142/32` | ✓ | ✓ |  |
| `52.56.10.20/32` | ✓ |  |  |
| `35.176.0.0/15` | ✓ |  |  |
| `3.10.20.30/32` | ✓ |  |  |
| `0.0.0.0/0` |  | ✓ |  |
| `86.150.1.77/32` |  |  | ✓ |

## Flag reference

| Flag | Severity | Meaning |
|---|---|---|
| ANY | critical | Matches every address on the internet |
| VERY_WIDE | critical | Very wide range (IPv4 broader than /16, IPv6 broader than /32) |
| WIDE | high | Wide range (IPv4 broader than /24, IPv6 broader than /48) |
| ADMIN_PORT_WORLD | critical | Admin or database port open to the whole internet |
| ADMIN_PORT_WIDE | high | Admin or database port open to a wide range |
| OPEN_WORLD | high | Non-web port open to the whole internet |
| PUBLIC_WEB | info | Web port open to all (normal for a public load balancer, check it is one) |
| CLOUD_RANGE | high | Inside a public cloud range. Anyone can rent addresses there, so keep it only if it is a known supplier static IP |
| CONSUMER_ISP | medium | Owner looks like consumer broadband or mobile (heuristic): probably a dynamic home IP that may now belong to someone else |
| UNUSED | medium | No traffic from this entry in the log window |
| UNREFERENCED_SET | medium | IP set is not used by any web ACL rule |
| PRIVATE_IN_WAF | low | Private range in an internet-facing allowlist, so it never matches public traffic |
| INVALID | medium | Could not parse this address |
| REDUNDANT | low | Already covered by a wider entry in the same list |
| DUPLICATE | info | Same range also appears in another list in this environment |
| OWN_IP | info | One of this account's own Elastic IP / NAT gateway addresses |
| SG_UNATTACHED | info | Security group is not attached to anything |
| BLOCKLIST | info | Part of a blocklist, not an allowlist |

## Method and limits

- Read-only AWS CLI calls: WAFv2 (IP sets, web ACLs, associations), EC2 (security groups, interfaces, Elastic IPs, NAT gateways), API Gateway (REST APIs, stages, resource policies), CloudWatch Logs Insights.
- "Requests" and "Last seen" only cover the traffic data listed for each environment. Security group entries are not checked against traffic.
- Cloud range check: AWS and Google Cloud published ranges. Azure is not checked.
- Owner lookup: RDAP; consumer-ISP detection is a name-based heuristic and needs confirming.
- Rule groups (managed or your own) are not opened, so IP sets referenced only inside a rule group show as unreferenced.
