# Network Firewall Checklist

Scope: Cloudflare Network Firewall for eligible Magic Transit or Cloudflare WAN deployments (Enterprise). If the account does not use Magic Transit or WAN, every control is NOT APPLICABLE. The HTTP WAF is covered in WAF.md.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Is Network Firewall enabled wherever Magic Transit or WAN is used?
  - Severity: High
  - Testing criteria: PASS: Network Firewall is enabled wherever Magic Transit or WAN is used. FAIL: the service is entitled but disabled. NOT APPLICABLE: Magic Transit and WAN are not used.

- [ ] Do protected networks cover IPv4 and IPv6 with documented controls?
  - Severity: High
  - Testing criteria: PASS: every protected network is listed, and IPv4 and IPv6 each have a documented control. FAIL: IPv6 traffic has no control.

- [ ] Are custom policies intended to block enabled and set to block?
  - Severity: High
  - Testing criteria: PASS: every custom policy intended to block is enabled and set to block. FAIL: a block-intended policy is disabled or set to log.

- [ ] Are allow and skip exceptions narrow and ordered safely?
  - Severity: High
  - Testing criteria: PASS: allow or skip exceptions match a specific source and destination, and no broad allow sits above block rules. FAIL: a broad allow is placed above block rules.

- [ ] Do IP and CIDR expressions use set syntax?
  - Severity: Low
  - Testing criteria: PASS: every IP or CIDR comparison uses ip.src in { ... }. FAIL: any direct equality comparison is used.

- [ ] Are account IP lists governed with an owner and review date?
  - Severity: Medium
  - Testing criteria: PASS: every list has an owner and a review date, and no entry is past its review date. FAIL: a list has no owner or stale entries.

- [ ] Are the required managed rulesets deployed with their required categories enabled?
  - Severity: High
  - Testing criteria: PASS: the intended managed ruleset is deployed and its required categories are enabled. FAIL: a required ruleset is missing or a required category is disabled.

- [ ] If IDS is enabled, are detections exported via Logpush?
  - Severity: Medium
  - Testing criteria: PASS: if IDS is enabled, Logpush for detections is configured and entitlement is confirmed. FAIL: IDS is enabled without Logpush. NOT APPLICABLE: IDS is not enabled.

- [ ] Were network analytics and IDS logs reviewed in the last 30 days?
  - Severity: Medium
  - Testing criteria: PASS: reviewed in the last 30 days, and telemetry gaps are documented. FAIL: no review is on record, or gaps are undocumented.

## Evidence to collect

Entitlement, Magic Transit or WAN routes, custom and managed policies, rule order and expressions, IP lists, IPv6 design, IDS status, Logpush destinations, and network analytics samples.

## Sources

- [Cloudflare Network Firewall](https://developers.cloudflare.com/cloudflare-network-firewall/)
- [Add custom policies](https://developers.cloudflare.com/cloudflare-network-firewall/how-to/add-policies/)
- [Form expressions](https://developers.cloudflare.com/cloudflare-network-firewall/how-to/form-expressions/)
- [Enable Managed Rulesets](https://developers.cloudflare.com/cloudflare-network-firewall/how-to/enable-managed-rulesets/)
- [Enable IDS](https://developers.cloudflare.com/cloudflare-network-firewall/how-to/enable-ids/)
