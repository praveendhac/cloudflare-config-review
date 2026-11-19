# Firewall Checklist

Distinguish Cloudflare's HTTP application firewall (WAF) from Cloudflare Network Firewall. Network Firewall filters network packets for eligible Magic Transit or Cloudflare WAN deployments; it is an Enterprise service. Use [WAF.md](WAF.md) for HTTP request rules.

## Checklist

- [ ] Confirm Network Firewall is in scope and entitled through Magic Transit or Cloudflare WAN. Do not flag its absence for zones that do not use those network services.
- [ ] Inventory protected networks, ingress/egress paths, protocols, ports, IP ranges, and IPv4/IPv6 requirements. Cloudflare's documented custom policies apply to IPv4; explicitly assess IPv6 coverage through the appropriate service/configuration.
- [ ] Review each custom policy's enabled state, match expression, action, traffic direction, and intended scope. Treat disabled policies as inactive, not as effective protections.
- [ ] Check rule ordering and exceptions. Verify a Skip/allow exception is narrowly scoped and placed so it does not unintentionally bypass subsequent block rules; review broad catch-all rules carefully.
- [ ] Validate IP/CIDR expressions against Cloudflare's Rules language syntax. Network Firewall CIDR comparisons must be expressed inside sets (for example, `ip.src in { ... }`), not as a direct equality comparison.
- [ ] Review use of account IP lists for large or reused address sets; confirm list ownership and updates are governed so stale entries do not weaken policy.
- [ ] If Network Firewall Managed Rulesets are available, verify the intended ruleset is deployed and the required rules/categories are enabled. Managed rules may be disabled by default; review Cloudflare's recommended Log evaluation before applying enforcement actions.
- [ ] If Intrusion Detection System (IDS) is enabled, verify the account is entitled, know which documented traffic flows are analyzed, and configure Logpush for detections. Do not interpret IDS coverage as inspection of all traffic paths.
- [ ] Review network analytics and IDS logs for policy outcomes, detected risks, and telemetry gaps.
- [ ] Confirm changes to firewall rules, rulesets, and IP lists are logged and approved through a documented change process.
- [ ] Confirm denied network traffic logs are retained and exported to the SIEM where Network Firewall is in scope.

## Evidence to collect

Entitlement, Magic Transit/WAN routes, custom and managed policies, rule order and expressions, address lists, IPv6 coverage design, IDS status, Logpush destinations, and network analytics.

## Sources

- [Cloudflare Network Firewall](https://developers.cloudflare.com/cloudflare-network-firewall/)
- [Add custom policies](https://developers.cloudflare.com/cloudflare-network-firewall/how-to/add-policies/)
- [Form expressions](https://developers.cloudflare.com/cloudflare-network-firewall/how-to/form-expressions/)
- [Enable Managed Rulesets](https://developers.cloudflare.com/cloudflare-network-firewall/how-to/enable-managed-rulesets/)
- [Enable IDS](https://developers.cloudflare.com/cloudflare-network-firewall/how-to/enable-ids/)
