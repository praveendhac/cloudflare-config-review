# Zero Trust Checklist

Scope: private applications, networks, and user traffic that use Cloudflare One / Zero Trust controls. If the use case is out of scope, the control is NOT APPLICABLE with the reason recorded.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Is every private application inventoried with its authorized groups?
  - Severity: High
  - Testing criteria: PASS: every private application is listed with its authorized groups. FAIL: a private application is not in Access.

- [ ] Does every private application have at least one Access policy?
  - Severity: Critical
  - Testing criteria: PASS: each private application has at least one Access policy and no public override. FAIL: an application has no policy, or has an undocumented public override.

- [ ] Do Access policies use the approved IdP and require MFA on sensitive applications?
  - Severity: High
  - Testing criteria: PASS: every policy uses the approved identity provider, and sensitive applications require MFA. FAIL: a sensitive application has MFA disabled or no MFA requirement.

- [ ] Is broad access to private applications avoided?
  - Severity: Critical
  - Testing criteria: PASS: no Allow policy includes Everyone on a private application, and every public override is approved. FAIL: an Allow policy includes Everyone on a private application, or a public override is undocumented.

- [ ] Do high-risk applications require a device posture check?
  - Severity: High
  - Testing criteria: PASS: applications classed as high risk require a device posture check. FAIL: a high-risk application has no device posture requirement.

- [ ] Are service tokens scoped to one application with an expiry date?
  - Severity: High
  - Testing criteria: PASS: each service token is limited to one application, has an expiry date, and uses mTLS where required. FAIL: a service token is unscoped or has no expiry.

- [ ] Are tunnels healthy and routes mapped to approved resources?
  - Severity: Medium
  - Testing criteria: PASS: every tunnel is healthy and each route maps to an approved resource. FAIL: a tunnel is down or degraded, or a route maps to no approved resource.

- [ ] Do enabled Gateway policies filter internet and DNS traffic without disabling DNSSEC validation?
  - Severity: High
  - Testing criteria: PASS: at least one enabled Gateway policy filters internet and DNS traffic, and no rule disables DNSSEC validation. FAIL: no Gateway rules exist, or a rule disables DNSSEC validation.

- [ ] Do RBI policies cover higher-risk groups?
  - Severity: Medium
  - Testing criteria: PASS: RBI policies apply to the higher-risk groups, or the item is NOT APPLICABLE. FAIL: a higher-risk group has no RBI policy.

- [ ] Are Access and identity logs exported to the SIEM with alerts routed to an owner?
  - Severity: High
  - Testing criteria: PASS: Access and identity logs are exported to the SIEM, and alerts route to a named owner. FAIL: logs are not exported or no alert owner exists.

- [ ] Is two-factor authentication enforced for all account members?
  - Severity: Critical
  - Testing criteria: PASS: account-level 2FA enforcement is on, and every accepted member has 2FA enabled. FAIL: enforcement is off, or any accepted member has 2FA disabled.

## Evidence to collect

Access application inventory, IdP and group mappings, policy order, device posture rules, service token configuration, tunnel routes, Gateway rules, RBI settings, account 2FA settings, and log export configuration.

## Sources

- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
- [Securing data at rest](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-at-rest/)
- [Securing data in use](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-in-use/)
