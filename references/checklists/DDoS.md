# DDoS Protection Checklist

Scope: L3, L4, and L7 DDoS protection for public applications, APIs, and services. Baseline L3, L4, and L7 DDoS protection is always on, so a missing toggle is not a finding. Coverage is judged by the traffic path.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Is every public application, API, and IP range inventoried?
  - Severity: High
  - Testing criteria: PASS: every public application, API, and IP range is listed with its protocol and proxy status. FAIL: a public hostname or range is not listed.

- [ ] Is every in-scope HTTP hostname proxied?
  - Severity: High
  - Testing criteria: PASS: every in-scope HTTP hostname is proxied. FAIL: an in-scope HTTP hostname is DNS-only.

- [ ] Are non-HTTP TCP and UDP services behind Spectrum or Magic Transit?
  - Severity: High
  - Testing criteria: PASS: each TCP or UDP service is behind Spectrum or Magic Transit. FAIL: a TCP or UDP service is exposed directly. NOT APPLICABLE for HTTP-only controls on Spectrum apps.

- [ ] Are in-scope routed networks protected by Magic Transit?
  - Severity: High
  - Testing criteria: PASS: each in-scope routed network uses Magic Transit. FAIL: an in-scope routed network is unprotected. NOT APPLICABLE: no routed networks are in scope.

- [ ] Does the origin refuse direct connections that bypass Cloudflare?
  - Severity: Critical
  - Testing criteria: PASS: the origin refuses direct connections (see ORG-02). FAIL: a direct path is reachable.

- [ ] Do enabled rate limit rules cover resource-heavy paths?
  - Severity: High
  - Testing criteria: PASS: enabled rate limit rules cover login, API, and resource-heavy paths (see WAF-10). FAIL: no enabled rate limit rule exists.

- [ ] Does bot protection challenge automated abuse on login, checkout, and inventory paths?
  - Severity: High
  - Testing criteria: PASS: bot protection challenges automated traffic on login, checkout, and inventory paths. FAIL: it is off on a zone entitled to it.

- [ ] Do DDoS and network alerts reach a named owner?
  - Severity: Medium
  - Testing criteria: PASS: DDoS and network alerts are enabled with a named recipient. FAIL: no alert is configured.

- [ ] Does each critical origin have a health check with none unhealthy?
  - Severity: Medium
  - Testing criteria: PASS: each critical origin has a health check and none is unhealthy. FAIL: a critical origin has no health check, or a check is unhealthy.

## Evidence to collect

Protected asset inventory, DNS proxy status, routing and tunnel configuration, rate limit rules, bot settings, alert policies, and health check configuration.

## Sources

- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
- [Cloudflare security fundamentals](https://developers.cloudflare.com/fundamentals/security/)
- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [Security features interoperability](https://developers.cloudflare.com/waf/feature-interoperability/)
