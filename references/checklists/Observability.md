# Security Observability Checklist

Scope: each domain (zone) separately, unless a control is marked (account). Whether security telemetry exists, is exported, and reaches an owner who acts on it. Controls marked (Manual) need a documented review record.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Was Security Analytics reviewed in the last 30 days with unmitigated traffic investigated?
  - Severity: High
  - Testing criteria: PASS: Security Analytics was reviewed in the last 30 days, and unmitigated traffic was investigated. FAIL: no review is on record.

- [ ] Were unexpected blocks and bypasses in Security Events investigated and recorded?
  - Severity: Medium
  - Testing criteria: PASS: unexpected blocks and bypasses were investigated, and the outcomes are recorded. FAIL: no review is on record.

- [ ] Do critical origins have error-rate alerts and health checks with a named owner?
  - Severity: High
  - Testing criteria: PASS: origin error-rate alerts and a health check are configured for each critical origin, with a named owner. FAIL: no alert or health check exists for a critical origin.

- [ ] Is Logpush enabled to export this domain's HTTP request logs?
  - Severity: High
  - Testing criteria: PASS: an enabled Logpush job exports this domain's HTTP request logs, whether zone-scoped or an account job covering this domain. REVIEW REQUIRED: no enabled Logpush job covers this domain.

- [ ] Are flow logs and volumetric alerts configured where Magic Transit or WAN is used?
  - Severity: Medium
  - Testing criteria: PASS: flow logs and volumetric alerts are configured where Magic Transit or WAN is used. FAIL: they are missing for those services. NOT APPLICABLE: neither is used.

- [ ] Are IDS detections exported via Logpush when IDS is enabled?
  - Severity: Medium
  - Testing criteria: PASS: IDS detections are exported via Logpush, or IDS is not enabled (NOT APPLICABLE). FAIL: IDS is enabled without Logpush.

- [ ] Does each investigation record name the security feature that acted?
  - Severity: Low
  - Testing criteria: PASS: each investigation record names the security feature that acted. FAIL: a record does not name it.

- [ ] Does at least one enabled alert policy cover security and configuration events with a named owner?
  - Severity: High
  - Testing criteria: PASS: at least one enabled alert policy covers security and configuration events, with a named owner. FAIL: no enabled alert policy exists.

- [ ] Are telemetry gaps from plan, permissions, or retention documented with owners?
  - Severity: Medium
  - Testing criteria: PASS: every gap caused by plan, permissions, or retention is documented with an owner. FAIL: an undocumented gap exists.

## Evidence to collect

Review records, security event samples, alert policies and test results, Logpush job status and datasets per domain, SIEM query evidence, retention settings, and owners.

## Sources

- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
- [WAF getting started](https://developers.cloudflare.com/waf/get-started/)
- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
