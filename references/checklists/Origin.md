# Origin Protection Checklist

Scope: each domain (zone) separately. How requests reach the origin, including any direct path that bypasses Cloudflare, and how headers are handled in both directions.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Is the origin reached through an outbound tunnel where possible?
  - Severity: High
  - Testing criteria: PASS: HTTP, WebSocket, SSH, or RDP origins that do not need public routing use an outbound Cloudflare Tunnel. FAIL: a publicly routable origin serves these services with no documented reason.

- [ ] Does the origin accept traffic only from Cloudflare and approved partners?
  - Severity: Critical
  - Testing criteria: PASS: origin firewall accepts only Cloudflare IP ranges and approved partner addresses. FAIL: origin accepts traffic from any IP address.

- [ ] Is Authenticated Origin Pulls enforced?
  - Severity: High
  - Testing criteria: PASS: Authenticated Origin Pulls is enabled and the origin rejects connections without the client certificate. FAIL: it is disabled.

- [ ] Are Origin Rules that override Host or origin destination documented and approved?
  - Severity: High
  - Testing criteria: PASS: every Origin Rule that overrides the Host header or origin destination is documented and approved, and the origin rejects unexpected Host values. FAIL: an undocumented Origin Rule overrides them.

- [ ] Do sensitive applications have an additional gate?
  - Severity: High
  - Testing criteria: PASS: applications that need one require a secret header or JWT, and no credential is sent over unencrypted transport. FAIL: a sensitive application has no additional gate, or Basic Authentication is used over HTTP.

- [ ] Is origin TLS validated with Full (strict)?
  - Severity: High
  - Testing criteria: PASS: SSL/TLS mode is Full (strict) and the origin certificate is valid for the hostname. FAIL: mode is Off, Flexible, or Full without certificate validation.

- [ ] Is the origin IP kept out of public DNS records?
  - Severity: High
  - Testing criteria: PASS: no DNS-only record exposes an origin IP (see DNS-02). FAIL: any record does.

- [ ] Do critical origins have active health checks?
  - Severity: Medium
  - Testing criteria: PASS: every critical origin has an active health check, none is unhealthy or suspended, and HTTPS health checks validate certificates. FAIL: a critical origin has no check, a check is unhealthy or suspended, or an HTTPS check skips certificate validation.

- [ ] Are caching, load balancing, or Waiting Room configured where a documented requirement calls for them?
  - Severity: Medium
  - Testing criteria: PASS: caching, load balancing, or Waiting Room is configured where origin load or availability requirements call for it. FAIL: a documented requirement has no matching control.

- [ ] Does an enabled request header Transform Rule strip internal and credential-bearing headers before the origin?
  - Severity: Medium
  - Testing criteria: PASS: an enabled request header Transform Rule removes internal, debug, or credential-bearing headers that the origin should not receive from clients. FAIL: no such rule is enabled.

- [ ] Does an enabled response header Transform Rule remove server and framework headers?
  - Severity: Low
  - Testing criteria: PASS: an enabled response header Transform Rule removes headers such as Server or X-Powered-By and internal headers. FAIL: no such rule is enabled.

## Evidence to collect

Origin firewall rules, tunnel configuration, SSL/TLS mode, Authenticated Origin Pull settings, Origin Rules and approvals, health check configuration, DNS records, and request and response Transform Rules.

## Sources

- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
