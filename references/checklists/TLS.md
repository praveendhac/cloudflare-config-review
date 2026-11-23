# TLS and Data-in-Transit Checklist

Scope: each domain (zone) separately. Client-to-Cloudflare and Cloudflare-to-origin connections for web, API, and private application traffic.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Do protected web and API hostnames serve content only over HTTPS?
  - Severity: High
  - Testing criteria: PASS: protected web and API hostnames serve content only over HTTPS. FAIL: a protected hostname serves content over plain HTTP.

- [ ] Is SSL/TLS mode set to Full (strict)?
  - Severity: Critical
  - Testing criteria: PASS: mode is strict. FAIL: mode is off, flexible, or full.

- [ ] Is the origin certificate valid for the hostname?
  - Severity: High
  - Testing criteria: PASS: the origin certificate is valid, unexpired, and matches the hostname. FAIL: it is invalid, expired, or mismatched.

- [ ] Is the minimum TLS version 1.2 or higher?
  - Severity: High
  - Testing criteria: PASS: minimum version is 1.2 or 1.3. FAIL: minimum version is 1.0 or 1.1.

- [ ] Is HTTPS enforced on every protected hostname?
  - Severity: High
  - Testing criteria: PASS: Always Use HTTPS is enabled, or redirect rules enforce HTTPS on every protected hostname. FAIL: Always Use HTTPS is disabled and no equivalent redirect exists.

- [ ] Is Automatic HTTPS Rewrites enabled?
  - Severity: Low
  - Testing criteria: PASS: Automatic HTTPS Rewrites is on. FAIL: it is off and HTTP resources remain in application content.

- [ ] Is Authenticated Origin Pulls enforced?
  - Severity: High
  - Testing criteria: PASS: Authenticated Origin Pulls is enabled and the origin rejects connections without the client certificate. FAIL: it is disabled.

- [ ] Does mTLS protect sensitive API hostnames?
  - Severity: Medium
  - Testing criteria: PASS: mTLS is required on sensitive API hostnames. FAIL: a sensitive API hostname does not require mTLS. NOT APPLICABLE: no sensitive API exists.

- [ ] Are private applications reached only through Cloudflare Tunnel?
  - Severity: High
  - Testing criteria: PASS: private applications are reached through Cloudflare Tunnel, and the direct path to the origin is refused. FAIL: a direct path to the private application exists.

- [ ] Does in-scope user and device traffic traverse Gateway with policy actions logged?
  - Severity: High
  - Testing criteria: PASS: in-scope user and device traffic is routed through Gateway, and the policy actions are logged. FAIL: a DLP or Gateway policy exists but in-scope traffic bypasses it.

- [ ] Is HSTS enabled with a max-age of at least 6 months?
  - Severity: Medium
  - Testing criteria: PASS: HSTS is enabled with max-age of at least 15768000 seconds. Include subdomains only where every subdomain serves HTTPS. FAIL: HSTS is disabled.

- [ ] Is TLS 1.3 enabled?
  - Severity: Low
  - Testing criteria: PASS: TLS 1.3 is on for the domain. FAIL: TLS 1.3 is off.

## Evidence to collect

SSL/TLS mode, origin certificate details, minimum TLS setting, Always Use HTTPS and redirect rules, TLS 1.3 setting, Authenticated Origin Pull and mTLS settings, HSTS settings, tunnel routes, and Gateway traffic logs.

## Sources

- [Securing data in transit](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-in-transit/)
- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [Encryption modes](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/)
- [Minimum TLS Version](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/)
- [Enforce HTTPS connections](https://developers.cloudflare.com/ssl/edge-certificates/encrypt-visitor-traffic/)
- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
