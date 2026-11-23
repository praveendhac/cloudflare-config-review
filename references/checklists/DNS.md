# DNS Security Checklist

Scope: zones whose web or API origins are meant to be protected by Cloudflare. Each control is judged from the zone's DNS records and settings.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Are all web records (A, AAAA, CNAME) that serve HTTP or HTTPS proxied?
  - Severity: High
  - Testing criteria: PASS: every A, AAAA, and CNAME record serving HTTP or HTTPS is proxied. FAIL: a DNS-only record exposes an origin IP. REVIEW REQUIRED: a DNS-only record might be a non-HTTP service.

- [ ] Do DNS-only records avoid exposing origin or private addresses?
  - Severity: High
  - Testing criteria: PASS: no DNS-only record (A, AAAA, CNAME, TXT, SPF, MX) contains a proxied origin IP or a private address (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). FAIL: any DNS-only record does.

- [ ] Is mail kept off the protected web origin IP?
  - Severity: Medium
  - Testing criteria: PASS: mail servers do not resolve to the web origin IP. FAIL: an MX or mail host resolves to the origin IP.

- [ ] Have previously exposed origin IPs been rotated?
  - Severity: High
  - Testing criteria: PASS: no origin IP is exposed in public DNS, or any previously exposed IP was replaced and no longer answers. FAIL: an exposed IP is still in use.

- [ ] Is DNSSEC active?
  - Severity: Medium
  - Testing criteria: PASS: DNSSEC status is active. FAIL: status is disabled or pending.

- [ ] Does the registrar DS record match Cloudflare's current values?
  - Severity: Medium
  - Testing criteria: PASS: registrar DS matches Cloudflare's current values and the zone validates. FAIL: DS is missing, mismatched, or validation fails.

- [ ] Are there no shadowed, dead-glue, stale, or duplicate records?
  - Severity: Low
  - Testing criteria: PASS: no shadowed, dead-glue, stale, or duplicate records exist. FAIL: any shadowed or dead-glue record exists.

- [ ] Is the zone on full setup rather than partial?
  - Severity: Medium
  - Testing criteria: PASS: zone type is full. FAIL: zone type is partial (CNAME setup), so each host must opt in to proxying separately.

- [ ] Does a CAA record restrict certificate issuance to the CAs in use?
  - Severity: Low
  - Testing criteria: PASS: at least one CAA record limits issuance to the CAs in use. FAIL: no CAA record exists.

## Evidence to collect

Zone and record exports (values redacted in reports), proxy status, zone type, DNSSEC status and DS values, origin firewall test results, CAA records, and record owners.

## Sources

- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [Proxy status](https://developers.cloudflare.com/dns/proxy-status/)
- [Exposed IP addresses](https://developers.cloudflare.com/dns/manage-dns-records/troubleshooting/exposed-ip-address/)
- [DNSSEC](https://developers.cloudflare.com/dns/dnssec/)
- [Migrate a zone with DNSSEC enabled](https://developers.cloudflare.com/dns/dnssec/dnssec-active-migration/)
- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
