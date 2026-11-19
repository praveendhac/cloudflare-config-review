# DNS Security Checklist

Use for zones whose web or API origins are intended to be protected by Cloudflare. DNS-only records may be appropriate for services that cannot be proxied; assess their exposure in context rather than treating DNS-only as automatically insecure.

## Checklist

- [ ] Inventory A, AAAA, CNAME, MX, TXT, and other records that can reveal origin infrastructure. Record whether each web/API record is proxied or DNS-only.
- [ ] Confirm A, AAAA, and CNAME records serving HTTP traffic are proxied where Cloudflare protection is intended. Confirm DNS-only records are intentional (for example, mail, verification, or non-HTTP services), not assumed to be a problem solely because they are DNS-only.
- [ ] Review DNS-only records, including TXT/SPF and mail-related records, for origin IP addresses or other unintended origin disclosures.
- [ ] Check whether mail is hosted on the same origin as the protected web application; assess whether mail behavior could reveal the origin address.
- [ ] After onboarding or discovery of origin exposure, verify that origin IPs were rotated where appropriate and that old addresses are no longer reachable directly.
- [ ] Confirm the origin firewall permits intended Cloudflare traffic and does not leave an unrestricted direct-to-origin path that bypasses edge protections.
- [ ] Review whether DNSSEC is enabled for established zones. If enabled, verify the registrar's DS record matches Cloudflare's current DNSSEC values and the zone validates successfully.
- [ ] For an onboarding or registrar migration, verify DNSSEC and DS changes follow the documented migration sequence. A stale DS record can cause validating resolvers to return `SERVFAIL`; do not treat a temporary migration state as a permanent misconfiguration without checking the change window.
- [ ] Review unexpected, stale, shadowed, or duplicate records and confirm record ownership and purpose with the service owner before classifying them as findings.
- [ ] Review CAA records for protected hostnames and confirm they permit only the intended certificate authorities.
- [ ] Review wildcard records (*) and confirm each is intentional, since they can route unintended hostnames to the origin.
- [ ] Check for dangling CNAME or A records that point to decommissioned services, and remove or reclaim them to prevent subdomain takeover.

## Evidence to collect

Zone and record exports, proxy status, origin firewall rules, current origin addresses, and any documented non-proxied service exceptions. Do not expose sensitive records or IP details in reports unnecessarily.

## Sources

- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [Proxy status](https://developers.cloudflare.com/dns/proxy-status/)
- [Exposed IP addresses](https://developers.cloudflare.com/dns/manage-dns-records/troubleshooting/exposed-ip-address/)
- [DNSSEC](https://developers.cloudflare.com/dns/dnssec/)
- [Migrate a zone with DNSSEC enabled](https://developers.cloudflare.com/dns/dnssec/dnssec-active-migration/)
- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
