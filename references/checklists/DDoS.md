# DDoS Protection Checklist

Map controls to the protected asset and attack layer. Cloudflare's architecture describes L3/L4/L7 protections; using one product does not establish coverage for every protocol or resource.

## Checklist

- [ ] Inventory public applications, APIs, IP ranges, and TCP/UDP services, including their expected protocols and exposed origins.
- [ ] Confirm in-scope HTTP traffic actually traverses Cloudflare (for example, through intended proxied records) and review L7 mitigation events and origin traffic. Cloudflare documents baseline L3/L4 and L7 DDoS protection as always on; do not report a missing enable toggle as a finding.
- [ ] For non-HTTP TCP/UDP applications, assess whether Spectrum or another suitable L4 control is in place.
- [ ] For routed IP networks requiring L3 protection, assess Magic Transit or the appropriate network security service and confirm routing/tunnel coverage.
- [ ] Confirm protected web/API origins cannot be reached through an unprotected direct path that bypasses Cloudflare.
- [ ] Assess rate limiting for sensitive or resource-intensive paths, including login and API endpoints; verify limits and actions against expected legitimate traffic.
- [ ] Assess bot protections and challenge actions for automated abuse, credential stuffing, scraping, or inventory abuse where relevant and entitled.
- [ ] Confirm Security Analytics/Security Events are reviewed and that relevant DDoS/network alerts and escalation paths are configured.
- [ ] Check origin health monitoring and failover arrangements against availability requirements; confirm failover behavior is understood and tested safely.
- [ ] Maintain a documented DDoS response runbook covering enabling Under Attack Mode or custom challenge rules, escalation contacts, and rollback steps. Test it at least annually.
- [ ] Confirm uncached and origin-facing endpoints have rate limits or origin capacity limits, so cache bypass cannot exhaust origin resources.

## Evidence to collect

Protected asset inventory, DNS/proxy and routing configuration, product/plan entitlements, managed ruleset state, rate limits, security events, network alerts, and origin health/failover configuration.

## Sources

- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
- [Cloudflare security fundamentals](https://developers.cloudflare.com/fundamentals/security/)
- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [Security features interoperability](https://developers.cloudflare.com/waf/feature-interoperability/)
