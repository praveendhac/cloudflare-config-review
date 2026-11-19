# Security Observability Checklist

Cloudflare's security architecture emphasizes visibility across protected services. Review both whether telemetry exists and whether it is acted upon.

## Checklist

- [ ] Review Security Analytics for mitigated and unmitigated traffic and relevant attack, bot, upload, rate-limit, or account-takeover signals available to the plan.
- [ ] Review Security Events to understand requests mitigated by Cloudflare security products and investigate unexpected blocks or bypasses.
- [ ] Configure and test origin error-rate alerts and passive origin monitoring where supported; consider active health checks for critical origins.
- [ ] Export relevant product logs to the organization's SIEM or monitoring system where required, and verify delivery, retention, access control, and alert ownership.
- [ ] For network services, assess traffic-flow visibility and volumetric alerts where those services are in use.
- [ ] If Network Firewall IDS is enabled, confirm Logpush is configured for detections and that the expected flow coverage is understood.
- [ ] When investigating a blocked request, use Security Events' service attribution to identify which security feature acted before changing a rule.
- [ ] Confirm notifications for important security and configuration events reach an owned response path, not only an unattended mailbox.
- [ ] Record telemetry gaps caused by product plan, feature availability, permissions, or retention limits.
- [ ] Confirm account and zone audit logs are exported to a retained, access-controlled store and reviewed for changes to WAF rules, DNS records, SSL/TLS mode, and Access policies.
- [ ] Configure alerts for high-risk configuration changes, including WAF rule disablement, new Skip rules, SSL/TLS mode downgrades, and DNSSEC disablement.
- [ ] Confirm Security Events and audit-log retention periods meet incident-response requirements, and document any gaps.

## Evidence to collect

Dashboard review records, security events, alert rules and test evidence, log-pipeline status, SIEM queries, retention settings, and responsible owners.

## Sources

- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
- [WAF getting started](https://developers.cloudflare.com/waf/get-started/)
- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
