# Origin Protection Checklist

Review how requests reach the origin, including any direct path that can bypass Cloudflare. Select controls appropriate to the application, protocol, and deployment.

## Checklist

- [ ] Prefer an outbound-only Cloudflare Tunnel for supported HTTP/WebSocket or SSH/RDP use cases when a publicly routable origin is unnecessary.
- [ ] If the origin is public, restrict inbound traffic to Cloudflare IP ranges and explicitly approved partner/service addresses; verify the allow-list is maintained. Consider stronger authentication because IP allow-listing alone has limitations.
- [ ] Where supported, configure Authenticated Origin Pulls and verify the origin requires the client certificate. The origin connection must use Full or Full (strict) encryption mode for this option.
- [ ] Validate expected Host headers at the origin and reject unexpected values, accounting for documented Host/SNI overrides used by Workers, Origin Rules, or Load Balancing.
- [ ] For applications requiring an additional application-layer gate, assess a secret header or JWT validation. Protect any header credential, and do not rely on Basic Authentication over unencrypted transport.
- [ ] Check that origin TLS is encrypted and that the origin certificate is validated according to the selected SSL/TLS mode.
- [ ] Review DNS and other public sources for origin IP disclosure; rotate exposed origin IPs after onboarding when appropriate.
- [ ] Review origin 5xx alerts, passive origin monitoring, and active health checks; confirm failures reach the responsible operators.
- [ ] Evaluate caching, traffic distribution, load balancing, or waiting-room controls where origin load or availability requirements warrant them.
- [ ] Confirm management and diagnostic endpoints (for example actuator, metrics, debug, admin, and API documentation paths) are not reachable through public hostnames. Block them at the edge or origin rather than relying on obscure paths.
- [ ] For public health or status endpoints, confirm responses return only minimal status and do not disclose versions, build details, environment names, or internal dependency information.
- [ ] Confirm test, staging, sandbox, and other non-production hostnames are not publicly reachable unless intentionally exposed. Where exposed, confirm they are gated by Access or an approved allow-list.

## Evidence to collect

Origin firewall rules, Tunnel configuration, SSL/TLS mode, Authenticated Origin Pull settings, application Host/JWT/header validation, DNS records, health checks, and alert routes.

## Sources

- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
