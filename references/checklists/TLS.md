# TLS and Data-in-Transit Checklist

Review both legs of a proxied connection: client-to-Cloudflare and Cloudflare-to-origin. Requirements may differ for public web, API, and private application traffic.

## Checklist

- [ ] Confirm client-to-Cloudflare traffic uses TLS for protected websites and APIs.
- [ ] Review the zone's SSL/TLS mode. Cloudflare recommends Full or Full (strict) when possible; Off and Flexible leave the Cloudflare-to-origin connection unencrypted. Full does not validate the origin certificate, while Full (strict) does.
- [ ] Verify origin certificates are valid for the intended hostnames and that the selected mode validates the origin certificate where required.
- [ ] Review the minimum visitor TLS version against the organization's compatibility and security policy. Flag legacy protocol support only when it violates that policy; note that per-hostname settings and Pages/R2 custom-domain behavior have documented availability/coverage limits.
- [ ] Verify an active edge certificate exists before enforcing HTTPS. Review Always Use HTTPS or selective redirects, ensure redirects do not target HTTP URLs or create loops, and check for mixed-content resources.
- [ ] Where HTTP URLs remain in application content, assess Automatic HTTPS Rewrites and review any HTTP requests that continue reaching the origin.
- [ ] If using Authenticated Origin Pulls, confirm the origin enforces the certificate and the SSL/TLS mode is Full or Full (strict).
- [ ] For sensitive APIs or applications, assess whether mutual TLS is appropriate for client authentication and confirm it is enforced on the intended hostnames/endpoints.
- [ ] For private networks and applications, verify tunnels or other private connectivity protect the intended traffic path and that unused direct paths are not exposed.
- [ ] Where traffic inspection is used for DLP or Gateway controls, verify the expected user/device traffic actually traverses Cloudflare and policy actions are applied and logged.
- [ ] Confirm HSTS is enabled only after HTTPS is verified on all included subdomains, and that max-age and includeSubDomains are reviewed before any preload submission.
- [ ] Monitor edge and origin certificate expiry with alerts, and review Certificate Transparency logs for unexpected certificate issuance on protected hostnames.

## Evidence to collect

SSL/TLS mode, edge and origin certificate configuration, Authenticated Origin Pull/mTLS settings, private tunnel routes, and representative traffic/policy logs.

## Sources

- [Securing data in transit](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-in-transit/)
- [Protect your origin server](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/)
- [Encryption modes](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/)
- [Minimum TLS Version](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/)
- [Enforce HTTPS connections](https://developers.cloudflare.com/ssl/edge-certificates/encrypt-visitor-traffic/)
- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
