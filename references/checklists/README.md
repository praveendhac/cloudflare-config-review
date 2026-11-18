# Cloudflare Security Checklists

These checklists turn Cloudflare's security architecture and setup guidance into review prompts. They are not a certification standard or an exhaustive test suite. Apply only checks relevant to the products, account plan, traffic paths, and threat model in scope.

For each item, record **Pass**, **Fail**, **Not verified**, or **Not applicable**, with the account/zone/resource, evidence, and review date. Do not treat unavailable configuration or insufficient permissions as a pass. Confirm plan and feature availability in current Cloudflare documentation before reporting a finding.

## Checklists

- [DNS](DNS.md)
- [CDN and caching](CDN.md)
- [Origin protection](Origin.md)
- [WAF](WAF.md)
- [Network Firewall](FW.md)
- [DDoS](DDoS.md)
- [TLS](TLS.md)
- [Zero Trust](Zero-Trust.md)
- [Data protection](Data-Protection.md)
- [Observability](Observability.md)

## Source notes

The checklists are based on the Cloudflare links below and the related pages cited within each checklist. The security-diagrams landing page is an index; its linked pages on data in transit, at rest, and in use provide the underlying detail.

- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
- [Security reference architecture diagrams](https://developers.cloudflare.com/reference-architecture/diagrams/security/)
- [Cloudflare security fundamentals](https://developers.cloudflare.com/fundamentals/security/)
- [WAF getting started](https://developers.cloudflare.com/waf/get-started/)
