# Cloudflare Security Checklists

These checklists turn Cloudflare's security architecture and setup guidance into controls. Each control is a question, answered by its testing criteria. They are not a certification standard or an exhaustive test suite. Apply only the checks relevant to the products, plan, traffic paths, and threat model in scope.

## Control format

Every control in a checklist file follows the same layout:

```
- [ ] Question the control asks
  - Severity: High
  - Testing criteria: PASS: ... FAIL: ... REVIEW REQUIRED: ...
```

The Severity line is one of Critical, High, Medium, or Low. The review script reads both lines, so keep the format exactly. Every control needs both.

## Reference IDs

Controls are numbered in the order they appear in each file. Reference IDs are stable, so new controls are added at the end of a file and retired controls keep their number.

| File | Reference prefix | Controls |
|---|---|---|
| DNS.md | DNS | 9 |
| CDN.md | CDN | 10 |
| Origin.md | ORG | 11 |
| WAF.md | WAF | 17 |
| FW.md | FW | 9 |
| DDoS.md | DDOS | 9 |
| TLS.md | TLS | 12 |
| Zero-Trust.md | ZT | 11 |
| Data-Protection.md | DP | 8 |
| Observability.md | OBS | 9 |

Cross-references between controls use these IDs, for example "see ORG-02" or "see WAF-10".

## Scope

Reviews run per domain. Each zone (domain) gets its own result row for every control, labeled with the account and domain name. Controls that exist only at account level (Access, Gateway, Tunnels, DLP, CASB, Network Firewall, Logpush account jobs, alerts, and member 2FA) are reported once per account and tagged to a domain only where the resource maps to that domain.

## Result definitions

- **PASS**: the configuration meets the testing criteria, and the evidence was read from the API.
- **FAIL**: the configuration does not meet the testing criteria.
- **REVIEW REQUIRED**: a human decision is needed. This applies to controls that need a documented decision, such as items marked (Manual), and to Logpush when no enabled job covers the domain.
- **NOT VERIFIED**: the API did not return the required data, usually because a permission is missing. Missing data is never reported as PASS.
- **NOT APPLICABLE**: the control is out of scope for the domain or account, and the reason is recorded.

## Output columns

Reports use this column order: reference, domain, category, control, testing criteria, status, severity, resource, evidence, recommendation.

## Checklists

- [DNS](DNS.md)
- [CDN, caching, and protocol optimization](CDN.md)
- [Origin protection](Origin.md)
- [WAF, bot, and Scrape Shield](WAF.md)
- [Network Firewall](FW.md)
- [DDoS](DDoS.md)
- [TLS](TLS.md)
- [Zero Trust](Zero-Trust.md)
- [Data protection](Data-Protection.md)
- [Observability](Observability.md)

## Source notes

- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
- [Security reference architecture diagrams](https://developers.cloudflare.com/reference-architecture/diagrams/security/)
- [Cloudflare security fundamentals](https://developers.cloudflare.com/fundamentals/security/)
- [WAF getting started](https://developers.cloudflare.com/waf/get-started/)
