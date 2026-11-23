# WAF Checklist

Scope: each domain (zone) separately. Cloudflare HTTP WAF, including custom rules, managed rules, rate limiting, bot controls, Scrape Shield, and API controls. If a feature is not included in the plan, the control is NOT APPLICABLE with the plan recorded.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Is the Cloudflare Managed Ruleset enabled?
  - Severity: High
  - Testing criteria: PASS: the Cloudflare Managed Ruleset is enabled on the domain. FAIL: it is disabled.

- [ ] Do custom rules intended to block use a blocking action?
  - Severity: High
  - Testing criteria: PASS: every custom rule intended to block uses block, managed_challenge, or js_challenge. FAIL: any intended-block custom rule uses the log action.

- [ ] Are sensitive hosts and paths restricted by custom rules? (optional)
  - Severity: Low
  - Testing criteria: PASS: at least one enabled block or challenge rule restricts a host, path, or Attack Score for sensitive routes. NOT APPLICABLE: no such rule is configured, and this control is optional.

- [ ] Is bot protection on?
  - Severity: High
  - Testing criteria: PASS: Super Bot Fight Mode or Bot Management is enabled for the plan, and definitely automated traffic is blocked or challenged. FAIL: definitely automated traffic is allowed, or bot protection is off on a domain entitled to it.

- [ ] Do custom bot rules exclude verified bots and static assets?
  - Severity: Medium
  - Testing criteria: PASS: custom bot rules exclude verified bots and static assets, and use block or challenge actions. FAIL: a rule blocks or challenges verified bots.

- [ ] Are Skip rules limited to specific hosts and paths?
  - Severity: High
  - Testing criteria: PASS: every Skip rule is limited to a specific host and path. FAIL: any Skip rule has an empty or unanchored host, or a broad contains match.

- [ ] Is every Skip rule documented with a reason, owner, phases, and review date?
  - Severity: Medium
  - Testing criteria: PASS: each enabled Skip rule has a documented reason, owner, the phases it skips, and a review date. FAIL: any Skip rule is missing one of these.

- [ ] Does rule order keep rate limiting and managed rules running on sensitive routes?
  - Severity: High
  - Testing criteria: PASS: no earlier Skip or terminating rule stops rate limiting or managed rules from running on sensitive routes. FAIL: an earlier rule prevents those controls from running on sensitive routes.

- [ ] Are same-zone Worker subrequests reviewed for skipped rules?
  - Severity: Medium
  - Testing criteria: PASS: the design records that same-zone subrequests skip custom and managed rules, and compensating controls exist. FAIL: a Worker route is attached and its same-zone fetch() calls have no such review. NOT APPLICABLE: no Worker route is attached to the domain.

- [ ] Do enabled rate limit rules cover login, API, and resource-heavy paths?
  - Severity: High
  - Testing criteria: PASS: enabled rate limit rules cover login, API, and resource-heavy paths, path matching is case-insensitive (lower(http.request.uri.path)), and the action is block or challenge. FAIL: no enabled rate limit rule exists, or a sensitive-path rule uses case-sensitive matching.

- [ ] Is leaked credentials detection enabled?
  - Severity: Medium
  - Testing criteria: PASS: leaked credentials detection is enabled for the domain. FAIL: it is disabled.

- [ ] Is the OWASP Core Ruleset enabled?
  - Severity: Medium
  - Testing criteria: PASS: the OWASP Core Ruleset is enabled for the domain. FAIL: it is disabled.

- [ ] Were Security Events and Analytics reviewed in the last 30 days?
  - Severity: High
  - Testing criteria: PASS: reviewed in the last 30 days, and no unmitigated attack traffic reaches sensitive paths. FAIL: unmitigated attack traffic reaches sensitive paths, or no review is on record.

- [ ] Is Security Level medium or higher?
  - Severity: Medium
  - Testing criteria: PASS: Security Level is medium, high, or under_attack. FAIL: Security Level is off, essentially_off, or low.

- [ ] Is Email Address Obfuscation enabled?
  - Severity: Low
  - Testing criteria: PASS: Email Address Obfuscation is enabled for the domain. FAIL: it is disabled.

- [ ] Is Browser Integrity Check enabled?
  - Severity: Low
  - Testing criteria: PASS: Browser Integrity Check is enabled for the domain. FAIL: it is disabled.

- [ ] Are AI scrapers and crawlers blocked?
  - Severity: Low
  - Testing criteria: PASS: the block AI scrapers and crawlers setting is enabled for the domain. FAIL: it is disabled.

## Evidence to collect

Ruleset deployments and actions, custom rule modes and expressions (reviewed in Cloudflare only), Skip rule expressions, rate limit rules, managed and OWASP ruleset status, leaked credentials setting, Security Level, Email Obfuscation, Browser Integrity Check, AI crawler setting, bot settings, API Shield coverage, and Security Analytics samples.

## Sources

- [WAF getting started](https://developers.cloudflare.com/waf/get-started/)
- [Custom rules](https://developers.cloudflare.com/waf/custom-rules/)
- [Skip action](https://developers.cloudflare.com/waf/custom-rules/skip/)
- [Security features interoperability](https://developers.cloudflare.com/waf/feature-interoperability/)
- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
