# WAF Checklist

Check feature entitlement and application coverage first. Cloudflare WAF options vary by plan and product; tune enforcement against representative traffic to manage false positives.

## Checklist

- [ ] Confirm the Cloudflare Managed Ruleset is deployed and enabled for each in-scope zone/application where available.
- [ ] Review enabled rules against the application's technology stack; document disabled rules and exceptions with a narrow scope and owner.
- [ ] Review account-level and zone-level custom rulesets, their evaluation order, expressions, and terminating actions. A terminating action can prevent later security phases from evaluating the request.
- [ ] Where entitled, assess WAF Attack Score protections for likely SQLi, XSS, or RCE traffic. Verify the available field/action for the plan; treat example thresholds as starting points, not universal policy.
- [ ] Verify bot protection matches the plan: Bot Management scoring is for entitled Enterprise customers; Pro and Business customers should assess Super Bot Fight Mode as applicable.
- [ ] If using Bot Management custom rules, verify they are intentional and account for verified bots and static resources. Where available, review JavaScript Detections and automatic model updates.
- [ ] Review custom rules for overly broad allow, skip, or bypass behavior that could defeat managed protections on sensitive paths.
- [ ] For every Skip rule, identify exactly which later products/phases it bypasses (such as rate limiting, Super Bot Fight Mode, or Managed Rules), and verify its match is narrowly scoped and justified. Bot Fight Mode is outside the Ruleset Engine and cannot be skipped by a custom rule.
- [ ] Review feature ordering and interactions: HTTP DDoS, custom rules, rate limiting, Managed Rules, and Super Bot Fight Mode run in distinct phases. Confirm earlier block/challenge actions and Skip rules do not unintentionally prevent later controls from running.
- [ ] If same-zone Workers or Snippets make `fetch()` subrequests to a proxied hostname, verify the security design accounts for Cloudflare's documented behavior that custom and managed rules do not evaluate those same-zone subrequests.
- [ ] Assess rate limits for authentication, credential-sensitive, and expensive API endpoints; verify match expressions, counting characteristics, thresholds, and actions fit expected traffic.
- [ ] Review exposed-credential protections for authentication flows where available.
- [ ] If the OWASP Core Ruleset is enabled, verify its paranoia level, score threshold, and action are tuned and monitored for false positives; this ruleset overlaps with other protections and is optional.
- [ ] If the application accepts uploads, assess malicious-upload scanning where entitled and applicable; this feature may require an Enterprise add-on.
- [ ] For APIs, assess whether API Shield controls such as discovery, schema validation, JWT/mTLS validation, rate limiting, or sequence protections are appropriate and enabled for known endpoints.
- [ ] Review Security Analytics and Security Events after deployment or changes; investigate unmitigated traffic, false positives, and rule actions.
- [ ] Maintain an inventory of every unauthenticated path that returns successful responses on protected hosts, with the business justification and owner for each.
- [ ] Confirm each custom rule and Skip rule has an owner, a description, and a linked change ticket, and is reviewed at least quarterly.

## Evidence to collect

Zone/account ruleset deployments, rule actions and exceptions, plan/feature entitlement, rate-limit rules, API endpoint coverage, and Security Analytics/Security Events samples.

## Sources

- [WAF getting started](https://developers.cloudflare.com/waf/get-started/)
- [Custom rules](https://developers.cloudflare.com/waf/custom-rules/)
- [Skip action](https://developers.cloudflare.com/waf/custom-rules/skip/)
- [Security features interoperability](https://developers.cloudflare.com/waf/feature-interoperability/)
- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
