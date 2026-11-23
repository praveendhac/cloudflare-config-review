# CDN and Cache Security Checklist

Scope: each domain (zone) separately. Cache Rules require proxied DNS records.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

Automated checks read Cache Rule settings and expressions only. Controls that need origin headers or live responses return REVIEW REQUIRED until that evidence is recorded.

## Checklist

- [ ] Do Cache Rules avoid making sensitive paths cacheable?
  - Severity: High
  - Testing criteria: PASS: no enabled Cache Rule marks login, account, admin, checkout, authenticated, personalized, or /api/ paths as cache-eligible. FAIL: any enabled rule does.

- [ ] Is sensitive content kept out of the cache?
  - Severity: Critical
  - Testing criteria: PASS: HTML and API responses for sensitive paths are not cached by default, origin sends Cache-Control private or no-store, no Cache Rule overrides it, logged-in requests return DYNAMIC or BYPASS, and responses that set cookies or require authorization are not served from cache to another user. FAIL: a sensitive path or response is served from cache, or a Cache Rule makes one cacheable.

- [ ] Are Edge TTL overrides safe for private and error responses?
  - Severity: High
  - Testing criteria: PASS: no override_origin Edge TTL applies to private or error responses, and status-code TTLs do not cache 4xx or 5xx responses. FAIL: an override or status-code TTL caches private or error content.

- [ ] Do cache keys isolate users and is Vary header use safe?
  - Severity: High
  - Testing criteria: PASS: cache keys include user or tenant variation where responses differ, no ignored query parameter merges distinct resources, keys match origin requests after normalization, and Vary is explicit and low-cardinality with no Cookie or Authorization. FAIL: distinct responses share a key, normalization differs from the origin request, or a per-user header is in Vary or the key.

- [ ] Is Cache Deception Armor enabled where dynamic content sits under static-looking paths?
  - Severity: High
  - Testing criteria: PASS: Cache Deception Armor is enabled on domains with dynamic content under static-looking paths, or those paths are excluded from cache. FAIL: dynamic paths with static extensions are cacheable and Deception Armor is off.

- [ ] Is there a documented purge method that covers all custom cache-key variants?
  - Severity: Medium
  - Testing criteria: PASS: a documented purge method covers all cache-key variants. FAIL: no documented method exists.

- [ ] Are Rules Simulator results recorded for authenticated and anonymous requests?
  - Severity: Medium
  - Testing criteria: PASS: simulator output for representative authenticated and unauthenticated requests matches intended behavior and is on file. FAIL: a simulator result shows unintended caching.

- [ ] Is HTTP/2 enabled?
  - Severity: Low
  - Testing criteria: PASS: HTTP/2 is on for the domain. FAIL: HTTP/2 is off.

- [ ] Is HTTP/3 (with QUIC) enabled?
  - Severity: Low
  - Testing criteria: PASS: HTTP/3 is on for the domain. FAIL: HTTP/3 is off.

- [ ] Is 0-RTT Connection Resumption enabled?
  - Severity: Low
  - Testing criteria: PASS: 0-RTT is on for the domain. FAIL: 0-RTT is off.

## Evidence to collect

Cache Rules with their order and match expressions, origin response headers, cache keys, cache status samples for logged-in and anonymous requests (cookie values excluded), purge runbook, Rules Simulator output, and the protocol settings for the domain.

## Sources

- [Cache Rules](https://developers.cloudflare.com/cache/how-to/cache-rules/)
- [Cache Rule settings](https://developers.cloudflare.com/cache/how-to/cache-rules/settings/)
- [Default cache behavior](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/)
- [Origin Cache Control](https://developers.cloudflare.com/cache/concepts/cache-control/)
- [Cache keys](https://developers.cloudflare.com/cache/how-to/cache-keys/)
