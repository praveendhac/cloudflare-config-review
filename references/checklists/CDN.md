# CDN and Cache Security Checklist

Review cache behavior for correctness and data isolation, not only cache-hit performance. Cache Rules require proxied DNS records. Available cache-key options depend on plan.

## Checklist

- [ ] Inventory Cache Rules, their order, match expressions, eligibility/bypass actions, Edge TTL, Browser TTL, and status-code TTL overrides.
- [ ] Check rules that make HTML, JSON, authenticated routes, or other normally dynamic content cache-eligible. Confirm personalized responses cannot be served to another user or tenant from a shared cache.
- [ ] Verify sensitive responses use appropriate origin directives such as `Cache-Control: private` or `no-store`, and that Cache Rules do not override these controls unintentionally.
- [ ] Review caching behavior for responses containing `Set-Cookie`, `Authorization`, or user/session-specific data. Test representative authenticated and unauthenticated requests using response headers and cache status.
- [ ] Review Edge TTL overrides: they can ignore origin `Cache-Control` directives. Check that overrides and status-code TTLs do not cache error or private content beyond the intended policy.
- [ ] Inspect custom cache keys for ignored query parameters, omitted tenant/user variation, and header/cookie dimensions. Confirm requests that must remain isolated do not collapse into the same cache key.
- [ ] If URL normalization or custom cache keys are used, verify normalization to the origin is configured consistently so the cache key and origin request refer to the same resource.
- [ ] Review origin `Vary` behavior. If using the Cache Rules Vary setting, ensure expected headers are explicitly handled and unexpected or high-cardinality per-user headers do not create unsafe shared variants.
- [ ] Consider Cache Deception Armor where applicable, and investigate paths/extensions that could cause dynamic content to be treated as a cacheable static resource.
- [ ] Verify cache bypass rules cover sensitive paths and methods where appropriate. Cloudflare's default cache behavior does not cache methods other than `GET`, but custom rules and Workers can change behavior.
- [ ] Confirm operators know how to purge entries created with custom keys. Single-file purge can be affected by cache-key headers/cookies and rule expressions; verify the selected purge method covers all variants.
- [ ] Use the Rules Simulator and representative requests to verify which rules and cache-key settings apply; do not infer behavior from rule names alone.
- [ ] If Cache Reserve is enabled, confirm it does not store personalized, authenticated, or tenant-specific responses.
- [ ] Confirm cache purge (including purge-by-tag and purge-everything) is limited to authorized roles, and that purge-capable API tokens are scoped and rotated.

## Evidence to collect

Cache Rules and order, origin response headers, cache keys, relevant request/response samples, authentication/session behavior, cache status, purge procedure, and Rules Simulator output.

## Sources

- [Cache Rules](https://developers.cloudflare.com/cache/how-to/cache-rules/)
- [Cache Rule settings](https://developers.cloudflare.com/cache/how-to/cache-rules/settings/)
- [Default cache behavior](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/)
- [Origin Cache Control](https://developers.cloudflare.com/cache/concepts/cache-control/)
- [Cache keys](https://developers.cloudflare.com/cache/how-to/cache-keys/)
