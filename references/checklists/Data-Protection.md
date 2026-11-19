# Data Protection Checklist

Use when sensitive data moves through Cloudflare, resides in connected SaaS services, or is accessed through browsers. Verify required product entitlements and the data flows in scope.

## Checklist

- [ ] Identify sensitive data types, relevant SaaS applications, upload/download paths, and the users/devices that access them.
- [ ] Where data-in-transit inspection is required, verify traffic routes through Cloudflare and relevant DLP profiles are assigned to Gateway policies.
- [ ] Confirm DLP profiles detect the organization's relevant data, including any required custom detections, and that policy actions (allow, block, or isolate) match the data-handling requirement.
- [ ] Verify matched DLP events are logged and can be investigated; review whether payload logging is appropriate for privacy and data-minimization requirements.
- [ ] Where SaaS data-at-rest review is in scope, confirm relevant applications are integrated with CASB and findings for public sharing, sensitive files, risky account access, or insecure configuration are reviewed.
- [ ] For sensitive browser workflows or higher-risk users, assess RBI controls for copy/paste, upload/download, and printing; apply restrictions to the intended applications and user groups.
- [ ] Confirm identity and device controls protect access to data in connected SaaS applications, including unmanaged endpoint or clientless access paths where applicable.
- [ ] Document SaaS applications, repositories, or data flows not visible to Cloudflare controls as review gaps rather than passing them.
- [ ] Confirm DLP and Gateway log retention, payload-logging scope, and log-access permissions meet privacy and data-minimization requirements.
- [ ] Review Gateway controls for uploads to generative AI tools and unsanctioned SaaS applications, and document the approved application list.

## Evidence to collect

DLP profiles and policy bindings, Gateway routing and actions, event logs, CASB integrations/findings, SaaS sharing/access settings, RBI policies, and scope limitations.

## Sources

- [Securing data in transit](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-in-transit/)
- [Securing data at rest](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-at-rest/)
- [Securing data in use](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-in-use/)
