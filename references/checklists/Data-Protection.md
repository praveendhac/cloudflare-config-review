# Data Protection Checklist

Scope: sensitive data that moves through Cloudflare, sits in connected SaaS services, or is accessed through browsers. Items marked (Manual) need a documented decision from the data owner.

Each control is a question. Answer it using the Testing criteria, then record the result as PASS, FAIL, REVIEW REQUIRED, NOT VERIFIED, or NOT APPLICABLE as defined in README.md.

## Checklist

- [ ] Is sensitive data inventoried with its SaaS apps, upload and download paths, and user groups?
  - Severity: High
  - Testing criteria: PASS: data types, SaaS applications, upload and download paths, and user groups are documented. FAIL: any of these is undocumented. REVIEW REQUIRED: not yet verified (Manual).

- [ ] Is in-scope traffic routed through Gateway with a DLP profile assigned to a policy?
  - Severity: Critical
  - Testing criteria: PASS: in-scope traffic is routed through Gateway, and a DLP profile is assigned to a Gateway policy. FAIL: a DLP profile is not assigned to any policy, or in-scope traffic bypasses Gateway.

- [ ] Are DLP profiles enabled and bound to a blocking or isolating Gateway policy?
  - Severity: Critical
  - Testing criteria: PASS: DLP profiles are enabled and bound to a Gateway policy with a block or isolate action. FAIL: no profile exists, or no profile is bound to a blocking policy.

- [ ] Are DLP events exported to the SIEM with payload logging approved?
  - Severity: High
  - Testing criteria: PASS: DLP events are exported to the SIEM, and payload logging matches the privacy requirement. FAIL: events are not exported, or payload logging is on without approval. REVIEW REQUIRED: payload logging is on and approval is not recorded.

- [ ] Is every in-scope SaaS app integrated with CASB and healthy?
  - Severity: High
  - Testing criteria: PASS: every in-scope SaaS application is integrated with CASB, and every integration is healthy. FAIL: an in-scope application is not integrated, or an integration is offline or paused.

- [ ] Does RBI restrict copy, paste, upload, download, and print for sensitive apps and higher-risk groups?
  - Severity: High
  - Testing criteria: PASS: RBI restricts copy and paste, upload, download, and print for sensitive applications and higher-risk groups. FAIL: a sensitive application or higher-risk group has no restriction. NOT APPLICABLE: RBI is out of scope.

- [ ] Do sensitive SaaS apps require SSO with MFA and a device posture check?
  - Severity: Critical
  - Testing criteria: PASS: sensitive SaaS applications require SSO with MFA and a device posture check. FAIL: a sensitive SaaS application is reachable without MFA or posture.

- [ ] Are coverage gaps documented, including SaaS apps, repositories, and data flows not visible to Cloudflare?
  - Severity: Medium
  - Testing criteria: PASS: every SaaS application, repository, or data flow not visible to Cloudflare is listed as a gap. FAIL: an undocumented gap exists.

## Supporting controls observed

Recorded from the Gateway Traffic settings screenshots (read-only view). These are not attested results. Record reviewer, date, and evidence through the attestations file.

- Scan files for malware is on, with upload and download scanning enabled and unscannable files blocked (screenshot).
- Gateway DNS, Network, and HTTP logs are set to capture all (screenshot).
- Gateway proxy is on for TCP, UDP, and ICMP, and TLS decryption is on (screenshot).
- Allow enhanced file detection is off. This is a performance setting; leave it as is unless file metadata inspection is required.
- These settings support the file-movement and logging controls. They are not DLP controls on their own.

## Evidence to collect

DLP profiles and policy bindings, Gateway routing and actions, DLP event logs, Logpush job status, DLP payload logging setting with approval, CASB integration status, SaaS sharing settings, RBI policies, and the documented scope and gap list.

## Sources

- [Securing data in transit](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-in-transit/)
- [Securing data at rest](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-at-rest/)
- [Securing data in use](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-in-use/)
- [Scan HTTP traffic for DLP](https://developers.cloudflare.com/cloudflare-one/data-loss-prevention/dlp-policies)
- [Traffic settings (Gateway)](https://developers.cloudflare.com/cloudflare-one/traffic-policies/)
