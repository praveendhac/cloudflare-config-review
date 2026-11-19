# Zero Trust Checklist

Apply only to private applications, networks, and user traffic intended to use Cloudflare One/Zero Trust controls. A product not being enabled is not itself a finding if the use case is out of scope.

## Checklist

- [ ] Inventory private applications and networks, their authorized users, and every user/device/network on-ramp.
- [ ] Confirm private applications are covered by Access policies and are not unintentionally reachable through an unprotected public route.
- [ ] Verify Access policies use the intended identity provider, MFA requirements, and group/role membership for sensitive applications.
- [ ] Review policy ordering and exceptions for unintended broad access or bypasses.
- [ ] For higher-risk applications, assess device posture requirements such as managed-device status, OS version, or endpoint risk signals.
- [ ] For service-to-service access, verify scoped service tokens or mTLS are used where appropriate and credentials are handled securely.
- [ ] Confirm tunnels, WARP/device-agent, browser proxy, or clientless access routes cover the intended resources and do not create unintended network access.
- [ ] Review Gateway/Secure Web Gateway policies for intended Internet and private traffic; verify user/device traffic is routed through Cloudflare where policy inspection is required.
- [ ] For higher-risk users or sensitive SaaS use, assess Remote Browser Isolation policies, including upload/download, copy/paste, or printing restrictions where required.
- [ ] Review identity, device, and access-policy logs and route relevant alerts to responsible operators.
- [ ] Review Access session durations and re-authentication requirements for sensitive applications.
- [ ] Confirm service tokens have owners, expiry dates, and rotation schedules, and are not shared across environments.
- [ ] Review Access and identity-provider configuration changes through audit logs, including changes to IdP integrations and group mappings.

## Evidence to collect

Access application inventory, IdP configuration and group mappings, policy order and exceptions, device posture rules, service-token/mTLS configuration, tunnel routes, Gateway policies, RBI settings, and logs.

## Sources

- [Cloudflare Security Architecture](https://developers.cloudflare.com/reference-architecture/architectures/security/)
- [Securing data at rest](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-at-rest/)
- [Securing data in use](https://developers.cloudflare.com/reference-architecture/diagrams/security/securing-data-in-use/)
