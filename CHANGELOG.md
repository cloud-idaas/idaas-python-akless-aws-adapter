# Changelog

## 0.0.5b0 (unreleased)

- Changing the role or replacing the token source discards the prior STS cache and cooldown with Core 0.0.9b0.
- With Core 0.0.9b0, preserve refresh cooldown and safe read-timeout diagnostics, and stop cached STS delivery when PAM denies the role.
- Keep the minimum Core dependency at 0.0.8b0 and extend the upper bound through 0.0.9b0. Upgrade both packages to enable the complete refresh behavior.

## 0.0.4b0（待发布）

- Validate OIDC tokens and complete AWS STS credentials before returning them.
- Accept HTTPS endpoints and bare hosts with optional ports, surrounding spaces and root trailing slashes.
- Bind the earliest supplied PAM/STS expiration to each cached credential and reject expired snapshots at return boundaries.
- Remove raw response bodies and underlying exception text from credential errors; hide secrets and session tokens in credential representations.
- Support Core HTTP configuration in the role ARN factory and provider, including opt-in environment proxies.
- Callers of `resolve_credentials()` and boto3 signing can receive `ExpiredCredential` when the earliest trusted deadline has passed. Malformed deadlines yield `InvalidExpiration`.
- Upstream error codes are restricted to identifier-like codes or three-digit HTTP error codes. Other values fall back to a safe category or HTTP status. Use the request ID for correlation.
- The factory inherits TLS verification. The diagnostics bridge uses Core internals tested with `cloud-idaas-core>=0.0.8b0,<0.0.9`; install a compatible Core release before upgrading.
- An explicit null `accessCredentialExpiresAt` now yields `InvalidExpiration`. Omit the field when unavailable. A supplied `expiredTime` also limits the credential lifetime.
- The optional boto3 integration reads current provider credentials when signing requests.
- Gate package publication on supported-Python tests, coverage, and distribution checks; exclude development and OpenSpec materials from distributions.
