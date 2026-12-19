# Changelog

## 0.0.6b0

- Use `cloud-idaas-core>=0.0.10b0` to classify PAM failures and preserve validated codes and request IDs, including `X-IDaaS-Request-Id`. A POP 200 with `code=401` and no credential payload maps to a 401 client error.
- **Migration** — Use `status_code` or `classify_error(exc)` for routing errors. A service code such as `ThrottlingException` can replace the fallback `HTTP_400`. A 400 `ThrottlingException` is throttling. A 400 `IDPCommunicationError` is transient and does not trigger the STS throttling retries.
- Share up to three throttling retries on first STS fetch or after expiry. The 2-second sleep allowance and 3500 ms retry start budget leave in-flight timeouts unchanged.
- Preserve valid STS credentials on ordinary renewal errors, including 401/403. After the stale threshold, use `STRICT` to surface a failed refresh. Cooldown starts at a 1-second base after failed renewal or post-expiry refresh. Never return expired credentials.
- Publish token and expiration diagnostics only after a validated cache update.

## 0.0.5b0

- Standardize User-Agent with the initiating SDK first, independent package versions, runtime and OS details, and a 512-byte header budget.
- Require cloud-idaas-core 0.0.10b0 for primary SDK identification.
- Sanitize diagnostic labels and fall back safely for invalid overrides; keep shared Core token requests isolated from downstream components.

- Changing the role or replacing the token source discards the prior STS cache and cooldown with Core 0.0.9b0.
- With Core 0.0.9b0, preserve refresh cooldown and safe read-timeout diagnostics, and stop cached STS delivery when PAM denies the role.
- Require Core 0.0.9b0.

## 0.0.4b0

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
