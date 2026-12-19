# cloud-idaas-akless-aws-adapter

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://pypi.org/project/cloud-idaas-akless-aws-adapter/)
[![Version](https://img.shields.io/badge/version-0.0.6b0-blue)](https://pypi.org/project/cloud-idaas-akless-aws-adapter/)

[简体中文](README_zh.md) | English

Python SDK for IDaaS (Identity as a Service) AKless AWS Adapter — Enables AK-free authentication for AWS services using IDaaS PAM (Privileged Access Management) to obtain AWS STS temporary credentials.

## STS session duration

This adapter requires `cloud-idaas-core>=0.0.10b0`. To run prefetch on the calling thread, pass `async_credential_update_enabled=False` to the provider or factory.

The provider constructor and credential factory methods accept the optional keyword `duration_seconds` (900 to 43200). Omitting it leaves the requested duration up to PAM. The provider uses the expiration returned by PAM to start background prefetch at two thirds of the remaining lifetime and synchronous refresh at four fifths.

## How It Works

```
┌──────────┐ IDaaS Access Token ┌──────────────┐   AWS STS Credentials   ┌─────────────┐
│  IDaaS   │ ──────────────►  │  PAM          │ ──────────────────────► │  AWS        │
│  Core    │                  │  Developer    │   (accessKeyId,         │  Service    │
│  SDK     │                  │  API          │    secretAccessKey,     │  (S3, etc.) │
└──────────┘                  └──────────────┘    sessionToken)         └─────────────┘
```

1. The IDaaS Core SDK obtains an **IDaaS Access Token** via machine-to-machine authentication
2. This adapter sends the IDaaS Access Token to the **PAM Developer API** to obtain AWS STS temporary credentials
3. The temporary credentials are used to authenticate with **AWS services** (S3, DynamoDB, Lambda, EC2, SQS, etc.)
4. Credentials are **automatically cached and refreshed** before expiration

## Features

- **AK-free Authentication**: Eliminates the need for long-term AWS AccessKey, uses IDaaS Access Token to obtain AWS STS temporary credentials via IDaaS PAM, reducing the risk of credential leakage
- **AWS SDK Compatible**: Provides `resolve_credentials()` and `get_boto3_session()`, can be used with all AWS service clients (S3, DynamoDB, Lambda, EC2, SQS, etc.)
- **Automatic Credential Refresh**: Built-in credential caching with stale-time and prefetch-time based automatic refresh, ensuring seamless credential rotation
- **Simple Integration**: Factory class provides one-line creation of credential providers, minimizing integration effort

## Requirements

- Python 3.9 or newer for STS credentials via `resolve_credentials()`.
- Python 3.10 or newer with the `[boto3]` extra for `get_boto3_session()` and automatic refresh in AWS clients.
- `cloud-idaas-core>=0.0.10b0`.

## Installation

```bash
# Basic installation (resolve_credentials() only)
pip install cloud-idaas-akless-aws-adapter

# With boto3 support (Python 3.10+)
pip install "cloud-idaas-akless-aws-adapter[boto3]"
```

PAM failures expose `error_code`, `request_id` and `status_code` when available. Credential values are redacted from the diagnostic message. Use `stale_value_behavior` to select the refresh policy. `LENIENT` is the default; it can reuse a cached credential only before its expiration.

## Prerequisites

This adapter depends on [cloud-idaas-core](https://pypi.org/project/cloud-idaas-core/). Initialize Core if you use its factory defaults as shown below. To construct the provider directly, supply the PAM endpoint, instance ID and token source.

1. Install and configure `cloud-idaas-core`, refer to [cloud-idaas-core README](https://github.com/cloud-idaas/idaas-python-core-sdk/blob/main/README.md) for details.

2. In the configuration file, set the `scope` to the IDaaS built-in scope for PAM:

   ```json
   {
       "scope": "urn:cloud:idaas:pam|.all"
   }
   ```

3. Complete the IDaaS Core SDK initialization:

   ```python
   from cloud_idaas.core import IDaaSCredentialProviderFactory

   IDaaSCredentialProviderFactory.init()
   ```

## Quick Start

The simplest way to use this SDK is through the `IDaaSPamAklessCredentialFactory` factory class:

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

# 1. Initialize IDaaS Core SDK
IDaaSCredentialProviderFactory.init()

# 2. Create an AWS credentials provider
provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
)

# 3. Resolve STS credentials
credentials = provider.resolve_credentials()
print(f"STS expiration {credentials.expiration}")
```

## Usage Examples

Examples that create a boto3 session require Python 3.10 or newer and the `[boto3]` extra.

### Amazon S3

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

# Initialize
IDaaSCredentialProviderFactory.init()

# Create credentials provider
provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
)

# Create boto3 session and S3 client
session = provider.get_boto3_session(region_name="us-east-1")
s3 = session.client("s3")

# List buckets
response = s3.list_buckets()
for bucket in response["Buckets"]:
    print(f"  {bucket['Name']} (created: {bucket['CreationDate']})")
```

### Amazon DynamoDB

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

# Initialize
IDaaSCredentialProviderFactory.init()

# Create credentials provider
provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
)

# Create boto3 session and DynamoDB client
session = provider.get_boto3_session(region_name="us-east-1")
dynamodb = session.client("dynamodb")

# List tables
response = dynamodb.list_tables()
for table in response["TableNames"]:
    print(f"  Table: {table}")
```

### Using resolve_credentials() Directly

For scenarios where you need raw credentials without boto3:

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

IDaaSCredentialProviderFactory.init()

provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
)

# Get raw credentials
creds = provider.resolve_credentials()
print(f"STS credentials obtained {bool(creds.access_key_id)}")
print(f"Expiration: {creds.expiration}")
```

### Using Context Manager

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

IDaaSCredentialProviderFactory.init()

with IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
) as provider:
    session = provider.get_boto3_session(region_name="us-east-1")
    s3 = session.client("s3")
    print(s3.list_buckets())
```

### Advanced Configuration

The factory inherits Core HTTP settings when it obtains the endpoint, instance ID, or token provider from Core. You can also pass `http_configuration` to either the factory or the provider with `use_https_proxy=True` and `https_proxy` to route PAM HTTPS requests through a proxy. To configure the proxy through the environment, set `IDAAS_USE_HTTPS_PROXY=true` and `HTTPS_PROXY` before creating the client. Providers created through the factory reuse the default Core client’s resolved proxy route. Each provider reuses its connection pool across refreshes. Explicit provider timeouts override the corresponding configured values and use milliseconds.

With a custom Core transport, the factory creates the PAM client from Core configuration and may read the proxy environment again at provider creation. Pass explicit proxy settings for a fixed route. The required Core revision bypasses proxies for instance metadata and does not apply the general `NO_PROXY` list. The factory also inherits the TLS certificate verification setting. Keep verification enabled in production.

If you need to customize the endpoint, timeouts, or provide your own IDaaS Access Token provider, use the constructor directly:

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAwsCredentialsProvider

IDaaSCredentialProviderFactory.init()
oidc_token_provider = IDaaSCredentialProviderFactory.get_idaas_credential_provider_by_scope(
    "urn:cloud:idaas:pam|.all",
)

provider = IDaaSPamAwsCredentialsProvider(
    developer_api_endpoint="https://your-pam-endpoint.example.com",
    idaas_instance_id="your-instance-id",
    oidc_token_provider=oidc_token_provider,
    role_arn="your-role-arn",
    connect_timeout=3000,
    read_timeout=8000,
)
```

### Credential deadlines

Credential resolution and boto3 signing check the earliest trusted deadline. An expired credential raises `ExpiredCredential`; malformed deadlines raise `InvalidExpiration`. Account for both codes in retry logic. Omitting `accessCredentialExpiresAt` allows the STS expiration to govern. An explicit JSON null is invalid. A supplied `expiredTime` also caps the credential lifetime. Only identifier-like upstream business codes and three-digit HTTP error codes are retained. Other values fall back to a safe category or HTTP status. Use the request ID to correlate logs. The factory inherits Core TLS certificate verification settings, so check production configuration when upgrading.

## Credential refresh and identity changes

### Upgrading to 0.0.6b0

Use `cloud-idaas-core>=0.0.10b0`. A validated PAM `error_code` such as `ThrottlingException` can replace the fallback `HTTP_400`. For HTTP checks use `status_code` or inspect the cause (`ClientException` for 4xx, `ServerException` for 5xx). A POP 200 with `code=401` and no role credential maps to a 401 client error. Log the available `request_id`, including values from `X-IDaaS-Request-Id`.

Import `classify_error` from `cloud_idaas.core` and pass the caught exception to inspect `kind`, `is_throttling` and `is_retryable`. A 400 `ThrottlingException` is throttling. A 400 `IDPCommunicationError` is transient and does not trigger the STS throttling retries.

- **First fetch or expired STS credential.** Concurrent callers share a refresh. Only throttling triggers up to three retries. The 2-second budget limits scheduled backoffs. A late wake-up counts against future waits. The scheduled retry still runs if the 3500 ms budget (including network time) and caller deadline allow it. An in-flight request keeps its original timeout and can still succeed later. Avoid adding HTTP retries.
- **Renewal.** There are no blocking retries while the credential is valid. Ordinary failures, including HTTP 401/403, preserve it. After failed prefetch, both modes can use it until the stale threshold. From that threshold, only `LENIENT` (default) can fall back on failure or during cooldown. Set the provider's `stale_value_behavior` to `StaleValueBehavior.STRICT` to receive the error.
- **Cooldown.** A failed first fetch has no local cooldown. Failed renewals use 1, 2, 4, 8 and then 10 seconds plus up to 20% jitter. Expiry resets the local delay once, preserving eligible `Retry-After` limits of up to 60 seconds. The first unrestricted call refreshes immediately. If it fails, cooldown restarts at 1 second. No requests run during cooldown and neither mode returns expired credentials.

### Changing identity

With Core 0.0.10b0, changing `role_arn` or replacing `oidc_token_provider` clears the prior identity's STS cache and cooldown. Subsequent access fetches credentials for the new identity. Callers retain previously returned STS snapshots, subject to their original expiration and cloud permissions.

With the default transport, PAM response-body timeouts can report `ReadTimeOut`. The diagnostics can also retain the HTTP status and request ID when available.

## API Reference

### IDaaSPamAklessCredentialFactory

Factory class providing a static method to create credential providers. Automatically reads configuration from the Core SDK.

| Method | Return Type | Description |
|--------|-------------|-------------|
| `get_aws_credentials_provider(role_arn)` | `IDaaSPamAwsCredentialsProvider` | Creates a provider using Core SDK Factory configuration |

### IDaaSPamAwsCredentialsProvider

Core credentials provider. Obtains AWS STS temporary credentials from the PAM Developer API using an IDaaS Access Token, with automatic caching and refresh.

#### Constructor Parameters

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| developer_api_endpoint | str | Yes | - | PAM Developer API endpoint |
| idaas_instance_id | str | Yes | - | IDaaS instance ID |
| oidc_token_provider | OidcTokenProvider | Yes | - | Provides an IDaaS Access Token authorized for the PAM scope |
| role_arn | str | Yes | - | Cloud Account Role ARN |
| connect_timeout | int | No | 5000 | Connection timeout in milliseconds |
| read_timeout | int | No | 10000 | Read timeout in milliseconds |
| duration_seconds | int | No | PAM default | Requested STS validity in seconds (900–43200) |
| async_credential_update_enabled | bool | No | True | Run prefetch in the background |

#### Methods

| Method | Return Type | Description |
|--------|-------------|-------------|
| `resolve_credentials()` | `AwsSessionCredentials` | Returns cached credentials (includes `access_key_id`, `secret_access_key`, `session_token`, `expiration`) and refreshes on access when eligible |
| `get_boto3_session(**kwargs)` | `boto3.Session` | Creates a boto3 session whose clients refresh PAM credentials |
| `close()` | None | Stops credential delivery and admission of new PAM requests. In-flight requests can finish. Borrowed credential sources remain caller-owned. |

### AwsSessionCredentials

Frozen dataclass returned by `resolve_credentials()`.

| Field | Type | Description |
|-------|------|-------------|
| `access_key_id` | str | AWS STS Access Key ID |
| `secret_access_key` | str | AWS STS Secret Access Key |
| `session_token` | str | AWS STS Session Token |
| `expiration` | Optional[datetime] | Credential expiration time (UTC) |

## Support and Feedback

- **Email**: cloudidaas@list.alibaba-inc.com
- **Issues**: Please submit an Issue for questions or suggestions

## Maintainers

See [Releasing](RELEASING.md) for the GitHub and PyPI release steps.

## License

This project is licensed under the [Apache License 2.0](LICENSE).
