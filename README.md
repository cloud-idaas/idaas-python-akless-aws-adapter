# cloud-idaas-akless-aws-adapter

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://pypi.org/project/cloud-idaas-akless-aws-adapter/)
[![Version](https://img.shields.io/badge/version-0.0.3b0-blue)](https://pypi.org/project/cloud-idaas-akless-aws-adapter/)

[简体中文](README_zh.md) | English

Python SDK for IDaaS (Identity as a Service) AKless AWS Adapter — Enables AK-free authentication for AWS services using IDaaS PAM (Privileged Access Management) to obtain AWS STS temporary credentials.

## STS session duration

This adapter requires `cloud-idaas-core` 0.0.7b0 or later. To run prefetch on the calling thread, pass `async_credential_update_enabled=False` to the provider or factory.

The provider constructor and credential factory methods accept the optional keyword `duration_seconds` (900 to 43200). Omitting it leaves the requested duration up to PAM. The provider uses the expiration returned by PAM to start background prefetch at two thirds of the remaining lifetime and synchronous refresh at four fifths.

## How It Works

```
┌──────────┐    OIDC Token    ┌──────────────┐   AWS STS Credentials   ┌─────────────┐
│  IDaaS   │ ──────────────►  │  PAM          │ ──────────────────────► │  AWS        │
│  Core    │                  │  Developer    │   (accessKeyId,         │  Service    │
│  SDK     │                  │  API          │    secretAccessKey,     │  (S3, etc.) │
└──────────┘                  └──────────────┘    sessionToken)         └─────────────┘
```

1. The IDaaS Core SDK obtains an **OIDC Token** via machine-to-machine authentication
2. This adapter sends the OIDC Token to the **PAM Developer API** to obtain AWS STS temporary credentials
3. The temporary credentials are used to authenticate with **AWS services** (S3, DynamoDB, Lambda, EC2, SQS, etc.)
4. Credentials are **automatically cached and refreshed** before expiration

## Features

- **AK-free Authentication**: Eliminates the need for long-term AWS AccessKey, uses OIDC Token to obtain AWS STS temporary credentials via IDaaS PAM, reducing the risk of credential leakage
- **AWS SDK Compatible**: Provides `resolve_credentials()` and `get_boto3_session()`, can be used with all AWS service clients (S3, DynamoDB, Lambda, EC2, SQS, etc.)
- **Automatic Credential Refresh**: Built-in credential caching with stale-time and prefetch-time based automatic refresh, ensuring seamless credential rotation
- **Simple Integration**: Factory class provides one-line creation of credential providers, minimizing integration effort

## Requirements

- Python 3.9 or newer for STS credentials via `resolve_credentials()`.
- Python 3.10 or newer with the `[boto3]` extra for `get_boto3_session()` and automatic refresh in AWS clients.
- `cloud-idaas-core>=0.0.7b0`.

## Installation

```bash
# Basic installation (resolve_credentials() only)
pip install cloud-idaas-akless-aws-adapter

# With boto3 support (Python 3.10+)
pip install "cloud-idaas-akless-aws-adapter[boto3]"
```

PAM failures expose `error_code`, `request_id` and `status_code` when available. Credential values are redacted from the diagnostic message. Use `stale_value_behavior` to select the refresh policy. `LENIENT` is the default; it can reuse a cached credential only before its expiration.

## Prerequisites

This SDK depends on [cloud-idaas-core](https://pypi.org/project/cloud-idaas-core/). You need to complete the IDaaS Core SDK initialization before using this adapter.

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

If you need to customize the endpoint, timeouts, or provide your own OIDC Token provider, use the constructor directly:

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAwsCredentialsProvider

IDaaSCredentialProviderFactory.init()
oidc_token_provider = IDaaSCredentialProviderFactory.get_idaas_credential_provider()

provider = IDaaSPamAwsCredentialsProvider(
    developer_api_endpoint="https://your-pam-endpoint.example.com",
    idaas_instance_id="your-instance-id",
    oidc_token_provider=oidc_token_provider,
    role_arn="your-role-arn",
    connect_timeout=3000,
    read_timeout=8000,
)
```

## API Reference

### IDaaSPamAklessCredentialFactory

Factory class providing a static method to create credential providers. Automatically reads configuration from the Core SDK.

| Method | Return Type | Description |
|--------|-------------|-------------|
| `get_aws_credentials_provider(role_arn)` | `IDaaSPamAwsCredentialsProvider` | Creates a provider using Core SDK Factory configuration |

### IDaaSPamAwsCredentialsProvider

Core credentials provider. Obtains AWS STS temporary credentials from the PAM Developer API using an OIDC Token, with automatic caching and refresh.

#### Constructor Parameters

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| developer_api_endpoint | str | Yes | - | PAM Developer API endpoint |
| idaas_instance_id | str | Yes | - | IDaaS instance ID |
| oidc_token_provider | OidcTokenProvider | Yes | - | OIDC Token provider from Core SDK |
| role_arn | str | Yes | - | Cloud Account Role ARN |
| connect_timeout | int | No | 5000 | Connection timeout in milliseconds |
| read_timeout | int | No | 10000 | Read timeout in milliseconds |
| duration_seconds | int | No | PAM default | Requested STS validity in seconds (900–43200) |
| async_credential_update_enabled | bool | No | True | Run prefetch in the background |

#### Methods

| Method | Return Type | Description |
|--------|-------------|-------------|
| `resolve_credentials()` | `AwsSessionCredentials` | Returns cached credentials (includes `access_key_id`, `secret_access_key`, `session_token`, `expiration`), auto-refreshes if expired |
| `get_boto3_session(**kwargs)` | `boto3.Session` | Creates a boto3 session whose clients refresh PAM credentials |
| `close()` | None | Releases resources |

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
