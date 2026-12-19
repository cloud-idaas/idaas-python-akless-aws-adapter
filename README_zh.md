# cloud-idaas-akless-aws-adapter

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)
[![Development Status](https://img.shields.io/badge/status-Beta-orange)](https://pypi.org/project/cloud-idaas-akless-aws-adapter/)
[![Version](https://img.shields.io/badge/version-0.0.6b0-blue)](https://pypi.org/project/cloud-idaas-akless-aws-adapter/)

简体中文 | [English](README.md)

IDaaS（身份即服务）AKless AWS 适配器的 Python SDK —— 通过 IDaaS PAM（特权访问管理）获取 AWS STS 临时凭证，实现无 AccessKey 访问 AWS 服务。

## STS 有效期

此适配器要求 `cloud-idaas-core>=0.0.10b0`。若要在调用线程执行预取，可向 Provider 或工厂传入 `async_credential_update_enabled=False`。

Provider 构造函数和凭证工厂方法支持可选关键字参数 `duration_seconds`，范围为 900 到 43200 秒。省略该参数时，请求沿用 PAM 的默认有效期。SDK 按响应中的实际剩余寿命计算刷新点，达到 2/3 后取凭证触发后台预取，达到 4/5 后取凭证同步刷新。

## 工作原理

```
┌──────────┐ IDaaS Access Token ┌──────────────┐   AWS STS 临时凭证       ┌─────────────┐
│  IDaaS   │ ──────────────►  │  PAM          │ ──────────────────────► │  AWS        │
│  Core    │                  │  Developer    │   (accessKeyId,         │  服务       │
│  SDK     │                  │  API          │    secretAccessKey,     │  (S3 等)    │
└──────────┘                  └──────────────┘    sessionToken)         └─────────────┘
```

1. IDaaS Core SDK 通过机器对机器认证获取 **IDaaS Access Token**
2. 本适配器将 IDaaS Access Token 发送到 **PAM Developer API** 获取 AWS STS 临时凭证
3. 临时凭证用于 **AWS 服务** 认证（S3、DynamoDB、Lambda、EC2、SQS 等）
4. 凭证在过期前 **自动缓存和刷新**

## 功能特性

- **免 AK 认证**：无需长期 AWS AccessKey，使用 IDaaS Access Token 通过 IDaaS PAM 获取 AWS STS 临时凭证，降低凭证泄露风险
- **AWS SDK 兼容**：提供 `resolve_credentials()` 和 `get_boto3_session()` 方法，可配合所有 AWS 服务客户端使用（S3、DynamoDB、Lambda、EC2、SQS 等）
- **自动凭证刷新**：内置凭证缓存，基于过期时间自动刷新（支持 staleTime 和 prefetchTime 机制），确保凭证无缝轮转
- **简单集成**：工厂类提供一行代码创建凭证提供器，最大程度降低集成成本

## 环境要求

- Python 3.9 及以上支持通过 `resolve_credentials()` 获取 STS 临时凭据。
- `get_boto3_session()` 和 AWS 客户端凭据自动轮转需要 Python 3.10 及以上，并安装 `[boto3]` 扩展。
- 依赖 `cloud-idaas-core>=0.0.10b0`。

## 安装

```bash
# 基础安装（仅 resolve_credentials()）
pip install cloud-idaas-akless-aws-adapter

# 包含 boto3 支持（Python 3.10 及以上）
pip install "cloud-idaas-akless-aws-adapter[boto3]"
```

PAM 异常保留可用的 `error_code`、`request_id` 和 `status_code`，并对消息中的凭据脱敏。可通过 `stale_value_behavior` 设置刷新策略，默认 `LENIENT`，仅在凭据仍有效时允许复用缓存。

## 前置准备

本适配器依赖 [cloud-idaas-core](https://pypi.org/project/cloud-idaas-core/)。按下文使用 Core 工厂的默认配置时，需要先初始化 Core。直接构造 Provider 时可显式传入 PAM 端点、实例 ID 和凭据源。

1. 安装并配置 `cloud-idaas-core`，详情参见 [cloud-idaas-core README](https://github.com/cloud-idaas/idaas-python-core-sdk/blob/main/README_zh.md)。

2. 在配置文件中，将 `scope` 设置为 IDaaS PAM 内置 scope：

   ```json
   {
       "scope": "urn:cloud:idaas:pam|.all"
   }
   ```

3. 完成 IDaaS Core SDK 初始化：

   ```python
   from cloud_idaas.core import IDaaSCredentialProviderFactory

   IDaaSCredentialProviderFactory.init()
   ```

## 快速开始

最简单的使用方式是通过 `IDaaSPamAklessCredentialFactory` 工厂类：

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

# 1. 初始化 IDaaS Core SDK
IDaaSCredentialProviderFactory.init()

# 2. 创建 AWS 凭证提供器
provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
)

# 3. 获取 STS 临时凭据
credentials = provider.resolve_credentials()
print(f"STS 凭据到期时间 {credentials.expiration}")
```

## 使用示例

创建 boto3 Session 的示例需要 Python 3.10 及以上，并安装 `[boto3]` 扩展。

### Amazon S3

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

# 初始化
IDaaSCredentialProviderFactory.init()

# 创建凭证提供器
provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
)

# 创建 boto3 Session 和 S3 客户端
session = provider.get_boto3_session(region_name="us-east-1")
s3 = session.client("s3")

# 列出存储桶
response = s3.list_buckets()
for bucket in response["Buckets"]:
    print(f"  {bucket['Name']} (创建时间: {bucket['CreationDate']})")
```

### Amazon DynamoDB

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

# 初始化
IDaaSCredentialProviderFactory.init()

# 创建凭证提供器
provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
)

# 创建 boto3 Session 和 DynamoDB 客户端
session = provider.get_boto3_session(region_name="us-east-1")
dynamodb = session.client("dynamodb")

# 列出表
response = dynamodb.list_tables()
for table in response["TableNames"]:
    print(f"  表名: {table}")
```

### 使用 resolve_credentials() 直接获取凭证

无需 boto3 即可获取原始凭证：

```python
from cloud_idaas.core import IDaaSCredentialProviderFactory
from cloud_idaas.adapter.aws.pam import IDaaSPamAklessCredentialFactory

IDaaSCredentialProviderFactory.init()

provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
    role_arn="your-role-arn",
    duration_seconds=1800,
)

# 获取原始凭证
creds = provider.resolve_credentials()
print(f"已获取 STS 凭据 {bool(creds.access_key_id)}")
print(f"过期时间: {creds.expiration}")
```

### 使用上下文管理器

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

### 高级配置

工厂从 Core 获取端点、实例或身份源时，会同时继承 Core 的 HTTP 配置。也可以向工厂或 Provider 传入 `http_configuration`，设置 `use_https_proxy=True` 和 `https_proxy` 来指定 PAM HTTPS 请求的代理。使用环境变量时，请在创建客户端前设置 `IDAAS_USE_HTTPS_PROXY=true` 和 `HTTPS_PROXY`。通过工厂创建的 Provider 复用 Core 默认客户端已解析的代理路由。同一 Provider 的多次刷新复用连接池。显式传入 Provider 的 `connect_timeout` 或 `read_timeout` 优先于配置中的对应值，单位为毫秒。

使用自定义 Core 传输时，工厂从 Core 配置创建 PAM 客户端，可能在创建 Provider 时重新读取代理环境变量。需要固定路由时请显式传入代理配置。当前依赖的 Core 不使用通用 `NO_PROXY` 列表；实例元数据始终直连。工厂也继承 TLS 证书校验设置，生产环境请保持校验开启。

如果需要自定义端点、超时时间或使用自定义的 IDaaS Access Token 提供器，可以直接使用构造函数：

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

### 凭据有效期

`resolve_credentials()` 和 boto3 签名在取证时检查最早的有效期限。已过期会抛出 `ExpiredCredential`；期限格式错误会抛出 `InvalidExpiration`。按错误码处理重试的调用方应区分两者。省略 `accessCredentialExpiresAt` 时可以使用 STS 到期时间，显式传入 JSON null 会触发 `InvalidExpiration`。如果提供了 `expiredTime`，凭证有效期也受它限制。上游业务错误码仅保留合法标识符或三位 HTTP 错误码，其他值回退为安全分类或 HTTP 状态码，可用请求 ID 关联日志。工厂会继承 Core 的 TLS 证书校验设置，升级时请核对生产配置。

## 凭据刷新与身份切换

### 升级到 0.0.6b0

请搭配 `cloud-idaas-core>=0.0.10b0`。PAM 的 `error_code` 可能从兜底值 `HTTP_400` 变为 `ThrottlingException` 等合法服务端错误码。判断 HTTP 状态请使用 `status_code` 或查看异常链中的类型（4xx 为 `ClientException`，5xx 为 `ServerException`）。POP 返回 HTTP 200、`code=401` 且无角色凭据时，按 401 客户端错误处理。可记录 `request_id` 关联排查，包括来自 `X-IDaaS-Request-Id` 的值。

从 `cloud_idaas.core` 导入 `classify_error`，传入捕获的异常即可查看 `kind`、`is_throttling` 和 `is_retryable`。400 `ThrottlingException` 表示限流。400 `IDPCommunicationError` 属于瞬态故障，不触发 STS 限流短重试。

- **首次获取或 STS 硬过期**。并发调用共享一次刷新，仅限流时最多重试 3 次。2 秒预算限制可安排的退避。延迟唤醒会消耗后续等待额度，已安排的重试仍可在 3500 毫秒软预算（含网络耗时）和调用期限内发起。已发出的请求沿用原超时，超出软预算后返回的有效结果仍可使用。请勿在 HTTP 层叠加重试。
- **续期**。有效期内不做阻塞重试，普通失败（包括 401/403）保留有效凭据。预取失败后至 `stale` 前两种模式均可返回有效值。进入 `stale` 后，刷新失败或冷却期间只有默认的 `LENIENT` 可回退。需要此时报错可将 Provider 的 `stale_value_behavior` 设为 `StaleValueBehavior.STRICT`。
- **冷却**。首次获取失败没有本地冷却。续期失败的冷却基准依次为 1、2、4、8、10 秒，之后保持 10 秒，另加最多 20% 抖动。硬过期时仅重置一次本地冷却，保留有效的 `Retry-After` 限制（最长 60 秒）。无限制时首个调用立即刷新，失败后从 1 秒起重新冷却。冷却中不发请求，两种模式均不交付过期凭据。

### 身份切换

搭配 Core 0.0.10b0 时，修改 `role_arn` 或替换 `oidc_token_provider` 会清除旧身份的 STS 缓存和冷却状态，后续访问按新身份获取凭据。已返回的 STS 快照由调用方持有，仍受原有效期和云服务权限约束。

使用默认 HTTP 传输时，读取 PAM 响应体超时可通过异常诊断取得 `ReadTimeOut`。诊断信息还可在有相应信息时保留 HTTP 状态码和请求 ID。

## API 参考

### IDaaSPamAklessCredentialFactory

工厂类，自动从 Core SDK 读取配置。

| 方法 | 返回类型 | 描述 |
|------|----------|------|
| `get_aws_credentials_provider(role_arn)` | `IDaaSPamAwsCredentialsProvider` | 使用 Core SDK 工厂配置创建凭证提供器 |

### IDaaSPamAwsCredentialsProvider

核心凭证提供器，使用 IDaaS Access Token 从 PAM Developer API 获取 AWS STS 临时凭证，自动缓存和刷新。

#### 构造函数参数

| 参数 | 类型 | 必填 | 默认值 | 描述 |
|------|------|------|--------|------|
| developer_api_endpoint | str | 是 | - | PAM Developer API 端点 |
| idaas_instance_id | str | 是 | - | IDaaS 实例 ID |
| oidc_token_provider | OidcTokenProvider | 是 | - | 提供已获 PAM scope 授权的 IDaaS Access Token |
| role_arn | str | 是 | - | 云账号角色 ARN |
| connect_timeout | int | 否 | 5000 | 连接超时时间（毫秒） |
| read_timeout | int | 否 | 10000 | 读取超时时间（毫秒） |
| duration_seconds | int | 否 | PAM 默认值 | 请求的 STS 有效期（900–43200 秒） |
| async_credential_update_enabled | bool | 否 | True | 在后台执行预取 |

#### 方法

| 方法 | 返回类型 | 描述 |
|------|----------|------|
| `resolve_credentials()` | `AwsSessionCredentials` | 返回缓存的凭证（包含 `access_key_id`、`secret_access_key`、`session_token`、`expiration`），在具备刷新资格时按需刷新 |
| `get_boto3_session(**kwargs)` | `boto3.Session` | 创建支持 PAM 凭据自动轮转的 boto3 Session |
| `close()` | None | 停止凭据交付和新的 PAM 请求准入，已准入的请求可继续完成。借用的凭据源由调用方管理。 |

### AwsSessionCredentials

`resolve_credentials()` 返回的冻结数据类。

| 字段 | 类型 | 描述 |
|------|------|------|
| `access_key_id` | str | AWS STS Access Key ID |
| `secret_access_key` | str | AWS STS Secret Access Key |
| `session_token` | str | AWS STS Session Token |
| `expiration` | Optional[datetime] | 凭证过期时间（UTC） |

## 支持与反馈

- **邮箱**：cloudidaas@list.alibaba-inc.com
- **问题反馈**：如有问题或建议，请提交 Issue

## 维护者

GitHub 和 PyPI 的发布步骤见[发布说明](RELEASING.md)。

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 许可证授权。
