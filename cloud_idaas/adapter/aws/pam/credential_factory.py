"""IDaaS PAM AKless credential factory for AWS.

Provides a convenient static factory method to create AWS credentials providers
with a single call.
"""

from typing import Optional

from cloud_idaas.adapter.aws.pam.credentials_provider import IDaaSPamAwsCredentialsProvider
from cloud_idaas.core.cache import StaleValueBehavior
from cloud_idaas.core.config.http_configuration import HttpConfiguration
from cloud_idaas.core.factory.idaas_credential_provider_factory import IDaaSCredentialProviderFactory
from cloud_idaas.core.http.default_http_client import HttpClientFactory
from cloud_idaas.core.provider.oidc_token_provider import OidcTokenProvider


class IDaaSPamAklessCredentialFactory:
    """Create AWS credential providers with optional Core SDK defaults."""

    @staticmethod
    def get_aws_credentials_provider(
        role_arn: str,
        *,
        duration_seconds: Optional[int] = None,
        async_credential_update_enabled: bool = True,
        stale_value_behavior: StaleValueBehavior = StaleValueBehavior.LENIENT,
        developer_api_endpoint: Optional[str] = None,
        idaas_instance_id: Optional[str] = None,
        oidc_token_provider: Optional[OidcTokenProvider] = None,
        http_configuration: Optional[HttpConfiguration] = None,
    ) -> IDaaSPamAwsCredentialsProvider:
        """Create an AWS credentials provider for the given cloud role ARN.

        Omitted endpoint, instance ID, and token provider come from the
        initialized Core SDK factory. Omitting the requested STS duration uses
        the PAM default. Set ``async_credential_update_enabled=False`` to run
        prefetch on the calling thread and use ``stale_value_behavior`` to control
        cache reuse after a refresh failure.
        """
        # 使用 Core 默认身份时继承同一套网络配置。全显式构造可独立于 Core 工厂使用。
        uses_core = developer_api_endpoint is None or idaas_instance_id is None or oidc_token_provider is None
        if developer_api_endpoint is None:
            developer_api_endpoint = IDaaSCredentialProviderFactory.get_developer_api_endpoint()
        if idaas_instance_id is None:
            idaas_instance_id = IDaaSCredentialProviderFactory.get_idaas_instance_id()
        if oidc_token_provider is None:
            oidc_token_provider = IDaaSCredentialProviderFactory.get_idaas_credential_provider()
        proxy_configuration = None
        if uses_core and http_configuration is None:
            http_configuration = IDaaSCredentialProviderFactory.get_http_config()
            # 与 Core 默认客户端复用同一次解析的代理路由，避免环境变化导致两段请求出口不同。
            proxy_configuration = HttpClientFactory.get_proxy_configuration()
        return IDaaSPamAwsCredentialsProvider(
            oidc_token_provider=oidc_token_provider,
            developer_api_endpoint=developer_api_endpoint,
            idaas_instance_id=idaas_instance_id,
            role_arn=role_arn,
            http_configuration=http_configuration,
            _proxy_configuration=proxy_configuration,
            duration_seconds=duration_seconds,
            async_credential_update_enabled=async_credential_update_enabled,
            stale_value_behavior=stale_value_behavior,
        )
