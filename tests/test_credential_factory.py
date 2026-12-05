"""Tests for IDaaSPamAklessCredentialFactory."""

from unittest.mock import MagicMock, patch

import pytest

from cloud_idaas.adapter.aws.pam.credential_factory import IDaaSPamAklessCredentialFactory
from cloud_idaas.adapter.aws.pam.credentials_provider import IDaaSPamAwsCredentialsProvider
from cloud_idaas.core.config.http_configuration import HttpConfiguration
from cloud_idaas.core.exceptions import ConfigException
from cloud_idaas.core.http.default_http_client import HttpClientFactory

FACTORY_MODULE = "cloud_idaas.adapter.aws.pam.credential_factory"


def _patch_factory_dependencies():
    """Patch IDaaSCredentialProviderFactory static methods used by the factory."""
    return [
        patch(f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_http_config", return_value=None),
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_idaas_credential_provider",
            return_value=MagicMock(),
        ),
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_developer_api_endpoint",
            return_value="https://pam.example.com",
        ),
        patch(
            f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory.get_idaas_instance_id",
            return_value="test-instance-id",
        ),
    ]


def test_factory_can_select_foreground_prefetch():
    patches = _patch_factory_dependencies()
    for patcher in patches:
        patcher.start()
    try:
        provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(
            "role", duration_seconds=3600, async_credential_update_enabled=False,
        )
        assert not provider.is_async_credential_update_enabled()
    finally:
        for patcher in patches:
            patcher.stop()


@pytest.mark.parametrize("explicit_proxy", [False, True])
def test_factory_inherits_core_transport_settings(monkeypatch, sample_sts_response_body, explicit_proxy):
    config = HttpConfiguration.from_dict({"connectTimeout": 3200, "readTimeout": 6700})
    config.user_agent = "test-aws/1"
    monkeypatch.setenv("IDAAS_USE_HTTPS_PROXY", "true")
    monkeypatch.setenv("HTTPS_PROXY", "http://env.invalid:8888")
    if explicit_proxy:
        config.use_https_proxy = True
        config.https_proxy = "http://explicit.invalid:8888"
    HttpClientFactory.configure(config)
    try:
        HttpClientFactory.get_default_http_client()
        monkeypatch.setenv("HTTPS_PROXY", "http://changed.invalid:8888")
        with patch(f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory") as core:
            core.get_http_config.return_value = config
            core.get_developer_api_endpoint.return_value = "pam.example.com"
            core.get_idaas_instance_id.return_value = "instance"
            core.get_idaas_credential_provider.return_value.get_oidc_token.return_value = "example-oidc"
            provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider("role")
    finally:
        HttpClientFactory.reset()
    assert (provider.connect_timeout, provider.read_timeout) == (3200, 6700)
    proxy = provider._http_client._get_http("https://pam.example.com")
    assert proxy.proxy.host == ("explicit.invalid" if explicit_proxy else "env.invalid")
    assert provider._http_client._get_http("https://other.example.com") is proxy
    assert provider._http_client._get_http("http://169.254.169.254") is provider._http_client._http
    result = MagicMock(status=200, data=sample_sts_response_body.encode(), headers={})
    with patch.object(proxy, "request", return_value=result) as send:
        credential = provider.resolve_credentials()
        assert provider.resolve_credentials() is credential
    send.assert_called_once()
    assert send.call_args.kwargs["headers"]["User-Agent"] == "test-aws/1"


def test_explicit_timeouts_override_config_without_changing_it():
    config = HttpConfiguration.from_dict({"connectTimeout": 3600, "readTimeout": 7500})
    provider = IDaaSPamAwsCredentialsProvider(
        developer_api_endpoint="pam.example.com",
        idaas_instance_id="instance",
        oidc_token_provider=MagicMock(),
        role_arn="role",
        http_configuration=config,
        connect_timeout=2500,
    )
    assert (provider.connect_timeout, provider.read_timeout) == (2500, 7500)
    assert config.connect_timeout == 3600


def test_factory_propagates_http_configuration_failure():
    with patch(f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory") as core:
        core.get_http_config.side_effect = ConfigException("InvalidHttpConfiguration", "invalid value")
        with pytest.raises(ConfigException, match="InvalidHttpConfiguration"):
            IDaaSPamAklessCredentialFactory.get_aws_credentials_provider("role")


class TestCredentialFactory:
    """Tests for factory method return types."""

    def test_get_aws_credentials_provider_returns_correct_type(self):
        patches = _patch_factory_dependencies()
        for patcher in patches:
            patcher.start()
        try:
            provider = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider(role_arn="test-role-arn")
            assert isinstance(provider, IDaaSPamAwsCredentialsProvider)
        finally:
            for patcher in patches:
                patcher.stop()


def test_direct_core_snapshot_and_explicit_provider_override(monkeypatch):
    monkeypatch.setenv("IDAAS_USE_HTTPS_PROXY", "false")
    config = HttpConfiguration.from_dict({"connectTimeout": 4000})
    HttpClientFactory.configure(config)
    try:
        HttpClientFactory.get_default_http_client()
        monkeypatch.setenv("IDAAS_USE_HTTPS_PROXY", "true")
        monkeypatch.setenv("HTTPS_PROXY", "http://changed.invalid:8888")
        with patch(f"{FACTORY_MODULE}.IDaaSCredentialProviderFactory") as core:
            core.get_http_config.return_value = config
            core.get_developer_api_endpoint.return_value = "pam.example.com"
            core.get_idaas_instance_id.return_value = "instance"
            create = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider
            with create("role") as inherited:
                client = inherited._http_client
                assert client._get_http("https://pam.example.com") is client._http
            explicit = HttpConfiguration.from_dict({"useHttpsProxy": True, "httpsProxy": "http://override.invalid:8888"})
            with create("role", http_configuration=explicit) as overridden:
                assert overridden._http_client._get_http("https://pam.example.com").proxy.host == "override.invalid"
    finally:
        HttpClientFactory.reset()
