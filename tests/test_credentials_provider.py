"""Tests for IDaaSPamAwsCredentialsProvider."""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlsplit

import pytest

from cloud_idaas.adapter.aws.pam.credentials_provider import IDaaSPamAwsCredentialsProvider
from cloud_idaas.core import ClientException, CredentialException, ServerException
from cloud_idaas.core.http.http_response import HttpResponse
from tests.conftest import (
    SAMPLE_ACCESS_KEY_ID,
    SAMPLE_EXPIRATION_DATETIME,
    SAMPLE_EXPIRATION_STR,
    SAMPLE_OIDC_TOKEN,
    SAMPLE_SECRET_ACCESS_KEY,
    SAMPLE_SESSION_TOKEN,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_provider(
    *,
    oidc_token_provider=None,
    developer_api_endpoint="https://pam.example.com",
    idaas_instance_id="test-instance-id",
    role_arn="test-role-external-id",
    connect_timeout=None,
    read_timeout=None,
    duration_seconds=None,
):
    """Create a provider with sensible defaults for testing."""
    if oidc_token_provider is None:
        oidc_token_provider = MagicMock()
        oidc_token_provider.get_oidc_token.return_value = SAMPLE_OIDC_TOKEN
    return IDaaSPamAwsCredentialsProvider(
        developer_api_endpoint=developer_api_endpoint,
        idaas_instance_id=idaas_instance_id,
        oidc_token_provider=oidc_token_provider,
        role_arn=role_arn,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        duration_seconds=duration_seconds,
    )


def _make_http_response(status_code: int, body: str) -> HttpResponse:
    """Create an HttpResponse with the given status code and body."""
    return HttpResponse(status_code=status_code, body=body)


# ===========================================================================
# __init__ parameter validation tests
# ===========================================================================


@pytest.mark.parametrize("duration", [None, 900, 3600, 43200])
def test_duration_query(duration, sample_sts_response):
    provider = _build_provider(duration_seconds=duration)
    assert provider.is_async_credential_update_enabled()
    client = MagicMock()
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    provider._get_new_session_credentials(client)
    query = parse_qs(urlsplit(client.send.call_args.args[0].url).query)
    assert query["cloudAccountRoleExternalId"] == [provider.role_arn]
    assert query.get("durationSeconds") == (None if duration is None else [str(duration)])


@pytest.mark.parametrize("duration", [899, 43201, True, 900.5, "900"])
def test_invalid_duration(duration):
    with pytest.raises(ValueError, match="Session duration"):
        _build_provider(duration_seconds=duration)


def test_already_expired_pam_response_is_rejected(sample_sts_response):
    provider = _build_provider()
    sample_sts_response["cloudAccountRoleAccessCredential"]["awsStsToken"]["expiration"] = "2000-01-01T00:00:00Z"
    client = MagicMock()
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    with pytest.raises(CredentialException, match="expired") as caught:
        provider._get_new_session_credentials(client)
    assert caught.value.error_code == "ExpiredCredential"
    assert provider.expiration is None


def test_envelope_expiry_drives_all_refresh_points(sample_sts_response):
    provider = _build_provider()
    now = datetime.now(timezone.utc)
    earlier = int((now + timedelta(minutes=15)).timestamp())
    sample_sts_response["cloudAccountRoleAccessCredential"]["accessCredentialExpiresAt"] = earlier
    client = MagicMock()
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    result = provider._get_new_session_credentials(client)
    expected = datetime.fromtimestamp(earlier, timezone.utc)
    assert result.expires_at == expected
    assert provider.expiration is None  # A fetch alone has not committed a credential.
    # Both points derive from the envelope even though the vendor timestamp is years away.
    assert abs(result.prefetch_time - (expected - (expected - now) / 3)) < timedelta(seconds=1)
    assert abs(result.stale_time - (expected - (expected - now) / 5)) < timedelta(seconds=1)


class TestCredentialsProviderInit:
    """Tests for __init__ parameter validation and defaults."""

    def test_empty_developer_api_endpoint_raises_value_error(self):
        with pytest.raises(ValueError, match="developer_api_endpoint"):
            _build_provider(developer_api_endpoint="")

    def test_empty_idaas_instance_id_raises_value_error(self):
        with pytest.raises(ValueError, match="idaas_instance_id"):
            _build_provider(idaas_instance_id="")

    def test_none_oidc_token_provider_raises_value_error(self):
        with pytest.raises(ValueError, match="oidc_token_provider"):
            IDaaSPamAwsCredentialsProvider(
                developer_api_endpoint="https://pam.example.com",
                idaas_instance_id="test-instance-id",
                oidc_token_provider=None,
                role_arn="test-role",
            )

    def test_empty_role_arn_raises_value_error(self):
        with pytest.raises(ValueError, match="role_arn"):
            _build_provider(role_arn="")

    def test_default_connect_timeout(self):
        provider = _build_provider()
        assert provider.connect_timeout == 5000

    def test_default_read_timeout(self):
        provider = _build_provider()
        assert provider.read_timeout == 10000

    def test_custom_timeouts(self):
        provider = _build_provider(connect_timeout=3000, read_timeout=6000)
        assert provider.connect_timeout == 3000
        assert provider.read_timeout == 6000

    def test_developer_api_path_contains_instance_id(self):
        provider = _build_provider(idaas_instance_id="my-instance")
        assert "my-instance" in provider.developer_api_path

    def test_endpoint_is_preserved(self):
        provider = _build_provider(developer_api_endpoint="https://pam.example.com")
        assert provider.developer_api_endpoint == "https://pam.example.com"

    def test_endpoint_without_protocol_preserved(self):
        provider = _build_provider(developer_api_endpoint="pam.example.com")
        assert provider.developer_api_endpoint == "pam.example.com"


# ===========================================================================
# _get_new_session_credentials success path tests
# ===========================================================================


class TestCredentialsProviderSuccessPath:
    """Tests for successful AWS STS credential retrieval."""

    def test_successful_credential_retrieval(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(sample_sts_response))

        result = provider._get_new_session_credentials(mock_client)

        credential = result.value
        assert credential.access_key_id == SAMPLE_ACCESS_KEY_ID
        assert credential.secret_access_key == SAMPLE_SECRET_ACCESS_KEY
        assert credential.session_token == SAMPLE_SESSION_TOKEN

    def test_stale_and_prefetch_times_are_before_expiration(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(sample_sts_response))

        result = provider._get_new_session_credentials(mock_client)

        # staleTime = expiration - expiresIn/5 (4/5 of lifetime)
        # prefetchTime = expiration - expiresIn/3 (2/3 of lifetime)
        assert result.stale_time < SAMPLE_EXPIRATION_DATETIME
        assert result.prefetch_time < result.stale_time
        assert result.prefetch_time is not None

    def test_oidc_token_is_sent_in_authorization_header(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(sample_sts_response))

        provider._get_new_session_credentials(mock_client)

        sent_request = mock_client.send.call_args[0][0]
        auth_header = sent_request.headers.get("Authorization", [""])[0]
        assert SAMPLE_OIDC_TOKEN in auth_header
        assert auth_header.startswith("Bearer ")

    def test_request_url_contains_instance_id(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(
            oidc_token_provider=mock_oidc_token_provider,
            idaas_instance_id="inst-123",
        )
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(sample_sts_response))

        provider._get_new_session_credentials(mock_client)

        sent_request = mock_client.send.call_args[0][0]
        assert "inst-123" in sent_request.url


# ===========================================================================
# _get_new_session_credentials error path tests
# ===========================================================================


class TestCredentialsProviderErrorPaths:
    """Tests for error handling in credential retrieval."""

    def test_non_json_response_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, "not-valid-json")

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_http_error_status_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(403, "Forbidden")

        with pytest.raises(ClientException, match="403"):
            provider._get_new_session_credentials(mock_client)

    def test_http_500_error_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(500, "Internal Server Error")

        with pytest.raises(ServerException, match="500"):
            provider._get_new_session_credentials(mock_client)

    def test_missing_top_level_key_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps({"someOtherKey": {}}))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_sts_token_key_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        response_data = {"cloudAccountRoleAccessCredential": {"otherField": "value"}}
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(response_data))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_access_key_id_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        response_data = {
            "cloudAccountRoleAccessCredential": {
                "awsStsToken": {
                    "secretAccessKey": "secret",
                    "sessionToken": "token",
                    "expiration": SAMPLE_EXPIRATION_STR,
                }
            }
        }
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(response_data))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_secret_access_key_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        response_data = {
            "cloudAccountRoleAccessCredential": {
                "awsStsToken": {
                    "accessKeyId": "key-id",
                    "sessionToken": "token",
                    "expiration": SAMPLE_EXPIRATION_STR,
                }
            }
        }
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(response_data))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_missing_session_token_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        response_data = {
            "cloudAccountRoleAccessCredential": {
                "awsStsToken": {
                    "accessKeyId": "key-id",
                    "secretAccessKey": "secret",
                    "expiration": SAMPLE_EXPIRATION_STR,
                }
            }
        }
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(response_data))

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_empty_response_body_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, "")

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)

    def test_null_response_map_raises_credential_exception(self, mock_oidc_token_provider):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, "null")

        with pytest.raises(CredentialException):
            provider._get_new_session_credentials(mock_client)


# ===========================================================================
# Provider properties tests
# ===========================================================================


class TestCredentialsProviderProperties:
    """Tests for provider property accessors."""

    def test_provider_name_returns_oidc_role_arn(self):
        provider = _build_provider()
        assert provider.provider_name == "oidc_role_arn"

    def test_oidc_token_updated_after_retrieval(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(sample_sts_response))

        assert provider.oidc_token is None
        cache = provider.get_cached_result_supplier()
        cache._value_supplier = lambda: provider._get_new_session_credentials(mock_client)
        provider.resolve_credentials()
        assert provider.oidc_token == SAMPLE_OIDC_TOKEN

    def test_expiration_updated_after_retrieval(self, mock_oidc_token_provider, sample_sts_response):
        provider = _build_provider(oidc_token_provider=mock_oidc_token_provider)
        mock_client = MagicMock()
        mock_client.send.return_value = _make_http_response(200, json.dumps(sample_sts_response))

        assert provider.expiration is None
        cache = provider.get_cached_result_supplier()
        cache._value_supplier = lambda: provider._get_new_session_credentials(mock_client)
        provider.resolve_credentials()
        assert provider.expiration == SAMPLE_EXPIRATION_DATETIME

    def test_close_does_not_raise(self):
        provider = _build_provider()
        provider.close()


def test_plain_text_gateway_error_preserves_metadata_without_body(monkeypatch):
    from cloud_idaas.adapter.aws.pam._pam_response import PamHttpClient

    provider = _build_provider()
    client = PamHttpClient()
    raw_response = MagicMock(
        status=502,
        headers={"X-Acs-RequestId": "req-text-failure", "Content-Type": "text/plain; charset=utf-8"},
        data=b"synthetic opaque response",
    )
    monkeypatch.setattr(client._http, "request", MagicMock(return_value=raw_response))
    provider._http_client = client

    with pytest.raises(ServerException) as caught:
        provider.resolve_credentials()

    error = caught.value
    assert (error.status_code, error.error_code, error.request_id) == (
        502,
        "HTTP_502",
        "req-text-failure",
    )
    assert "synthetic opaque response" not in str(error)
    assert error.cause is error.__cause__
    assert error.__context__ is None


@pytest.mark.parametrize("status,exception_type", [(403, ClientException), (503, ServerException)])
def test_public_error_preserves_service_diagnostics(status, exception_type, monkeypatch):
    from cloud_idaas.adapter.aws.pam._pam_response import PamHttpClient

    provider = _build_provider()
    client = PamHttpClient()
    raw_response = MagicMock(
        status=status,
        headers={"X-Acs-RequestId": "req-role-failure"},
        data=json.dumps(
            {
                "errorCode": "RoleUnavailable",
                "errorDescription": "Cloud role temporarily unavailable, tmpSecretKey=offline-example",
            }
        ).encode(),
    )
    monkeypatch.setattr(client._http, "request", MagicMock(return_value=raw_response))
    provider._http_client = client
    with pytest.raises(exception_type) as caught:
        provider.resolve_credentials()
    error = caught.value
    assert (error.status_code, error.error_code, error.request_id) == (
        status,
        "RoleUnavailable",
        "req-role-failure",
    )
    assert "Cloud role temporarily unavailable" in error.error_message
    assert "offline-example" not in error.error_message
    assert error.cause is error.__cause__
    assert error.__context__ is None


def test_invalid_credential_keeps_body_request_id_and_omits_response(sample_sts_response):
    provider = _build_provider()
    client = MagicMock()
    sample_sts_response["requestId"] = "req-invalid-credential"
    credential = sample_sts_response["cloudAccountRoleAccessCredential"]
    vendor_sts = next(value for value in credential.values() if isinstance(value, dict))
    vendor_sts["expiration"] = "invalid"
    vendor_sts["extra"] = "offline-private-response"
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    with pytest.raises(CredentialException) as caught:
        provider._get_new_session_credentials(client)
    error = caught.value
    assert (error.status_code, error.error_code, error.request_id) == (
        200,
        "InvalidExpiration",
        "req-invalid-credential",
    )
    assert "offline-private-response" not in str(error)


def test_factory_accepts_explicit_config_and_strict_refresh(monkeypatch):
    from cloud_idaas.adapter.aws.pam.credential_factory import IDaaSPamAklessCredentialFactory
    from cloud_idaas.core import IDaaSCredentialProviderFactory
    from cloud_idaas.core.cache import StaleValueBehavior

    factory_reads = MagicMock(side_effect=AssertionError("unexpected use of global configuration"))
    for getter in ("get_developer_api_endpoint", "get_idaas_instance_id", "get_idaas_credential_provider"):
        monkeypatch.setattr(IDaaSCredentialProviderFactory, getter, factory_reads)
    source = MagicMock()
    create = IDaaSPamAklessCredentialFactory.get_aws_credentials_provider
    with pytest.raises(ValueError, match="HTTPS"):
        create(
            "role",
            developer_api_endpoint="http://pam.example.com",
            idaas_instance_id="test-instance",
            oidc_token_provider=source,
        )
    provider = create(
        "role",
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance",
        oidc_token_provider=source,
        stale_value_behavior=StaleValueBehavior.STRICT,
    )
    supplier = provider.get_cached_result_supplier()
    assert supplier._stale_value_behavior is StaleValueBehavior.STRICT
    assert supplier._share_refresh
    factory_reads.assert_not_called()
    source.get_oidc_token.assert_not_called()


def test_concurrent_refresh_failure_is_shared_with_diagnostics(monkeypatch):
    _refresh_coordinator = pytest.importorskip("cloud_idaas.core.cache._refresh_coordinator")
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from cloud_idaas.core import CacheException

    entered = Event()
    joined = Event()
    actual_wait = _refresh_coordinator.wait
    source_failure = ServerException("PamUnavailable", "PAM temporarily unavailable", "request-concurrent", 503)

    def tracked_wait(*args, **kwargs):
        joined.set()
        return actual_wait(*args, **kwargs)

    def refresh():
        entered.set()
        if not joined.wait(5):
            raise AssertionError("the second caller did not join the refresh")
        raise CacheException(cause=source_failure)

    monkeypatch.setattr(_refresh_coordinator, "wait", tracked_wait)
    with _build_provider() as provider:
        supplier = provider.get_cached_result_supplier()
        supplier._value_supplier = MagicMock(side_effect=refresh)
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(provider.resolve_credentials)
            assert entered.wait(5)
            second = executor.submit(provider.resolve_credentials)
            results = [call.exception(timeout=5) for call in (first, second)]
        supplier._value_supplier.assert_called_once()
    assert results[0] is not results[1]
    for error in results:
        assert isinstance(error, ServerException)
        assert (error.status_code, error.error_code, error.request_id) == (503, "PamUnavailable", "request-concurrent")
        assert error.cause is error.__cause__
        assert error.__context__ is None


@pytest.mark.parametrize(
    "code,expected",
    [("<html>Bad Gateway</html>", "HTTP_502"), (502, "502"), ("Role.Error-1", "Role.Error-1")],
)
def test_public_error_code_and_request_id_have_separate_validation(code, expected):
    provider = _build_provider()
    provider._http_client = MagicMock()
    provider._http_client.send.return_value = HttpResponse(502, json.dumps({"Code": code, "requestId": "reqpre_abc"}))
    with pytest.raises(ServerException) as caught:
        provider.resolve_credentials()
    assert (caught.value.error_code, caught.value.request_id) == (expected, "reqpre_abc")


def test_aws_adapter_sends_own_primary_user_agent_with_and_without_http_config(sample_sts_response):
    from cloud_idaas.core.config.http_configuration import HttpConfiguration
    from cloud_idaas.core.config.user_agent_config import UserAgentConfig

    adapter = "/".join(UserAgentConfig.component("idaas-python-akless-aws-adapter", "cloud-idaas-akless-aws-adapter"))
    core = "/".join(UserAgentConfig.component("idaas-python-core-sdk", "cloud-idaas-core"))

    default_provider = _build_provider()
    client = MagicMock()
    client.send.return_value = MagicMock(status_code=200, body=json.dumps(sample_sts_response))
    default_provider._get_new_session_credentials(client)
    default_ua = client.send.call_args.args[0].headers["User-Agent"][0]
    assert default_ua.startswith(f"{adapter} {core} Python/")
    assert "OS(" in default_ua

    cfg = HttpConfiguration.from_dict({"userAgentApplicationName": "aws-app"})
    oidc = MagicMock()
    oidc.get_oidc_token.return_value = SAMPLE_OIDC_TOKEN
    configured_provider = IDaaSPamAwsCredentialsProvider(
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance-id",
        oidc_token_provider=oidc,
        role_arn="test-role-external-id",
        http_configuration=cfg,
    )
    configured_provider._get_new_session_credentials(client)
    configured_ua = client.send.call_args.args[0].headers["User-Agent"][0]
    assert configured_ua.startswith(f"{adapter} {core} Python/")
    assert "app/aws-app" in configured_ua
