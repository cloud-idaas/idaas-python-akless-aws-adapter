"""Public credential resolution and untrusted PAM response regressions."""

import json
import traceback
from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from cloud_idaas.adapter.aws.pam._pam_response import get_cached_credential
from cloud_idaas.adapter.aws.pam.credentials_provider import AwsSessionCredentials
from cloud_idaas.core import (
    CacheException,
    ConcurrentOperationException,
    CredentialException,
    HttpException,
    IDaaSException,
    ServerException,
)
from cloud_idaas.core.cache import RefreshResult
from cloud_idaas.core.http.http_response import HttpResponse
from tests.test_credentials_provider import _build_provider


def test_legacy_cache_helper_accepts_cache_without_token_reader():
    cache = MagicMock()
    assert get_cached_credential(cache) is cache.get.return_value


@pytest.mark.parametrize(
    "status, category, code",
    [(302, CredentialException, "InvalidCredentialResponse"), (503, ServerException, "HTTP_503")],
)
def test_unreadable_pam_response_retains_status_and_request_id(monkeypatch, status, category, code):
    class UnreadableResponse(HttpResponse):
        @property
        def body(self):
            raise RuntimeError("upstream detail")

    response = UnreadableResponse(status, "")
    response.headers = {"X-Request-Id": "fixture-request"}
    with _build_provider() as provider:
        monkeypatch.setattr(provider._owned_transport, "send", MagicMock(return_value=response))
        with pytest.raises(category) as caught:
            provider.resolve_credentials()

    assert (caught.value.error_code, caught.value.status_code, caught.value.request_id) == (
        code, status, "fixture-request",
    )
    assert "upstream detail" not in str(caught.value)


def test_nested_cache_failure_retains_pam_transport_diagnostics(monkeypatch):
    upstream = ServerException("UpstreamUnavailable", "PAM request failed", "fixture-request", 503)
    transport = HttpException("PAM transport failed", cause=upstream)
    wrapped = CacheException("RefreshFailed", "inner refresh failed", cause=transport)
    with _build_provider() as provider:
        cache = provider.get_cached_result_supplier()
        failure = CacheException("RefreshFailed", "outer refresh failed", cause=wrapped)
        monkeypatch.setattr(cache, "get", MagicMock(side_effect=failure))
        with pytest.raises(CredentialException) as caught:
            provider.resolve_credentials()

    assert caught.value.error_code == "PamTransportError"
    assert (caught.value.status_code, caught.value.request_id) == (503, "fixture-request")
    assert isinstance(caught.value.cause, ServerException)
    assert caught.value.cause.error_code == "UpstreamUnavailable"


def _response(provider, body, status=200):
    provider._http_client = MagicMock()
    provider._http_client.send.return_value = HttpResponse(status_code=status, body=json.dumps(body))
    return provider._http_client


@pytest.mark.parametrize(
    "endpoint, expected",
    [
        ("pam.example.com:8443", "https://pam.example.com:8443/"),
        ("pam.example.com/", "https://pam.example.com/"),
        ("  pam.example.com/  ", "https://pam.example.com/"),
        ("https://pam.example.com:8443/", "https://pam.example.com:8443/"),
    ],
)
def test_endpoint_variants_resolve_through_real_cache(endpoint, expected, sample_sts_response):
    provider = _build_provider(developer_api_endpoint=endpoint)
    client = _response(provider, sample_sts_response)
    first = provider.resolve_credentials()
    assert provider.resolve_credentials() is first
    assert client.send.call_count == 1
    assert client.send.call_args.args[0].url.startswith(expected)
    assert provider.get_cached_result_supplier()._cached_value.expires_at == first.expiration


@pytest.mark.parametrize(
    "endpoint",
    [
        " ",
        "http://pam.example.com:8080/",
        "ftp://pam.example.com",
        "\x00https://pam.example.com",
        "https://user:secret@pam.example.com",
        "https://pam.example.com/path",
        "https://pam.example.com/?secret=token",
        "https://pam.example.com/#fragment",
        "pam.example.com:invalid",
        "https://pam.example.com:",
        "https://pam.example.com:0",
        "https://pam\x80.example.com",
        "https://pam%00.example.com",
        "https://pam\\example.com",
    ],
)
def test_invalid_endpoints_rejected_before_request(endpoint):
    with pytest.raises(ValueError):
        _build_provider(developer_api_endpoint=endpoint)


@pytest.mark.parametrize("token", [None, "", "  ", 123, {}, []])
def test_oidc_requires_nonblank_string(token, sample_sts_response):
    provider = _build_provider()
    provider.oidc_token_provider.get_oidc_token.return_value = token
    client = _response(provider, sample_sts_response)
    with pytest.raises(CredentialException):
        provider._refresh_credential()
    client.send.assert_not_called()


@pytest.mark.parametrize("field", ["accessKeyId", "secretAccessKey", "sessionToken", "expiration"])
@pytest.mark.parametrize("invalid", [None, "", "  ", 123, {}, []])
def test_null_or_invalid_sts_field_fails_safely(field, invalid, sample_sts_response):
    provider = _build_provider()
    sample_sts_response["cloudAccountRoleAccessCredential"]["awsStsToken"][field] = invalid
    _response(provider, sample_sts_response)
    with pytest.raises(CredentialException):
        provider._refresh_credential()


@pytest.mark.parametrize(
    "body",
    [
        [],
        "secret",
        42,
        None,
        {"cloudAccountRoleAccessCredential": []},
        {"cloudAccountRoleAccessCredential": {"awsStsToken": None}},
    ],
)
def test_malformed_response_shapes_are_credential_failures(body):
    provider = _build_provider()
    _response(provider, body)
    with pytest.raises(CredentialException):
        provider._refresh_credential()


def test_earliest_parent_and_sts_deadline_bound_to_same_snapshot(sample_sts_response):
    provider = _build_provider()
    parent_deadline = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
    role = sample_sts_response["cloudAccountRoleAccessCredential"]
    role["accessCredentialExpiresAt"] = parent_deadline
    role["awsStsToken"]["expiredTime"] = parent_deadline + 60
    _response(provider, sample_sts_response)
    credentials = provider.resolve_credentials()
    expected = datetime.fromtimestamp(parent_deadline, timezone.utc)
    assert credentials.expiration == expected
    assert provider.get_cached_result_supplier()._cached_value.expires_at == expected


@pytest.mark.parametrize(
    "field, invalid",
    [
        ("accessCredentialExpiresAt", None),
        ("accessCredentialExpiresAt", 1),
        ("expiredTime", 1),
        ("expiredTime", "2099"),
        ("expiration", "2099-12-31T23:59:59"),
        ("expiration", "2000-01-01T00:00:00Z"),
    ],
)
def test_all_provided_deadlines_are_validated(field, invalid, sample_sts_response):
    role = sample_sts_response["cloudAccountRoleAccessCredential"]
    target = role if field == "accessCredentialExpiresAt" else role["awsStsToken"]
    target[field] = invalid
    provider = _build_provider()
    _response(provider, sample_sts_response)
    with pytest.raises(CredentialException):
        provider._refresh_credential()


def test_expired_cached_snapshot_rejected_on_follower_timeout():
    provider = _build_provider()
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    expired = AwsSessionCredentials("key", "secret", "token", past)
    cache = provider.get_cached_result_supplier()
    cache._cached_value = RefreshResult(expired, expires_at=past)
    flight = Future()
    refresh = getattr(cache, "_refresh_coordinator", None) or cache
    refresh._flight = flight
    cache._shared_refresh_wait = timedelta(0)
    provider._expiration = datetime.now(timezone.utc) + timedelta(hours=1)
    with pytest.raises(CredentialException):
        provider.resolve_credentials()
    assert not flight.done()


def test_aws_deadline_uses_only_aws_and_envelope_fields(sample_sts_response):
    role = sample_sts_response["cloudAccountRoleAccessCredential"]
    role["tencentCloudStsToken"] = {"expiredTime": 1}
    provider = _build_provider()
    _response(provider, sample_sts_response)
    assert provider.resolve_credentials().expiration.year == 2099


def test_public_return_boundary_checks_returned_snapshot():
    provider = _build_provider()
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    provider._cached_result_supplier = MagicMock()
    provider._cached_result_supplier.get.return_value = AwsSessionCredentials("key", "secret", "token", past)
    provider._expiration = datetime.now(timezone.utc) + timedelta(hours=1)
    with pytest.raises(CredentialException):
        provider.resolve_credentials()


def test_expired_cache_timeout_redacts_both_token_generations():
    provider = _build_provider()
    provider._oidc_token = "previous-sensitive-value"
    cache = MagicMock()
    provider._cached_result_supplier = cache

    def refresh():
        provider._oidc_token = "current-sensitive-value"
        message = "previous-sensitive-value current-sensitive-value"
        timeout = ConcurrentOperationException("Busy", message)
        raise CacheException("ExpiredCredential", message, cause=timeout)

    cache.get.side_effect = refresh
    with pytest.raises(CredentialException) as caught:
        provider.resolve_credentials()
    assert caught.value.error_code == "ExpiredCredential"
    assert isinstance(caught.value.__cause__, ConcurrentOperationException)
    for error in (caught.value, caught.value.__cause__):
        assert "previous-sensitive-value" not in str(error)
        assert "current-sensitive-value" not in str(error)
        assert not getattr(error, "request_id", None)


def test_expired_cache_preserves_classified_refresh_failure():
    provider = _build_provider()
    cache = MagicMock()
    cache.get.side_effect = CacheException(
        "ExpiredCredential",
        "expired",
        cause=ServerException("PamUnavailable", "service unavailable", "req-expired", 503),
    )
    provider._cached_result_supplier = cache
    with pytest.raises(ServerException) as caught:
        provider.resolve_credentials()
    assert (caught.value.error_code, caught.value.request_id, caught.value.status_code) == (
        "PamUnavailable", "req-expired", 503
    )


@pytest.mark.parametrize(
    "source, expected_type, code",
    [
        (ConcurrentOperationException("Busy", "busy"), ConcurrentOperationException, "Busy"),
        (HttpException("transport failed"), CredentialException, "PamTransportError"),
        (CredentialException("CredentialSourceFailed", "source failed"), CredentialException, "CredentialSourceFailed"),
        (CacheException("Other", "cache failure"), CredentialException, "RefreshFailed"),
    ],
)
def test_cached_errors_keep_public_classification(source, expected_type, code):
    provider = _build_provider()
    cache = MagicMock()
    cache.get.side_effect = CacheException("RefreshFailed", "refresh failed", cause=source)
    provider._cached_result_supplier = cache
    with pytest.raises(expected_type) as caught:
        provider.resolve_credentials()
    assert caught.value.error_code == code


def test_oidc_failure_keeps_safe_nested_http_cause():
    provider = _build_provider()
    cause = ServerException("PamUnavailable", "tmp_secret_key=SENSITIVE_ALIAS_TEST", "req-nested", 503)
    provider.oidc_token_provider.get_oidc_token.side_effect = CredentialException(
        "TokenUnavailable", "token unavailable", cause=cause
    )
    with pytest.raises(CredentialException) as caught:
        provider.resolve_credentials()
    assert caught.value.cause is caught.value.__cause__
    assert "SENSITIVE_ALIAS_TEST" not in str(caught.value.cause)
    assert caught.value.cause.error_code == "PamUnavailable"
    assert (caught.value.request_id, caught.value.status_code) == ("req-nested", 503)


@pytest.mark.parametrize("failure", ["transport", "oidc", "http", "json", "partial"])
def test_errors_do_not_expose_secret_or_raw_cause(failure):
    secret = "SYNTHETIC_SECRET_SENTINEL"
    provider = _build_provider()
    client = _response(provider, {"secret": secret}, status=403 if failure == "http" else 200)
    if failure == "transport":
        client.send.side_effect = RuntimeError(secret)
    elif failure == "oidc":
        provider.oidc_token_provider.get_oidc_token.side_effect = RuntimeError(secret)
    elif failure == "json":
        client.send.return_value.body = secret
    with pytest.raises(IDaaSException) as caught:
        provider._refresh_credential()
    rendered = "".join(traceback.format_exception(type(caught.value), caught.value, caught.value.__traceback__))
    assert secret not in rendered
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_session_credentials_repr_hides_secret_and_token():
    credential = AwsSessionCredentials("visible-id", "SYNTHETIC_SECRET", "SYNTHETIC_TOKEN")
    assert "visible-id" not in repr(credential)
    assert "SYNTHETIC_SECRET" not in repr(credential)
    assert "SYNTHETIC_TOKEN" not in repr(credential)
    assert "SYNTHETIC_SECRET" not in repr(RefreshResult(credential))


@pytest.mark.parametrize("kind", ["timeout", "server", "credential", "http", "cache"])
def test_cache_failure_hides_tokens_before_and_after_refresh(kind):
    provider = _build_provider()
    provider._oidc_token = "previous-sensitive-value"
    cache = MagicMock()
    provider._cached_result_supplier = cache

    def refresh():
        provider._oidc_token = "current-sensitive-value"
        message = "previous-sensitive-value current-sensitive-value"
        cause = {
            "timeout": ConcurrentOperationException("Busy", message),
            "server": ServerException("Unavailable", message, "req-safe", 503),
            "credential": CredentialException("RefreshFailed", message),
            "http": HttpException(message),
            "cache": None,
        }[kind]
        raise CacheException("RefreshFailed", message, cause=cause)

    cache.get.side_effect = refresh
    with pytest.raises(IDaaSException) as caught:
        provider.resolve_credentials()
    diagnostic = "".join(traceback.format_exception_only(type(caught.value), caught.value))
    assert "previous-sensitive-value" not in diagnostic
    assert "current-sensitive-value" not in diagnostic


@pytest.mark.parametrize("user_agent", ["", "   "])
def test_empty_user_agent_preserves_transport_default(user_agent, sample_sts_response):
    provider = _build_provider()
    provider._user_agent = user_agent
    client = _response(provider, sample_sts_response)
    provider.resolve_credentials()
    assert "User-Agent" not in client.send.call_args.args[0].headers


@pytest.mark.parametrize("message", [None, "tmp_secret_key=SHOULD_BE_REDACTED"])
def test_nested_http_subclass_message_is_safe(monkeypatch, message):
    from cloud_idaas.adapter.aws.pam import _pam_response

    class UpstreamError(ServerException):
        @property
        def error_message(self):
            return message

    upstream = UpstreamError("ServiceError", "upstream error", "req-test", 503)
    monkeypatch.setattr(_pam_response, "copy_http_error", lambda exc, secrets: upstream)
    cache = MagicMock()
    cache.get.side_effect = CacheException("RefreshFailed", "failed", cause=CredentialException(cause=upstream))
    with pytest.raises(CredentialException) as caught:
        _pam_response.get_cached_credential(cache, lambda: None)
    nested = caught.value.__cause__
    assert isinstance(nested, ServerException)
    assert nested.error_message and "SHOULD_BE_REDACTED" not in nested.error_message
    assert (nested.error_code, nested.request_id, nested.status_code) == ("ServiceError", "req-test", 503)
