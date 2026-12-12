"""Exercise refresh and close through the AWS adapter's owned PAM transport."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from ssl import SSLCertVerificationError
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from urllib3.exceptions import ReadTimeoutError

from cloud_idaas.core import ClientException, CredentialException, IDaaSException, ServerException
from cloud_idaas.core.cache import cached_result_supplier
from cloud_idaas.core.http.http_response import HttpResponse
from tests.test_credentials_provider import _build_provider


@pytest.mark.parametrize("error_body", [b"\xff", b"[" * 2000 + b"]" * 2000], ids=["invalid-utf8", "decoder-limit"])
def test_retry_after_survives_pam_refresh_and_public_error(monkeypatch, error_body):
    _retry_hint = pytest.importorskip("cloud_idaas.core.http._retry_hint")
    clock = [100.0]
    monkeypatch.setattr(cached_result_supplier, "_monotonic", lambda: clock[0])
    monkeypatch.setattr(_retry_hint.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(cached_result_supplier.random, "random", lambda: 0.0)
    with _build_provider() as provider:
        reply = SimpleNamespace(status=503, headers={"Retry-After": "120"}, data=error_body)
        request = Mock(return_value=reply)
        monkeypatch.setattr(provider._owned_transport._http, "request", request)
        for now in (100, 105, 219):
            clock[0] = now
            with pytest.raises(ServerException) as failure:
                provider.resolve_credentials()
            assert failure.value.status_code == 503
            assert failure.value._retry_hint.not_before == 220
            assert failure.value._cooling_down.until == 220
        request.assert_called_once()
        clock[0] = 220
        with pytest.raises(ServerException):
            provider.resolve_credentials()
        assert request.call_count == 2


@pytest.mark.parametrize(
    "status,code,unreadable",
    [
        (403, "AccessDenied", False),
        (403, "HTTP_403", True),
        (400, "cloud_account_role_not_enabled", False),
        (404, "cloud_account_role_not_found", False),
    ],
)
def test_pam_denial_cannot_return_cached_sts(monkeypatch, status, code, unreadable):
    pytest.importorskip("cloud_idaas.core.http._retry_hint")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires = now + timedelta(seconds=200)
    body = {
        "cloudAccountRoleAccessCredential": {
            "awsStsToken": {
                "accessKeyId": "fixture-key-id",
                "secretAccessKey": "fixture-secret",
                "sessionToken": "fixture-sts",
                "expiration": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        }
    }
    class UnreadableDenial(HttpResponse):
        @property
        def body(self):
            raise RuntimeError("fixture read failed")

    denied = UnreadableDenial(status) if unreadable else HttpResponse(status, json.dumps({"error": code}))
    request = Mock(side_effect=[HttpResponse(200, json.dumps(body)), denied, denied])
    with _build_provider() as provider:
        monkeypatch.setattr(provider._owned_transport, "send", request)
        provider.get_cached_result_supplier()._clock = lambda: now
        assert provider.resolve_credentials().expiration == expires
        now += timedelta(seconds=190)
        for _ in range(2):
            with pytest.raises(ClientException) as error:
                provider.resolve_credentials()
            assert (error.value.status_code, error.value.error_code) == (status, code)
            assert not hasattr(error.value, "_cooling_down")
        assert request.call_count == 3


def test_pam_read_failure_keeps_sanitized_status_and_request_id(monkeypatch):
    pytest.importorskip("cloud_idaas.core.http._retry_hint")
    raw = RuntimeError("synthetic transport fault")

    class Response:
        status = 503
        headers = {"Retry-After": "120", "X-Request-Id": "fixture-request"}

        @property
        def data(self):
            raise raw

    with _build_provider() as provider:
        monkeypatch.setattr(provider._owned_transport._http, "request", Mock(return_value=Response()))
        with pytest.raises(CredentialException) as exc:
            provider.resolve_credentials()
        failure = exc.value
        assert (failure.error_code, failure.status_code, failure.request_id) == (
            "PamTransportError", 503, "fixture-request",
        )
        assert isinstance(failure.cause, ServerException)
        assert failure.cause.__context__ is None
        assert failure.__context__ is None
        assert failure._retry_hint.status == 503


@pytest.mark.parametrize(
    "read_error,category,code",
    [
        (ReadTimeoutError(None, "/private", "fixture"), ServerException, "ReadTimeOut"),
        (SSLCertVerificationError(1, "fixture"), ClientException, "TlsError"),
    ],
)
def test_pam_response_body_preserves_transport_error(monkeypatch, read_error, category, code):
    pytest.importorskip("cloud_idaas.core.http._retry_hint")

    class Response(HttpResponse):
        @property
        def body(self):
            raise read_error

    response = Response(503)
    response.headers = {"Retry-After": "120", "X-Request-Id": "fixture-request"}
    with _build_provider() as provider:
        monkeypatch.setattr(provider._owned_transport, "send", Mock(return_value=response))
        with pytest.raises(category) as caught:
            provider.resolve_credentials()
    error = caught.value
    assert (error.error_code, error.status_code, error.request_id) == (code, 503, "fixture-request")
    assert error._retry_hint.status == 503
    assert error.__context__ is None
    if code == "TlsError":
        assert not hasattr(error, "_cooling_down")


def test_each_close_finishes_http_admission_before_return(monkeypatch):
    provider = _build_provider()
    transport = provider._owned_transport
    wait_for_admission, allow_admission = Event(), Event()
    first_closing, allow_cleanup = Event(), Event()
    network = Mock()
    monkeypatch.setattr(transport._http, "request", network)
    cache = provider.get_cached_result_supplier()
    strategy = cache._prefetch_strategy
    original_close = strategy.close

    def pause_before_admission(_):
        wait_for_admission.set()
        assert allow_admission.wait(3)
        return None

    def pause_first_close():
        first_closing.set()
        assert allow_cleanup.wait(3)
        original_close()

    monkeypatch.setattr(transport, "_build_body", pause_before_admission)
    monkeypatch.setattr(strategy, "close", pause_first_close)
    with ThreadPoolExecutor(3) as workers:
        pending = workers.submit(provider.resolve_credentials)
        try:
            assert wait_for_admission.wait(2)
            first = workers.submit(provider.close)
            assert first_closing.wait(2)
            second = workers.submit(provider.close)
            if getattr(cache, "_refresh_coordinator", None) is None:
                # Older Core serializes the prefetch cleanup under the cache lock.
                allow_cleanup.set()
            second.result(2)
            assert transport._closed
            allow_admission.set()
            with pytest.raises(IDaaSException):
                pending.result(2)
            network.assert_not_called()
        finally:
            allow_admission.set()
            allow_cleanup.set()
        first.result(2)
    assert transport._active_requests == 0
