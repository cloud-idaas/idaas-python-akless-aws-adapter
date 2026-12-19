"""Verify that an adapter inherits the Core source's cooldown before calling PAM."""

import json
from concurrent.futures import CancelledError, ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest

from cloud_idaas.adapter.aws.pam._pam_response import read_sts
from cloud_idaas.adapter.aws.pam.credentials_provider import IDaaSPamAwsCredentialsProvider
from cloud_idaas.core import (
    CacheException,
    ClientException,
    IDaaSException,
    IDaaSMachineCredentialProvider,
    ServerException,
    TokenAuthnMethod,
)
from cloud_idaas.core.cache import cached_result_supplier
from cloud_idaas.core.http.http_response import HttpResponse
from tests.test_credentials_provider import _build_provider


def test_constructor_keeps_public_property_assignment():
    class CustomProvider(IDaaSPamAwsCredentialsProvider):
        @property
        def role_arn(self):
            return self.custom_role

        @role_arn.setter
        def role_arn(self, value):
            self.custom_role = value

        @property
        def oidc_token_provider(self):
            return self.custom_source

        @oidc_token_provider.setter
        def oidc_token_provider(self, value):
            self.custom_source = value

    source = Mock()
    with CustomProvider(
        developer_api_endpoint="https://pam.example.invalid",
        idaas_instance_id="fixture",
        oidc_token_provider=source,
        role_arn="fixture-role",
    ) as provider:
        assert provider.role_arn == "fixture-role"
        assert provider.oidc_token_provider is source


@pytest.mark.parametrize("setting", ["role_arn", "oidc_token_provider"])
def test_changed_identity_does_not_inherit_previous_cooldown(setting, sample_sts_response_body, monkeypatch):
    retry_hint = pytest.importorskip("cloud_idaas.core.http._retry_hint")
    # Use the same clock for the Retry-After deadline and the cache's cooldown check.
    clock = Mock(wraps=retry_hint.time)
    clock.monotonic.return_value = 100.0
    monkeypatch.setattr(retry_hint, "time", clock)
    monkeypatch.setattr(cached_result_supplier, "_monotonic", clock.monotonic)
    source = Mock()
    source.get_oidc_token.return_value = "fixture-token"
    replacement = Mock()
    replacement.get_oidc_token.return_value = "replacement-token"
    valid = HttpResponse(200, sample_sts_response_body)
    unavailable = HttpResponse(503, '{"error":"service_unavailable"}')
    unavailable.headers = {"Retry-After": "3"}
    pam = Mock(side_effect=[unavailable, valid])
    with _build_provider(oidc_token_provider=source) as role:
        monkeypatch.setattr(role._owned_transport, "send", pam)
        if setting == "oidc_token_provider":
            source.get_oidc_token.side_effect = ServerException(
                "503", "Fixture unavailable", status_code=503, retry_after=3
            )
            pam.side_effect = None
            pam.return_value = valid
        with pytest.raises(ServerException):
            role.resolve_credentials()
        existing = getattr(role, setting)
        class EquivalentRole(str):
            pass

        equivalent = EquivalentRole(existing) if setting == "role_arn" else existing
        setattr(role, setting, equivalent)
        assert getattr(role, setting) is equivalent
        with pytest.raises(ServerException):
            role.resolve_credentials()
        source.get_oidc_token.assert_called_once()

        setattr(role, setting, replacement if setting == "oidc_token_provider" else "replacement-role")
        assert role.resolve_credentials() is not None
        if setting == "oidc_token_provider":
            replacement.get_oidc_token.assert_called_once()
            pam.assert_called_once()
        else:
            assert pam.call_count == 2
            query = parse_qs(urlsplit(pam.call_args.args[0].url).query)
            assert ["replacement-role"] in query.values()


def test_changed_role_discards_cached_credentials(sample_sts_response_body, monkeypatch):
    pytest.importorskip("cloud_idaas.core.http._retry_hint")
    valid = HttpResponse(200, sample_sts_response_body)
    pam = Mock(side_effect=[valid, HttpResponse(503, '{"error":"service_unavailable"}')])
    with _build_provider() as role:
        original_role = type(role).role_arn

        def read_role(provider):
            lock = provider.get_cached_result_supplier()._state_lock
            assert lock.acquire(blocking=False)
            lock.release()
            return original_role.fget(provider)

        monkeypatch.setattr(type(role), "role_arn", original_role.getter(read_role))
        monkeypatch.setattr(role._owned_transport, "send", pam)
        role.resolve_credentials()
        role.role_arn = "replacement-role"
        assert role.oidc_token is None
        assert role.expiration is None
        with pytest.raises(ServerException):
            role.resolve_credentials()
        assert pam.call_count == 2


@pytest.mark.parametrize("old_status", [200, 503])
def test_retired_role_response_cannot_affect_replacement(old_status, sample_sts_response_body, monkeypatch):
    pytest.importorskip("cloud_idaas.core.http._retry_hint")
    entered = Event()
    release = Event()

    def send(request):
        query = parse_qs(urlsplit(request.url).query)
        if ["replacement-role"] in query.values():
            return HttpResponse(200, sample_sts_response_body)
        entered.set()
        assert release.wait(5)
        body = sample_sts_response_body if old_status == 200 else '{"error":"service_unavailable"}'
        return HttpResponse(old_status, body)

    pam = Mock(side_effect=send)
    with _build_provider() as role, ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(role._owned_transport, "send", pam)
        pending = executor.submit(role.resolve_credentials)
        try:
            assert entered.wait(5)
            role.role_arn = "replacement-role"
            role.resolve_credentials()
            cache = role.get_cached_result_supplier()
            current = cache._cached_value
        finally:
            release.set()
        pending.result(timeout=5)
        assert cache._cached_value is current
        assert pam.call_count == 2


def test_retired_source_is_released_outside_cache_lock():
    pytest.importorskip("cloud_idaas.core.http._retry_hint")
    lock_is_free = []

    class PreviousSource:
        def __del__(self):
            lock = role.get_cached_result_supplier()._state_lock
            acquired = lock.acquire(blocking=False)
            lock_is_free.append(acquired)
            if acquired:
                lock.release()

    with _build_provider(oidc_token_provider=PreviousSource()) as role:
        role.oidc_token_provider = Mock()
        assert lock_is_free == [True]


def test_retired_source_cannot_request_pam(sample_sts_response_body, monkeypatch):
    pytest.importorskip("cloud_idaas.core.http._retry_hint")
    entered = Event()
    release = Event()

    def read_old_token():
        entered.set()
        assert release.wait(5)
        return "old-token"

    previous = Mock()
    previous.get_oidc_token.side_effect = read_old_token
    replacement = Mock()
    replacement.get_oidc_token.return_value = "replacement-token"
    pam = Mock(return_value=HttpResponse(200, sample_sts_response_body))
    with _build_provider(oidc_token_provider=previous) as role, ThreadPoolExecutor(max_workers=1) as executor:
        monkeypatch.setattr(role._owned_transport, "send", pam)
        pending = executor.submit(role.resolve_credentials)
        try:
            assert entered.wait(5)
            role.oidc_token_provider = replacement
            role.resolve_credentials()
        finally:
            release.set()
        pending.result(timeout=5)
        assert role.oidc_token == "replacement-token"
        replacement.get_oidc_token.assert_called_once()
        pam.assert_called_once()


def test_cancelled_pam_error_body_is_not_projected_as_service_failure():
    class CancelledResponse(HttpResponse):
        @property
        def body(self):
            raise CancelledError()

    with pytest.raises(CancelledError):
        read_sts(CancelledResponse(503, ""), "fixture-token", "fixture", ())


def test_source_cooldown_does_not_start_a_new_role_cooldown(monkeypatch):
    _retry_hint = pytest.importorskip("cloud_idaas.core.http._retry_hint")
    clock = [100.0]
    monkeypatch.setattr(cached_result_supplier, "_monotonic", lambda: clock[0])
    monkeypatch.setattr(_retry_hint.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(cached_result_supplier.random, "random", lambda: 0.0)
    response = HttpResponse(503, '{"error":"server_error"}')
    response.headers = {"Retry-After": "120"}
    token_http = Mock()
    token_http.send.return_value = response
    with IDaaSMachineCredentialProvider(
        "fixture-client",
        "api|read",
        "https://token.example.invalid",
        authn_method=TokenAuthnMethod.CLIENT_SECRET_POST,
        client_secret_supplier=lambda: "offline-fixture",
        http_client=token_http,
    ) as source, _build_provider(oidc_token_provider=source) as role:
        with pytest.raises(CacheException):
            source.get_bearer_token()
        clock[0] = 159.0
        pam = Mock()
        monkeypatch.setattr(role._owned_transport, "send", pam)
        with pytest.raises(IDaaSException) as caught:
            role.resolve_credentials()
        assert caught.value._cooling_down.until == 160.0
        assert role.get_cached_result_supplier()._refresh_coordinator._failure_count == 0
        token_http.send.assert_called_once()
        pam.assert_not_called()


@pytest.mark.parametrize("status,code", [(400, "invalid_client"), (403, "access_denied")])
@pytest.mark.parametrize("empty_token", [False, True])
def test_source_denial_preserves_cached_role(status, code, empty_token, sample_sts_response, monkeypatch):
    pytest.importorskip("cloud_idaas.core.http._retry_hint")
    now = [100.0]
    monkeypatch.setattr(cached_result_supplier, "_monotonic", lambda: now[0])
    monkeypatch.setattr(cached_result_supplier.random, "random", lambda: 0.0)
    source = Mock()
    source.get_oidc_token.return_value = "fixture-token"
    pam = Mock()
    pam.send.return_value = HttpResponse(200, json.dumps(sample_sts_response))
    with _build_provider(oidc_token_provider=source) as role:
        monkeypatch.setattr(role._owned_transport, "send", pam.send)
        previous = role.resolve_credentials()
        cache = role.get_cached_result_supplier()
        stale = cache._cached_value.stale_time
        assert stale < cache._cached_value.expires_at
        cache._clock = lambda: stale
        source.get_oidc_token.side_effect = [
            ClientException(code, "fixture", status_code=status),
            "" if empty_token else ServerException("503", "fixture", status_code=503),
            "fixture-recovered-token",
        ]
        assert role.resolve_credentials() == previous
        assert cache._refresh_coordinator._failure.status == status
        now[0] += 1
        assert role.resolve_credentials() == previous
        assert cache._refresh_coordinator._failure.code == ("InvalidTokenResponse" if empty_token else "503")
        pam.send.assert_called_once()
        now[0] += 6
        pam.send.return_value = HttpResponse(503, '{"error":"service_unavailable"}')
        assert role.resolve_credentials() == previous
        assert pam.send.call_count == 2


@pytest.mark.parametrize("status,code", [(400, "Throttling.Api"), (500, "InvalidParameter.OverLimit")])
def test_sts_singleflight_retries_and_preserves_committed_diagnostics(
    status, code, sample_sts_response_body, monkeypatch
):
    source = Mock()
    source.get_oidc_token.return_value = "first-token"
    response = HttpResponse(status, json.dumps({"error_code": code}))
    response.headers = {"X-IDaaS-Request-Id": "reqpre_limit"}
    pam = Mock(side_effect=[response, response, HttpResponse(200, sample_sts_response_body), response])
    with _build_provider(oidc_token_provider=source) as role:
        monkeypatch.setattr(role._owned_transport, "send", pam)
        cache = role.get_cached_result_supplier()
        sleeps = []
        cache._sleeper = sleeps.append
        cache._random_source = lambda: 0.0
        with ThreadPoolExecutor(16) as pool:
            assert all(pool.map(lambda _: role.resolve_credentials() is not None, range(50)))
        assert sleeps == pytest.approx([0.15, 0.3])
        assert pam.call_count == 3
        original = cache._cached_value
        assert role.oidc_token == "first-token" and role.expiration == original.expires_at
        source.get_oidc_token.return_value = "next-token"
        cache._clock = lambda: original.stale_time
        with ThreadPoolExecutor(16) as pool:
            assert all(pool.map(lambda _: role.resolve_credentials() is not None, range(50)))
        assert pam.call_count == 4
        assert len(sleeps) == 2 and role.oidc_token == "first-token"
        assert cache._cached_value is original
        failure = cache._refresh_coordinator._failure
        assert (failure.status, failure.code, failure.request_id) == (status, code, "reqpre_limit")


@pytest.mark.parametrize("status,code", [(400, "Throttling.Api"), (500, "InvalidParameter.OverLimit")])
def test_sts_cold_retry_after_suppresses_replay(status, code, monkeypatch, caplog):
    response = HttpResponse(status, json.dumps({"Code": code, "Message": "INTERNAL_SENTINEL"}))
    response.headers = {"Retry-After": "5", "X-IDaaS-Request-Id": "reqdaily_limit"}
    pam = Mock(return_value=response)
    with _build_provider() as role:
        monkeypatch.setattr(role._owned_transport, "send", pam)
        for _ in range(2):
            with pytest.raises(ClientException if status == 400 else ServerException) as failure:
                role.resolve_credentials()
            assert failure.value.error_code == code
            assert failure.value.request_id == "reqdaily_limit"
            assert failure.value.retry_after == 5
            assert failure.value.error_message == "INTERNAL_SENTINEL"
            assert "INTERNAL_SENTINEL" not in f"{failure.value!r} {failure.value} {caplog.text}"
        pam.assert_called_once()
        assert role.oidc_token is None and role.expiration is None


def test_pop_no_payload(monkeypatch):
    response = HttpResponse(200, '{"code":"401"}')
    response.headers = {"X-Ca-Request-Id": "reqzdaily_proxy"}
    pam = Mock(return_value=response)
    with _build_provider() as role:
        monkeypatch.setattr(role._owned_transport, "send", pam)
        with pytest.raises(ClientException) as failure:
            role.resolve_credentials()
        assert (failure.value.status_code, failure.value.request_id) == (401, "reqzdaily_proxy")
        pam.assert_called_once()
