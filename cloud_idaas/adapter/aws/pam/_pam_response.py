"""Validate the PAM transport and preserve safe response diagnostics."""

import json
import re
from collections.abc import Mapping
from concurrent.futures import CancelledError
from decimal import Decimal
from urllib.parse import urlsplit

from cloud_idaas.adapter.aws.pam._core_diagnostics import copy_http_error
from cloud_idaas.core import (
    CacheException,
    ClientException,
    ConcurrentOperationException,
    CredentialException,
    HttpException,
    ServerException,
)
from cloud_idaas.core.http.default_http_client import DefaultHttpClient
from cloud_idaas.core.http.http_response import HttpResponse
from cloud_idaas.core.util import sanitize_diagnostic

try:
    import cloud_idaas.core.http._retry_hint as _retry_metadata
except ModuleNotFoundError as error:
    if error.name != "cloud_idaas.core.http._retry_hint":
        raise
    _retry_metadata = None

if _retry_metadata is not None:
    from cloud_idaas.core.http import _response as _core_response

    _response_body_transport_failure = getattr(_core_response, "_response_body_transport_failure", None)
else:
    _response_body_transport_failure = None

_SENSITIVE_ALIAS_VALUE = re.compile(
    r"""(?<![\w-])(["']?(?:secret[_-]?access[_-]?key|tmp[_-]?secret[_-]?(?:key|id)|"""
    r"""jwt[_-]?value|derived[_-]?short[_-]?token|access[_-]?token[_-]?value)["']?\s*[:=]\s*)"""
    r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s"'，。；、,;&}\]]+)""",
    re.IGNORECASE,
)


def safe_message(value, secrets=()):
    if type(value) is not str:
        return None
    return sanitize_diagnostic(_SENSITIVE_ALIAS_VALUE.sub(r"\g<1><redacted>", value), secrets)


def https_endpoint(endpoint):
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ValueError("developer_api_endpoint cannot be empty")
    # 允许配置文件中主机两侧的普通空格，控制字符仍须拒绝。
    endpoint = endpoint.strip(" ")
    if any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in endpoint):
        raise ValueError("PAM Developer API endpoint must be a valid HTTPS endpoint")
    try:
        parsed = urlsplit(endpoint if "://" in endpoint else "https://" + endpoint)
        if (
            parsed.scheme == "https"
            and parsed.port != 0
            and parsed.hostname
            and not parsed.netloc.endswith(":")
            and "\\" not in parsed.netloc
            and "%" not in parsed.netloc
            and parsed.username is None
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
            and not any(char.isspace() for char in endpoint)
        ):
            return parsed.netloc
    except ValueError:
        pass
    raise ValueError("PAM Developer API endpoint must be a valid HTTPS endpoint")


def _identifier(value, secrets):
    value = str(value) if isinstance(value, str) or type(value) is int else value
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value):
        if sanitize_diagnostic(value, secrets) != value:
            return None
        return value
    return None


def _error_code(value, secrets):
    code = _identifier(value, secrets)
    return code if code and re.fullmatch(r"(?:[A-Za-z][A-Za-z0-9._:-]{0,127}|[3-5][0-9]{2})", code) else None


def _fields(response, data, secrets):
    data = data if isinstance(data, dict) else {}
    raw_headers = getattr(response, "headers", None)
    headers = {name.lower(): value for name, value in raw_headers.items()} if isinstance(raw_headers, Mapping) else {}
    code = _error_code(
        data.get("error") or data.get("error_code") or data.get("Code") or data.get("code") or data.get("errorCode"),
        secrets,
    )
    request_id = next(
        (
            safe
            for value in (
                data.get("request_id"),
                data.get("RequestId"),
                data.get("requestId"),
                data.get("requestid"),
                data.get("RequestID"),
                headers.get("x-idaas-request-id"),
                headers.get("x-acs-request-id"),
                headers.get("x-acs-requestid"),
                headers.get("x-request-id"),
                headers.get("x-ca-request-id"),
                headers.get("request-id"),
            )
            if (safe := _identifier(value, secrets)) is not None
        ),
        None,
    )
    return code, request_id


def invalid_response(response, message, token, data=None, *, code="InvalidCredentialResponse"):
    error_code, request_id = _fields(response, data, (token,))
    failure = CredentialException(error_code or code, message, request_id=request_id)
    failure.status_code = response.status_code
    return failure


def _read_body(body):
    try:
        return json.loads(body, parse_float=Decimal)
    except (TypeError, ValueError, RecursionError):
        return None


def _response_failure(response, data, secrets):
    status = response.status_code
    code, request_id = _fields(response, data, secrets)
    fields = data if isinstance(data, dict) else {}
    detail = (
        fields.get("error_description")
        or fields.get("Message")
        or fields.get("message")
        or fields.get("errorDescription")
    )
    message = safe_message(detail, secrets)
    message = message.strip()[:1024] if message and message.strip() else "PAM role credential request failed"
    if type(status) is int and 400 <= status < 600:
        exception = ClientException if status < 500 else ServerException
        return exception(code or f"HTTP_{status}", message, request_id, status)
    failure = CredentialException(code or "InvalidCredentialResponse", message, request_id=request_id)
    failure.status_code = status
    return failure


class PamHttpClient(DefaultHttpClient):
    @staticmethod
    def _response_error(status, body, headers, secrets):
        response = HttpResponse(status, body)
        response.headers = headers
        return _response_failure(response, _read_body(body), secrets)


def read_sts(response, token, vendor_key, required_fields):
    hint = (
        _retry_metadata.retry_hint(response.status_code, getattr(response, "headers", None), "pam")
        if _retry_metadata is not None
        else None
    )
    if response.status_code != 200:
        try:
            body = response.body
        except CancelledError:
            raise
        except Exception as error:
            failure = _response_failure(response, {}, (token,))
            if _response_body_transport_failure is not None:
                failure = _response_body_transport_failure(error, response.status_code, failure) or failure
        else:
            failure = _response_failure(response, _read_body(body), (token,))
        if _retry_metadata is not None:
            if hint is None and hasattr(_core_response, "_attach_throttling_retry_hint"):
                _core_response._attach_throttling_retry_hint(
                    failure, response.status_code, getattr(response, "headers", None), hint
                )
            else:
                _retry_metadata.attach_retry_hint(failure, hint)
        raise failure
    data = _read_body(response.body)
    credential = data.get("cloudAccountRoleAccessCredential") if isinstance(data, dict) else None
    if not credential and isinstance(data, dict) and data.get("code") in (401, "401"):
        _, request_id = _fields(response, data, (token,))
        raise ClientException("401", "PAM authentication failed", request_id, 401)
    sts = credential.get(vendor_key) if isinstance(credential, dict) else None
    if not isinstance(sts, dict) or any(
        not isinstance(sts.get(field), str) or not sts[field] or sts[field] != sts[field].strip()
        for field in required_fields
    ):
        raise invalid_response(response, "PAM returned an incomplete role credential", token, data)
    return data, credential, sts


def get_cached_credential(cache, read_token=None):
    # 旧的单参调用缺少令牌上下文；Provider 传入读取器，以遮盖刷新前后的令牌。
    previous_token = read_token() if read_token is not None else None
    try:
        return cache.get()
    except CacheException as error:
        # 刷新可能在 cache.get() 中更换令牌，错误消息须同时遮盖新旧值。
        secrets = (previous_token, read_token()) if read_token is not None else ()
        cause = error.cause
        for _ in range(4):
            if not isinstance(cause, CacheException) or cause.cause is None:
                break
            cause = cause.cause
        safe_cause = None
        if isinstance(cause, ConcurrentOperationException):
            safe_timeout = ConcurrentOperationException(
                _error_code(cause.error_code, secrets) or "RefreshTimeout",
                safe_message(cause.error_message, secrets) or "Refresh timed out",
            )
            if error.error_code == "ExpiredCredential":
                safe_cause = safe_timeout
                failure = CredentialException("ExpiredCredential", "Cached credential has expired", cause=safe_cause)
            else:
                failure = safe_timeout
        elif isinstance(cause, (ClientException, ServerException)):
            category = ServerException if isinstance(cause, ServerException) else ClientException
            failure = category(
                _error_code(cause.error_code, secrets) or "PamRequestFailed",
                safe_message(cause.error_message, secrets) or "PAM request failed",
                _identifier(cause.request_id, secrets),
                cause.status_code,
            )
        elif isinstance(cause, CredentialException):
            if isinstance(cause.cause, (ClientException, ServerException)):
                safe_cause = copy_http_error(cause.cause, secrets)
                if isinstance(safe_cause, (ClientException, ServerException)):
                    message = safe_message(safe_cause.error_message, secrets) or "HTTP request failed"
                    request_id = _identifier(safe_cause.request_id, secrets)
                    # 已完成脱敏的 Core 异常保留具体类型；需要替换字段时，使用标准 HTTP 异常构造器。
                    if message != safe_cause.error_message or request_id != safe_cause.request_id:
                        category = ServerException if isinstance(safe_cause, ServerException) else ClientException
                        safe_cause = category(safe_cause.error_code, message, request_id, safe_cause.status_code)
            failure = CredentialException(
                _error_code(cause.error_code, secrets) or "CredentialRefreshFailed",
                (
                    "Unable to obtain PAM role credentials"
                    if cause.error_code == "CredentialSourceFailed"
                    else safe_message(cause.error_message, secrets) or "Unable to obtain PAM role credentials"
                ),
                request_id=_identifier(cause.request_id, secrets) or getattr(safe_cause, "request_id", None),
                cause=safe_cause,
            )
            failure.status_code = getattr(cause, "status_code", None) or getattr(safe_cause, "status_code", None)
        elif isinstance(cause, HttpException):
            if isinstance(cause.cause, (ClientException, ServerException)):
                safe_cause = copy_http_error(cause.cause, secrets)
            failure = CredentialException(
                "PamTransportError",
                safe_message(cause.message, secrets) or "PAM transport failed",
                cause=safe_cause,
                request_id=getattr(safe_cause, "request_id", None),
            )
            failure.status_code = getattr(safe_cause, "status_code", None)
        else:
            failure = CredentialException(
                _error_code(error.error_code, secrets) or "CredentialRefreshFailed",
                safe_message(error.error_message, secrets) or "Unable to obtain PAM role credentials",
                request_id=_identifier(getattr(error, "request_id", None), secrets),
            )
            failure.status_code = getattr(error, "status_code", None)
        if _retry_metadata is not None:
            _retry_metadata.copy_retry_metadata(error, failure)
    raise failure from safe_cause
