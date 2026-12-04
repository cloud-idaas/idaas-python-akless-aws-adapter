"""Validate the PAM transport and preserve safe response diagnostics."""

import json
import re
from collections.abc import Mapping
from decimal import Decimal
from urllib.parse import urlsplit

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
    try:
        parsed = urlsplit(endpoint if "://" in endpoint else "https://" + endpoint)
        _ = parsed.port
        if (parsed.scheme == "https" and parsed.hostname and parsed.username is None
                and parsed.path in ("", "/") and not parsed.query and not parsed.fragment
                and not any(char.isspace() for char in endpoint)):
            return parsed.netloc
    except ValueError:
        pass
    raise ValueError("PAM Developer API endpoint must be a valid HTTPS endpoint")


def _identifier(value, secrets):
    value = str(value) if isinstance(value, str) or type(value) is int else value
    if isinstance(value, str) and 0 < len(value) <= 256 and sanitize_diagnostic(value, secrets) == value:
        return value
    return None


def _fields(response, data, secrets):
    data = data if isinstance(data, dict) else {}
    raw_headers = getattr(response, "headers", None)
    headers = {name.lower(): value for name, value in raw_headers.items()} if isinstance(raw_headers, Mapping) else {}
    code = _identifier(data.get("error") or data.get("Code") or data.get("code") or data.get("errorCode"), secrets)
    request_id = next((safe for value in (
        data.get("request_id"), data.get("requestId"), data.get("RequestId"), data.get("requestid"),
        data.get("RequestID"),
        headers.get("x-acs-request-id"), headers.get("x-acs-requestid"),
        headers.get("x-request-id"), headers.get("request-id"),
    ) if (safe := _identifier(value, secrets)) is not None), None)
    return code, request_id


def invalid_response(response, message, token, data=None, *, code="InvalidCredentialResponse"):
    error_code, request_id = _fields(response, data, (token,))
    failure = CredentialException(error_code or code, message, request_id=request_id)
    failure.status_code = response.status_code
    return failure


def _read_body(body):
    try:
        return json.loads(body, parse_float=Decimal)
    except (TypeError, ValueError):
        return None


def _response_failure(response, data, secrets):
    status = response.status_code
    code, request_id = _fields(response, data, secrets)
    fields = data if isinstance(data, dict) else {}
    detail = (
        fields.get("error_description") or fields.get("Message") or fields.get("message")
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
    data = _read_body(response.body)
    if response.status_code != 200:
        raise _response_failure(response, data, (token,))
    credential = data.get("cloudAccountRoleAccessCredential") if isinstance(data, dict) else None
    sts = credential.get(vendor_key) if isinstance(credential, dict) else None
    if not isinstance(sts, dict) or any(
        not isinstance(sts.get(field), str) or not sts[field] or sts[field] != sts[field].strip()
        for field in required_fields
    ):
        raise invalid_response(response, "PAM returned an incomplete role credential", token, data)
    return data, credential, sts


def get_cached_credential(cache):
    try:
        return cache.get()
    except CacheException as error:
        cause = error.cause
        for _ in range(4):
            if not isinstance(cause, CacheException) or cause.cause is None:
                break
            cause = cause.cause
        if isinstance(cause, ConcurrentOperationException):
            failure = ConcurrentOperationException(cause.error_code, cause.error_message)
        elif isinstance(cause, (ClientException, ServerException)):
            category = ServerException if isinstance(cause, ServerException) else ClientException
            failure = category(
                cause.error_code or "PamRequestFailed", safe_message(cause.error_message) or "PAM request failed",
                cause.request_id, cause.status_code,
            )
        elif isinstance(cause, CredentialException):
            failure = CredentialException(
                cause.error_code or "CredentialRefreshFailed",
                safe_message(cause.error_message) or "Unable to obtain PAM role credentials",
                request_id=cause.request_id,
            )
            failure.status_code = getattr(cause, "status_code", None)
        elif isinstance(cause, HttpException):
            failure = CredentialException("PamTransportError", safe_message(cause.message) or "PAM transport failed")
        else:
            failure = CredentialException(
                error.error_code or "CredentialRefreshFailed",
                error.error_message or "Unable to obtain PAM role credentials",
            )
    raise failure
