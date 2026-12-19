"""IDaaS PAM AWS credentials provider.

Obtains AWS STS temporary credentials from the PAM Developer API
using an OIDC Token, with automatic caching and expiration-based refresh.
Can be used directly with boto3 via ``get_boto3_session()``.
"""

import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from cloud_idaas.adapter.aws.domain.constants import (
    ACCESS_CREDENTIAL_EXPIRES_AT,
    AWS_ACCESS_KEY_ID,
    AWS_EXPIRATION,
    AWS_SECRET_ACCESS_KEY,
    AWS_SESSION_TOKEN,
    AWS_STS_TOKEN,
    AWS_VENDOR,
    CLOUD_ACCOUNT_ROLE_DURATION_SECONDS,
    CLOUD_ACCOUNT_ROLE_EXTERNAL_ID,
    OBTAIN_ACCESS_CREDENTIAL_PATH,
)
from cloud_idaas.adapter.aws.pam._core_diagnostics import call_external, read_credential_source
from cloud_idaas.adapter.aws.pam._pam_response import (
    PamHttpClient,
    get_cached_credential,
    https_endpoint,
    invalid_response,
    read_sts,
)
from cloud_idaas.core import CredentialException, HttpConstants
from cloud_idaas.core.cache import RefreshResult, StaleValueBehavior
from cloud_idaas.core.config.http_configuration import HttpConfiguration
from cloud_idaas.core.config.user_agent_config import UserAgentConfig
from cloud_idaas.core.http.http_client import HttpClient
from cloud_idaas.core.http.http_method import HttpMethod
from cloud_idaas.core.http.http_request import HttpRequest
from cloud_idaas.core.implementation.abstract_refreshed_credential_provider import AbstractRefreshedCredentialProvider
from cloud_idaas.core.provider.oidc_token_provider import OidcTokenProvider
from cloud_idaas.core.util.cloud_credential_util import CloudCredentialUtil
from cloud_idaas.core.util.request_util import RequestUtil


@dataclass(frozen=True)
class AwsSessionCredentials:
    """AWS STS session credentials.

    Attributes:
        access_key_id: STS Access Key ID.
        secret_access_key: STS Secret Access Key.
        session_token: STS Session Token.
        expiration: Credential expiration time (UTC), or ``None`` if unknown.
    """

    access_key_id: str = field(repr=False)
    secret_access_key: str = field(repr=False)
    session_token: str = field(repr=False)
    expiration: Optional[datetime] = None


class IDaaSPamAwsCredentialsProvider(AbstractRefreshedCredentialProvider["AwsSessionCredentials"]):
    """IDaaS PAM AWS credentials provider.

    Requests AWS STS temporary credentials from the PAM Developer API using an
    OIDC Token, with automatic caching and expiration-based refresh backed by
    :class:`AbstractRefreshedCredentialProvider`. Can be used directly with all
    AWS service clients (S3, DynamoDB, Lambda, EC2, SQS, etc.) via
    ``resolve_credentials()`` or ``get_boto3_session()``.

    Args:
        developer_api_endpoint: PAM Developer API endpoint.
        idaas_instance_id: IDaaS instance ID.
        oidc_token_provider: OIDC Token provider from Core SDK.
        role_arn: Cloud Account Role ARN.
        duration_seconds: Optional requested STS lifetime (900 to 43200 seconds).
        http_configuration: Core HTTP settings for the PAM client, including proxy, TLS, and User-Agent.
        connect_timeout: Connection timeout in milliseconds. Overrides the configuration value (default 5000).
        read_timeout: Read timeout in milliseconds. Overrides the configuration value (default 10000).
        async_credential_update_enabled: Run prefetch in the background (defaults to True).

    Raises:
        ValueError: If any required parameter is empty or None.
    """

    def __init__(
        self,
        *,
        developer_api_endpoint: str,
        idaas_instance_id: str,
        oidc_token_provider: OidcTokenProvider,
        role_arn: str,
        connect_timeout: Optional[int] = None,
        read_timeout: Optional[int] = None,
        duration_seconds: Optional[int] = None,
        async_credential_update_enabled: bool = True,
        stale_value_behavior: StaleValueBehavior = StaleValueBehavior.LENIENT,
        http_configuration: Optional[HttpConfiguration] = None,
        _proxy_configuration: Optional[HttpConfiguration] = None,
    ) -> None:
        if duration_seconds is not None and (
            isinstance(duration_seconds, bool)
            or not isinstance(duration_seconds, int)
            or not 900 <= duration_seconds <= 43200
        ):
            raise ValueError("Session duration must be an integer between 900 and 43200 seconds.")
        self._duration_seconds = duration_seconds
        if not isinstance(idaas_instance_id, str) or not idaas_instance_id.strip():
            raise ValueError("idaas_instance_id cannot be empty.")
        if oidc_token_provider is None:
            raise ValueError("oidc_token_provider cannot be None.")
        if not role_arn:
            raise ValueError("role_arn cannot be empty.")

        super().__init__(
            async_credential_update_enabled=async_credential_update_enabled,
            stale_value_behavior=stale_value_behavior,
            share_refresh=True,
        )
        enable_backoff = getattr(self._cached_result_supplier, "_enable_failure_backoff", None)
        if enable_backoff is not None:
            if hasattr(self._cached_result_supplier, "_cold_start_throttling_retry"):
                enable_backoff(cold_start_throttling_retry=True)
            else:
                enable_backoff()

        self.role_arn = role_arn
        self.oidc_token_provider = oidc_token_provider
        # 旧接口显式指定的超时优先，其余选项继承创建时的配置。
        config = http_configuration or HttpConfiguration()
        self.connect_timeout = config.connect_timeout if connect_timeout is None else connect_timeout
        self.read_timeout = config.read_timeout if read_timeout is None else read_timeout
        adapter_component = UserAgentConfig.component(
            "idaas-python-akless-aws-adapter", "cloud-idaas-akless-aws-adapter"
        )
        self._user_agent = UserAgentConfig.get_user_agent_message(
            http_configuration,
            primary_component=adapter_component,
        )
        self.idaas_instance_id: str = idaas_instance_id

        https_endpoint(developer_api_endpoint)
        self.developer_api_endpoint: str = developer_api_endpoint
        self.developer_api_path: str = OBTAIN_ACCESS_CREDENTIAL_PATH % self.idaas_instance_id

        self._owned_transport = PamHttpClient(
            connect_timeout=self.connect_timeout,
            read_timeout=self.read_timeout,
            unsafe_ignore_ssl_cert=config.unsafe_ignore_ssl_cert,
            proxy_configuration=_proxy_configuration if _proxy_configuration is not None else config,
        )
        self._http_client: HttpClient = self._owned_transport
        self._closed = threading.Event()
        self._oidc_token: Optional[str] = None
        self._expiration: Optional[datetime] = None

    @property
    def role_arn(self) -> str:
        return self._role_arn

    @role_arn.setter
    def role_arn(self, value: str) -> None:
        self._set_pam_identity("_role_arn", value)

    @property
    def oidc_token_provider(self) -> OidcTokenProvider:
        return self._oidc_token_provider

    @oidc_token_provider.setter
    def oidc_token_provider(self, value: OidcTokenProvider) -> None:
        self._set_pam_identity("_oidc_token_provider", value)

    def _set_pam_identity(self, name: str, value: object) -> None:
        cache = getattr(self, "_cached_result_supplier", None)
        replace_identity = getattr(cache, "_replace_refresh_identity", None)
        state = vars(self)
        if name not in state or replace_identity is None:
            state[name] = value
            return

        retired: tuple[object, ...] = ()

        def update() -> bool:
            nonlocal retired
            previous = state[name]
            if previous is value:
                return False
            same_role = (
                name == "_role_arn"
                and isinstance(previous, str)
                and isinstance(value, str)
                and str.__eq__(previous, value)
            )
            retired = (previous, state.get("_oidc_token"), state.get("_expiration"))
            state[name] = value
            if same_role:
                return False
            state.update(_oidc_token=None, _expiration=None)
            return True

        replace_identity(update)
        # Releasing a caller-owned source can run its finalizer outside the cache lock.
        del retired

    @property
    def oidc_token(self) -> Optional[str]:
        """The most recently used OIDC Token."""
        return self._oidc_token

    @property
    def expiration(self) -> Optional[datetime]:
        """Expiration time of the current credentials (UTC)."""
        return self._expiration

    @property
    def provider_name(self) -> str:
        """Credentials provider name."""
        return "oidc_role_arn"

    def resolve_credentials(self) -> AwsSessionCredentials:
        """Resolve AWS session credentials.

        Returns cached credentials if they have not expired; otherwise
        triggers an automatic refresh via the PAM Developer API.

        Returns:
            An ``AwsSessionCredentials`` object containing accessKeyId,
            secretAccessKey, sessionToken, and expiration.
        """
        credential = get_cached_credential(self.get_cached_result_supplier(), lambda: self._oidc_token)
        self._ensure_open()
        if credential.expiration is not None and datetime.now(timezone.utc) >= credential.expiration:
            raise CredentialException("ExpiredCredential", "AWS session credential is expired")
        return credential

    def close(self) -> None:
        """Stop refreshing credentials and close the owned PAM transport."""
        self._closed.set()
        try:
            super().close()
        finally:
            self._owned_transport.close()

    def _ensure_open(self) -> None:
        if self._closed.is_set():
            raise CredentialException("CredentialProviderClosed", "Credential provider is closed")

    def get_boto3_session(self, **kwargs: Any) -> Any:
        """Create a ``boto3.Session`` with IDaaS PAM credentials.

        Requires Python 3.10 or newer and the ``boto3`` extra. Keep the
        provider open while the session or its clients are in use so they can refresh.
        """
        if sys.version_info < (3, 10):
            raise ImportError("get_boto3_session() requires Python 3.10 or newer. Use resolve_credentials() on 3.9.")

        import boto3
        from botocore.credentials import CredentialProvider, Credentials, ReadOnlyCredentials
        from botocore.session import get_session

        def resolve():
            credentials = self.resolve_credentials()
            if credentials.expiration is None:
                raise CredentialException("InvalidExpiration", "AWS session credentials require a future expiration")
            return credentials

        class PamCredentials(Credentials):
            account_id = None

            def __init__(self, method):
                self.method = method

            @property
            def access_key(self):
                return resolve().access_key_id

            @property
            def secret_key(self):
                return resolve().secret_access_key

            @property
            def token(self):
                return resolve().session_token

            def get_frozen_credentials(self):
                # Core owns the refresh policy. Each signing operation reads one complete generation.
                credentials = resolve()
                return ReadOnlyCredentials(
                    credentials.access_key_id,
                    credentials.secret_access_key,
                    credentials.session_token,
                )

        class PamCredentialProvider(CredentialProvider):
            METHOD = "idaas-pam"

            def load(self):
                return PamCredentials(self.METHOD)

        # Do not permit boto3 to overwrite the PAM provider with static credentials.
        forbidden = {"aws_access_key_id", "aws_secret_access_key", "aws_session_token", "aws_account_id"}
        if forbidden.intersection(kwargs):
            raise ValueError("Pass PAM credentials through the provider, not through boto3 session arguments")
        session = kwargs.pop("botocore_session", None)
        if session is None:
            session = get_session()
        elif session._credentials is not None:
            raise ValueError("Pass a botocore session that has not loaded credentials")
        boto_session = boto3.Session(botocore_session=session, **kwargs)
        resolver = session.get_component("credential_provider")
        if PamCredentialProvider.METHOD in [provider.METHOD for provider in resolver.providers]:
            raise ValueError("The botocore session is already configured with PAM credentials")
        if resolver.providers:
            resolver.insert_before(resolver.providers[0].METHOD, PamCredentialProvider())
        else:
            resolver.providers.append(PamCredentialProvider())
        return boto_session

    def _refresh_credential(self) -> RefreshResult[AwsSessionCredentials]:
        return self._get_new_session_credentials(self._http_client)

    def _get_new_session_credentials(self, client: HttpClient) -> RefreshResult[AwsSessionCredentials]:
        """Obtain new AWS STS temporary credentials from the PAM Developer API."""
        endpoint = https_endpoint(self.developer_api_endpoint)
        snapshot = getattr(self._cached_result_supplier, "_snapshot_refresh_source", lambda read: read())
        role_arn, source = self.role_arn, self.oidc_token_provider
        snapshot(lambda: None)
        state = vars(self)

        def read_token() -> str:
            token = source.get_oidc_token()
            self._ensure_open()
            if not isinstance(token, str) or not token.strip() or not token.isprintable():
                raise CredentialException(
                    "InvalidTokenResponse", "Credential provider did not return a valid Bearer token"
                )
            return token

        token = read_credential_source(read_token)
        snapshot(lambda: None)

        queries = {CLOUD_ACCOUNT_ROLE_EXTERNAL_ID: role_arn}
        if self._duration_seconds is not None:
            queries[CLOUD_ACCOUNT_ROLE_DURATION_SECONDS] = str(self._duration_seconds)

        url = RequestUtil.compose_url(endpoint, self.developer_api_path, queries, "https")

        headers = {
            HttpConstants.AUTHORIZATION_HEADER: [f"{HttpConstants.BEARER}{HttpConstants.SPACE}{token}"],
        }

        if self._user_agent and self._user_agent.strip():
            headers["User-Agent"] = [self._user_agent]
        http_request = HttpRequest.builder().http_method(HttpMethod.GET).url(url).headers(headers).build()

        snapshot(lambda: None)
        response = call_external(lambda: client.send(http_request), secrets=(token,))
        data, access_credential, sts_token = read_sts(
            response,
            token,
            AWS_STS_TOKEN,
            (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_EXPIRATION),
        )
        # 先解析 AWS 自身及外层期限，再以真实时钟判定过期，以保留两种公开错误码。
        aws_credential = {AWS_STS_TOKEN: sts_token}
        if ACCESS_CREDENTIAL_EXPIRES_AT in access_credential:
            aws_credential[ACCESS_CREDENTIAL_EXPIRES_AT] = access_credential[ACCESS_CREDENTIAL_EXPIRES_AT]
        try:
            _, expiration_datetime = CloudCredentialUtil.validate_credential(
                aws_credential, AWS_VENDOR, now=datetime.min.replace(tzinfo=timezone.utc)
            )
        except (CredentialException, TypeError, ValueError, OverflowError):
            expiration_datetime = None
        if expiration_datetime is None:
            raise invalid_response(response, "Invalid STS expiration", token, data, code="InvalidExpiration")

        credential = AwsSessionCredentials(
            access_key_id=sts_token[AWS_ACCESS_KEY_ID],
            secret_access_key=sts_token[AWS_SECRET_ACCESS_KEY],
            session_token=sts_token[AWS_SESSION_TOKEN],
            expiration=expiration_datetime,
        )

        now = datetime.now(timezone.utc)
        if expiration_datetime <= now:
            raise invalid_response(
                response,
                "PAM returned an expired credential",
                token,
                data,
                code="ExpiredCredential",
            )
        result = RefreshResult.from_expiration(credential, now, expiration_datetime)
        def publish() -> None:
            state.update(_oidc_token=token, _expiration=expiration_datetime)

        if hasattr(result, "_on_commit"):
            result._on_commit = publish
        else:
            snapshot(publish)
        return result
