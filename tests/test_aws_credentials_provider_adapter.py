"""Tests for IDaaSPamAwsCredentialsProvider — resolve_credentials, get_boto3_session, close."""

import sys
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from cloud_idaas.adapter.aws.pam import credentials_provider
from cloud_idaas.adapter.aws.pam.credentials_provider import (
    AwsSessionCredentials,
    IDaaSPamAwsCredentialsProvider,
)
from cloud_idaas.core import CredentialException
from tests.conftest import (
    SAMPLE_ACCESS_KEY_ID,
    SAMPLE_EXPIRATION_DATETIME,
    SAMPLE_SECRET_ACCESS_KEY,
    SAMPLE_SESSION_TOKEN,
)


def _build_provider_with_mock_credential(credential):
    """Create a provider and inject a mock supplier that returns the given credential."""
    provider = IDaaSPamAwsCredentialsProvider(
        developer_api_endpoint="https://pam.example.com",
        idaas_instance_id="test-instance-id",
        oidc_token_provider=MagicMock(),
        role_arn="test-role-external-id",
    )
    mock_supplier = MagicMock()
    mock_supplier.get.return_value = credential
    provider._cached_result_supplier = mock_supplier
    return provider


class TestResolveCredentials:
    """Tests for resolve_credentials field mapping."""

    def test_fields_are_correctly_mapped(self, mock_credential_model):
        provider = _build_provider_with_mock_credential(mock_credential_model)
        credentials = provider.resolve_credentials()

        assert isinstance(credentials, AwsSessionCredentials)
        assert credentials.access_key_id == SAMPLE_ACCESS_KEY_ID
        assert credentials.secret_access_key == SAMPLE_SECRET_ACCESS_KEY
        assert credentials.session_token == SAMPLE_SESSION_TOKEN
        assert credentials.expiration == SAMPLE_EXPIRATION_DATETIME

    def test_expiration_is_none_when_credential_has_no_expiration(self):
        credential_no_exp = AwsSessionCredentials(
            access_key_id=SAMPLE_ACCESS_KEY_ID,
            secret_access_key=SAMPLE_SECRET_ACCESS_KEY,
            session_token=SAMPLE_SESSION_TOKEN,
        )
        provider = _build_provider_with_mock_credential(credential_no_exp)
        credentials = provider.resolve_credentials()

        assert credentials.expiration is None

    def test_boto3_session_reports_python_310_minimum(self, mock_credential_model, monkeypatch):
        provider = _build_provider_with_mock_credential(mock_credential_model)
        monkeypatch.setattr(credentials_provider, "sys", SimpleNamespace(version_info=(3, 9)))

        with pytest.raises(ImportError, match=r"requires Python 3\.10 or newer.*resolve_credentials"):
            provider.get_boto3_session()

        provider._cached_result_supplier.get.assert_not_called()

    @pytest.mark.skipif(sys.version_info < (3, 10), reason="The boto3 extra requires Python 3.10 or newer")
    def test_existing_boto3_client_refreshes_session_credentials(self, mock_credential_model):
        pytest.importorskip("boto3")
        first = replace(mock_credential_model, expiration=datetime.now(timezone.utc) + timedelta(seconds=60))
        second = replace(mock_credential_model, access_key_id="rotated-key", session_token="rotated-token")
        provider = _build_provider_with_mock_credential(first)
        supplier = provider._cached_result_supplier
        supplier.get.side_effect = [first, second]
        session = provider.get_boto3_session(region_name="us-east-1")
        client = session.client("sts")
        try:
            supplier.get.assert_not_called()
            credentials = client._request_signer._credentials
            assert credentials.get_frozen_credentials().access_key == SAMPLE_ACCESS_KEY_ID
            refreshed = credentials.get_frozen_credentials()
            assert (refreshed.access_key, refreshed.token) == ("rotated-key", "rotated-token")
        finally:
            close = getattr(client, "close", None)
            if close is not None:
                close()
        assert supplier.get.call_count == 2
        assert SAMPLE_SECRET_ACCESS_KEY not in repr(first)

    @pytest.mark.skipif(sys.version_info < (3, 10), reason="The boto3 extra requires Python 3.10 or newer")
    def test_expired_snapshot_rejected_during_signing(self, mock_credential_model):
        pytest.importorskip("boto3")
        expired = replace(mock_credential_model, expiration=datetime.now(timezone.utc) - timedelta(seconds=1))
        provider = _build_provider_with_mock_credential(expired)
        client = provider.get_boto3_session(region_name="us-east-1").client("sts")
        try:
            with pytest.raises(CredentialException) as caught:
                client.generate_presigned_url("get_caller_identity")
            assert caught.value.error_code == "ExpiredCredential"
        finally:
            client.close()
            provider.close()

    @pytest.mark.skipif(sys.version_info < (3, 10), reason="The boto3 extra requires Python 3.10 or newer")
    def test_explicit_boto3_profile_is_applied_before_resolver(self, mock_credential_model, monkeypatch, tmp_path):
        pytest.importorskip("boto3")
        config = tmp_path / "config"
        config.write_text("[profile selected]\nregion = us-west-2\n", encoding="utf-8")
        monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
        monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
        monkeypatch.setenv("AWS_PROFILE", "missing")
        monkeypatch.setenv("AWS_DEFAULT_PROFILE", "missing")
        provider = _build_provider_with_mock_credential(mock_credential_model)

        session = provider.get_boto3_session(profile_name="selected")

        assert session.profile_name == "selected"
        assert session.region_name == "us-west-2"
        assert session.get_credentials().get_frozen_credentials().access_key == SAMPLE_ACCESS_KEY_ID
