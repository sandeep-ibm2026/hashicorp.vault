# -*- coding: utf-8 -*-

# Copyright (c) 2026 Red Hat, Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

from unittest.mock import MagicMock, patch

import pytest

from ansible_collections.hashicorp.vault.plugins.module_utils.vault_exceptions import (
    VaultApiError,
    VaultPermissionError,
    VaultSecretNotFoundError,
)
from ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info import main


@pytest.fixture
def mock_module():
    module = MagicMock()
    module.params = {
        "url": "http://127.0.0.1:8200",
        "token": "test-token",
        "namespace": "admin",
        "name": None,
        "tpm_id": None,
    }
    module.check_mode = False
    return module


@pytest.fixture
def mock_client():
    client = MagicMock()
    client.tpm = MagicMock()
    return client


def _tpm_record(name="host-1", tpm_id="sha256-abc123", disabled=False, metadata=None):
    return {
        "id": tpm_id,
        "name": name,
        "metadata": metadata or {"env": "prod"},
        "disabled": disabled,
        "tpm_ek_public_key": "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A...\n-----END PUBLIC KEY-----\n",
    }


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_read_by_name_found(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "host-1"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    record = _tpm_record(name="host-1", tpm_id="sha256-111", disabled=False, metadata={"env": "prod"})
    mock_client.tpm.read_tpm.return_value = record

    main()

    mock_client.tpm.check_vault_version.assert_called_once()
    mock_client.tpm.read_tpm.assert_called_once_with("host-1")
    mock_module.exit_json.assert_called_once_with(
        changed=False,
        found=True,
        tpm_id="sha256-111",
        name="host-1",
        metadata={"env": "prod"},
        disabled=False,
        tpm_ek_public_key=record["tpm_ek_public_key"],
    )


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_read_by_id_found(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["tpm_id"] = "sha256-222"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    record = _tpm_record(name="host-2", tpm_id="sha256-222", disabled=True, metadata={"tier": "web"})
    mock_client.tpm.read_tpm_by_id.return_value = record

    main()

    mock_client.tpm.check_vault_version.assert_called_once()
    mock_client.tpm.read_tpm_by_id.assert_called_once_with("sha256-222")
    mock_module.exit_json.assert_called_once_with(
        changed=False,
        found=True,
        tpm_id="sha256-222",
        name="host-2",
        metadata={"tier": "web"},
        disabled=True,
        tpm_ek_public_key=record["tpm_ek_public_key"],
    )


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_id_precedence_over_name(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "host-1"
    mock_module.params["tpm_id"] = "sha256-333"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    record = _tpm_record(name="host-3", tpm_id="sha256-333")
    mock_client.tpm.read_tpm_by_id.return_value = record

    main()

    mock_client.tpm.read_tpm_by_id.assert_called_once_with("sha256-333")
    mock_client.tpm.read_tpm.assert_not_called()
    mock_module.exit_json.assert_called_once_with(
        changed=False,
        found=True,
        tpm_id="sha256-333",
        name="host-3",
        metadata={"env": "prod"},
        disabled=False,
        tpm_ek_public_key=record["tpm_ek_public_key"],
    )


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_not_found_by_name(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "nonexistent-host"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    mock_client.tpm.read_tpm.return_value = None

    main()

    mock_client.tpm.read_tpm.assert_called_once_with("nonexistent-host")
    mock_module.exit_json.assert_called_once_with(
        changed=False,
        found=False,
    )


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_not_found_by_id(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["tpm_id"] = "sha256-nonexistent"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    mock_client.tpm.read_tpm_by_id.return_value = None

    main()

    mock_client.tpm.read_tpm_by_id.assert_called_once_with("sha256-nonexistent")
    mock_module.exit_json.assert_called_once_with(
        changed=False,
        found=False,
    )


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_version_check_fails_on_oss(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "host-1"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    mock_client.tpm.check_vault_version.side_effect = VaultApiError(
        "This module requires Vault Enterprise >= 2.2.0. Found: 1.15.0."
    )

    main()

    mock_client.tpm.read_tpm.assert_not_called()
    mock_module.fail_json.assert_called_once_with(
        msg="Vault API error: This module requires Vault Enterprise >= 2.2.0. Found: 1.15.0."
    )


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_permission_error(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "host-1"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    mock_client.tpm.read_tpm.side_effect = VaultPermissionError("permission denied", 403, [])

    main()

    mock_module.fail_json.assert_called_once_with(msg="Permission denied: permission denied")


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_api_error(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "host-1"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    mock_client.tpm.read_tpm.side_effect = VaultApiError("server error", 500, [])

    main()

    mock_module.fail_json.assert_called_once_with(msg="Vault API error: server error")


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_generic_exception(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "host-1"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    mock_client.tpm.read_tpm.side_effect = RuntimeError("unexpected network glitch")

    main()

    mock_module.fail_json.assert_called_once_with(msg="Operation failed: unexpected network glitch")


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_secret_not_found_exception_returns_not_found(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "host-1"
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    mock_client.tpm.read_tpm.side_effect = VaultSecretNotFoundError("not found", 404, [])

    main()

    mock_module.exit_json.assert_called_once_with(
        changed=False,
        found=False,
    )


@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.AnsibleModule")
@patch("ansible_collections.hashicorp.vault.plugins.modules.tpm_identity_info.get_authenticated_client")
def test_check_mode(mock_get_client, mock_module_cls, mock_module, mock_client):
    mock_module.params["name"] = "host-1"
    mock_module.check_mode = True
    mock_module_cls.return_value = mock_module
    mock_get_client.return_value = mock_client

    record = _tpm_record(name="host-1")
    mock_client.tpm.read_tpm.return_value = record

    main()

    mock_client.tpm.read_tpm.assert_called_once_with("host-1")
    mock_module.exit_json.assert_called_once_with(
        changed=False,
        found=True,
        tpm_id=record["id"],
        name="host-1",
        metadata=record["metadata"],
        disabled=False,
        tpm_ek_public_key=record["tpm_ek_public_key"],
    )
