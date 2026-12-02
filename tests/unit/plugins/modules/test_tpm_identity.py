# -*- coding: utf-8 -*-

# Copyright (c) 2026 Red Hat, Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import runpy
import sys
from unittest.mock import MagicMock, patch

import pytest

from ansible_collections.hashicorp.vault.plugins.module_utils.vault_exceptions import (
    VaultApiError,
    VaultPermissionError,
    VaultSecretNotFoundError,
)
from ansible_collections.hashicorp.vault.plugins.module_utils.vault_tpm import compute_tpm_id
from ansible_collections.hashicorp.vault.plugins.modules.tpm_identity import main

MODULE = "ansible_collections.hashicorp.vault.plugins.modules.tpm_identity"

# RSA-2048 PKIX public key. Its ID was computed independently of the helper with:
#   openssl pkey -pubin -in key.pem -outform DER | openssl dgst -sha256
EK_PEM = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuwhOJC7qSavaeXH31o5L
LNbZ+q8QPjGHGOw5au2hKXNAAFlxD4s6cxZ93icA14CmJAAMrfdsh5b2ljnKnaH2
kNCQ8vnlhHGKco3N96bMPPoOmZN0juoRY87/3XHCW47e7Bxa1qjyzQeiP8AZX/8y
MKzp6Z/hpVKdSpASXikGwap9q8mnZNlxM8ZlJxHfm/2258h58I7aEjiV7JE30rD2
o7VnwsAM3m0Eo8VGXybZBlm6rijgHq6IV9uhomK9wtrKz+ENY8faJz+bcY0unhut
valGWqA89jWsWbvb7ZB2Mw6RRGulTK0fNOWQaPwsPbQcaCITtrFj9AT/sMkZIUqn
EwIDAQAB
-----END PUBLIC KEY-----
"""
EK_ID = "sha256-dbf62239ad357dab053d7f9e368eae133f33fdc1e0e774953961d03f0632d32a"

ALREADY_EXISTS = "tpm record already exists for given tpm_ek_public_key"


class _Exit(SystemExit):
    """Like AnsibleModule.exit_json and fail_json, which end in SystemExit and so bypass ``except Exception``."""

    def __init__(self, kwargs):
        super().__init__(kwargs)
        self.kwargs = kwargs


class _Fail(_Exit):
    pass


def _raise(exc_class):
    def _side_effect(**kwargs):
        raise exc_class(kwargs)

    return _side_effect


@pytest.fixture
def mock_module():
    module = MagicMock()
    module.params = {
        "url": "http://127.0.0.1:8200",
        "token": "test-token",
        "namespace": "admin",
        "name": "host-1",
        "state": "present",
        "ek_pem": EK_PEM,
        "metadata": None,
    }
    module.check_mode = False
    module.exit_json.side_effect = _raise(_Exit)
    module.fail_json.side_effect = _raise(_Fail)
    return module


@pytest.fixture
def client():
    client = MagicMock()
    client.tpm.read_tpm_by_id.return_value = None
    client.tpm.read_tpm.return_value = None
    client.tpm.register_tpm.return_value = {"data": _record()}
    return client


def _record(name="host-1", tpm_id=EK_ID, metadata=None, disabled=False):
    return {
        "id": tpm_id,
        "name": name,
        "metadata": metadata if metadata is not None else {},
        "disabled": disabled,
        "tpm_ek_public_key": EK_PEM,
    }


def _run(mock_module, client):
    """Run main() and return (kwargs passed to exit_json or fail_json, whether it failed)."""
    with patch(f"{MODULE}.AnsibleModule", return_value=mock_module):
        with patch(f"{MODULE}.get_authenticated_client", return_value=client):
            try:
                main()
            except _Fail as e:
                return e.kwargs, True
            except _Exit as e:
                return e.kwargs, False
    raise AssertionError("module neither exited nor failed")


def _no_writes(client):
    client.tpm.register_tpm.assert_not_called()
    client.tpm.update_tpm.assert_not_called()
    client.tpm.delete_tpm.assert_not_called()


def test_fixture_id_is_the_openssl_value():
    # Guards the fixture: the expected ID comes from openssl, not from the helper under test.
    assert compute_tpm_id(EK_PEM) == EK_ID


def test_enroll_new_tpm(mock_module, client):
    mock_module.params["metadata"] = {"env": "prod"}
    client.tpm.register_tpm.return_value = {"data": _record(metadata={"env": "prod"})}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.check_vault_version.assert_called_once_with()
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={"env": "prod"})
    assert result["changed"] is True
    assert result["tpm_id"] == EK_ID
    assert result["registered"] is True
    assert result["name"] == "host-1"
    assert result["metadata"] == {"env": "prod"}
    assert result["disabled"] is False
    assert result["msg"] == "TPM identity 'host-1' enrolled successfully"


def test_enroll_without_metadata(mock_module, client):
    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None)
    assert result["changed"] is True
    assert result["metadata"] == {}


@pytest.mark.parametrize("response", [{}, None])
def test_enroll_with_empty_response_reports_the_computed_id(mock_module, client, response):
    client.tpm.register_tpm.return_value = response

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is True
    assert result["tpm_id"] == EK_ID
    assert result["name"] is None
    assert result["disabled"] is False


def test_idempotency_key_is_tpm_id_not_name(mock_module, client):
    # The record with this ID is stored under another name. It is found by ID, nothing is written,
    # and the requested name is never read.
    client.tpm.read_tpm_by_id.return_value = _record(name="old-name", metadata={"a": "b"})

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm_by_id.assert_called_once_with(EK_ID)
    client.tpm.read_tpm.assert_not_called()
    _no_writes(client)
    assert result["changed"] is False
    assert result["registered"] is True
    assert result["tpm_id"] == EK_ID
    assert result["name"] == "old-name"
    assert result["metadata"] == {"a": "b"}
    assert "old-name" in result["msg"]


def test_existing_record_keeps_metadata_and_disabled(mock_module, client):
    # Changed metadata is not pushed, and a disabled record is left disabled.
    mock_module.params["metadata"] = {"new": "value"}
    client.tpm.read_tpm_by_id.return_value = _record(metadata={"old": "value"}, disabled=True)

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is False
    assert result["metadata"] == {"old": "value"}
    assert result["disabled"] is True


def test_existing_record_with_null_metadata_returns_empty_dict(mock_module, client):
    record = _record()
    record["metadata"] = None
    client.tpm.read_tpm_by_id.return_value = record

    result, _ = _run(mock_module, client)

    assert result["metadata"] == {}


def test_name_used_by_another_ek_fails_without_write(mock_module, client):
    client.tpm.read_tpm.return_value = _record(tpm_id="sha256-other")

    result, failed = _run(mock_module, client)

    assert failed
    client.tpm.read_tpm.assert_called_once_with("host-1")
    _no_writes(client)
    assert "force_reenroll: true" in result["msg"]
    assert "'host-1'" in result["msg"]


def test_name_used_by_another_ek_fails_in_check_mode(mock_module, client):
    mock_module.check_mode = True
    client.tpm.read_tpm.return_value = _record(tpm_id="sha256-other")

    result, failed = _run(mock_module, client)

    assert failed
    assert "force_reenroll: true" in result["msg"]
    _no_writes(client)


def test_check_mode_new_tpm_makes_no_write(mock_module, client):
    mock_module.check_mode = True
    mock_module.params["metadata"] = {"env": "prod"}

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is True
    assert result["registered"] is False
    assert result["tpm_id"] == EK_ID
    assert result["name"] == "host-1"
    assert result["metadata"] == {"env": "prod"}
    assert result["disabled"] is False
    assert result["msg"] == "Would have enrolled TPM identity 'host-1' if not in check mode."


def test_check_mode_existing_tpm_is_unchanged(mock_module, client):
    mock_module.check_mode = True
    client.tpm.read_tpm_by_id.return_value = _record()

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is False
    assert result["registered"] is True


def test_duplicate_ek_error_is_not_changed(mock_module, client):
    # The first read finds nothing (same EK enrolled by a concurrent run), the read after the error finds it.
    client.tpm.read_tpm_by_id.side_effect = [None, _record(name="other-host")]
    client.tpm.register_tpm.side_effect = VaultApiError(f"API request failed: ['{ALREADY_EXISTS}']", 400, [])

    result, failed = _run(mock_module, client)

    assert not failed
    assert client.tpm.read_tpm_by_id.call_count == 2
    client.tpm.read_tpm_by_id.assert_called_with(EK_ID)
    assert result["changed"] is False
    assert result["registered"] is True
    assert result["name"] == "other-host"
    assert result["tpm_id"] == EK_ID


def test_duplicate_ek_error_is_matched_on_text_not_status_code(mock_module, client):
    client.tpm.read_tpm_by_id.side_effect = [None, _record()]
    client.tpm.register_tpm.side_effect = VaultApiError(f"API request failed: ['{ALREADY_EXISTS}']", 409, [])

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is False


def test_duplicate_ek_error_but_record_cannot_be_read_back_fails(mock_module, client):
    client.tpm.read_tpm_by_id.side_effect = [None, None]
    client.tpm.register_tpm.side_effect = VaultApiError(f"API request failed: ['{ALREADY_EXISTS}']", 400, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert "could not be read back" in result["msg"]
    assert EK_ID in result["msg"]


def test_name_taken_by_another_ek_after_the_read_gives_reenroll_message(mock_module, client):
    # A race: the name was enrolled with a different EK between the reads and the POST.
    client.tpm.register_tpm.side_effect = VaultApiError(
        "API request failed: ['tpm_ek_public_key cannot be updated']", 400, []
    )

    result, failed = _run(mock_module, client)

    assert failed
    assert "force_reenroll: true" in result["msg"]


def test_404_on_registration_reports_enterprise_required(mock_module, client):
    client.tpm.register_tpm.side_effect = VaultSecretNotFoundError("not found", 404, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "TPM identity API not found — this feature requires Vault Enterprise."


def test_other_api_error_on_registration_fails(mock_module, client):
    client.tpm.register_tpm.side_effect = VaultApiError("invalid metadata", 400, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "Vault API error: invalid metadata"


def test_permission_denied_on_registration(mock_module, client):
    client.tpm.register_tpm.side_effect = VaultPermissionError("denied", 403, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "Permission denied: denied"


def test_permission_denied_on_read(mock_module, client):
    client.tpm.read_tpm_by_id.side_effect = VaultPermissionError("denied", 403, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "Permission denied: denied"
    _no_writes(client)


def test_oss_vault_fails_before_any_read_or_write(mock_module, client):
    client.tpm.check_vault_version.side_effect = VaultApiError(
        "This module requires Vault Enterprise >= 2.2.0. Found: 1.16.0.", None, None
    )

    result, failed = _run(mock_module, client)

    assert failed
    assert "requires Vault Enterprise >= 2.2.0" in result["msg"]
    client.tpm.read_tpm_by_id.assert_not_called()
    client.tpm.read_tpm.assert_not_called()
    _no_writes(client)


@pytest.mark.parametrize(
    "bad_pem",
    [
        "not a pem",
        "",
        EK_PEM.replace("PUBLIC KEY", "CERTIFICATE"),
        "-----BEGIN PUBLIC KEY-----\n!!!notbase64!!!\n-----END PUBLIC KEY-----\n",
        123,
    ],
)
def test_bad_pem_fails_locally_without_api_call(mock_module, client, bad_pem):
    mock_module.params["ek_pem"] = bad_pem

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"].startswith("Invalid ek_pem:")
    client.tpm.check_vault_version.assert_not_called()
    client.tpm.read_tpm_by_id.assert_not_called()
    client.tpm.read_tpm.assert_not_called()
    _no_writes(client)


def test_non_string_metadata_value_fails_locally(mock_module, client):
    mock_module.params["metadata"] = {"count": 5}

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "metadata values must be strings, but 'count' is int"
    client.tpm.check_vault_version.assert_not_called()
    _no_writes(client)


def test_whitespace_variants_of_pem_give_the_same_id(mock_module, client):
    mock_module.params["ek_pem"] = "  \n" + EK_PEM.replace("\n", "\r\n")
    client.tpm.read_tpm_by_id.return_value = _record()

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm_by_id.assert_called_once_with(EK_ID)
    assert result["tpm_id"] == EK_ID


def test_unexpected_error_is_reported(mock_module, client):
    client.tpm.read_tpm_by_id.side_effect = RuntimeError("boom")

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "Operation failed: boom"


def test_token_is_never_in_the_result(mock_module, client):
    result, failed = _run(mock_module, client)

    assert not failed
    assert "test-token" not in repr(result)
    assert "token" not in result


def test_argument_spec():
    captured = {}

    def fake_module(**kwargs):
        captured.update(kwargs)
        raise _Exit({})

    with patch(f"{MODULE}.AnsibleModule", side_effect=fake_module):
        with pytest.raises(_Exit):
            main()

    spec = captured["argument_spec"]
    assert spec["token"]["no_log"] is True
    assert spec["secret_id"]["no_log"] is True
    assert spec["name"]["required"] is True
    assert spec["ek_pem"]["required"] is True
    assert spec["state"]["choices"] == ["present"]
    assert spec["metadata"]["type"] == "dict"
    assert captured["supports_check_mode"] is True


def test_module_runs_main_when_executed_as_a_script():
    # AnsibleModule is replaced at its source, because running as __main__ imports it afresh.
    with patch.dict(sys.modules):
        sys.modules.pop(MODULE)
        with patch("ansible.module_utils.basic.AnsibleModule", side_effect=_Exit({})) as module_cls:
            with pytest.raises(_Exit):
                runpy.run_module(MODULE, run_name="__main__")

    module_cls.assert_called_once()
