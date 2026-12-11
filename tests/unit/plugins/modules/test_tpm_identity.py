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
        "update": False,
        "force_reenroll": False,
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
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={"env": "prod"}, tpm_id=None)
    assert result["changed"] is True
    assert result["tpm_id"] == EK_ID
    assert result["registered"] is True
    assert result["name"] == "host-1"
    assert result["metadata"] == {"env": "prod"}
    assert result["disabled"] is False
    assert result["msg"] == "TPM identity 'host-1' enrolled successfully"


def test_default_is_a_plain_create_without_any_read(mock_module, client):
    # Vault decides the outcome, so nothing is read first and no id is sent.
    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm_by_id.assert_not_called()
    client.tpm.read_tpm.assert_not_called()
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None, tpm_id=None)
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


def test_registered_ek_fails_instead_of_reporting_ok(mock_module, client):
    # A cloned VM presents the registered EK under a new name. This must not look like a healthy host.
    client.tpm.register_tpm.side_effect = VaultApiError(f"API request failed: ['{ALREADY_EXISTS}']", 400, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert "already registered" in result["msg"]
    assert "update: true" in result["msg"]
    assert "clone" in result["msg"]
    assert result["tpm_id"] == EK_ID
    client.tpm.read_tpm_by_id.assert_not_called()
    client.tpm.update_tpm.assert_not_called()


def test_registered_ek_error_is_matched_on_text_not_status_code(mock_module, client):
    client.tpm.register_tpm.side_effect = VaultApiError(f"API request failed: ['{ALREADY_EXISTS}']", 409, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert "already registered" in result["msg"]


def test_name_used_by_another_ek_fails(mock_module, client):
    client.tpm.register_tpm.side_effect = VaultApiError(
        "API request failed: ['tpm_ek_public_key cannot be updated']", 400, []
    )

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == (
        "TPM identity name 'host-1' is already used by a TPM with a different endorsement key. "
        "If the TPM hardware of this host was replaced, set force_reenroll: true to replace the old record."
    )


def test_update_enrolls_when_no_record_exists(mock_module, client):
    # Posting an id for an unregistered TPM is rejected by Vault, so the id is sent only for an existing record.
    mock_module.params["update"] = True

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm_by_id.assert_called_once_with(EK_ID)
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None, tpm_id=None)
    assert result["changed"] is True
    assert result["msg"] == "TPM identity 'host-1' enrolled successfully"


def test_update_existing_record_sends_the_id(mock_module, client):
    mock_module.params["update"] = True
    mock_module.params["metadata"] = {"env": "staging"}
    client.tpm.read_tpm_by_id.return_value = _record(metadata={"env": "prod"})
    client.tpm.register_tpm.return_value = {"data": _record(metadata={"env": "staging"})}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={"env": "staging"}, tpm_id=EK_ID)
    assert result["changed"] is True
    assert result["metadata"] == {"env": "staging"}
    assert result["msg"] == "TPM identity 'host-1' updated successfully"


def test_update_existing_record_renames(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record(name="old-name")
    client.tpm.register_tpm.return_value = {"data": _record(name="host-1")}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None, tpm_id=EK_ID)
    assert result["changed"] is True
    assert result["name"] == "host-1"


def test_update_is_idempotent_when_nothing_differs(mock_module, client):
    mock_module.params["update"] = True
    mock_module.params["metadata"] = {"a": "b"}
    client.tpm.read_tpm_by_id.return_value = _record(metadata={"a": "b"})

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is False
    assert result["registered"] is True
    assert result["msg"] == "TPM identity 'host-1' is already up to date"


def test_update_without_metadata_leaves_stored_metadata_alone(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record(metadata={"a": "b"}, disabled=True)

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is False
    assert result["metadata"] == {"a": "b"}
    assert result["disabled"] is True


def test_update_with_null_stored_metadata_and_empty_desired_metadata_is_unchanged(mock_module, client):
    mock_module.params["update"] = True
    mock_module.params["metadata"] = {}
    record = _record()
    record["metadata"] = None
    client.tpm.read_tpm_by_id.return_value = record

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is False
    assert result["metadata"] == {}


def test_update_to_a_name_used_by_another_tpm_fails(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record(name="old-name")
    client.tpm.register_tpm.side_effect = VaultApiError(
        "API request failed: [\"tpm name 'host-1' is already in use\"]", 400, []
    )

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"].startswith("Vault API error:")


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


def test_check_mode_registered_ek_under_another_name_fails(mock_module, client):
    # Nothing is sent in check mode, so the case Vault would reject is read instead.
    mock_module.check_mode = True
    client.tpm.read_tpm_by_id.return_value = _record(name="original-host")

    result, failed = _run(mock_module, client)

    assert failed
    assert "already registered as 'original-host'" in result["msg"]
    _no_writes(client)


def test_check_mode_name_used_by_another_ek_fails(mock_module, client):
    mock_module.check_mode = True
    client.tpm.read_tpm.return_value = _record(tpm_id="sha256-other")

    result, failed = _run(mock_module, client)

    assert failed
    assert "already used by a TPM with a different endorsement key" in result["msg"]
    _no_writes(client)


def test_check_mode_same_name_and_ek_is_reported_as_an_update(mock_module, client):
    # Vault accepts a plain create when the name and the EK both match, and updates the record.
    mock_module.check_mode = True
    client.tpm.read_tpm_by_id.return_value = _record()

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is True
    assert result["registered"] is True
    assert "Would have updated" in result["msg"]


def test_check_mode_update_existing_with_changes(mock_module, client):
    mock_module.check_mode = True
    mock_module.params["update"] = True
    mock_module.params["metadata"] = {"env": "staging"}
    client.tpm.read_tpm_by_id.return_value = _record(metadata={"env": "prod"}, disabled=True)

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is True
    assert result["registered"] is True
    assert result["metadata"] == {"env": "staging"}
    assert result["disabled"] is True
    assert result["msg"] == "Would have updated TPM identity 'host-1' if not in check mode."


def test_check_mode_update_without_metadata_keeps_stored_metadata(mock_module, client):
    mock_module.check_mode = True
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record(name="old-name", metadata={"a": "b"})

    result, failed = _run(mock_module, client)

    assert result["changed"] is True
    assert result["metadata"] == {"a": "b"}
    assert result["name"] == "host-1"


def test_check_mode_update_unchanged(mock_module, client):
    mock_module.check_mode = True
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record()

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is False


def test_check_mode_update_new_tpm_with_name_in_use_fails(mock_module, client):
    mock_module.check_mode = True
    mock_module.params["update"] = True
    client.tpm.read_tpm.return_value = _record(tpm_id="sha256-other")

    result, failed = _run(mock_module, client)

    assert failed
    assert "already used by a TPM with a different endorsement key" in result["msg"]


def test_check_mode_update_new_tpm(mock_module, client):
    mock_module.check_mode = True
    mock_module.params["update"] = True

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is True
    assert result["registered"] is False


OLD_ID = "sha256-old"


def _force(mock_module, client, old=None, registered=None, **params):
    """Set up force_reenroll=true with an old record under the name and/or the new EK already registered."""
    mock_module.params["force_reenroll"] = True
    mock_module.params.update(params)
    client.tpm.read_tpm.return_value = old
    client.tpm.read_tpm_by_id.return_value = registered


def test_force_reenroll_replaces_the_record_holding_the_name(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), metadata={"env": "prod"})
    client.tpm.register_tpm.return_value = {"data": _record(metadata={"env": "prod"})}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm_by_id.assert_called_once_with(EK_ID)
    client.tpm.read_tpm.assert_called_once_with("host-1")
    # The old record is deleted by its ID, then the new EK is enrolled with a plain create (no id in the body).
    client.tpm.delete_tpm.assert_called_once_with(OLD_ID)
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={"env": "prod"})
    client.tpm.update_tpm.assert_not_called()
    assert [c[0] for c in client.tpm.method_calls if c[0] in ("delete_tpm", "register_tpm")] == [
        "delete_tpm",
        "register_tpm",
    ]
    assert result["changed"] is True
    assert result["registered"] is True
    assert result["tpm_id"] == EK_ID
    assert result["metadata"] == {"env": "prod"}
    assert result["msg"] == f"TPM identity 'host-1' re-enrolled successfully, replacing TPM ID {OLD_ID}"


def test_force_reenroll_works_together_with_update(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), update=True)

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_called_once_with(OLD_ID)
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None)
    assert result["changed"] is True


def test_without_force_reenroll_a_different_ek_under_the_name_is_not_deleted(mock_module, client):
    # Vault rejects the create ("tpm_ek_public_key cannot be updated") and the module reports a name clash.
    client.tpm.read_tpm.return_value = _record(tpm_id=OLD_ID)
    client.tpm.register_tpm.side_effect = VaultApiError(
        "API request failed: ['tpm_ek_public_key cannot be updated']", 400, []
    )

    result, failed = _run(mock_module, client)

    assert failed
    assert "already used by a TPM with a different endorsement key" in result["msg"]
    assert "set force_reenroll: true" in result["msg"]
    client.tpm.delete_tpm.assert_not_called()


def test_name_clash_does_not_suggest_force_reenroll_when_it_is_already_set(mock_module, client):
    # Only reachable if the name is taken between the read and the create, so the hint would mislead.
    _force(mock_module, client)
    client.tpm.register_tpm.side_effect = VaultApiError(
        "API request failed: ['tpm_ek_public_key cannot be updated']", 400, []
    )

    result, failed = _run(mock_module, client)

    assert failed
    assert "already used by a TPM with a different endorsement key" in result["msg"]
    assert "force_reenroll" not in result["msg"]


def test_force_reenroll_is_idempotent_when_the_name_already_has_the_new_ek(mock_module, client):
    # After a successful re-enrollment the name holds the new EK, so a re-run has nothing to do.
    _force(mock_module, client, registered=_record())

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    client.tpm.read_tpm.assert_not_called()
    assert result["changed"] is False
    assert result["registered"] is True
    assert result["msg"] == "TPM identity 'host-1' is already up to date"


def test_force_reenroll_updates_metadata_of_the_matching_record(mock_module, client):
    _force(mock_module, client, registered=_record(metadata={"env": "prod"}), metadata={"env": "staging"})
    client.tpm.register_tpm.return_value = {"data": _record(metadata={"env": "staging"})}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_not_called()
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={"env": "staging"}, tpm_id=EK_ID)
    assert result["changed"] is True


def test_force_reenroll_never_deletes_when_the_new_ek_is_registered_under_another_name(mock_module, client):
    # Deleting first would leave the host unenrolled, because Vault rejects an EK that is already registered.
    # Vault would answer "tpm_ek_public_key cannot be updated" here, because it resolves the name first, so the
    # module reports the real cause itself and sends nothing.
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), registered=_record(name="other-host"))

    result, failed = _run(mock_module, client)

    assert failed
    assert "already registered as 'other-host'" in result["msg"]
    assert result["tpm_id"] == EK_ID
    _no_writes(client)
    client.tpm.read_tpm.assert_not_called()


def test_force_reenroll_with_update_renames_a_record_registered_under_another_name(mock_module, client):
    _force(mock_module, client, registered=_record(name="other-host"), update=True)

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_not_called()
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None, tpm_id=EK_ID)
    assert result["msg"] == "TPM identity 'host-1' updated successfully"


def test_force_reenroll_enrolls_normally_when_the_name_is_unused(mock_module, client):
    _force(mock_module, client)

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_not_called()
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None, tpm_id=None)
    assert result["msg"] == "TPM identity 'host-1' enrolled successfully"


def test_force_reenroll_reports_a_failed_enrollment_after_the_delete(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID))
    client.tpm.register_tpm.side_effect = VaultApiError("invalid metadata", 400, [])

    result, failed = _run(mock_module, client)

    assert failed
    client.tpm.delete_tpm.assert_called_once_with(OLD_ID)
    assert OLD_ID in result["msg"]
    assert "was deleted" in result["msg"]
    assert "the host is currently not enrolled" in result["msg"]
    assert "invalid metadata" in result["msg"]
    assert result["tpm_id"] == EK_ID


def test_force_reenroll_delete_failure_does_not_enroll(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID))
    client.tpm.delete_tpm.side_effect = VaultPermissionError("denied", 403, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "Permission denied: denied"
    client.tpm.register_tpm.assert_not_called()


def test_force_reenroll_check_mode_makes_no_write(mock_module, client):
    mock_module.check_mode = True
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), metadata={"env": "prod"})

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is True
    assert result["registered"] is False
    assert result["tpm_id"] == EK_ID
    assert result["name"] == "host-1"
    assert result["metadata"] == {"env": "prod"}
    assert result["msg"] == (
        f"Would have replaced TPM identity 'host-1' (TPM ID {OLD_ID}) with a new endorsement key if not in check mode."
    )


def test_force_reenroll_check_mode_when_up_to_date(mock_module, client):
    mock_module.check_mode = True
    _force(mock_module, client, registered=_record())

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is False


def test_force_reenroll_check_mode_new_ek_under_another_name_fails(mock_module, client):
    mock_module.check_mode = True
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), registered=_record(name="other-host"))

    result, failed = _run(mock_module, client)

    assert failed
    assert "already registered as 'other-host'" in result["msg"]
    _no_writes(client)


def test_force_reenroll_permission_denied_on_read(mock_module, client):
    mock_module.params["force_reenroll"] = True
    client.tpm.read_tpm_by_id.side_effect = VaultPermissionError("denied", 403, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "Permission denied: denied"
    _no_writes(client)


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
    mock_module.params["update"] = True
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
    mock_module.params["update"] = True
    mock_module.params["ek_pem"] = "  \n" + EK_PEM.replace("\n", "\r\n")
    client.tpm.read_tpm_by_id.return_value = _record()

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm_by_id.assert_called_once_with(EK_ID)
    assert result["tpm_id"] == EK_ID


def test_unexpected_error_is_reported(mock_module, client):
    mock_module.params["update"] = True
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
    assert spec["update"]["type"] == "bool"
    assert spec["update"]["default"] is False
    assert spec["force_reenroll"]["type"] == "bool"
    assert spec["force_reenroll"]["default"] is False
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
