# -*- coding: utf-8 -*-

# Copyright (c) 2026 Red Hat, Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
---
module: tpm_identity
short_description: Manage HashiCorp Vault Enterprise TPM identities
version_added: "2.0.0"
author:
  - Sandeep Srivastava (@sandeep_srivastava)
description:
  - Enroll a host's TPM Endorsement Key (EK) as a TPM identity via the C(/identity/tpm) API.
  - By default (O(update=false)) the module sends a plain create request and Vault decides the outcome.
    Vault deliberately rejects a create request for an EK that is already registered, so that a cloned VM
    that still presents the original TPM's EK is not mistaken for an enrolled host.
    In that case the module fails and changes nothing.
  - The same happens if the O(name) is already used by a TPM with a different EK, unless O(force_reenroll=true).
  - With O(force_reenroll=true) a TPM identity that uses the O(name) with a different EK is deleted and the
    new EK is enrolled under that name. Use this after the TPM hardware of a host was replaced.
  - With O(update=true) the module updates an existing TPM identity. It computes the TPM ID from O(ek_pem)
    (V(sha256-) followed by the hex SHA-256 of the DER encoded public key) and, if a record with that ID exists,
    updates its name and metadata. If no record exists it is enrolled as usual.
  - The EK of a TPM identity can never be changed.
  - For read-only operations, use M(hashicorp.vault.tpm_identity_info).
  - Requires Vault Enterprise 2.2.0 or later. Open Source Vault does not support TPM identities.
options:
  name:
    description:
      - Name of the TPM identity in Vault, normally the host name.
      - Vault rejects a name that is already used by a TPM with a different EK, unless O(force_reenroll=true).
      - With O(update=true) and an existing TPM identity, the stored name is changed to this value.
    type: str
    required: true
  state:
    description:
      - V(present) enrolls the TPM identity.
    type: str
    choices: [present]
    default: present
  update:
    description:
      - Whether an already registered TPM identity may be updated.
      - When V(false), a TPM whose EK is already registered is an error. Use this to detect a cloned VM or an
        unintended second enrollment.
      - When V(true), the TPM ID is computed from O(ek_pem). If a TPM identity with that ID exists, its name and
        metadata are updated to the given values, and nothing is changed if they already match.
        If none exists, the TPM is enrolled.
      - With V(false), a request whose O(name) and EK both match an existing record is accepted by Vault and
        updates that record.
    type: bool
    default: false
  force_reenroll:
    description:
      - Whether to replace the TPM identity that uses O(name) when it was enrolled with a different EK, for
        example after the TPM hardware of the host was replaced.
      - When V(true) and the O(name) belongs to a TPM with a different EK, that record is deleted by its TPM ID and
        the new EK is then enrolled under the same name with the given O(metadata).
      - When V(false), a name that belongs to a TPM with a different EK is an error and nothing is changed.
      - The delete and the enrollment are two separate requests to Vault and are not atomic. If the enrollment fails
        after the delete, the old record is gone and the host is not enrolled. The error message says so.
      - Deleting a TPM identity also removes it from all TPM groups. The new record is enabled and has only the
        metadata given in O(metadata). The old TPM ID no longer exists afterwards.
      - Nothing is deleted if the new EK is already registered, because Vault would reject the enrollment.
        Without O(update=true) the module then fails.
      - Has no effect when the O(name) is unused. When the O(name) already belongs to this EK it behaves like
        O(update=true), so a re-run after a successful re-enrollment reports no change.
    type: bool
    default: false
  ek_pem:
    description:
      - The Endorsement Key public key as a PKIX V(PUBLIC KEY) PEM block, for example the output of
        C(vault tpm ek -field=tpm_ek_public_key).
      - Leading and trailing whitespace and CRLF line endings are accepted.
      - A value that is not a V(PUBLIC KEY) PEM block fails before any request is sent to Vault.
    type: str
    required: true
  metadata:
    description:
      - Key-value pairs stored with the TPM identity.
      - All values must be strings.
      - Vault replaces the stored metadata with this value when an existing TPM identity is updated.
      - If it is not given, the stored metadata is left as it is.
    type: dict
extends_documentation_fragment:
  - hashicorp.vault.vault_auth.modules
notes:
  - Supports check mode. In check mode the module reads from Vault but writes nothing.
  - This module sends the credentials in the task to Vault, so run it on the controller, for example with
    C(delegate_to localhost).
'''

EXAMPLES = r'''
- name: Enroll a host using an EK saved from the Vault CLI or a CMDB (fails if the EK is already registered)
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    ek_pem: "{{ lookup('ansible.builtin.file', 'ek/' ~ inventory_hostname ~ '.pem') }}"
    metadata:
      env: production
      team: platform
  delegate_to: localhost

- name: Update the name and metadata of an already registered TPM identity
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    ek_pem: "{{ lookup('ansible.builtin.file', 'ek/' ~ inventory_hostname ~ '.pem') }}"
    metadata:
      env: staging
    update: true
  delegate_to: localhost

- name: Re-enroll a host after its TPM was replaced (idempotent on re-run)
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    ek_pem: "{{ lookup('ansible.builtin.file', 'ek/' ~ inventory_hostname ~ '.pem') }}"
    force_reenroll: true
  delegate_to: localhost

- name: Preview the enrollment without changing Vault
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    ek_pem: "{{ ek_pem }}"
  check_mode: true
  delegate_to: localhost
'''

RETURN = r'''
tpm_id:
  description: The TPM ID, V(sha256-) followed by the hex SHA-256 of the DER encoded EK.
  returned: always
  type: str
  sample: "sha256-dbf62239ad357dab053d7f9e368eae133f33fdc1e0e774953961d03f0632d32a"
registered:
  description:
    - Whether a TPM identity with this TPM ID exists in Vault after the module ran.
    - V(false) in check mode when the identity would be enrolled.
  returned: always
  type: bool
  sample: true
msg:
  description: Human-readable result message.
  returned: always
  type: str
  sample: "TPM identity 'web-1.example.com' enrolled successfully"
name:
  description: The name stored in Vault for this TPM ID.
  returned: always
  type: str
  sample: "web-1.example.com"
metadata:
  description: The metadata stored in Vault for this TPM ID.
  returned: always
  type: dict
  sample:
    env: "production"
disabled:
  description: Whether the TPM identity is disabled in Vault.
  returned: always
  type: bool
  sample: false
'''

import copy

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.hashicorp.vault.plugins.module_utils.args_common import AUTH_ARG_SPEC
from ansible_collections.hashicorp.vault.plugins.module_utils.vault_auth_utils import (
    get_authenticated_client,
)
from ansible_collections.hashicorp.vault.plugins.module_utils.vault_exceptions import (
    VaultApiError,
    VaultPermissionError,
    VaultSecretNotFoundError,
)
from ansible_collections.hashicorp.vault.plugins.module_utils.vault_tpm import compute_tpm_id

# Error texts returned by Vault on POST /identity/tpm. They are matched on the text, not the status code.
_ALREADY_EXISTS = "tpm record already exists for given tpm_ek_public_key"
_EK_CANNOT_BE_UPDATED = "tpm_ek_public_key cannot be updated"
_NOT_ENTERPRISE = "TPM identity API not found — this feature requires Vault Enterprise."


def _outputs(tpm_id, record, registered=True):
    return dict(
        tpm_id=tpm_id,
        registered=registered,
        name=record.get("name"),
        metadata=record.get("metadata") or {},
        disabled=record.get("disabled", False),
    )


def _fail_name_in_use(module, name):
    hint = ""
    if not module.params.get("force_reenroll"):
        hint = " If the TPM hardware of this host was replaced, set force_reenroll: true to replace the old record."
    module.fail_json(msg=f"TPM identity name {name!r} is already used by a TPM with a different endorsement key.{hint}")


def _fail_already_registered(module, tpm_id, existing=None):
    stored = f" as {existing.get('name')!r}" if existing else ""
    module.fail_json(
        msg=(
            f"The endorsement key is already registered{stored} (TPM ID {tpm_id}). "
            "If this is the same host, set update: true to update it. "
            "Otherwise the host may be a clone that still uses the original TPM."
        ),
        tpm_id=tpm_id,
    )


def _send(module, client, tpm_id, update_existing):
    """POST /identity/tpm, with the TPM ID in the body only when an existing record is being updated."""
    try:
        return client.tpm.register_tpm(
            module.params["ek_pem"],
            name=module.params["name"],
            metadata=module.params.get("metadata"),
            tpm_id=tpm_id if update_existing else None,
        )
    except VaultSecretNotFoundError:
        module.fail_json(msg=_NOT_ENTERPRISE)
    except VaultPermissionError:
        raise
    except VaultApiError as e:
        if _ALREADY_EXISTS in str(e):
            _fail_already_registered(module, tpm_id)
        if _EK_CANNOT_BE_UPDATED in str(e):
            _fail_name_in_use(module, module.params["name"])
        raise


def _check_metadata(module):
    metadata = module.params.get("metadata")
    for key, value in (metadata or {}).items():
        if not isinstance(value, str):
            module.fail_json(msg=f"metadata values must be strings, but {key!r} is {type(value).__name__}")


def _enroll(module, client, tpm_id):
    name = module.params["name"]
    metadata = module.params.get("metadata")

    if module.check_mode:
        module.exit_json(
            changed=True,
            msg=f"Would have enrolled TPM identity {name!r} if not in check mode.",
            **_outputs(tpm_id, {"name": name, "metadata": metadata}, registered=False),
        )

    response = _send(module, client, tpm_id, update_existing=False)
    module.exit_json(
        changed=True,
        msg=f"TPM identity {name!r} enrolled successfully",
        **_outputs(tpm_id, (response or {}).get("data") or {}, registered=True),
    )


def _preview_create(module, client, tpm_id):
    """Check mode with update=false: read what Vault would reject, since nothing is written."""
    name = module.params["name"]
    existing = client.tpm.read_tpm_by_id(tpm_id)
    if existing and existing.get("name") != name:
        _fail_already_registered(module, tpm_id, existing)
    if not existing and client.tpm.read_tpm(name):
        _fail_name_in_use(module, name)
    return existing


def _reenroll(module, client, tpm_id, old):
    """
    Replace the record that holds the name with a record for the new EK: delete the old one by its ID, then enroll.

    The two requests are not atomic, so a failure of the second one is reported with the state it leaves behind.
    """
    name = module.params["name"]
    metadata = module.params.get("metadata")
    old_id = old.get("id")

    if module.check_mode:
        module.exit_json(
            changed=True,
            msg=f"Would have replaced TPM identity {name!r} (TPM ID {old_id}) with a new endorsement key "
            "if not in check mode.",
            **_outputs(tpm_id, {"name": name, "metadata": metadata}, registered=False),
        )

    client.tpm.delete_tpm(old_id)
    try:
        response = client.tpm.register_tpm(module.params["ek_pem"], name=name, metadata=metadata)
    except Exception as e:
        module.fail_json(
            msg=(
                f"TPM identity {name!r} (TPM ID {old_id}) was deleted, but enrolling the new endorsement key "
                f"failed, so the host is currently not enrolled: {e}"
            ),
            tpm_id=tpm_id,
        )

    module.exit_json(
        changed=True,
        msg=f"TPM identity {name!r} re-enrolled successfully, replacing TPM ID {old_id}",
        **_outputs(tpm_id, (response or {}).get("data") or {}),
    )


def ensure_tpm_present(module: AnsibleModule, client) -> None:
    name = module.params["name"]
    metadata = module.params.get("metadata")
    update = module.params["update"]

    _check_metadata(module)
    try:
        tpm_id = compute_tpm_id(module.params["ek_pem"])
    except (TypeError, ValueError) as e:
        module.fail_json(msg=f"Invalid ek_pem: {e}")

    client.tpm.check_vault_version()

    if module.params["force_reenroll"]:
        # Vault never changes the EK of a record, so replacing it takes a delete. That is only safe when the new
        # EK is not registered yet, because otherwise the enrollment would be rejected after the delete.
        registered = client.tpm.read_tpm_by_id(tpm_id)
        if registered:
            if registered.get("name") != name and not update:
                _fail_already_registered(module, tpm_id, registered)
            update = update or registered.get("name") == name
        else:
            old = client.tpm.read_tpm(name)
            if old:
                _reenroll(module, client, tpm_id, old)

    if not update:
        # A plain create request. Vault rejects a registered EK or a name used by another TPM, and so does the module.
        # In check mode nothing is sent, so the same cases are read instead.
        if module.check_mode and _preview_create(module, client, tpm_id):
            module.exit_json(
                changed=True,
                msg=f"Would have updated TPM identity {name!r} if not in check mode.",
                **_outputs(tpm_id, {"name": name, "metadata": metadata}),
            )
        _enroll(module, client, tpm_id)

    existing = client.tpm.read_tpm_by_id(tpm_id)
    if not existing:
        if module.check_mode and client.tpm.read_tpm(name):
            _fail_name_in_use(module, name)
        _enroll(module, client, tpm_id)

    # Only the fields the user gave are compared, because Vault leaves the others as they are.
    if existing.get("name") == name and (metadata is None or (existing.get("metadata") or {}) == metadata):
        module.exit_json(
            changed=False,
            msg=f"TPM identity {name!r} is already up to date",
            **_outputs(tpm_id, existing),
        )

    if module.check_mode:
        module.exit_json(
            changed=True,
            msg=f"Would have updated TPM identity {name!r} if not in check mode.",
            **_outputs(
                tpm_id,
                {
                    "name": name,
                    "metadata": existing.get("metadata") if metadata is None else metadata,
                    "disabled": existing.get("disabled", False),
                },
            ),
        )

    response = _send(module, client, tpm_id, update_existing=True)
    module.exit_json(
        changed=True,
        msg=f"TPM identity {name!r} updated successfully",
        **_outputs(tpm_id, (response or {}).get("data") or {}),
    )


def main():
    argument_spec = copy.deepcopy(AUTH_ARG_SPEC)
    argument_spec.update(
        dict(
            name=dict(type="str", required=True),
            state=dict(type="str", choices=["present"], default="present"),
            update=dict(type="bool", default=False),
            force_reenroll=dict(type="bool", default=False),
            ek_pem=dict(type="str", required=True),
            metadata=dict(type="dict"),
        )
    )

    module = AnsibleModule(
        argument_spec=argument_spec,
        supports_check_mode=True,
    )

    client = get_authenticated_client(module)

    try:
        ensure_tpm_present(module, client)
    except VaultPermissionError as e:
        module.fail_json(msg=f"Permission denied: {e}")
    except VaultApiError as e:
        module.fail_json(msg=f"Vault API error: {e}")
    except Exception as e:
        module.fail_json(msg=f"Operation failed: {e}")


if __name__ == "__main__":
    main()
