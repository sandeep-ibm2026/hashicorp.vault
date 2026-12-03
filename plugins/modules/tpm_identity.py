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
  - The idempotency key is the TPM ID, which is derived from the EK (V(sha256-) followed by the hex SHA-256 of the DER
    encoded public key). The module computes it from O(ek_pem) and looks the record up by that ID.
    The O(name) is never used to decide whether the TPM is already enrolled.
  - If a record with the same TPM ID already exists, nothing is changed, even if it is stored under a different name,
    with different metadata, or is disabled.
  - If the O(name) is already used by a TPM with a different EK, the module fails and changes nothing.
  - For read-only operations, use M(hashicorp.vault.tpm_identity_info).
  - Requires Vault Enterprise 2.2.0 or later. Open Source Vault does not support TPM identities.
options:
  name:
    description:
      - Name of the TPM identity in Vault, normally the host name.
      - It is used only when a new TPM identity is created. It is not the idempotency key.
    type: str
    required: true
  state:
    description:
      - V(present) enrolls the TPM identity if no record with the TPM ID of O(ek_pem) exists.
    type: str
    choices: [present]
    default: present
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
      - Key-value pairs stored with the TPM identity when it is created.
      - All values must be strings.
      - Metadata is not changed on an existing TPM identity.
    type: dict
extends_documentation_fragment:
  - hashicorp.vault.vault_auth.modules
notes:
  - Supports check mode. In check mode the module reads from Vault but writes nothing.
  - This module sends the credentials in the task to Vault, so run it on the controller, for example with
    C(delegate_to localhost).
'''

EXAMPLES = r'''
- name: Enroll a host using an EK saved from the Vault CLI or a CMDB
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    ek_pem: "{{ lookup('ansible.builtin.file', 'ek/' ~ inventory_hostname ~ '.pem') }}"
    metadata:
      env: production
      team: platform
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
  description:
    - The name stored in Vault for this TPM ID.
    - It can differ from O(name) when the TPM was enrolled earlier under another name.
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
    module.fail_json(
        msg=(
            f"TPM identity {name!r} already exists with a different endorsement key. "
            "Set force_reenroll: true to replace it."
        )
    )


def _check_metadata(module):
    metadata = module.params.get("metadata")
    for key, value in (metadata or {}).items():
        if not isinstance(value, str):
            module.fail_json(msg=f"metadata values must be strings, but {key!r} is {type(value).__name__}")


def ensure_tpm_present(module: AnsibleModule, client) -> None:
    name = module.params["name"]
    ek_pem = module.params["ek_pem"]
    metadata = module.params.get("metadata")

    _check_metadata(module)
    try:
        tpm_id = compute_tpm_id(ek_pem)
    except (TypeError, ValueError) as e:
        module.fail_json(msg=f"Invalid ek_pem: {e}")

    client.tpm.check_vault_version()

    # The TPM ID is the only idempotency key: a record with this ID means the TPM is enrolled.
    existing = client.tpm.read_tpm_by_id(tpm_id)
    if existing:
        module.exit_json(
            changed=False,
            msg=f"TPM identity already enrolled as {existing.get('name')!r}",
            **_outputs(tpm_id, existing),
        )

    # No record has this ID. The name is read only to report a clash with another TPM before any write.
    # It never decides whether the TPM is enrolled.
    if client.tpm.read_tpm(name):
        _fail_name_in_use(module, name)

    if module.check_mode:
        module.exit_json(
            changed=True,
            msg=f"Would have enrolled TPM identity {name!r} if not in check mode.",
            **_outputs(tpm_id, {"name": name, "metadata": metadata}, registered=False),
        )

    try:
        response = client.tpm.register_tpm(ek_pem, name=name, metadata=metadata)
    except VaultSecretNotFoundError:
        module.fail_json(msg=_NOT_ENTERPRISE)
    except VaultPermissionError:
        raise
    except VaultApiError as e:
        if _ALREADY_EXISTS in str(e):
            # Same EK enrolled under another name, or another run enrolled it after the read above.
            existing = client.tpm.read_tpm_by_id(tpm_id)
            if not existing:
                module.fail_json(msg=f"Vault reports TPM {tpm_id} exists, but it could not be read back")
            module.exit_json(
                changed=False,
                msg=f"TPM identity already enrolled as {existing.get('name')!r}",
                **_outputs(tpm_id, existing),
            )
        if _EK_CANNOT_BE_UPDATED in str(e):
            # Another run enrolled this name with a different EK after the read above.
            _fail_name_in_use(module, name)
        raise

    module.exit_json(
        changed=True,
        msg=f"TPM identity {name!r} enrolled successfully",
        **_outputs(tpm_id, (response or {}).get("data") or {}, registered=True),
    )


def main():
    argument_spec = copy.deepcopy(AUTH_ARG_SPEC)
    argument_spec.update(
        dict(
            name=dict(type="str", required=True),
            state=dict(type="str", choices=["present"], default="present"),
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
