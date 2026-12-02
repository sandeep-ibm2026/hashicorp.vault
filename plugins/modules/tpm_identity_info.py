# -*- coding: utf-8 -*-

# Copyright (c) 2026 Red Hat, Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r'''
---
module: tpm_identity_info
short_description: Retrieve information about a HashiCorp Vault Enterprise TPM identity
version_added: "2.0.0"
author:
  - Sandeep Srivastava (@sandeep_srivastava)
description:
  - Query HashiCorp Vault Enterprise TPM identities via the C(/identity/tpm) API.
  - Specify O(tpm_id) to look up a TPM identity by its hardware-derived identifier.
  - Specify O(name) to look up a TPM identity by its registered name.
  - If both O(tpm_id) and O(name) are provided, O(tpm_id) takes precedence.
  - Open Source Vault does not support TPM identities; operations will fail with a version error.
options:
  name:
    description:
      - The name of the TPM identity to query.
      - Required if O(tpm_id) is not specified.
    type: str
    required: false
  tpm_id:
    description:
      - The hardware-derived TPM ID (SHA-256 of the Endorsement Key) to query.
      - Takes precedence over O(name) when both are specified.
      - Required if O(name) is not specified.
    type: str
    required: false
extends_documentation_fragment:
  - hashicorp.vault.vault_auth.modules
'''

EXAMPLES = r'''
- name: Look up a TPM identity by name
  hashicorp.vault.tpm_identity_info:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
  register: tpm_info

- name: Look up a TPM identity by TPM ID
  hashicorp.vault.tpm_identity_info:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    tpm_id: "sha256-dbf62239ad357dab053d7f9e368eae133f33fdc1e0e774953961d03f0632d32a"
  register: tpm_info

- name: Fail if TPM is disabled
  ansible.builtin.fail:
    msg: "TPM record is disabled for {{ inventory_hostname }}"
  when: tpm_info.disabled | default(false)
'''

RETURN = r'''
found:
  description: Whether the TPM identity was found in Vault.
  returned: always
  type: bool
  sample: true
tpm_id:
  description: The hardware-derived TPM ID (SHA-256 of the Endorsement Key).
  returned: when found
  type: str
  sample: "sha256-dbf62239ad357dab053d7f9e368eae133f33fdc1e0e774953961d03f0632d32a"
name:
  description: The name assigned to the TPM identity in Vault.
  returned: when found
  type: str
  sample: "web-1.example.com"
metadata:
  description: Metadata associated with the TPM identity.
  returned: when found
  type: dict
  sample:
    env: "production"
    team: "platform"
disabled:
  description: Whether the TPM identity is currently disabled in Vault.
  returned: when found
  type: bool
  sample: false
tpm_ek_public_key:
  description: The PEM-encoded Endorsement Key public key.
  returned: when found
  type: str
  sample: "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A...\n-----END PUBLIC KEY-----\n"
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


def main():
    argument_spec = copy.deepcopy(AUTH_ARG_SPEC)
    argument_spec.update(
        dict(
            name=dict(type="str", required=False),
            tpm_id=dict(type="str", required=False),
        )
    )

    module = AnsibleModule(
        argument_spec=argument_spec,
        required_one_of=[["name", "tpm_id"]],
        supports_check_mode=True,
    )

    client = get_authenticated_client(module)
    name = module.params.get("name")
    tpm_id = module.params.get("tpm_id")

    try:
        client.tpm.check_vault_version()

        if tpm_id:
            record = client.tpm.read_tpm_by_id(tpm_id)
        else:
            record = client.tpm.read_tpm(name)

        if record and record.get("id"):
            module.exit_json(
                changed=False,
                found=True,
                tpm_id=record.get("id"),
                name=record.get("name"),
                metadata=record.get("metadata") or {},
                disabled=record.get("disabled", False),
                tpm_ek_public_key=record.get("tpm_ek_public_key"),
            )
        else:
            module.exit_json(
                changed=False,
                found=False,
            )

    except VaultSecretNotFoundError:
        module.exit_json(changed=False, found=False)
    except VaultPermissionError as e:
        module.fail_json(msg=f"Permission denied: {e}")
    except VaultApiError as e:
        module.fail_json(msg=f"Vault API error: {e}")
    except Exception as e:
        module.fail_json(msg=f"Operation failed: {e}")


if __name__ == "__main__":
    main()
