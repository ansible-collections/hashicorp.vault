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
    new EK is enrolled under that name. Use this after the TPM hardware of a host was replaced, and only in a play
    that targets the affected hosts, because it deletes a record.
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
      - B(Warning:) this deletes a record. A wrong or stale O(ek_pem), for example a PEM file that belongs to another
        host or that was saved before the hardware was replaced, deletes the record of a healthy host.
        Use this option only in a play that targets the hosts whose TPM was replaced (for example with a dedicated
        host group or C(--limit)), never in a play that runs against the whole inventory.
      - When V(true) and the O(name) belongs to a TPM with a different EK, that record is deleted by its TPM ID and
        the new EK is then enrolled under the same name.
      - When V(false), a name that belongs to a TPM with a different EK is an error and nothing is changed.
      - The new record keeps what the replaced record had. If O(metadata) is not given, the metadata of the replaced
        record is copied. If O(metadata) is given, it is used instead. A replaced record that was disabled stays
        disabled, so a host that was blocked is not enabled again by replacing its TPM.
      - Deleting a TPM identity also removes it from all TPM groups, and the module does not add the new record to
        them again. The old TPM ID no longer exists afterwards. It is returned as RV(replaced_tpm_id), together with
        the metadata and the disabled flag that the old record had as RV(replaced_metadata) and
        RV(replaced_disabled). They are also returned when the enrollment fails after the delete, so that the
        record can be restored.
      - The delete and the enrollment are two separate requests to Vault and are not atomic. Before the delete the
        module checks that the token may delete the old record and enroll the new one, and fails without changing
        anything if it may not. If the enrollment still fails after the delete, the module reads the new TPM ID again
        and reports whether the host is enrolled or not. If another run enrolled it in the meantime, the module
        succeeds.
      - The token needs C(read) on C(identity/tpm/id/*) and C(identity/tpm/name/*), C(update) on C(identity/tpm),
        C(delete) on C(identity/tpm/id/*) and C(update) on C(sys/capabilities-self). The last one is part of the
        Vault default policy.
      - Nothing is deleted if the new EK is already registered, because Vault would reject the enrollment.
        Without O(update=true) the module then fails.
      - With O(update=true) and a new EK that is registered under another name, the record is renamed to O(name).
        If another TPM identity uses O(name), the module fails and changes nothing. It never deletes that record.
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
      - If it is not given, the stored metadata is left as it is. With O(force_reenroll=true) the metadata of the
        replaced TPM identity is copied to the new one.
    type: dict
extends_documentation_fragment:
  - hashicorp.vault.vault_auth.modules
notes:
  - Supports check mode. In check mode the module reads from Vault but writes nothing.
  - O(force_reenroll=true) deletes a TPM identity. Run it only in a play that targets the hosts whose TPM was
    replaced, and make sure that the file behind O(ek_pem) belongs to that host and is current.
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

# WARNING: force_reenroll deletes the existing record of the host. A wrong or stale PEM file would delete the record
# of a healthy host. Run it only in a play that targets the hosts whose TPM was replaced, for example
# "ansible-playbook replace_tpm.yml --limit web-1.example.com" or a play with "hosts: tpm_replaced".
- name: Re-enroll a host after its TPM was replaced (idempotent on re-run)
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    ek_pem: "{{ lookup('ansible.builtin.file', 'ek/' ~ inventory_hostname ~ '.pem') }}"
    force_reenroll: true
  delegate_to: localhost
  register: reenroll
  # Only for hosts listed as replaced. Never run this task against the whole inventory.
  when: inventory_hostname in tpm_replaced_hosts

- name: Show which TPM identity was replaced
  ansible.builtin.debug:
    msg: "Replaced {{ reenroll.replaced_tpm_id }} with {{ reenroll.tpm_id }}"
  when: reenroll.replaced_tpm_id is defined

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
replaced_tpm_id:
  description:
    - The TPM ID of the TPM identity that was deleted and replaced because of O(force_reenroll=true).
    - It is also returned in check mode, and when the enrollment failed after the delete, so that it can be used to
      recover.
  returned: when a TPM identity was replaced
  type: str
  sample: "sha256-0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"
replaced_metadata:
  description:
    - The metadata that the replaced TPM identity had.
    - It is also returned when the enrollment failed after the delete. The record no longer exists in Vault then, so
      this is the only copy that can be used to restore it.
  returned: when a TPM identity was replaced
  type: dict
  sample:
    env: "production"
replaced_disabled:
  description:
    - Whether the replaced TPM identity was disabled.
    - It is also returned when the enrollment failed after the delete, so that a disabled record can be disabled again.
  returned: when a TPM identity was replaced
  type: bool
  sample: false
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


def _fail_name_used_by_other_tpm(module, tpm_id, existing, other):
    module.fail_json(
        msg=(
            f"TPM identity name {module.params['name']!r} is already used by another TPM (TPM ID {other.get('id')}), "
            f"so the endorsement key, which is registered as {existing.get('name')!r} (TPM ID {tpm_id}), "
            "cannot be renamed to it. Delete or rename the other TPM identity first. The module never deletes it."
        ),
        tpm_id=tpm_id,
    )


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


def _check_reenroll_permissions(module, client, old_id):
    """
    Fail before anything is deleted if the token may not delete the old record or enroll the new one.

    A POST to identity/tpm is an update operation in Vault's ACL. When the capabilities cannot be read, nothing is
    deleted either: a delete that cannot be followed by an enrollment would leave the host without an identity.
    """
    required = {"identity/tpm": "update", f"identity/tpm/id/{old_id}": "delete"}
    try:
        capabilities = client.tpm.get_capabilities(list(required))
    except VaultApiError as e:
        module.fail_json(
            msg=(
                "Cannot check the permissions of the token needed by force_reenroll, so nothing was deleted. "
                f"The token needs the update capability on sys/capabilities-self: {e}"
            )
        )

    for path, needed in required.items():
        granted = capabilities.get(path) or []
        if "deny" in granted or not ("root" in granted or needed in granted):
            module.fail_json(
                msg=(
                    f"The token needs the {needed} capability on {path} to replace a TPM identity, "
                    "so nothing was deleted."
                )
            )


def _reenroll_outcome_after_failed_enroll(module, client, tpm_id, old_id, metadata, disabled, replaced, error):
    """
    The enrollment failed after the delete. Read the new TPM ID again before saying whether the host is enrolled,
    because another run, or a request that timed out after Vault accepted it, may have enrolled it.

    ``replaced`` holds what the deleted record had, so that every outcome tells the playbook how to restore it.
    """
    name = module.params["name"]
    try:
        current = client.tpm.read_tpm_by_id(tpm_id)
    except Exception as read_error:
        module.fail_json(
            msg=(
                f"TPM identity {name!r} (TPM ID {old_id}) was deleted, and enrolling the new endorsement key failed: "
                f"{error}. Reading the new TPM ID {tpm_id} failed as well, so it is not known whether the host is "
                f"enrolled: {read_error}"
            ),
            tpm_id=tpm_id,
            **replaced,
        )

    if not current:
        module.fail_json(
            msg=(
                f"TPM identity {name!r} (TPM ID {old_id}) was deleted, but enrolling the new endorsement key "
                f"failed, so the host is currently not enrolled: {error}"
            ),
            tpm_id=tpm_id,
            **replaced,
        )

    if current.get("name") != name:
        module.fail_json(
            msg=(
                f"TPM identity {name!r} (TPM ID {old_id}) was deleted, and the new endorsement key is registered as "
                f"{current.get('name')!r} (TPM ID {tpm_id}) instead, so nothing is enrolled under {name!r}: {error}"
            ),
            tpm_id=tpm_id,
            **replaced,
        )

    if (current.get("metadata") or {}) != (metadata or {}) or bool(current.get("disabled")) != disabled:
        module.fail_json(
            msg=(
                f"TPM identity {name!r} (TPM ID {old_id}) was deleted and the new endorsement key is enrolled, but "
                "another request created it with different metadata or a different disabled flag. Run the module "
                f"again with update: true to set the intended values. The enrollment of this task failed: {error}"
            ),
            tpm_id=tpm_id,
            **replaced,
        )

    module.exit_json(
        changed=True,
        msg=(
            f"TPM identity {name!r} is enrolled with the new endorsement key, replacing TPM ID {old_id}. "
            f"The enrollment sent by this task reported an error, but another request had created the record: {error}"
        ),
        **replaced,
        **_outputs(tpm_id, current),
    )


def _reenroll(module, client, tpm_id, old):
    """
    Replace the record that holds the name with a record for the new EK: delete the old one by its ID, then enroll.

    The new record keeps the metadata (unless the task gives some) and the disabled flag of the old one.
    The two requests are not atomic, so a failure of the second one is reported with the state it leaves behind.
    """
    name = module.params["name"]
    metadata = module.params.get("metadata")
    if metadata is None:
        metadata = old.get("metadata")
    disabled = bool(old.get("disabled"))
    old_id = old.get("id")
    # What the deleted record had. It is returned so that a failed run can be repaired, because the record is gone.
    replaced = dict(
        replaced_tpm_id=old_id,
        replaced_metadata=old.get("metadata") or {},
        replaced_disabled=disabled,
    )

    _check_reenroll_permissions(module, client, old_id)

    if module.check_mode:
        module.exit_json(
            changed=True,
            msg=f"Would have replaced TPM identity {name!r} (TPM ID {old_id}) with a new endorsement key "
            "if not in check mode.",
            **replaced,
            **_outputs(tpm_id, {"name": name, "metadata": metadata, "disabled": disabled}, registered=False),
        )

    client.tpm.delete_tpm(old_id)
    try:
        response = client.tpm.register_tpm(module.params["ek_pem"], name=name, metadata=metadata, disabled=disabled)
    except Exception as e:
        _reenroll_outcome_after_failed_enroll(module, client, tpm_id, old_id, metadata, disabled, replaced, e)

    msg = f"TPM identity {name!r} re-enrolled successfully, replacing TPM ID {old_id}"
    if disabled:
        msg += ". The record is disabled, like the replaced one"
    module.exit_json(
        changed=True,
        msg=msg,
        **replaced,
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

    if existing.get("name") != name:
        # A rename. Vault rejects a name that another TPM uses, so say which one before anything is sent.
        other = client.tpm.read_tpm(name)
        if other and other.get("id") != tpm_id:
            _fail_name_used_by_other_tpm(module, tpm_id, existing, other)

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
