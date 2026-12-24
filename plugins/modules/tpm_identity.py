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
  - With O(state=absent) the module removes the TPM identity that has the O(name), for example when a host is
    decommissioned. By default the record is disabled first and then deleted (O(disable_first)). The endorsement key is
    not needed.
  - B(Warning:) with O(state=absent) and without O(ek_pem), the module removes whichever record has the O(name). It
    cannot tell whether that record belongs to the host you mean. A misspelled name removes the record of another host
    that has that name, and so does a name that was reused after the host it belonged to was replaced. Pass O(ek_pem)
    whenever the endorsement key is still known, so that the module only removes the record of that key.
  - Removing a TPM identity does not revoke the tokens that the host already received. They stay valid until they
    expire or are revoked, for example by their accessor or by the auth method that issued them.
  - Roles that list the TPM ID keep it after the record is deleted. If the same hardware is enrolled again it gets the
    same TPM ID, and so the access of those roles back. Remove the TPM ID from the roles when the hardware is retired.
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
      - V(absent) removes the TPM identity that has the O(name). It is not an error if there is none, so the task
        can be repeated. Vault also removes the TPM from all TPM groups when the record is deleted.
      - With V(absent) the O(name) must only contain letters, digits, C(_), C(.) and C(-), and must start and end with
        a letter, digit or C(_), because Vault does not route other names. The module fails for any other name.
      - O(update), O(force_reenroll), O(metadata) and O(member_of_groups) have no effect with V(absent).
    type: str
    choices: [present, absent]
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
      - Deleting a TPM identity also removes it from all TPM groups. The new record is only added to the groups in
        O(member_of_groups). The old TPM ID no longer exists afterwards. It is returned as RV(replaced_tpm_id), together with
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
  disable_first:
    description:
      - Only used with O(state=absent).
      - When V(true), the record is disabled before it is deleted. The two steps are separate requests to Vault and are
        not atomic. If the delete fails, the record stays in Vault marked as disabled, so a host that is being
        decommissioned is not left enabled. Vault does not need the record to be disabled for the delete to succeed.
      - Both steps run in the same task, one right after the other. There is no waiting period between them, and the
        module cannot only disable a record and leave it for a later run.
      - A disabled record is not enabled again by running the task again, because that deletes it. The error message
        names the host and the TPM ID of the record that is left disabled. To finish the removal, run the task again. To
        keep the host, enable the record again, for example with C(vault write identity/tpm/id/<tpm_id> disabled=false).
      - When V(false), the record is deleted without being disabled. Use this when the token cannot update records, or
        when the hardware is already gone and nothing depends on the staged removal.
      - A record that is already disabled is not disabled again.
      - The token needs C(read) on C(identity/tpm/name/*) and C(identity/tpm/id/*), and C(delete) on
        C(identity/tpm/id/*). The module reads by ID to check an O(ek_pem) that has no record under the O(name), and to
        report what is left when a delete fails. With V(true) the token also needs C(update) on C(identity/tpm/id/*)
        and on C(sys/capabilities-self). The last one is part of the Vault default policy. The module checks this
        before it changes anything, so that a missing capability cannot leave a record disabled but not deleted.
    type: bool
    default: true
  ek_pem:
    description:
      - The Endorsement Key public key as a PKIX V(PUBLIC KEY) PEM block, for example the output of
        C(vault tpm ek -field=tpm_ek_public_key).
      - Leading and trailing whitespace and CRLF line endings are accepted.
      - A value that is not a V(PUBLIC KEY) PEM block fails before any request is sent to Vault.
      - Required with O(state=present).
      - Optional with O(state=absent). It is not needed to remove a record, because the record is found by O(name).
        Without it, the record that has the O(name) is removed, whichever host it belongs to.
      - When it is given with O(state=absent), the record is only removed if its TPM ID is the one of this key. Use it
        to make sure that a misspelled or reused O(name) cannot remove the record of another host.
      - When it is given with O(state=absent) and no record has the O(name), the module also looks up the TPM ID of the
        key. If the key is registered under another name, the module fails and deletes nothing, so that "already
        absent" is only reported when the key is not registered at all.
    type: str
  metadata:
    description:
      - Key-value pairs stored with the TPM identity.
      - All values must be strings.
      - Vault replaces the stored metadata with this value when an existing TPM identity is updated.
      - Not used with O(state=absent).
      - If it is not given, the stored metadata is left as it is. With O(force_reenroll=true) the metadata of the
        replaced TPM identity is copied to the new one.
    type: dict
  member_of_groups:
    description:
      - Names of existing TPM groups that the TPM identity is added to.
      - Only used with O(state=present). It has no effect with V(absent), because Vault removes a deleted TPM from all
        its groups.
      - The groups are added to after the TPM identity was enrolled, updated or re-enrolled, and also when it is
        already up to date, so that running the task again repairs the membership. A group that already has the TPM as a
        member is not written. The other members of a group are kept.
      - A group that does not exist is an error and nothing is changed. Vault would create it, but the module only adds
        hosts to groups that exist.
      - The module reads the groups and checks the permissions before it enrolls anything. If adding to a group fails
        after the enrollment, the module fails and says that the host is enrolled but not in the group. Run the task
        again to finish.
      - Vault replaces the whole member list of a group on every write and has no compare-and-set. The module reads the
        list again right before it writes, but two hosts that join the same group at the same moment can still
        overwrite each other. When many hosts join one group, run the task with C(throttle:1) or C(serial:1).
      - After a write the module reads the group once more. If the TPM is not in it, because another request replaced
        the list in between, the task fails and reports it. Run the task again to add the TPM.
      - Every join sends the whole member list, so the size of a request grows with the group. This is fine for
        groups of hundreds of hosts. For groups of thousands, expect slower runs and keep C(throttle:1).
      - Deleting a TPM identity removes it from all groups. With O(force_reenroll=true) the new record is a new TPM
        and is only added to the groups listed here. Other groups that the old record belonged to are not restored.
      - A group name must only contain letters, digits, C(_), C(.) and C(-), and must start and end with a letter,
        digit or C(_), because Vault does not route other names.
      - The token needs C(read) on C(identity/tpmgroup/name/*), C(read) and C(update) on C(identity/tpmgroup/id/*),
        and C(update) on C(sys/capabilities-self). The last one is part of the Vault default policy. The module
        checks this before it enrolls anything.
    type: list
    elements: str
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

- name: Enroll a host and add it to existing TPM groups (the groups must exist, and other members are kept)
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    ek_pem: "{{ lookup('ansible.builtin.file', 'ek/' ~ inventory_hostname ~ '.pem') }}"
    member_of_groups:
      - production-servers
      - platform-team
  delegate_to: localhost
  # Vault replaces the whole member list of a group on every write, so hosts join one group one at a time.
  throttle: 1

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

- name: Remove a decommissioned host from Vault (disable it, then delete it)
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    state: absent
  delegate_to: localhost

- name: Remove a host only if the name still belongs to its endorsement key, and skip the disable step
  hashicorp.vault.tpm_identity:
    url: "https://vault.example.com:8200"
    token: "{{ vault_token }}"
    name: "{{ inventory_hostname }}"
    state: absent
    disable_first: false
    ek_pem: "{{ lookup('ansible.builtin.file', 'ek/' ~ inventory_hostname ~ '.pem') }}"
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
  description:
    - The TPM ID, V(sha256-) followed by the hex SHA-256 of the DER encoded EK.
    - With O(state=absent) it is the TPM ID of the record that was removed.
  returned: always, except with O(state=absent) when there was no record
  type: str
  sample: "sha256-dbf62239ad357dab053d7f9e368eae133f33fdc1e0e774953961d03f0632d32a"
registered:
  description:
    - Whether a TPM identity with this TPM ID exists in Vault after the module ran.
    - V(false) in check mode when the identity would be enrolled.
    - With O(state=absent) it is V(false) after the record was removed or when there was none. In check mode it is
      V(true) when the record would be removed.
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
groups_added:
  description:
    - The names of the TPM groups that the TPM identity was added to by this task.
    - In check mode it holds the groups that it would be added to.
    - If adding to a group fails, it holds the groups that were added before the failure.
  returned: when O(member_of_groups) is given
  type: list
  elements: str
  sample: ["production-servers"]
msg:
  description: Human-readable result message.
  returned: always
  type: str
  sample: "TPM identity 'web-1.example.com' enrolled successfully"
name:
  description:
    - The name stored in Vault for this TPM ID.
    - With O(state=absent) it is the name of the record that was removed.
  returned: always, except with O(state=absent) when there was no record
  type: str
  sample: "web-1.example.com"
metadata:
  description:
    - The metadata stored in Vault for this TPM ID.
    - With O(state=absent) it is the metadata that the removed record had.
  returned: always, except with O(state=absent) when there was no record
  type: dict
  sample:
    env: "production"
disabled:
  description:
    - Whether the TPM identity is disabled in Vault.
    - With O(state=absent) it is whether the removed record was disabled when it was deleted, which is V(true) after
      O(disable_first=true).
  returned: always, except with O(state=absent) when there was no record
  type: bool
  sample: false
'''

import copy
import re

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

# The names that Vault accepts in the URL path identity/tpm/name/:name. Anything else gets a 404 from Vault's router.
_VALID_NAME_RE = re.compile(r"\w(?:[\w.-]*\w)?", re.ASCII)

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


def _group_names(module):
    """The member_of_groups names without duplicates. Vault does not route a name it does not accept."""
    names = list(dict.fromkeys(module.params.get("member_of_groups") or []))
    for group in names:
        if not _VALID_NAME_RE.fullmatch(group):
            module.fail_json(
                msg=(
                    f"Invalid member_of_groups entry {group!r}: Vault accepts only letters, digits, '_', '.' and '-' in "
                    "a TPM group name, and it must start and end with a letter, digit or '_'. Nothing was changed."
                )
            )
    return names


def _plan_groups(module, client, tpm_id, names):
    """
    Read the groups before anything is written, so that a missing group or a missing permission fails with nothing
    changed. Returns the group records that the TPM is not a member of yet.

    Vault would create a group that does not exist when it is written to by name, so the module checks first.
    """
    pending = []
    for group in names:
        record = client.tpm.read_tpm_group(group)
        if not record:
            module.fail_json(
                msg=(
                    f"TPM group {group!r} was not found, so nothing was changed. The module only adds hosts to "
                    "existing groups. Create the group first."
                )
            )
        if tpm_id not in (record.get("member_tpm_ids") or []):
            pending.append(record)
    if pending:
        # The member list is read again by ID right before it is written, so both capabilities are needed.
        required = [
            (f"identity/tpmgroup/id/{record.get('id')}", capability)
            for record in pending
            for capability in ("read", "update")
        ]
        _check_permissions(module, client, required, "member_of_groups", "add a TPM identity to a TPM group", "changed")
    return pending


def _add_to_group(client, tpm_id, group):
    """
    Vault replaces the member list on every write, so the current list is read again right before it is written.
    This keeps the window in which another run can lose a member as short as the module can make it. Vault has no
    compare-and-set, so the list is read once more after the write, and a write that another request replaced is
    reported instead of going unnoticed.
    """
    group_id = group.get("id")
    current = client.tpm.read_tpm_group_by_id(group_id) or {}
    members = list(current.get("member_tpm_ids") or [])
    if tpm_id in members:
        return
    client.tpm.update_tpm_group(group_id, member_tpm_ids=members + [tpm_id])
    written = client.tpm.read_tpm_group_by_id(group_id) or {}
    if tpm_id not in (written.get("member_tpm_ids") or []):
        raise RuntimeError("the member list was replaced by another request right after it was written")


def _exit_present(module, client, pending, changed, msg, **outputs):
    """
    Add the TPM to the groups it is not a member of yet, then exit. Every successful end of state=present comes here,
    so that a re-run also repairs the membership of a record that already exists.

    ``outputs`` must come from ``_outputs()``, because the TPM ID is read from it.
    """
    tpm_id = outputs["tpm_id"]
    added = []

    def groups_added():
        # Only returned when the task asked for groups, so that other results stay as they were.
        return {"groups_added": list(added)} if module.params.get("member_of_groups") is not None else {}

    for group in pending:
        if not module.check_mode:
            try:
                _add_to_group(client, tpm_id, group)
            except Exception as e:
                done = ", ".join(added) if added else "none"
                module.fail_json(
                    msg=(
                        f"TPM identity {module.params['name']!r} (TPM ID {tpm_id}) is registered in Vault, but adding it "
                        f"to TPM group {group.get('name')!r} failed: {e}. Groups it was added to by this task: {done}. "
                        "Run the task again to finish."
                    ),
                    **dict(outputs, changed=changed or bool(added), **groups_added()),
                )
        added.append(group.get("name"))

    if added:
        verb = "Would have added" if module.check_mode else "Added"
        msg = f"{msg.rstrip('.')}. {verb} to TPM {'group' if len(added) == 1 else 'groups'}: {', '.join(added)}"
        changed = True
    module.exit_json(changed=changed, msg=msg, **outputs, **groups_added())


def _enroll(module, client, tpm_id, pending):
    name = module.params["name"]
    metadata = module.params.get("metadata")

    if module.check_mode:
        _exit_present(
            module,
            client,
            pending,
            changed=True,
            msg=f"Would have enrolled TPM identity {name!r} if not in check mode.",
            **_outputs(tpm_id, {"name": name, "metadata": metadata}, registered=False),
        )

    response = _send(module, client, tpm_id, update_existing=False)
    _exit_present(
        module,
        client,
        pending,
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


def _has_capability(granted, needed):
    return "deny" not in granted and ("root" in granted or needed in granted)


def _check_permissions(module, client, required, option, purpose, untouched, update_hint=None):
    """
    Fail before the first write if the token may not do every write that the operation consists of.

    ``required`` is a list of ``(path, capability)`` pairs. Vault's ACL has no capability for a POST other than
    ``update``, and a path can need more than one. When the capabilities cannot be read, nothing is written either,
    because a sequence of writes that stops half way leaves the record in a state the operator did not ask for.

    ``update_hint`` is added to the message when the update capability is the only one that is missing.
    """
    paths = list(dict.fromkeys(path for path, _ in required))
    try:
        capabilities = client.tpm.get_capabilities(paths)
    except VaultApiError as e:
        module.fail_json(
            msg=(
                f"Cannot check the permissions of the token needed by {option}, so nothing was {untouched}. "
                f"The token needs the update capability on sys/capabilities-self: {e}"
            )
        )

    for path, needed in required:
        if not _has_capability(capabilities.get(path) or [], needed):
            msg = f"The token needs the {needed} capability on {path} to {purpose}, so nothing was {untouched}."
            only_missing = all(
                _has_capability(capabilities.get(p) or [], c) for p, c in required if (p, c) != (path, needed)
            )
            if update_hint and needed == "update" and only_missing:
                msg = f"{msg} {update_hint}"
            module.fail_json(msg=msg)


def _check_reenroll_permissions(module, client, old_id):
    """
    Fail before anything is deleted if the token may not delete the old record or enroll the new one.

    A POST to identity/tpm is an update operation in Vault's ACL. A delete that cannot be followed by an enrollment
    would leave the host without an identity.
    """
    required = [("identity/tpm", "update"), (f"identity/tpm/id/{old_id}", "delete")]
    _check_permissions(module, client, required, "force_reenroll", "replace a TPM identity", "deleted")


def _reenroll_outcome_after_failed_enroll(module, client, tpm_id, metadata, replaced, error, pending):
    """
    The enrollment failed after the delete. Read the new TPM ID again before saying whether the host is enrolled,
    because another run, or a request that timed out after Vault accepted it, may have enrolled it.

    ``replaced`` holds what the deleted record had, so that every outcome tells the playbook how to restore it.
    """
    name = module.params["name"]
    old_id = replaced["replaced_tpm_id"]
    disabled = replaced["replaced_disabled"]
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

    _exit_present(
        module,
        client,
        pending,
        changed=True,
        msg=(
            f"TPM identity {name!r} is enrolled with the new endorsement key, replacing TPM ID {old_id}. "
            f"The enrollment sent by this task reported an error, but another request had created the record: {error}"
        ),
        **replaced,
        **_outputs(tpm_id, current),
    )


def _reenroll(module, client, tpm_id, old, pending):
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
        _exit_present(
            module,
            client,
            pending,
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
        _reenroll_outcome_after_failed_enroll(module, client, tpm_id, metadata, replaced, e, pending)

    msg = f"TPM identity {name!r} re-enrolled successfully, replacing TPM ID {old_id}"
    if disabled:
        msg += ". The record is disabled, like the replaced one"
    _exit_present(
        module,
        client,
        pending,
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
    group_names = _group_names(module)

    client.tpm.check_vault_version()

    # Read the groups before the first write, so that a missing group fails with nothing changed.
    pending = _plan_groups(module, client, tpm_id, group_names)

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
                _reenroll(module, client, tpm_id, old, pending)

    if not update:
        # A plain create request. Vault rejects a registered EK or a name used by another TPM, and so does the module.
        # In check mode nothing is sent, so the same cases are read instead.
        if module.check_mode and _preview_create(module, client, tpm_id):
            _exit_present(
                module,
                client,
                pending,
                changed=True,
                msg=f"Would have updated TPM identity {name!r} if not in check mode.",
                **_outputs(tpm_id, {"name": name, "metadata": metadata}),
            )
        _enroll(module, client, tpm_id, pending)

    existing = client.tpm.read_tpm_by_id(tpm_id)
    if not existing:
        if module.check_mode and client.tpm.read_tpm(name):
            _fail_name_in_use(module, name)
        _enroll(module, client, tpm_id, pending)

    if existing.get("name") != name:
        # A rename. Vault rejects a name that another TPM uses, so say which one before anything is sent.
        other = client.tpm.read_tpm(name)
        if other and other.get("id") != tpm_id:
            _fail_name_used_by_other_tpm(module, tpm_id, existing, other)

    # Only the fields the user gave are compared, because Vault leaves the others as they are.
    if existing.get("name") == name and (metadata is None or (existing.get("metadata") or {}) == metadata):
        _exit_present(
            module,
            client,
            pending,
            changed=False,
            msg=f"TPM identity {name!r} is already up to date",
            **_outputs(tpm_id, existing),
        )

    if module.check_mode:
        _exit_present(
            module,
            client,
            pending,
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
    _exit_present(
        module,
        client,
        pending,
        changed=True,
        msg=f"TPM identity {name!r} updated successfully",
        **_outputs(tpm_id, (response or {}).get("data") or {}),
    )


def _already_absent(module):
    module.exit_json(
        changed=False,
        msg=f"TPM identity {module.params['name']!r} is already absent",
        registered=False,
    )


def _delete_failed(module, client, tpm_id, record, disabled, error):
    """
    The delete request failed. Read the record again before saying what is left, because a request that timed out
    may still have been applied.
    """
    name = module.params["name"]
    try:
        current = client.tpm.read_tpm_by_id(tpm_id)
    except Exception as read_error:
        module.fail_json(
            msg=(
                f"Deleting TPM identity {name!r} (TPM ID {tpm_id}) failed: {error}. Reading it again failed as well, "
                f"so it is not known whether the record still exists: {read_error}"
            ),
            tpm_id=tpm_id,
        )

    if not current:
        module.warn(
            f"The delete request for TPM identity {name!r} (TPM ID {tpm_id}) reported an error, but the record is "
            f"gone, so the task is reported as changed: {error}"
        )
        module.exit_json(
            changed=True,
            msg=(
                f"TPM identity {name!r} (TPM ID {tpm_id}) was removed, although the delete request reported "
                f"an error: {error}"
            ),
            **_outputs(tpm_id, dict(record, disabled=disabled), registered=False),
        )

    left = "It was disabled first, so the host can no longer authenticate, but the record still exists."
    module.fail_json(
        msg=(
            f"Deleting TPM identity {name!r} (TPM ID {tpm_id}) failed: {error}. "
            f"{left if disabled and not record.get('disabled') else 'The record still exists.'} "
            "Run the task again."
        ),
        **_outputs(tpm_id, current),
    )


def _remove(module, client, tpm_id, record):
    """Disable the record when asked to, then delete it. Both calls address the record by its TPM ID."""
    name = module.params["name"]
    disabling = module.params["disable_first"] and not record.get("disabled")

    if disabling:
        try:
            client.tpm.update_tpm(tpm_id, disabled=True)
        except VaultSecretNotFoundError:
            # Another run deleted the record between the read and now. The goal is reached.
            _already_absent(module)

    disabled = bool(record.get("disabled")) or disabling
    try:
        client.tpm.delete_tpm(tpm_id)
    except Exception as e:
        _delete_failed(module, client, tpm_id, record, disabled, e)

    module.exit_json(
        changed=True,
        msg=f"TPM identity {name!r} (TPM ID {tpm_id}) {'disabled and removed' if disabling else 'removed'}",
        **_outputs(tpm_id, dict(record, disabled=disabled), registered=False),
    )


def ensure_tpm_absent(module: AnsibleModule, client) -> None:
    """
    Remove the TPM identity that has this name.

    The record is looked up by name once, and from then on addressed by its TPM ID, so that a record that was
    replaced between the read and the write is never touched. The module never needs the endorsement key. If
    ``ek_pem`` is given anyway, it must belong to the record, which protects against a wrong host name.
    """
    name = module.params["name"]
    ek_pem = module.params.get("ek_pem")

    # Vault answers 404 for a name it does not route, which would be reported as "already absent".
    if not _VALID_NAME_RE.fullmatch(name):
        module.fail_json(
            msg=(
                f"Invalid name {name!r}: Vault accepts only letters, digits, '_', '.' and '-' in a TPM identity name, "
                "and it must start and end with a letter, digit or '_'. Nothing was deleted."
            )
        )

    expected_id = None
    if ek_pem is not None:
        try:
            expected_id = compute_tpm_id(ek_pem)
        except (TypeError, ValueError) as e:
            module.fail_json(msg=f"Invalid ek_pem: {e}")

    client.tpm.check_vault_version()

    record = client.tpm.read_tpm(name)
    if not record:
        if expected_id is not None:
            # The key may be registered under another name, so "already absent" would be wrong.
            other = client.tpm.read_tpm_by_id(expected_id)
            if other:
                module.fail_json(
                    msg=(
                        f"No TPM identity is named {name!r}, but the endorsement key of ek_pem is registered as TPM ID "
                        f"{expected_id} under the name {other.get('name')!r}, so nothing was deleted. Use that name, "
                        "or check that name and ek_pem belong to the same host."
                    ),
                    tpm_id=expected_id,
                )
        _already_absent(module)

    tpm_id = record.get("id")
    if expected_id is not None and tpm_id != expected_id:
        module.fail_json(
            msg=(
                f"TPM identity {name!r} has TPM ID {tpm_id}, which does not match the TPM ID {expected_id} of "
                "ek_pem, so nothing was deleted. Check that name and ek_pem belong to the same host."
            ),
            tpm_id=tpm_id,
        )

    if module.params["disable_first"] and not record.get("disabled"):
        # Two writes follow, and Vault cannot undo the first when the second is refused. Check both up front.
        required = [(f"identity/tpm/id/{tpm_id}", "update"), (f"identity/tpm/id/{tpm_id}", "delete")]
        hint = (
            "To remove the record without disabling it first, set disable_first=false. "
            "The record is then not disabled before it is deleted."
        )
        _check_permissions(module, client, required, "disable_first", "remove a TPM identity", "changed", hint)

    if module.check_mode:
        module.exit_json(
            changed=True,
            msg=f"Would have removed TPM identity {name!r} (TPM ID {tpm_id}) if not in check mode.",
            **_outputs(tpm_id, record, registered=True),
        )

    _remove(module, client, tpm_id, record)


def main():
    argument_spec = copy.deepcopy(AUTH_ARG_SPEC)
    argument_spec.update(
        dict(
            name=dict(type="str", required=True),
            state=dict(type="str", choices=["present", "absent"], default="present"),
            update=dict(type="bool", default=False),
            force_reenroll=dict(type="bool", default=False),
            disable_first=dict(type="bool", default=True),
            ek_pem=dict(type="str"),
            metadata=dict(type="dict"),
            member_of_groups=dict(type="list", elements="str"),
        )
    )

    module = AnsibleModule(
        argument_spec=argument_spec,
        required_if=[("state", "present", ("ek_pem",))],
        supports_check_mode=True,
    )

    client = get_authenticated_client(module)

    try:
        if module.params["state"] == "absent":
            ensure_tpm_absent(module, client)
        else:
            ensure_tpm_present(module, client)
    except VaultPermissionError as e:
        module.fail_json(msg=f"Permission denied: {e}")
    except VaultApiError as e:
        module.fail_json(msg=f"Vault API error: {e}")
    except Exception as e:
        module.fail_json(msg=f"Operation failed: {e}")


if __name__ == "__main__":
    main()
