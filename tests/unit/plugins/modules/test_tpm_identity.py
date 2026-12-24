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
        "disable_first": True,
        "member_of_groups": None,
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
    client.tpm.get_capabilities.side_effect = lambda paths: {path: ["read", "update", "delete"] for path in paths}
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
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={"env": "prod"}, disabled=False)
    client.tpm.update_tpm.assert_not_called()
    assert [c[0] for c in client.tpm.method_calls if c[0] in ("delete_tpm", "register_tpm")] == [
        "delete_tpm",
        "register_tpm",
    ]
    assert result["changed"] is True
    assert result["registered"] is True
    assert result["tpm_id"] == EK_ID
    assert result["replaced_tpm_id"] == OLD_ID
    assert result["replaced_metadata"] == {}
    assert result["replaced_disabled"] is False
    assert result["metadata"] == {"env": "prod"}
    assert result["msg"] == f"TPM identity 'host-1' re-enrolled successfully, replacing TPM ID {OLD_ID}"


def test_force_reenroll_works_together_with_update(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), update=True)

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_called_once_with(OLD_ID)
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={}, disabled=False)
    assert result["changed"] is True


def test_force_reenroll_keeps_the_metadata_of_the_replaced_record(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID, metadata={"env": "prod", "team": "platform"}))
    client.tpm.register_tpm.return_value = {"data": _record(metadata={"env": "prod", "team": "platform"})}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.register_tpm.assert_called_once_with(
        EK_PEM, name="host-1", metadata={"env": "prod", "team": "platform"}, disabled=False
    )
    assert result["metadata"] == {"env": "prod", "team": "platform"}


def test_force_reenroll_given_metadata_replaces_the_old_metadata(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID, metadata={"env": "prod"}), metadata={"env": "staging"})

    _run(mock_module, client)

    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={"env": "staging"}, disabled=False)


def test_force_reenroll_empty_metadata_clears_the_old_metadata(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID, metadata={"env": "prod"}), metadata={})

    _run(mock_module, client)

    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={}, disabled=False)


def test_force_reenroll_keeps_a_disabled_record_disabled(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID, disabled=True))
    client.tpm.register_tpm.return_value = {"data": _record(disabled=True)}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata={}, disabled=True)
    assert result["disabled"] is True
    assert result["msg"].endswith("The record is disabled, like the replaced one")


def test_force_reenroll_checks_the_permissions_before_the_delete(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID))

    _run(mock_module, client)

    client.tpm.get_capabilities.assert_called_once_with(["identity/tpm", f"identity/tpm/id/{OLD_ID}"])
    names = [c[0] for c in client.tpm.method_calls]
    assert names.index("get_capabilities") < names.index("delete_tpm")


@pytest.mark.parametrize(
    "granted, path, needed",
    [
        ({"identity/tpm": ["read"], f"identity/tpm/id/{OLD_ID}": ["delete"]}, "identity/tpm", "update"),
        ({"identity/tpm": ["update"], f"identity/tpm/id/{OLD_ID}": ["read"]}, f"identity/tpm/id/{OLD_ID}", "delete"),
        ({"identity/tpm": ["update"], f"identity/tpm/id/{OLD_ID}": []}, f"identity/tpm/id/{OLD_ID}", "delete"),
        ({"identity/tpm": ["deny"], f"identity/tpm/id/{OLD_ID}": ["delete"]}, "identity/tpm", "update"),
    ],
)
def test_force_reenroll_without_the_needed_capability_deletes_nothing(mock_module, client, granted, path, needed):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID))
    client.tpm.get_capabilities.side_effect = None
    client.tpm.get_capabilities.return_value = granted

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == (
        f"The token needs the {needed} capability on {path} to replace a TPM identity, so nothing was deleted."
    )
    _no_writes(client)


def test_force_reenroll_accepts_a_root_token(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID))
    client.tpm.get_capabilities.side_effect = None
    client.tpm.get_capabilities.return_value = {"identity/tpm": ["root"], f"identity/tpm/id/{OLD_ID}": ["root"]}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_called_once_with(OLD_ID)


@pytest.mark.parametrize("error", [VaultPermissionError("denied", 403, []), VaultApiError("boom", 500, [])])
def test_force_reenroll_fails_closed_when_the_capabilities_cannot_be_read(mock_module, client, error):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID))
    client.tpm.get_capabilities.side_effect = error

    result, failed = _run(mock_module, client)

    assert failed
    assert "so nothing was deleted" in result["msg"]
    assert "sys/capabilities-self" in result["msg"]
    _no_writes(client)


def test_force_reenroll_does_not_check_the_permissions_when_nothing_is_replaced(mock_module, client):
    _force(mock_module, client)

    _run(mock_module, client)

    client.tpm.get_capabilities.assert_not_called()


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


def test_force_reenroll_with_update_fails_clearly_when_the_target_name_is_taken(mock_module, client):
    # The new EK is registered as 'other-host' and 'host-1' belongs to a different TPM: Vault would answer
    # 'tpm name "host-1" is already in use'. The module says which TPM holds the name and never deletes it.
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), registered=_record(name="other-host"), update=True)

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == (
        "TPM identity name 'host-1' is already used by another TPM (TPM ID sha256-old), so the endorsement key, "
        f"which is registered as 'other-host' (TPM ID {EK_ID}), cannot be renamed to it. "
        "Delete or rename the other TPM identity first. The module never deletes it."
    )
    assert result["tpm_id"] == EK_ID
    _no_writes(client)


def test_force_reenroll_with_update_target_name_taken_in_check_mode_fails(mock_module, client):
    mock_module.check_mode = True
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), registered=_record(name="other-host"), update=True)

    result, failed = _run(mock_module, client)

    assert failed
    assert "already used by another TPM (TPM ID sha256-old)" in result["msg"]
    _no_writes(client)


def test_update_rename_to_a_name_used_by_another_tpm_fails_before_sending(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record(name="old-name")
    client.tpm.read_tpm.return_value = _record(name="host-1", tpm_id=OLD_ID)

    result, failed = _run(mock_module, client)

    assert failed
    assert "already used by another TPM (TPM ID sha256-old)" in result["msg"]
    assert "'old-name'" in result["msg"]
    _no_writes(client)


def test_update_rename_to_a_free_name_does_not_fail(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record(name="old-name")

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm.assert_called_once_with("host-1")
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None, tpm_id=EK_ID)


def test_update_without_a_rename_does_not_look_up_the_name(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record()

    _run(mock_module, client)

    client.tpm.read_tpm.assert_not_called()


def test_force_reenroll_enrolls_normally_when_the_name_is_unused(mock_module, client):
    _force(mock_module, client)

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_not_called()
    client.tpm.register_tpm.assert_called_once_with(EK_PEM, name="host-1", metadata=None, tpm_id=None)
    assert result["msg"] == "TPM identity 'host-1' enrolled successfully"


def _fail_enroll_after_delete(mock_module, client, current, **params):
    """force_reenroll where the enrollment fails after the delete and the new TPM ID reads back as ``current``."""
    _force(mock_module, client, old=_record(tpm_id=OLD_ID), **params)
    client.tpm.register_tpm.side_effect = VaultApiError("invalid metadata", 400, [])
    # First read: the new EK is not registered yet. Second read: after the failed enrollment.
    client.tpm.read_tpm_by_id.side_effect = [None, current]


def test_force_reenroll_reports_a_failed_enrollment_after_the_delete(mock_module, client):
    _fail_enroll_after_delete(mock_module, client, current=None)

    result, failed = _run(mock_module, client)

    assert failed
    client.tpm.delete_tpm.assert_called_once_with(OLD_ID)
    assert client.tpm.read_tpm_by_id.call_args_list[-1].args == (EK_ID,)
    assert OLD_ID in result["msg"]
    assert "was deleted" in result["msg"]
    assert "the host is currently not enrolled" in result["msg"]
    assert "invalid metadata" in result["msg"]
    assert result["tpm_id"] == EK_ID
    assert result["replaced_tpm_id"] == OLD_ID


def test_force_reenroll_succeeds_when_another_run_enrolled_the_new_ek(mock_module, client):
    _fail_enroll_after_delete(mock_module, client, current=_record())

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is True
    assert result["registered"] is True
    assert result["tpm_id"] == EK_ID
    assert result["replaced_tpm_id"] == OLD_ID
    assert "not enrolled" not in result["msg"]
    assert "another request had created the record" in result["msg"]
    assert "invalid metadata" in result["msg"]


def test_force_reenroll_fails_when_another_run_enrolled_the_new_ek_with_other_metadata(mock_module, client):
    _fail_enroll_after_delete(mock_module, client, current=_record(metadata={"env": "dev"}), metadata={"env": "prod"})

    result, failed = _run(mock_module, client)

    assert failed
    assert "not enrolled" not in result["msg"]
    assert "different metadata or a different disabled flag" in result["msg"]
    assert "update: true" in result["msg"]
    assert result["replaced_tpm_id"] == OLD_ID


def test_force_reenroll_fails_when_another_run_enrolled_the_new_ek_enabled_but_it_was_disabled(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID, disabled=True))
    client.tpm.register_tpm.side_effect = VaultApiError("boom", 500, [])
    client.tpm.read_tpm_by_id.side_effect = [None, _record(disabled=False)]

    result, failed = _run(mock_module, client)

    assert failed
    assert "different metadata or a different disabled flag" in result["msg"]


def test_force_reenroll_fails_when_the_new_ek_was_registered_under_another_name_meanwhile(mock_module, client):
    _fail_enroll_after_delete(mock_module, client, current=_record(name="other-host"))

    result, failed = _run(mock_module, client)

    assert failed
    assert "registered as 'other-host'" in result["msg"]
    assert "not enrolled" not in result["msg"]
    assert result["replaced_tpm_id"] == OLD_ID


@pytest.mark.parametrize(
    "current, reread_error",
    [
        (None, None),
        (_record(name="other-host"), None),
        (_record(metadata={"env": "dev"}), None),
        (None, VaultApiError("read failed", 500, [])),
    ],
    ids=["not-enrolled", "other-name", "other-metadata", "state-unknown"],
)
def test_force_reenroll_failure_returns_what_the_deleted_record_had(mock_module, client, current, reread_error):
    # The old record is gone, so the failure output is the only copy that lets a playbook restore it.
    _force(
        mock_module,
        client,
        old=_record(tpm_id=OLD_ID, metadata={"env": "prod", "team": "platform"}, disabled=True),
        metadata={"env": "prod"},
    )
    client.tpm.register_tpm.side_effect = VaultApiError("boom", 500, [])
    client.tpm.read_tpm_by_id.side_effect = [None, reread_error or current]

    result, failed = _run(mock_module, client)

    assert failed
    assert result["replaced_tpm_id"] == OLD_ID
    # The old values are returned, not the ones the task asked for.
    assert result["replaced_metadata"] == {"env": "prod", "team": "platform"}
    assert result["replaced_disabled"] is True


def test_force_reenroll_returns_what_the_replaced_record_had_when_another_run_enrolled_it(mock_module, client):
    _force(mock_module, client, old=_record(tpm_id=OLD_ID, metadata={"env": "prod"}, disabled=True))
    client.tpm.register_tpm.side_effect = VaultApiError("boom", 500, [])
    client.tpm.read_tpm_by_id.side_effect = [None, _record(metadata={"env": "prod"}, disabled=True)]

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["replaced_tpm_id"] == OLD_ID
    assert result["replaced_metadata"] == {"env": "prod"}
    assert result["replaced_disabled"] is True


def test_force_reenroll_check_mode_returns_what_the_replaced_record_has(mock_module, client):
    mock_module.check_mode = True
    _force(mock_module, client, old=_record(tpm_id=OLD_ID, metadata={"env": "prod"}, disabled=True))

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["replaced_metadata"] == {"env": "prod"}
    assert result["replaced_disabled"] is True


def test_force_reenroll_reports_an_unknown_state_when_the_reread_fails(mock_module, client):
    _fail_enroll_after_delete(mock_module, client, current=None)
    client.tpm.read_tpm_by_id.side_effect = [None, VaultApiError("read failed", 500, [])]

    result, failed = _run(mock_module, client)

    assert failed
    assert "it is not known whether the host is enrolled" in result["msg"]
    assert "invalid metadata" in result["msg"]
    assert "read failed" in result["msg"]
    assert "currently not enrolled" not in result["msg"]
    assert result["replaced_tpm_id"] == OLD_ID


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
    assert result["replaced_tpm_id"] == OLD_ID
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
    assert "required" not in spec["ek_pem"]
    assert captured["required_if"] == [("state", "present", ("ek_pem",))]
    assert spec["state"]["choices"] == ["present", "absent"]
    assert spec["state"]["default"] == "present"
    assert spec["disable_first"]["type"] == "bool"
    assert spec["disable_first"]["default"] is True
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


# ---------------------------------------------------------------------------------------------------------------------
# state=absent
# ---------------------------------------------------------------------------------------------------------------------

ID_PATH = f"identity/tpm/id/{EK_ID}"


def _absent(mock_module, client, record="default", **params):
    """Set up state=absent. Without ek_pem unless given, because the module does not need it."""
    mock_module.params.update(state="absent", ek_pem=None)
    mock_module.params.update(params)
    client.tpm.read_tpm.return_value = _record() if record == "default" else record


def _call_names(client):
    return [c[0] for c in client.tpm.method_calls]


def test_absent_disables_then_deletes_by_id(mock_module, client):
    _absent(mock_module, client, metadata=None)
    client.tpm.read_tpm.return_value = _record(metadata={"env": "prod"})

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.check_vault_version.assert_called_once_with()
    client.tpm.read_tpm.assert_called_once_with("host-1")
    client.tpm.update_tpm.assert_called_once_with(EK_ID, disabled=True)
    client.tpm.delete_tpm.assert_called_once_with(EK_ID)
    client.tpm.register_tpm.assert_not_called()
    names = _call_names(client)
    assert names.index("update_tpm") < names.index("delete_tpm")
    assert result == {
        "changed": True,
        "msg": f"TPM identity 'host-1' (TPM ID {EK_ID}) disabled and removed",
        "tpm_id": EK_ID,
        "registered": False,
        "name": "host-1",
        "metadata": {"env": "prod"},
        "disabled": True,
    }


def test_absent_does_not_need_ek_pem(mock_module, client):
    _absent(mock_module, client)

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is True


def test_absent_checks_the_permissions_for_both_writes_before_the_first_one(mock_module, client):
    _absent(mock_module, client)

    _run(mock_module, client)

    client.tpm.get_capabilities.assert_called_once_with([ID_PATH])
    names = _call_names(client)
    assert names.index("get_capabilities") < names.index("update_tpm")


@pytest.mark.parametrize(
    "granted, needed",
    [
        (["read", "delete"], "update"),
        (["read", "update"], "delete"),
        ([], "update"),
        (["deny", "update", "delete"], "update"),
    ],
)
def test_absent_without_the_needed_capability_changes_nothing(mock_module, client, granted, needed):
    _absent(mock_module, client)
    client.tpm.get_capabilities.side_effect = None
    client.tpm.get_capabilities.return_value = {ID_PATH: granted}

    result, failed = _run(mock_module, client)

    assert failed
    message = f"The token needs the {needed} capability on {ID_PATH} to remove a TPM identity, so nothing was changed."
    # The disable_first=false hint only helps when update is the only capability that is missing.
    hint = (
        " To remove the record without disabling it first, set disable_first=false. "
        "The record is then not disabled before it is deleted."
    )
    assert result["msg"] == message + (hint if granted == ["read", "delete"] else "")
    _no_writes(client)


def test_absent_accepts_a_root_token(mock_module, client):
    _absent(mock_module, client)
    client.tpm.get_capabilities.side_effect = None
    client.tpm.get_capabilities.return_value = {ID_PATH: ["root"]}

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_called_once_with(EK_ID)


@pytest.mark.parametrize("error", [VaultPermissionError("denied", 403, []), VaultApiError("boom", 500, [])])
def test_absent_fails_closed_when_the_capabilities_cannot_be_read(mock_module, client, error):
    _absent(mock_module, client)
    client.tpm.get_capabilities.side_effect = error

    result, failed = _run(mock_module, client)

    assert failed
    assert "so nothing was changed" in result["msg"]
    assert "sys/capabilities-self" in result["msg"]
    _no_writes(client)


def test_absent_without_disable_first_deletes_directly(mock_module, client):
    _absent(mock_module, client, disable_first=False)

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.update_tpm.assert_not_called()
    client.tpm.get_capabilities.assert_not_called()
    client.tpm.delete_tpm.assert_called_once_with(EK_ID)
    assert result["changed"] is True
    assert result["msg"] == f"TPM identity 'host-1' (TPM ID {EK_ID}) removed"
    assert result["disabled"] is False
    assert result["registered"] is False


def test_absent_does_not_disable_a_record_that_is_already_disabled(mock_module, client):
    _absent(mock_module, client, record=_record(disabled=True))

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.update_tpm.assert_not_called()
    client.tpm.get_capabilities.assert_not_called()
    client.tpm.delete_tpm.assert_called_once_with(EK_ID)
    assert result["msg"] == f"TPM identity 'host-1' (TPM ID {EK_ID}) removed"
    assert result["disabled"] is True


@pytest.mark.parametrize("record", [None, {}])
def test_absent_is_idempotent_when_there_is_no_record(mock_module, client, record):
    _absent(mock_module, client, record=record)

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    client.tpm.get_capabilities.assert_not_called()
    assert result == {
        "changed": False,
        "msg": "TPM identity 'host-1' is already absent",
        "registered": False,
    }


def test_absent_reports_the_stored_name_when_vault_matched_it_ignoring_case(mock_module, client):
    # Vault lowercases names in its lookup index, so a differently spelled name finds the record.
    mock_module.params["name"] = "HOST-1"
    _absent(mock_module, client, record=_record(name="host-1"))

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm.assert_called_once_with("HOST-1")
    client.tpm.delete_tpm.assert_called_once_with(EK_ID)
    assert result["name"] == "host-1"


def test_absent_ignores_the_options_of_state_present(mock_module, client):
    _absent(mock_module, client, update=True, force_reenroll=True, metadata={"a": "b"})

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.register_tpm.assert_not_called()
    client.tpm.delete_tpm.assert_called_once_with(EK_ID)
    assert result["metadata"] == {}


def test_absent_with_matching_ek_pem_removes_the_record(mock_module, client):
    _absent(mock_module, client, ek_pem=EK_PEM)

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_called_once_with(EK_ID)
    assert result["changed"] is True


def test_absent_with_another_ek_pem_deletes_nothing(mock_module, client):
    # The name now belongs to another host's TPM. Removing it would decommission the wrong host.
    _absent(mock_module, client, ek_pem=EK_PEM, record=_record(tpm_id=OLD_ID))

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == (
        f"TPM identity 'host-1' has TPM ID {OLD_ID}, which does not match the TPM ID {EK_ID} of ek_pem, "
        "so nothing was deleted. Check that name and ek_pem belong to the same host."
    )
    assert result["tpm_id"] == OLD_ID
    _no_writes(client)
    client.tpm.get_capabilities.assert_not_called()


def test_absent_with_ek_pem_is_idempotent_when_there_is_no_record(mock_module, client):
    _absent(mock_module, client, ek_pem=EK_PEM, record=None)

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is False
    client.tpm.read_tpm_by_id.assert_called_once_with(EK_ID)
    _no_writes(client)


def test_absent_with_ek_pem_registered_under_another_name_deletes_nothing(mock_module, client):
    _absent(mock_module, client, ek_pem=EK_PEM, record=None)
    client.tpm.read_tpm_by_id.return_value = _record(name="other-host")

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == (
        f"No TPM identity is named 'host-1', but the endorsement key of ek_pem is registered as TPM ID {EK_ID} "
        "under the name 'other-host', so nothing was deleted. Use that name, or check that name and ek_pem belong "
        "to the same host."
    )
    assert result["tpm_id"] == EK_ID
    _no_writes(client)


def test_absent_without_ek_pem_does_not_look_up_by_id_when_there_is_no_record(mock_module, client):
    _absent(mock_module, client, record=None)

    _run(mock_module, client)

    client.tpm.read_tpm_by_id.assert_not_called()


@pytest.mark.parametrize("name", ["web 01", "web/01", "-web", "web-", ".web", "web.", "web\n", "", "höst"])
def test_absent_with_a_name_vault_does_not_route_fails_locally(mock_module, client, name):
    mock_module.params["name"] = name
    _absent(mock_module, client)

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"].startswith(f"Invalid name {name!r}:")
    assert result["msg"].endswith("Nothing was deleted.")
    client.tpm.check_vault_version.assert_not_called()
    client.tpm.read_tpm.assert_not_called()
    _no_writes(client)


@pytest.mark.parametrize("name", ["host-1", "web.01", "web_01", "_web", "a", "A-b.c_d", "01"])
def test_absent_accepts_the_names_vault_routes(mock_module, client, name):
    mock_module.params["name"] = name
    _absent(mock_module, client, record=_record(name=name))

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm.assert_called_once_with(name)


def test_absent_with_whitespace_variant_of_ek_pem_matches(mock_module, client):
    _absent(mock_module, client, ek_pem="  \n" + EK_PEM.replace("\n", "\r\n"))

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is True


@pytest.mark.parametrize("bad_pem", ["not a pem", "", EK_PEM.replace("PUBLIC KEY", "CERTIFICATE"), 123])
def test_absent_with_a_bad_ek_pem_fails_locally(mock_module, client, bad_pem):
    _absent(mock_module, client, ek_pem=bad_pem)

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"].startswith("Invalid ek_pem:")
    client.tpm.check_vault_version.assert_not_called()
    client.tpm.read_tpm.assert_not_called()
    _no_writes(client)


def test_absent_check_mode_makes_no_write(mock_module, client):
    mock_module.check_mode = True
    _absent(mock_module, client)

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    assert result["changed"] is True
    assert result["registered"] is True
    assert result["tpm_id"] == EK_ID
    assert result["name"] == "host-1"
    assert result["disabled"] is False
    assert result["msg"] == f"Would have removed TPM identity 'host-1' (TPM ID {EK_ID}) if not in check mode."


def test_absent_check_mode_reports_a_missing_permission(mock_module, client):
    # The capabilities call only reads, so check mode can warn about a run that would fail.
    mock_module.check_mode = True
    _absent(mock_module, client)
    client.tpm.get_capabilities.side_effect = None
    client.tpm.get_capabilities.return_value = {ID_PATH: ["read", "delete"]}

    result, failed = _run(mock_module, client)

    assert failed
    assert "needs the update capability" in result["msg"]
    _no_writes(client)


def test_absent_check_mode_when_there_is_no_record(mock_module, client):
    mock_module.check_mode = True
    _absent(mock_module, client, record=None)

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is False
    _no_writes(client)


def test_absent_record_deleted_by_another_run_before_the_disable_is_not_an_error(mock_module, client):
    _absent(mock_module, client)
    client.tpm.update_tpm.side_effect = VaultSecretNotFoundError("not found", 404, [])

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_not_called()
    assert result["changed"] is False
    assert result["msg"] == "TPM identity 'host-1' is already absent"


def test_absent_disable_failure_does_not_delete(mock_module, client):
    _absent(mock_module, client)
    client.tpm.update_tpm.side_effect = VaultApiError("boom", 500, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "Vault API error: boom"
    client.tpm.delete_tpm.assert_not_called()


def test_absent_delete_failure_after_the_disable_says_the_record_is_disabled(mock_module, client):
    _absent(mock_module, client)
    client.tpm.delete_tpm.side_effect = VaultApiError("boom", 500, [])
    client.tpm.read_tpm_by_id.return_value = _record(disabled=True)

    result, failed = _run(mock_module, client)

    assert failed
    client.tpm.update_tpm.assert_called_once_with(EK_ID, disabled=True)
    client.tpm.read_tpm_by_id.assert_called_once_with(EK_ID)
    assert result["msg"] == (
        f"Deleting TPM identity 'host-1' (TPM ID {EK_ID}) failed: boom. "
        "It was disabled first, so the host can no longer authenticate, but the record still exists. "
        "Run the task again."
    )
    assert result["tpm_id"] == EK_ID
    assert result["registered"] is True
    assert result["disabled"] is True


def test_absent_delete_failure_without_disable_says_the_record_still_exists(mock_module, client):
    _absent(mock_module, client, disable_first=False)
    client.tpm.delete_tpm.side_effect = VaultApiError("boom", 500, [])
    client.tpm.read_tpm_by_id.return_value = _record()

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == (
        f"Deleting TPM identity 'host-1' (TPM ID {EK_ID}) failed: boom. The record still exists. Run the task again."
    )
    assert result["registered"] is True
    assert result["disabled"] is False


def test_absent_delete_failure_on_a_record_that_was_already_disabled_does_not_claim_it_disabled_it(mock_module, client):
    _absent(mock_module, client, record=_record(disabled=True))
    client.tpm.delete_tpm.side_effect = VaultApiError("boom", 500, [])
    client.tpm.read_tpm_by_id.return_value = _record(disabled=True)

    result, failed = _run(mock_module, client)

    assert failed
    assert "disabled first" not in result["msg"]
    assert "The record still exists." in result["msg"]


def test_absent_delete_that_vault_applied_despite_an_error_is_a_success(mock_module, client):
    # A request that timed out after Vault accepted it.
    _absent(mock_module, client)
    client.tpm.delete_tpm.side_effect = VaultApiError("timeout", None, [])
    client.tpm.read_tpm_by_id.return_value = None

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is True
    assert result["registered"] is False
    assert result["disabled"] is True
    assert "although the delete request reported an error: timeout" in result["msg"]
    # The error must be visible in the normal playbook output, not only in msg of a changed task.
    mock_module.warn.assert_called_once_with(
        f"The delete request for TPM identity 'host-1' (TPM ID {EK_ID}) reported an error, but the record is gone, "
        "so the task is reported as changed: timeout"
    )


def test_absent_warns_only_when_a_delete_error_was_swallowed(mock_module, client):
    _absent(mock_module, client)

    _, failed = _run(mock_module, client)

    assert not failed
    mock_module.warn.assert_not_called()


def test_absent_does_not_warn_when_the_record_is_still_there_after_a_failed_delete(mock_module, client):
    _absent(mock_module, client)
    client.tpm.delete_tpm.side_effect = VaultApiError("boom", 500, [])
    client.tpm.read_tpm_by_id.return_value = _record(disabled=True)

    _, failed = _run(mock_module, client)

    assert failed
    mock_module.warn.assert_not_called()


def test_absent_delete_failure_reports_an_unknown_state_when_the_reread_fails(mock_module, client):
    _absent(mock_module, client)
    client.tpm.delete_tpm.side_effect = VaultApiError("boom", 500, [])
    client.tpm.read_tpm_by_id.side_effect = RuntimeError("connection reset")

    result, failed = _run(mock_module, client)

    assert failed
    assert "it is not known whether the record still exists: connection reset" in result["msg"]
    assert result["tpm_id"] == EK_ID
    mock_module.warn.assert_not_called()


def test_absent_delete_permission_denied_is_reported_with_the_state_left_behind(mock_module, client):
    _absent(mock_module, client, disable_first=False)
    client.tpm.delete_tpm.side_effect = VaultPermissionError("denied", 403, [])
    client.tpm.read_tpm_by_id.return_value = _record()

    result, failed = _run(mock_module, client)

    assert failed
    assert "failed: denied" in result["msg"]
    assert result["registered"] is True


def test_absent_permission_denied_on_read(mock_module, client):
    _absent(mock_module, client)
    client.tpm.read_tpm.side_effect = VaultPermissionError("denied", 403, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == "Permission denied: denied"
    _no_writes(client)


def test_absent_on_oss_vault_fails_before_any_read(mock_module, client):
    _absent(mock_module, client)
    client.tpm.check_vault_version.side_effect = VaultApiError(
        "This module requires Vault Enterprise >= 2.2.0. Found: 1.16.0.", None, None
    )

    result, failed = _run(mock_module, client)

    assert failed
    assert "requires Vault Enterprise >= 2.2.0" in result["msg"]
    client.tpm.read_tpm.assert_not_called()
    _no_writes(client)


def test_absent_never_leaks_the_token(mock_module, client):
    _absent(mock_module, client)

    result, failed = _run(mock_module, client)

    assert not failed
    assert "test-token" not in repr(result)


# ---------------------------------------------------------------------------------------------------------------------
# member_of_groups
# ---------------------------------------------------------------------------------------------------------------------


def _group(name="prod", members=None, group_id=None):
    return {"id": group_id or f"id-{name}", "name": name, "member_tpm_ids": members if members is not None else []}


def _groups(mock_module, client, *groups, names=None):
    """Set up member_of_groups. Both reads of a group (by name before, by ID right before the write) return it."""
    mock_module.params["member_of_groups"] = names or [g["name"] for g in groups]
    by_name = {g["name"]: g for g in groups}
    by_id = {g["id"]: g for g in groups}
    client.tpm.read_tpm_group.side_effect = lambda name: by_name.get(name)
    client.tpm.read_tpm_group_by_id.side_effect = lambda group_id: by_id.get(group_id)

    def write(group_id, member_tpm_ids):
        by_id[group_id]["member_tpm_ids"] = list(member_tpm_ids)

    # Like Vault, a write replaces the member list, so that the module can read its own write back.
    client.tpm.update_tpm_group.side_effect = write


def test_groups_are_not_touched_without_member_of_groups(mock_module, client):
    for value in (None, []):
        mock_module.params["member_of_groups"] = value
        result, failed = _run(mock_module, client)
        assert not failed

    client.tpm.read_tpm_group.assert_not_called()
    client.tpm.update_tpm_group.assert_not_called()


def test_enroll_adds_the_tpm_to_the_group_and_keeps_the_members(mock_module, client):
    _groups(mock_module, client, _group("prod", ["sha256-other"]))

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.update_tpm_group.assert_called_once_with("id-prod", member_tpm_ids=["sha256-other", EK_ID])
    names = _call_names(client)
    assert names.index("register_tpm") < names.index("update_tpm_group")
    assert result["changed"] is True
    assert result["msg"] == "TPM identity 'host-1' enrolled successfully. Added to TPM group: prod"
    assert result["tpm_id"] == EK_ID


def test_enroll_adds_the_tpm_to_every_group_once(mock_module, client):
    _groups(mock_module, client, _group("prod"), _group("platform"), names=["prod", "platform", "prod"])

    result, failed = _run(mock_module, client)

    assert not failed
    assert client.tpm.update_tpm_group.call_count == 2
    client.tpm.update_tpm_group.assert_any_call("id-prod", member_tpm_ids=[EK_ID])
    client.tpm.update_tpm_group.assert_any_call("id-platform", member_tpm_ids=[EK_ID])
    assert result["msg"].endswith("Added to TPM groups: prod, platform")


def test_a_tpm_that_is_already_a_member_is_not_written(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record()
    _groups(mock_module, client, _group("prod", [EK_ID]))

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is False
    assert result["msg"] == "TPM identity 'host-1' is already up to date"
    client.tpm.update_tpm_group.assert_not_called()
    client.tpm.read_tpm_group_by_id.assert_not_called()
    client.tpm.get_capabilities.assert_not_called()


def test_a_registered_tpm_is_added_to_a_group_on_a_re_run(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record()
    _groups(mock_module, client, _group("prod", ["sha256-other"]))

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    client.tpm.update_tpm_group.assert_called_once_with("id-prod", member_tpm_ids=["sha256-other", EK_ID])
    assert result["changed"] is True
    assert result["msg"] == "TPM identity 'host-1' is already up to date. Added to TPM group: prod"


def test_update_and_group_are_both_applied(mock_module, client):
    mock_module.params.update(update=True, metadata={"env": "prod"})
    client.tpm.read_tpm_by_id.return_value = _record(metadata={"env": "old"})
    client.tpm.register_tpm.return_value = {"data": _record(metadata={"env": "prod"})}
    _groups(mock_module, client, _group("prod"))

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["msg"] == "TPM identity 'host-1' updated successfully. Added to TPM group: prod"
    client.tpm.update_tpm_group.assert_called_once_with("id-prod", member_tpm_ids=[EK_ID])


def test_force_reenroll_adds_the_new_tpm_to_the_group(mock_module, client):
    mock_module.params["force_reenroll"] = True
    client.tpm.read_tpm.return_value = _record(tpm_id="sha256-old")
    _groups(mock_module, client, _group("prod", ["sha256-other"]))

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.delete_tpm.assert_called_once_with("sha256-old")
    names = _call_names(client)
    assert names.index("delete_tpm") < names.index("register_tpm") < names.index("update_tpm_group")
    client.tpm.update_tpm_group.assert_called_once_with("id-prod", member_tpm_ids=["sha256-other", EK_ID])
    assert result["replaced_tpm_id"] == "sha256-old"
    assert result["msg"].endswith("Added to TPM group: prod")


def test_a_missing_group_fails_before_anything_is_written(mock_module, client):
    mock_module.params["force_reenroll"] = True
    client.tpm.read_tpm.return_value = _record(tpm_id="sha256-old")
    _groups(mock_module, client, _group("prod"), names=["prod", "missing"])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"] == (
        "TPM group 'missing' was not found, so nothing was changed. The module only adds hosts to existing groups. "
        "Create the group first."
    )
    _no_writes(client)
    client.tpm.update_tpm_group.assert_not_called()


@pytest.mark.parametrize("name", ["prod servers", "prod/eu", "-prod", "prod-", "prod\n", ""])
def test_a_group_name_vault_does_not_route_fails_locally(mock_module, client, name):
    mock_module.params["member_of_groups"] = [name]

    result, failed = _run(mock_module, client)

    assert failed
    assert result["msg"].startswith(f"Invalid member_of_groups entry {name!r}:")
    assert result["msg"].endswith("Nothing was changed.")
    client.tpm.check_vault_version.assert_not_called()
    client.tpm.read_tpm_group.assert_not_called()
    _no_writes(client)


@pytest.mark.parametrize("granted, needed", [(["read"], "update"), (["update"], "read"), ([], "read")])
def test_a_missing_capability_on_a_group_fails_before_anything_is_written(mock_module, client, granted, needed):
    # The member list is read again by ID right before it is written, so read is needed as well as update.
    _groups(mock_module, client, _group("prod"))
    client.tpm.get_capabilities.side_effect = None
    client.tpm.get_capabilities.return_value = {"identity/tpmgroup/id/id-prod": granted}

    result, failed = _run(mock_module, client)

    assert failed
    client.tpm.get_capabilities.assert_called_once_with(["identity/tpmgroup/id/id-prod"])
    assert result["msg"] == (
        f"The token needs the {needed} capability on identity/tpmgroup/id/id-prod to add a TPM identity to a TPM group, "
        "so nothing was changed."
    )
    _no_writes(client)
    client.tpm.update_tpm_group.assert_not_called()


def test_a_failed_group_write_after_the_enrollment_says_the_host_is_enrolled(mock_module, client):
    _groups(mock_module, client, _group("prod"))
    client.tpm.update_tpm_group.side_effect = VaultApiError("boom", 500, [])

    result, failed = _run(mock_module, client)

    assert failed
    client.tpm.register_tpm.assert_called_once()
    assert result["changed"] is True
    assert result["tpm_id"] == EK_ID
    assert result["registered"] is True
    assert result["msg"].startswith(
        f"TPM identity 'host-1' (TPM ID {EK_ID}) is registered in Vault, but adding it to TPM group 'prod' failed: "
    )
    assert "boom" in result["msg"]
    assert "Groups it was added to by this task: none" in result["msg"]


def test_a_failed_second_group_write_names_the_first_group(mock_module, client):
    _groups(mock_module, client, _group("prod"), _group("platform"))
    write = client.tpm.update_tpm_group.side_effect

    def write_or_fail(group_id, member_tpm_ids):
        if group_id == "id-platform":
            raise VaultApiError("boom", 500, [])
        write(group_id, member_tpm_ids)

    client.tpm.update_tpm_group.side_effect = write_or_fail

    result, failed = _run(mock_module, client)

    assert failed
    assert "TPM group 'platform' failed" in result["msg"]
    assert "Groups it was added to by this task: prod" in result["msg"]
    assert result["changed"] is True


def test_a_failed_group_write_on_a_re_run_reports_no_change(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record()
    _groups(mock_module, client, _group("prod"))
    client.tpm.update_tpm_group.side_effect = VaultApiError("boom", 500, [])

    result, failed = _run(mock_module, client)

    assert failed
    assert result["changed"] is False
    _no_writes(client)


def test_the_member_list_is_read_again_right_before_the_write(mock_module, client):
    # Another host joined the group after the first read, so its member must be kept.
    _groups(mock_module, client, _group("prod", []))
    after_write = _group("prod", ["sha256-joined-meanwhile", EK_ID])
    client.tpm.read_tpm_group_by_id.side_effect = [_group("prod", ["sha256-joined-meanwhile"]), after_write]

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.update_tpm_group.assert_called_once_with("id-prod", member_tpm_ids=["sha256-joined-meanwhile", EK_ID])


def test_no_group_write_when_the_tpm_joined_meanwhile(mock_module, client):
    _groups(mock_module, client, _group("prod", []))
    client.tpm.read_tpm_group_by_id.side_effect = None
    client.tpm.read_tpm_group_by_id.return_value = _group("prod", [EK_ID])

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.update_tpm_group.assert_not_called()


def test_check_mode_reads_the_groups_and_writes_nothing(mock_module, client):
    mock_module.check_mode = True
    _groups(mock_module, client, _group("prod"), _group("platform", [EK_ID]))

    result, failed = _run(mock_module, client)

    assert not failed
    _no_writes(client)
    client.tpm.update_tpm_group.assert_not_called()
    client.tpm.read_tpm_group_by_id.assert_not_called()
    assert result["changed"] is True
    assert result["registered"] is False
    assert (
        result["msg"]
        == "Would have enrolled TPM identity 'host-1' if not in check mode. Would have added to TPM group: prod"
    )


def test_check_mode_with_a_registered_tpm_reports_the_missing_membership(mock_module, client):
    mock_module.params["update"] = True
    mock_module.check_mode = True
    client.tpm.read_tpm_by_id.return_value = _record()
    _groups(mock_module, client, _group("prod"))

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.update_tpm_group.assert_not_called()
    assert result["changed"] is True
    assert result["msg"] == "TPM identity 'host-1' is already up to date. Would have added to TPM group: prod"


def test_check_mode_with_a_missing_group_fails(mock_module, client):
    mock_module.check_mode = True
    _groups(mock_module, client, names=["missing"])

    result, failed = _run(mock_module, client)

    assert failed
    assert "TPM group 'missing' was not found" in result["msg"]


def test_absent_ignores_member_of_groups(mock_module, client):
    _absent(mock_module, client, member_of_groups=["prod"])

    result, failed = _run(mock_module, client)

    assert not failed
    client.tpm.read_tpm_group.assert_not_called()
    client.tpm.update_tpm_group.assert_not_called()


def test_a_write_that_another_request_replaced_is_reported(mock_module, client):
    # Vault has no compare-and-set, so the module reads the group after the write and checks that it is a member.
    _groups(mock_module, client, _group("prod", ["sha256-other"]))
    client.tpm.read_tpm_group_by_id.side_effect = [
        _group("prod", ["sha256-other"]),
        _group("prod", ["sha256-other", "sha256-someone-else"]),
    ]

    result, failed = _run(mock_module, client)

    assert failed
    assert "adding it to TPM group 'prod' failed: the member list was replaced by another request" in result["msg"]
    assert "Run the task again to finish." in result["msg"]
    assert result["changed"] is True
    assert result["groups_added"] == []


def test_groups_added_lists_the_groups_the_task_added_to(mock_module, client):
    _groups(mock_module, client, _group("prod"), _group("platform", [EK_ID]), _group("edge"))

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["groups_added"] == ["prod", "edge"]


def test_groups_added_is_an_empty_list_when_the_tpm_is_a_member_everywhere(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record()
    _groups(mock_module, client, _group("prod", [EK_ID]))

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["changed"] is False
    assert result["groups_added"] == []


def test_groups_added_holds_the_groups_that_would_be_added_in_check_mode(mock_module, client):
    mock_module.check_mode = True
    _groups(mock_module, client, _group("prod"))

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["groups_added"] == ["prod"]


def test_groups_added_names_the_groups_added_before_a_failure(mock_module, client):
    _groups(mock_module, client, _group("prod"), _group("platform"))
    write = client.tpm.update_tpm_group.side_effect

    def write_or_fail(group_id, member_tpm_ids):
        if group_id == "id-platform":
            raise VaultApiError("boom", 500, [])
        write(group_id, member_tpm_ids)

    client.tpm.update_tpm_group.side_effect = write_or_fail

    result, failed = _run(mock_module, client)

    assert failed
    assert result["groups_added"] == ["prod"]


def test_groups_added_is_not_returned_without_member_of_groups(mock_module, client):
    result, failed = _run(mock_module, client)

    assert not failed
    assert "groups_added" not in result


def test_a_rename_with_update_adds_the_tpm_to_the_group(mock_module, client):
    mock_module.params["update"] = True
    client.tpm.read_tpm_by_id.return_value = _record(name="old-name")
    client.tpm.register_tpm.return_value = {"data": _record(name="host-1")}
    _groups(mock_module, client, _group("prod", ["sha256-other"]))

    result, failed = _run(mock_module, client)

    assert not failed
    assert result["msg"] == "TPM identity 'host-1' updated successfully. Added to TPM group: prod"
    names = _call_names(client)
    assert names.index("register_tpm") < names.index("update_tpm_group")
    client.tpm.update_tpm_group.assert_called_once_with("id-prod", member_tpm_ids=["sha256-other", EK_ID])


def test_a_group_deleted_between_the_plan_and_the_write_is_reported_and_not_recreated(mock_module, client):
    # The write goes by group ID, so a group that is gone is an error from Vault and is not created again.
    _groups(mock_module, client, _group("prod"))
    client.tpm.read_tpm_group_by_id.side_effect = None
    client.tpm.read_tpm_group_by_id.return_value = None
    client.tpm.update_tpm_group.side_effect = VaultApiError("TPMGroup not found for given ID", 400, [])

    result, failed = _run(mock_module, client)

    assert failed
    client.tpm.register_tpm.assert_called_once()
    client.tpm.update_tpm_group.assert_called_once_with("id-prod", member_tpm_ids=[EK_ID])
    client.tpm.create_tpm_group.assert_not_called()
    assert "is registered in Vault, but adding it to TPM group 'prod' failed" in result["msg"]
    assert "TPMGroup not found for given ID" in result["msg"]
    assert result["changed"] is True
