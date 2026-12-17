# -*- coding: utf-8 -*-

# Copyright (c) 2026 Red Hat, Inc.
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import base64
import hashlib
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from ansible_collections.hashicorp.vault.plugins.module_utils.vault_exceptions import (
    VaultApiError,
    VaultSecretNotFoundError,
)

logger = logging.getLogger(__name__)

__all__ = ['VaultTpm', 'compute_tpm_id', 'MIN_VAULT_VERSION']

# Minimum Vault Enterprise version that provides the TPM identity API.
MIN_VAULT_VERSION = "2.2.0"

_VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")
_PEM_RE = re.compile(r"^-----BEGIN (?P<label>[A-Z0-9 ]+)-----(?P<body>.*?)-----END (?P=label)-----$", re.DOTALL)


def _parse_version(version: str) -> Tuple[int, int, int]:
    """
    Parse the leading ``major.minor.patch`` of a Vault version string.

    Build metadata (``+ent``) and pre-release suffixes (``-beta``) are ignored.

    Args:
        version (str): The version string, e.g. ``"2.2.0+ent"``.

    Returns:
        tuple: ``(major, minor, patch)`` as integers.

    Raises:
        ValueError: If the string does not start with ``major.minor.patch``.
    """
    match = _VERSION_RE.match(version.strip())
    if not match:
        raise ValueError(f"Unrecognised Vault version: {version!r}")
    return tuple(int(part) for part in match.groups())


def _check_metadata(metadata: Optional[Dict[str, str]]) -> None:
    """
    Check that metadata, when given, is a dict.

    Args:
        metadata (dict, optional): The metadata to check.

    Raises:
        TypeError: If metadata is not None and not a dict.
    """
    if metadata is not None and not isinstance(metadata, dict):
        raise TypeError("metadata must be a dict")


def compute_tpm_id(ek_pem: str) -> str:
    """
    Compute the Vault TPM ID for an endorsement key given as a PEM public key.

    The ID is ``"sha256-"`` followed by the hex SHA-256 of the DER bytes, which is how Vault derives it.
    Leading and trailing whitespace and CRLF line endings are accepted.

    Args:
        ek_pem (str): The endorsement key as a PKIX ``PUBLIC KEY`` PEM block.

    Returns:
        str: The TPM ID, e.g. ``"sha256-<64 hex characters>"``.

    Raises:
        TypeError: If ``ek_pem`` is not a string.
        ValueError: If the value is not a single ``PUBLIC KEY`` PEM block with valid base64 content.
    """
    if not isinstance(ek_pem, str):
        raise TypeError("ek_pem must be a string")

    match = _PEM_RE.match(ek_pem.strip())
    if not match:
        raise ValueError("ek_pem is not a PEM encoded block")
    if match.group("label") != "PUBLIC KEY":
        raise ValueError(f"ek_pem must be a PUBLIC KEY PEM block, got {match.group('label')}")

    body = re.sub(r"\s+", "", match.group("body"))
    try:
        der = base64.b64decode(body, validate=True)
    except ValueError as e:
        raise ValueError(f"ek_pem contains invalid base64 data: {e}") from e
    if not der:
        raise ValueError("ek_pem contains no key data")

    return "sha256-" + hashlib.sha256(der).hexdigest()


class VaultTpm:
    """
    Handles interactions with the Vault Enterprise TPM identity HTTP API (/identity/tpm, /identity/tpmgroup).

    Used by the TPM identity Ansible modules to enroll, read, update and delete TPM identities and to manage TPM
    groups. TPMs are updated and deleted by ID, because the name can be changed and the ID cannot. The group
    methods mirror the Vault API and send exactly what they are given. Errors are not handled here: they
    propagate to the caller, except that the read methods return None when the record does not exist.
    """

    def __init__(self, client):
        """
        Initializes the Vault TPM API client.

        Args:
            client (VaultClient): An authenticated instance of the main VaultClient.
        """
        self._client = client

    def check_vault_version(self, min_version: str = MIN_VAULT_VERSION) -> None:
        """
        Check that the server is Vault Enterprise at or above a minimum version via GET /sys/health.

        The request sets ``sealedcode`` and ``standbycode`` so that a sealed or standby node still returns its
        payload with a success status. The endpoint does not need a token. It exists only in the root namespace
        (inside a child namespace Vault answers 404), so the request overrides the client's namespace header.

        Args:
            min_version (str): The minimum required version.

        Raises:
            VaultApiError: If the server is not Vault Enterprise or its version is lower than ``min_version``.
        """
        response = self._client._make_request(
            "GET",
            "v1/sys/health",
            params={"sealedcode": 299, "standbycode": 299},
            headers={"X-Vault-Namespace": "root"},
        )
        version = str(response.get("version") or "")
        enterprise = bool(response.get("enterprise"))

        try:
            supported = enterprise and _parse_version(version) >= _parse_version(min_version)
        except ValueError:
            supported = False

        if not supported:
            raise VaultApiError(
                f"This module requires Vault Enterprise >= {min_version}. Found: {version or 'unknown'}."
            )

    def get_capabilities(self, paths: List[str]) -> Dict[str, List[str]]:
        """
        Read the capabilities of the current token on the given paths via POST /sys/capabilities-self.

        The paths are relative to the namespace of the client, like the TPM API paths themselves.

        Args:
            paths (list): The API paths to check, e.g. ``["identity/tpm", "identity/tpm/id/sha256-<hex>"]``.

        Returns:
            dict: The list of capabilities for each requested path, e.g. ``{"identity/tpm": ["update"]}``.
        """
        response = self._client._make_request("POST", "v1/sys/capabilities-self", json={"paths": paths})
        data = response.get("data") or response
        return {path: list(data.get(path) or []) for path in paths}

    def register_tpm(
        self,
        ek_pem: str,
        name: Optional[str] = None,
        metadata: Optional[Dict[str, str]] = None,
        tpm_id: Optional[str] = None,
        disabled: Optional[bool] = None,
    ) -> dict:
        """
        Enroll or update a TPM identity via POST /identity/tpm.

        Without ``tpm_id``, Vault rejects the request if the endorsement key is already registered.
        With ``tpm_id``, Vault updates that existing record instead. It fails if no such record exists.

        The name is optional. If it is not given, Vault generates one, which can be read from the response.

        Args:
            ek_pem (str): The endorsement key as a PEM public key.
            name (str, optional): The name of the TPM identity.
            metadata (dict, optional): Metadata key-value pairs to store with the TPM.
            tpm_id (str, optional): The ID of an existing TPM identity to update.
            disabled (bool, optional): Whether the TPM is disabled. If it is not given, a new record is enabled and
                an existing record keeps its flag.

        Returns:
            dict: The JSON response from Vault, with the TPM record under ``data``.

        Raises:
            TypeError: If metadata is not a dict.
        """
        _check_metadata(metadata)

        body: Dict[str, Any] = {"tpm_ek_public_key": ek_pem}
        if tpm_id is not None:
            body["id"] = tpm_id
        if name is not None:
            body["name"] = name
        if metadata is not None:
            body["metadata"] = metadata
        if disabled is not None:
            body["disabled"] = disabled

        logger.debug("POST TPM identity %s", name or "(unnamed)")
        return self._client._make_request("POST", "v1/identity/tpm", json=body)

    def read_tpm(self, name: str) -> Optional[dict]:
        """
        Read a TPM identity by name via GET /identity/tpm/name/:name.

        Args:
            name (str): The name of the TPM identity.

        Returns:
            dict: The TPM record (``id``, ``name``, ``metadata``, ``tpm_ek_public_key``, ``disabled``),
            or None if it does not exist.
        """
        return self._read(f"v1/identity/tpm/name/{name}")

    def read_tpm_by_id(self, tpm_id: str) -> Optional[dict]:
        """
        Read a TPM identity by ID via GET /identity/tpm/id/:id.

        Args:
            tpm_id (str): The TPM ID, e.g. ``"sha256-<hex>"``.

        Returns:
            dict: The TPM record, or None if it does not exist.
        """
        return self._read(f"v1/identity/tpm/id/{tpm_id}")

    def update_tpm(
        self,
        tpm_id: str,
        name: Optional[str] = None,
        disabled: Optional[bool] = None,
        metadata: Optional[Dict[str, str]] = None,
    ) -> dict:
        """
        Update a TPM identity by ID via POST /identity/tpm/id/:id.

        The ID is used because the name can be changed and the ID cannot. Only the fields that are not None are
        sent. The endorsement key is never sent because Vault does not allow it to be changed.

        Args:
            tpm_id (str): The TPM ID, e.g. ``"sha256-<hex>"``.
            name (str, optional): A new name for the TPM. Vault rejects a name that another TPM uses.
            disabled (bool, optional): Whether the TPM is disabled.
            metadata (dict, optional): Metadata key-value pairs. Vault replaces the stored metadata.

        Returns:
            dict: The JSON response from Vault.

        Raises:
            TypeError: If metadata is not a dict.
        """
        _check_metadata(metadata)

        body: Dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if disabled is not None:
            body["disabled"] = disabled
        if metadata is not None:
            body["metadata"] = metadata

        logger.debug("POST update TPM identity %s", tpm_id)
        return self._client._make_request("POST", f"v1/identity/tpm/id/{tpm_id}", json=body)

    def delete_tpm(self, tpm_id: str) -> None:
        """
        Delete a TPM identity by ID via DELETE /identity/tpm/id/:id.

        The ID is used so that the result is unambiguous: the TPM with this ID is gone afterwards, even if it was
        renamed. Vault also removes the TPM from every TPM group, and succeeds if the TPM does not exist.

        Args:
            tpm_id (str): The TPM ID, e.g. ``"sha256-<hex>"``.

        Returns:
            None
        """
        self._client._make_request("DELETE", f"v1/identity/tpm/id/{tpm_id}")

    def create_tpm_group(
        self,
        name: str,
        metadata: Optional[Dict[str, str]] = None,
        member_tpm_ids: Optional[List[str]] = None,
    ) -> dict:
        """
        Create a TPM group via POST /identity/tpmgroup.

        If a group with this name already exists, Vault updates it instead.

        Args:
            name (str): The name of the TPM group.
            metadata (dict, optional): Metadata key-value pairs to store with the group.
            member_tpm_ids (list, optional): TPM IDs that are members of the group.

        Returns:
            dict: The JSON response from Vault, with the group ``id`` and ``name`` under ``data``.

        Raises:
            TypeError: If metadata is not a dict or member_tpm_ids is not a list.
        """
        self._check_group_args(metadata, member_tpm_ids)

        body: Dict[str, Any] = {"name": name}
        if metadata is not None:
            body["metadata"] = metadata
        if member_tpm_ids is not None:
            body["member_tpm_ids"] = member_tpm_ids

        logger.debug("POST TPM group %s", name)
        return self._client._make_request("POST", "v1/identity/tpmgroup", json=body)

    def read_tpm_group(self, name: str) -> Optional[dict]:
        """
        Read a TPM group by name via GET /identity/tpmgroup/name/:name.

        Args:
            name (str): The name of the TPM group.

        Returns:
            dict: The group record (``id``, ``name``, ``metadata``, ``member_tpm_ids``), or None if it does
            not exist.
        """
        return self._read(f"v1/identity/tpmgroup/name/{name}")

    def read_tpm_group_by_id(self, group_id: str) -> Optional[dict]:
        """
        Read a TPM group by ID via GET /identity/tpmgroup/id/:id.

        Args:
            group_id (str): The ID of the TPM group.

        Returns:
            dict: The group record, or None if it does not exist.
        """
        return self._read(f"v1/identity/tpmgroup/id/{group_id}")

    def update_tpm_group(
        self,
        group_id: str,
        name: Optional[str] = None,
        metadata: Optional[Dict[str, str]] = None,
        member_tpm_ids: Optional[List[str]] = None,
    ) -> dict:
        """
        Update a TPM group by ID via POST /identity/tpmgroup/id/:id.

        Only the fields that are not None are sent. When ``member_tpm_ids`` is given, Vault replaces the whole
        member list with it, so the caller is responsible for including the existing members.

        Args:
            group_id (str): The ID of the TPM group.
            name (str, optional): A new name for the group.
            metadata (dict, optional): Metadata key-value pairs. Vault replaces the stored metadata.
            member_tpm_ids (list, optional): The complete list of member TPM IDs.

        Returns:
            dict: The JSON response from Vault, with the group ``id`` and ``name`` under ``data``.

        Raises:
            TypeError: If metadata is not a dict or member_tpm_ids is not a list.
        """
        self._check_group_args(metadata, member_tpm_ids)

        body: Dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if metadata is not None:
            body["metadata"] = metadata
        if member_tpm_ids is not None:
            body["member_tpm_ids"] = member_tpm_ids

        logger.debug("POST update TPM group %s", group_id)
        return self._client._make_request("POST", f"v1/identity/tpmgroup/id/{group_id}", json=body)

    @staticmethod
    def _check_group_args(metadata: Optional[Dict[str, str]], member_tpm_ids: Optional[List[str]]) -> None:
        """
        Validate the argument types shared by the TPM group write methods.
        """
        _check_metadata(metadata)
        if member_tpm_ids is not None and not isinstance(member_tpm_ids, list):
            raise TypeError("member_tpm_ids must be a list")

    def _read(self, path: str) -> Optional[dict]:
        """
        GET a TPM record, returning its ``data`` or None if Vault answers 404.
        """
        try:
            response = self._client._make_request("GET", path)
        except VaultSecretNotFoundError:
            return None
        return response.get("data") or {}
