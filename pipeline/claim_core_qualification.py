# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Operator-adopted wheel identities; not a CI receipt authenticator or proof."""
from __future__ import annotations

import hashlib
import importlib.metadata
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

SCHEMA = "formalspecgen-claim-core-deployment-v1"
_HEX = re.compile(r"^[0-9a-f]{64}$")


def _read_file(path: Path, *, limit: int, protected: bool = True) -> bytes:
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("claim-core identity path must be absolute without symlinks")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("claim-core identity file is not a bounded regular file")
        if protected and (info.st_uid not in {0, os.getuid()} or info.st_mode & 0o022):
            raise ValueError("claim-core identity file is not operator-controlled")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("claim-core identity file grew beyond its limit")
        return data
    finally:
        os.close(fd)


def _decode(data: bytes):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate claim-core identity field")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique)


def materialize_deployment(qualification: bytes, wheel: Path, *,
                           accepted_qualification_sha256: str,
                           accepted_wheel_sha256: str) -> dict:
    """Materialize an operator's accepted CI/wheel bytes, without authenticating CI.

    The operator must independently establish the trusted CI origin before
    adopting these bytes. Merely setting ci_qualified in JSON grants no authority.
    """
    if hashlib.sha256(qualification).hexdigest() != accepted_qualification_sha256:
        raise ValueError("qualification acceptance digest mismatch")
    if not _HEX.fullmatch(accepted_wheel_sha256):
        raise ValueError("invalid accepted wheel digest")
    report = _decode(qualification)
    revision = report.get("revision", "")
    if (report.get("schema") != "fsg-verified-core-qualification-v1"
            or report.get("ci_qualified") is not True
            or report.get("dirty_tracked_tree") is not False
            or not re.fullmatch(r"[0-9a-f]{40}", revision)
            or not str(report.get("run_id", "")).isdigit()):
        raise ValueError("unsupported or unqualified core receipt")
    data = _read_file(wheel, limit=32 * 1024 * 1024, protected=False)
    if hashlib.sha256(data).hexdigest() != accepted_wheel_sha256:
        raise ValueError("wheel acceptance digest mismatch")
    expected = report.get("artifact_sha256", {}).get("artifacts/wheels/" + wheel.name)
    if expected != accepted_wheel_sha256 or not wheel.name.startswith("fsg_verified_claims-"):
        raise ValueError("wheel does not belong to the accepted qualification")
    inventory = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or len(names) > 64:
            raise ValueError("ambiguous or oversized native wheel inventory")
        total = 0
        for entry in archive.infolist():
            path = PurePosixPath(entry.filename)
            if path.is_absolute() or ".." in path.parts or entry.is_dir():
                raise ValueError("unsafe native wheel path")
            total += entry.file_size
            if total > 64 * 1024 * 1024:
                raise ValueError("oversized native wheel payload")
            if entry.filename.endswith(".dist-info/RECORD"):
                continue  # Installers rewrite RECORD; it is not an execution input.
            if not (entry.filename.startswith("fsg_verified_claims/")
                    or re.fullmatch(r"fsg_verified_claims-[^/]+\.dist-info/(METADATA|WHEEL|licenses/[^/]+|sboms/[^/]+\.json)", entry.filename)):
                raise ValueError("unexpected native wheel payload")
            inventory[entry.filename] = hashlib.sha256(archive.read(entry)).hexdigest()
    if not any(name.endswith((".so", ".pyd")) for name in inventory):
        raise ValueError("wheel contains no native extension")
    return {"schema": SCHEMA, "core_revision": revision, "policy_schema": 1,
            "wheel_sha256": accepted_wheel_sha256,
            "qualification_sha256": accepted_qualification_sha256,
            "qualification_run_id": str(report["run_id"]), "payload_sha256": inventory,
            "scope": "normalized claim decisions; normalization and ABI remain unproved"}


def verify_installed(path: Path, workspace: Path) -> tuple[dict, set[Path]]:
    workspace = workspace.resolve()
    if path == workspace or workspace in path.parents:
        raise ValueError("claim-core deployment receipt must be outside the workspace")
    data = _read_file(path, limit=128 * 1024)
    receipt = _decode(data)
    if (receipt.get("schema") != SCHEMA or receipt.get("policy_schema") != 1
            or type(receipt.get("policy_schema")) is not int
            or not re.fullmatch(r"[0-9a-f]{40}", receipt.get("core_revision", ""))
            or not _HEX.fullmatch(receipt.get("wheel_sha256", ""))
            or not _HEX.fullmatch(receipt.get("qualification_sha256", ""))):
        raise ValueError("invalid claim-core deployment identity")
    expected = receipt.get("payload_sha256")
    if not isinstance(expected, dict) or not 1 <= len(expected) <= 64:
        raise ValueError("missing qualified native payload inventory")
    distribution = importlib.metadata.distribution("fsg-verified-claims")
    registered = {str(p) for p in distribution.files or ()}
    if any(name.startswith("fsg_verified_claims/") and name not in expected
           and not ("/__pycache__/" in name and name.endswith(".pyc")) for name in registered):
        raise ValueError("installed native package contains unqualified code")
    checked = set()
    for name, digest in expected.items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or name not in registered \
                or not isinstance(digest, str) or not _HEX.fullmatch(digest):
            raise ValueError("invalid installed payload binding")
        installed = Path(distribution.locate_file(name)).absolute()
        if installed == workspace or workspace in installed.parents:
            raise ValueError("qualified native installation must be outside the workspace")
        payload = _read_file(installed, limit=32 * 1024 * 1024)
        if hashlib.sha256(payload).hexdigest() != digest:
            raise ValueError("installed native payload differs from qualified wheel")
        checked.add(installed)
    if not any(p.suffix in {".so", ".pyd"} for p in checked):
        raise ValueError("qualified payload does not bind the native extension")
    return {"core_revision": receipt["core_revision"], "wheel_sha256": receipt["wheel_sha256"],
            "qualification_sha256": receipt["qualification_sha256"],
            "deployment_receipt_sha256": hashlib.sha256(data).hexdigest(),
            "qualification_run_id": receipt.get("qualification_run_id"),
            "qualification": "OPERATOR_ACCEPTED_PAYLOAD_MATCH"}, checked
