# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Captured operator assets and one fixed dispatcher inside strict isolation."""

import os
from dataclasses import asdict
from pathlib import Path
import stat
import tempfile

from pipeline.execution import (
    ExecutionPolicy,
    ExecutionRequest,
    SourceSnapshot,
    StrictSandboxExecutor,
)
from pipeline.generation_workflows import sha256, encoded
from .models import MAX_AUDIT_BYTES

ENGINE_VERSION = "0.27"
ENGINE_SHA256 = "524dd1d6ddbe10449ce96f7ef3f77232d68a5ea6da692a19aa0ab1f09d8244d2"
NODE_VERSION = "24.21.0"
NODE_SHA256 = "7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c"
POLICY = ExecutionPolicy(
    timeout_s=30,
    max_memory_bytes=512 * 1024**2,
    max_processes=32,
    max_output_bytes=MAX_AUDIT_BYTES,
    max_file_bytes=160 * 1024**2,
    max_workspace_bytes=8 * 1024**2,
    max_temporary_bytes=8 * 1024**2,
)


class ScopeFailure(ValueError):
    def __init__(self, code, message, observation=None):
        super().__init__(message)
        self.code = code
        self.observation = observation


def asset(variable, expected, maximum):
    configured = os.environ.get(variable)
    if not configured or not Path(configured).is_absolute():
        raise ScopeFailure(
            "TOOL_UNAVAILABLE",
            variable + " requires an absolute operator-configured asset path",
        )
    try:
        fd = os.open(configured, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ScopeFailure(
            "TOOL_UNAVAILABLE", variable + " cannot be opened as an operator asset"
        ) from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ScopeFailure("ASSET_INVALID", variable + " must name a regular file")
    with os.fdopen(fd, "rb") as handle:
        content = handle.read(maximum + 1)
    if len(content) > maximum or sha256(content) != expected:
        raise ScopeFailure(
            "ASSET_IDENTITY_MISMATCH", variable + " differs from the pinned bytes"
        )
    return content


def execute(operation, data, captured_source, context, *, executor=None):
    context.require("external_execution")
    engine = asset("FORMALSPECGEN_PARI_ENGINE", ENGINE_SHA256, 2000000)
    node = asset("FORMALSPECGEN_PARI_NODE", NODE_SHA256, 160 * 1024**2)
    dispatcher = Path(__file__).with_name("dispatcher.cjs").read_bytes()
    with tempfile.TemporaryDirectory(prefix="formalspecgen-pari-") as temporary:
        root = Path(temporary)
        snapshot = SourceSnapshot.create(
            root / "input",
            {
                "pari.cjs": engine,
                "node": node,
                "dispatcher.cjs": dispatcher,
                "data.json": data,
                "captured-source.json": captured_source,
            },
        )
        # Executable permission changes no captured bytes; the binary stays read-only.
        os.chmod(snapshot.root / "node", 0o555)
        workspace = root / "work"
        workspace.mkdir()
        command = (
            "/input/node",
            "--permission",
            "--allow-fs-read=/input",
            "--max-old-space-size=128",
            "/input/dispatcher.cjs",
            operation,
        )
        observation = (executor or StrictSandboxExecutor()).execute(
            ExecutionRequest(
                tool="pari-scope19",
                command=command,
                snapshot=snapshot,
                workspace=workspace,
                policy=POLICY,
            )
        )
    if (
        observation.status != "COMPLETED"
        or observation.exit_code != 0
        or observation.policy_compliance != "ENFORCED"
        or observation.timed_out
        or observation.output_truncated
    ):
        code = (
            "RESOURCE_LIMIT"
            if observation.timed_out
            or observation.output_truncated
            or observation.status.endswith("_LIMIT_EXCEEDED")
            or observation.status
            in ("MEMORY_LIMIT", "PROCESS_LIMIT", "OUTPUT_LIMIT", "TIMEOUT")
            else "EXECUTION_FAILED"
        )
        raise ScopeFailure(
            code,
            "Scope19 execution did not complete with enforced policy: "
            + observation.status,
            observation.as_dict(),
        )
    if (
        observation.readonly_paths != ()
        or observation.tool != "pari-scope19"
        or observation.command != command
        or observation.snapshot_manifest_sha256 != snapshot.manifest_sha256
        or encoded(list(observation.snapshot_files)) != encoded(list(snapshot.manifest))
        or encoded(observation.requested_policy) != encoded(asdict(POLICY))
        or encoded(observation.enforced_policy) != encoded(asdict(POLICY))
    ):
        raise ScopeFailure(
            "OBSERVATION_MISMATCH",
            "Scope19 execution identity or enforced policy differs from the request",
            observation.as_dict(),
        )
    raw = observation.output.encode("utf-8")
    if len(raw) > MAX_AUDIT_BYTES:
        raise ScopeFailure(
            "RESOURCE_LIMIT",
            "Scope19 output exceeds the audit byte limit",
            observation.as_dict(),
        )
    return raw, observation.as_dict()
