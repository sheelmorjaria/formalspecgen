# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Pinned runtime and arbitrary captured consumer under enforced Linux isolation."""

from dataclasses import asdict
from pathlib import Path
import os
import tempfile
from pipeline.execution import (
    ExecutionPolicy,
    ExecutionRequest,
    SourceSnapshot,
    StrictSandboxExecutor,
)
from pipeline.generation_workflows import encoded
from .execution import asset, ScopeFailure, NODE_SHA256

NODE_SIZE = 126595440

POLICY = ExecutionPolicy(
    timeout_s=10,
    max_memory_bytes=256 * 1024**2,
    max_processes=32,
    max_output_bytes=1_000_000,
    max_file_bytes=160 * 1024**2,
    max_workspace_bytes=8 * 1024**2,
    max_temporary_bytes=8 * 1024**2,
)
COMMAND = (
    "/input/node",
    "--permission",
    "--allow-fs-read=/input",
    "--max-old-space-size=64",
    "/input/consumer_driver.cjs",
)


def execute(consumer, inputs, context, *, executor=None):
    context.require("external_execution")
    node = asset("FORMALSPECGEN_CONSUMER_NODE", NODE_SHA256, NODE_SIZE)
    driver = Path(__file__).with_name("consumer_driver.cjs").read_bytes()
    with tempfile.TemporaryDirectory(prefix="formalspecgen-consumer-") as temporary:
        root = Path(temporary)
        snapshot = SourceSnapshot.create(
            root / "input",
            {
                "node": node,
                "consumer.cjs": consumer,
                "consumer_driver.cjs": driver,
                "cases.json": encoded(inputs),
            },
        )
        os.chmod(snapshot.root / "node", 0o555)
        work = root / "work"
        work.mkdir()
        observation = (executor or StrictSandboxExecutor()).execute(
            ExecutionRequest(
                tool="finite-consumer-node",
                command=COMMAND,
                snapshot=snapshot,
                workspace=work,
                policy=POLICY,
            )
        )
    record = observation.as_dict()
    if (
        observation.status != "COMPLETED"
        or observation.exit_code != 0
        or observation.policy_compliance != "ENFORCED"
        or observation.timed_out
        or observation.output_truncated
    ):
        resource = (
            observation.timed_out
            or observation.output_truncated
            or observation.status.endswith("_LIMIT_EXCEEDED")
            or observation.status
            in ("MEMORY_LIMIT", "PROCESS_LIMIT", "OUTPUT_LIMIT", "TIMEOUT")
        )
        raise ScopeFailure(
            "RESOURCE_LIMIT" if resource else "EXECUTION_FAILED",
            "consumer execution incomplete: " + observation.status,
            record,
        )
    if (
        observation.tool != "finite-consumer-node"
        or observation.command != COMMAND
        or observation.readonly_paths != ()
        or observation.snapshot_manifest_sha256 != snapshot.manifest_sha256
        or encoded(list(observation.snapshot_files)) != encoded(list(snapshot.manifest))
        or encoded(observation.requested_policy) != encoded(asdict(POLICY))
        or encoded(observation.enforced_policy) != encoded(asdict(POLICY))
    ):
        raise ScopeFailure(
            "OBSERVATION_MISMATCH",
            "consumer execution identity or enforced policy changed",
            record,
        )
    raw = observation.output.encode("utf8")
    if len(raw) > POLICY.max_output_bytes:
        raise ScopeFailure(
            "RESOURCE_LIMIT", "consumer output exceeded fixed byte bound", record
        )
    return raw, record
