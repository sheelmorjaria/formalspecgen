# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Shared immutable verification receipts for CLI and MCP adapters."""
import hashlib
import uuid
from pathlib import Path

from .lifecycle import EvidenceClaim, PipelineState, RunLedger, sha256_text
from .mcp_artifacts import _mkdir_without_symlinks
from .workflow_contracts import WorkflowInterface


def publish_verification_evidence(path, mode, detailed, decision, admission,
                                  context, request, *, ledger_factory=RunLedger):
    context.require("evidence_publication")
    lane = "mcp-evidence" if context.interface is WorkflowInterface.MCP else "cli-evidence"
    run_root = context.workspace_root / ".formalspecgen" / lane / uuid.uuid4().hex
    _mkdir_without_symlinks(run_root)
    ledger = ledger_factory(run_root)
    try:
        claim = EvidenceClaim(decision.get("claim", "NO_PROOF"))
    except ValueError:
        claim = EvidenceClaim.NO_PROOF
    observations = [item.as_dict() for item in getattr(detailed, "observations", ())]
    observation = detailed.observation.as_dict() if detailed.observation else None
    tool_identities = list(decision.get("tool_identities", []))
    if not tool_identities and observation and observation.get("command"):
        executable = Path(observation["command"][0])
        if executable.is_file():
            content = executable.read_bytes()
            tool_identities.append({
                "path": str(executable), "size": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            })
    snapshot_files = [record for stage in observations
                      for record in stage.get("snapshot_files", [])]
    executed_source = next(
        (item for item in snapshot_files
         if item.get("path") in {path.name, f"reviewed/{path.name}"}), None)
    source_sha256 = (executed_source.get("sha256") if executed_source
                     else sha256_text(path.read_text(encoding="utf-8")))
    ledger.record(
        PipelineState.PROOF, decision.get("status", "UNKNOWN"), claim=claim,
        details={"mode": mode, "request_satisfied": decision.get("request_satisfied", False),
                 "mcp_admission": (admission.summary() if admission is not None else None),
                 "workflow_request": request.as_dict()},
        evidence={
            "source_path": str(path),
            "source_sha256": source_sha256,
            "source_snapshot_manifest_sha256": (
                observation.get("snapshot_manifest_sha256") if observation else None),
            "raw_output_sha256": sha256_text(detailed.output),
            "backend_exit_code": detailed.exit_code,
            "tool_identities": tool_identities,
            "claim_core": decision.get("claim_core"),
            "execution_observation": observation,
            "execution_stages": observations,
        })
    manifest = ledger.commit({
        "final_status": decision.get("status", "UNKNOWN"),
        "claim": decision.get("claim", "NO_PROOF"),
        "request_satisfied": decision.get("request_satisfied", False),
        "source_sha256": source_sha256,
        "source_snapshot_manifest_sha256": (
            observation.get("snapshot_manifest_sha256") if observation else None),
        "effective_arguments": observation.get("command") if observation else None,
        "execution_policy_compliance": (
            observation.get("policy_compliance") if observation else
            "NOT_APPLICABLE" if not context.authority.permits("external_execution")
            else "NOT_ENFORCED"),
        "execution_observation": observation,
        "execution_stages": observations,
        "tool_identities": tool_identities,
        "claim_core": decision.get("claim_core"),
        "mcp_admission": (admission.summary() if admission is not None else None),
        "workflow_request": request.as_dict(),
        "claim_policy_version": "verification-policy-v1",
    })
    return {
        "run_id": ledger.run_id,
        "manifest_path": str(manifest),
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "publication_status": "COMMITTED",
    }
