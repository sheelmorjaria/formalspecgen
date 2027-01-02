"""Optional MCP façade for FormalSpecGen's structured verification workflows.

Install the optional SDK with ``pip install 'formalspecgen[mcp]'``.  The core functions in this
module remain importable without the SDK, which keeps the CLI and test environments lightweight.

Workspace tools confine inputs and outputs to the current workspace and return
structured verdict objects; a tool failure is never converted into a success
claim. The admitted catalogue also includes an operator-configured A2A bridge
whose workers can return unaccepted candidate artifacts. Deliberately NOT
exposed through the supervised goal profile are source edits, provider calls,
worker delegation, contract changes, approval, signing, promotion, or merge.
Deliberately NOT
exposed: direct ``promote-domain`` approval authority. V2 promotion may be
requested and completed through an authenticated human decision and protected
publisher; legacy V1 remains CLI-only. Also excluded are
the legacy terminal wizards (``domain`` V1, non-canonical ``draft``,
``design-system``). V2 domain creation has a separate resumable session adapter.
Also excluded are the reviewer trust actions ``sign-artifact`` /
``manage-trust`` (signing and key policy require the human reviewer's own
GPG key — an agent must never sign or authorize on a reviewer's behalf).
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import uuid
from functools import wraps
from pathlib import Path
from typing import Any, Callable

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover - exercised by environments without the optional SDK
    FastMCP = None

from pipeline import config
from pipeline.approval_service import ApprovalError, ApprovalService
from pipeline.lifecycle import EvidenceClaim, PipelineState, RunLedger, sha256_text
from pipeline.mcp_artifacts import (
    MCPArtifactError,
    publish_new_artifacts,
)
from pipeline.mcp_policy import (
    MCPAdmission,
    MCPPolicyViolation,
    authorize_mcp_invocation,
    require_mcp_effect,
)
from pipeline.mcp_provider_policy import resolve_documentation_model
from pipeline.multistage_evidence import (
    canonical_digest,
    publish_multistage_evidence,
)
from pipeline.isolated_verification import (
    IsolatedVerificationResult,
    execute_isolated_verification,
)
from pipeline.verify import verify_detailed
from pipeline.workflow_services import (
    bind_codebase_analysis_publication,
    run_codebase_analysis,
    run_apply_refactor,
    run_documentation_preparation,
    run_java_inspection,
    run_refactor_verification,
    run_verification,
)
from pipeline.workflow_contracts import (
    ApplyRefactorWorkflowRequest,
    CodebaseAnalysisWorkflowRequest,
    DocumentationWorkflowRequest,
    InspectionWorkflowRequest,
    RefactorWorkflowRequest,
    TraceabilityWorkflowRequest,
    VerificationWorkflowRequest,
    WorkflowContext,
    WorkflowInterface,
    bind_workflow_result,
)


MCP_DOCUMENT_MAX_INPUT_BYTES = 1 * 1024 * 1024
MCP_DOCUMENT_MAX_RESULT_BYTES = 2 * 1024 * 1024
MCP_INSPECT_MAX_INPUT_BYTES = 1 * 1024 * 1024
MCP_INSPECT_MAX_RESULT_BYTES = 2 * 1024 * 1024
MCP_REFACTOR_MAX_INPUT_BYTES = 4 * 1024 * 1024
MCP_REFACTOR_MAX_INPUT_FILES = 256
MCP_REFACTOR_MAX_RESULT_BYTES = 4 * 1024 * 1024
MCP_ANALYSIS_MAX_INPUT_BYTES = 8 * 1024 * 1024
MCP_ANALYSIS_MAX_INPUT_FILES = 512
MCP_ANALYSIS_MAX_TRAVERSAL_ENTRIES = 4096
MCP_ANALYSIS_MAX_TRAVERSAL_DEPTH = 32
MCP_ANALYSIS_MAX_RESULT_BYTES = 8 * 1024 * 1024
MCP_TRACEABILITY_MAX_INPUT_BYTES = 8 * 1024 * 1024
MCP_TRACEABILITY_MAX_INPUT_FILES = 514
MCP_TRACEABILITY_MAX_TRAVERSAL_ENTRIES = 4096
MCP_TRACEABILITY_MAX_TRAVERSAL_DEPTH = 32
MCP_TRACEABILITY_MAX_RESULT_BYTES = 8 * 1024 * 1024


def _configured_approval_service(*, require_signer: bool) -> ApprovalService:
    """Build approval coordination only from operator-controlled configuration."""
    from pipeline.trust import list_trusted_keys

    root = _operator_controlled_path("FORMALSPECGEN_APPROVAL_ROOT")
    verifier_home = _operator_controlled_path("FORMALSPECGEN_APPROVAL_GNUPGHOME")
    registry = _operator_controlled_path(
        "FORMALSPECGEN_APPROVAL_TRUST_REGISTRY", require_file=True)
    reviewers = {
        str(item.get("key_id", "")).strip()
        for item in list_trusted_keys(registry) if item.get("key_id")
    }
    signer = (_operator_controlled_path(
        "FORMALSPECGEN_APPROVAL_SIGNER", require_file=True)
        if require_signer else None)
    return ApprovalService(
        root, verifier_home=verifier_home, authorized_reviewers=reviewers,
        signer=signer,
        signing_identity=os.environ.get("FORMALSPECGEN_SIGNING_IDENTITY", ""),
        reviewer_identity=os.environ.get("FORMALSPECGEN_REVIEWER_IDENTITY", ""))


def _operator_controlled_path(variable: str, *, require_file: bool = False) -> Path:
    from pipeline.operator_configuration import operator_controlled_path
    return operator_controlled_path(variable, require_file=require_file)


def _configured_a2a_coordinator(*, create_state: bool):
    """Build the coordinator exclusively from server-side configuration."""
    from pipeline.worker_queries import configured_worker_coordinator
    return configured_worker_coordinator(create_state=create_state)


def _a2a_principal() -> str:
    principal = os.environ.get("FORMALSPECGEN_A2A_PRINCIPAL", "").strip()
    if not principal:
        raise ValueError("FORMALSPECGEN_A2A_PRINCIPAL is not configured")
    return principal


def _agent_principal() -> str:
    principal = os.environ.get("FORMALSPECGEN_AGENT_PRINCIPAL", "").strip()
    if not principal:
        raise ValueError("FORMALSPECGEN_AGENT_PRINCIPAL is not configured")
    return principal


def _configured_agent_supervisor(
        admission: MCPAdmission, *, create_state: bool):
    """Build the supervisor from protected service state and admitted handlers."""
    from pipeline.agentic.action_gateway import AgentActionGateway
    from pipeline.agentic.state_store import AgentRunStore
    from pipeline.agentic.supervisor import AgentSupervisor

    state_root = _operator_controlled_path("FORMALSPECGEN_AGENT_STATE_ROOT")
    store = AgentRunStore(state_root, create=create_state)
    gateway = AgentActionGateway(
        workspace_root=Path.cwd(), admission=admission,
        inspect=inspect_code, verify=verify_code)
    return AgentSupervisor(store, gateway, admission)


def _agent_response(
        record: dict[str, Any], admission: MCPAdmission) -> dict[str, Any]:
    public_record = {key: value for key, value in record.items()
                     if key != "principal_id"}
    state = str(record.get("state", "unknown"))
    return {
        "status": state.upper(),
        "claim": record.get("claim", "NO_PROOF"),
        "request_satisfied": bool(record.get("request_satisfied", False)),
        "run_id": record.get("run_id"),
        "agent_run": public_record,
        "review": record.get("review"),
        "source_changes_applied": False,
        "human_approval_granted": False,
        "mcp_admission": admission.summary(),
    }


def _agent_error(exc: Exception) -> dict[str, Any]:
    from pipeline.agentic.contracts import AgentRunError

    if isinstance(exc, AgentRunError):
        return exc.as_dict()
    return {
        "status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False,
        "code": "invalid_request", "message": str(exc),
    }


def _coordination_response(record: dict[str, Any], admission: MCPAdmission) -> dict[str, Any]:
    state = str(record.get("state", "unknown"))
    unresolved = {"dispatching", "dispatch_uncertain", "cancellation_pending"}
    inconsistent = record.get("coordination_status") == "inconsistent"
    return {
        "status": "COORDINATION_INCONSISTENT" if inconsistent else state.upper(),
        "claim": "NO_PROOF",
        "request_satisfied": (
            not inconsistent
            and state not in {"failed", "rejected"} | unresolved),
        "work_item_id": record.get("work_item_id"),
        "worker_task": record,
        "worker_completed": state == "completed",
        "coordination_inconsistent": inconsistent,
        "implementation_accepted": False,
        "mcp_admission": admission.summary(),
    }


def _coordination_error(exc: Exception) -> dict[str, Any]:
    from pipeline.a2a_coordination import A2ACoordinationError

    if isinstance(exc, A2ACoordinationError):
        return exc.as_dict()
    return {
        "status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False,
        "code": "invalid_request", "message": str(exc),
    }


def _strict_mcp_isolation_enabled() -> bool:
    """Return whether MCP is restricted to its explicitly isolated catalogue."""
    return os.environ.get("FORMALSPECGEN_MCP_STRICT_JAVA_ONLY", "1") != "0"


def _isolation_unsupported(tool: str) -> dict[str, Any]:
    return {
        "status": "ISOLATION_UNSUPPORTED",
        "claim": "NO_PROOF",
        "request_satisfied": False,
        "tool": tool,
        "strict_isolation_supported": False,
        "durable_publication_supported": False,
        "message": (
            "MCP strict mode permits only capabilities with an explicitly "
            "enforced isolation profile"
        ),
    }


def _workspace_path(value: str, *, must_exist: bool = True) -> Path:
    root = Path.cwd().resolve()
    path = Path(value).expanduser()
    path = (root / path).resolve() if not path.is_absolute() else path.resolve()
    if root != path and root not in path.parents:
        raise ValueError("path must remain inside the current workspace")
    if must_exist and not path.exists():
        raise FileNotFoundError(str(path))
    return path


def _designated_mcp_output_root() -> Path:
    """Resolve the server-controlled output root without following its symlinks."""
    value = os.environ.get(
        "FORMALSPECGEN_MCP_OUTPUT_ROOT", ".formalspecgen/mcp-output")
    workspace = Path.cwd().resolve()
    supplied = Path(value).expanduser()
    lexical = (supplied.absolute() if supplied.is_absolute()
               else (Path.cwd() / supplied).absolute())
    resolved = lexical.resolve()
    if resolved != workspace and workspace not in resolved.parents:
        raise MCPArtifactError(
            "OUTPUT_SCOPE_VIOLATION",
            "MCP output root must remain inside the current workspace")
    current = workspace
    try:
        parts = lexical.relative_to(workspace).parts
    except ValueError as exc:
        raise MCPArtifactError(
            "OUTPUT_SCOPE_VIOLATION",
            "MCP output root must remain inside the current workspace") from exc
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise MCPArtifactError(
                "OUTPUT_SYMLINK_REJECTED",
                "MCP output root must not contain symlinks")
    return lexical


def _guarded(call: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """Run a tool body, converting path violations into fail-closed verdicts."""
    try:
        return call()
    except (ValueError, FileNotFoundError) as exc:
        message = str(exc)
        code = ("path_outside_workspace" if "workspace" in message
                else "input_unavailable" if isinstance(exc, FileNotFoundError)
                else "invalid_request")
        return {"status": "FAIL", "claim": "NO_PROOF", "code": code, "message": message}


def _load_system_plan(plan_path: str, mode: str) -> dict[str, Any]:
    """Decode a plan and validate every referenced input within the workspace."""
    path = _workspace_path(plan_path)
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("system plan must be a JSON object")
    components = value.get("components")
    if not isinstance(components, list):
        raise ValueError("system plan components must be a list")
    required = ({"interface_file", "reviewed_domain", "validation_evidence"}
                if mode == "implement" else {"file"})
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            raise ValueError(f"system component {index} must be an object")
        for field in required:
            raw = component.get(field)
            if not isinstance(raw, str) or not raw.strip():
                raise ValueError(f"system component {index} requires {field}")
            component[field] = str(_workspace_path(raw))
    composition = value.get("composition")
    if isinstance(composition, dict) and isinstance(composition.get("files"), dict):
        composition["files"] = {
            name: str(_workspace_path(raw))
            for name, raw in composition["files"].items()
        }
    return value


def _publish_verification_evidence(
        path: Path, mode: str, detailed, decision: dict,
        admission: MCPAdmission, context: WorkflowContext,
        request: VerificationWorkflowRequest) -> dict:
    from pipeline.verification_evidence import publish_verification_evidence
    return publish_verification_evidence(path, mode, detailed, decision, admission,
                                         context, request, ledger_factory=RunLedger)


def verify_code(
        source: str, mode: str = "esc", backend: str = "prusti",
        result_export: str | None = None) -> dict[str, Any]:
    """Verify Java/JML, Rust, C/ACSL, or C++ under an admitted strict profile."""
    request = VerificationWorkflowRequest(
        source, mode=mode, backend=backend, result_export=result_export)
    effects = request.required_effects(WorkflowInterface.MCP)
    admission = authorize_mcp_invocation(
        "verify_code", mode=request.mode, language=request.language,
        backend=request.effective_backend, effects=effects)
    if _strict_mcp_isolation_enabled() and not admission.admitted:
        return bind_workflow_result(
            admission.rejection(), request, WorkflowInterface.MCP)
    context = (WorkflowContext.for_mcp(
        admission, effects,
        output_root=(_designated_mcp_output_root()
                     if request.result_export is not None else None))
               if admission.admitted else None)
    try:
        path = (context.resolve_input(request.source) if context
                else _workspace_path(request.source))
    except (ValueError, FileNotFoundError) as exc:
        message = str(exc)
        result = {
            "status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False,
            "code": ("path_outside_workspace" if "workspace" in message
                     else "input_unavailable"), "message": message,
            "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    assert context is not None
    def execute(source: Path, *, mode: str, backend: str):
        if request.language in {"java", "jml"}:
            detailed = verify_detailed(source, mode=mode)
            return IsolatedVerificationResult(
                {"exit_code": detailed.exit_code, "output": detailed.output},
                (detailed.observation,) if detailed.observation else ())
        return execute_isolated_verification(source, mode=mode, backend=backend)

    service = run_verification(request, context, execute=execute)
    detailed = service.backend_result
    decision = dict(service.payload)
    try:
        receipt = _publish_verification_evidence(
            path, request.mode, detailed, decision, admission, context, request)
    except (OSError, RuntimeError, ValueError, MCPPolicyViolation) as exc:
        result = {
            **decision, "status": "EVIDENCE_PUBLICATION_FAILED",
            "claim": "NO_PROOF", "request_satisfied": False,
            "message": str(exc), "file": str(path),
            "strict_isolation_supported": True,
            "durable_publication_supported": False,
            "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    result = {
        **decision, "file": str(path), "evidence": receipt,
        "strict_isolation_supported": True,
        "durable_publication_supported": True,
        "mcp_admission": admission.summary(),
    }
    try:
        if request.result_export is not None:
            export = Path(request.result_export)
            if export.is_absolute() or ".." in export.parts or export.suffix.lower() != ".json":
                raise MCPArtifactError(
                    "OUTPUT_SCOPE_VIOLATION",
                    "verification export must be a relative JSON path")
            context.require("workspace_write_new")
            assert context.output_root is not None
            bound = bind_workflow_result(
                result, request, WorkflowInterface.MCP, context=context)
            artifacts = publish_new_artifacts(
                context.output_root,
                {request.result_export: json.dumps(
                    bound, indent=2, ensure_ascii=False, default=str) + "\n"},
                admission, max_total_bytes=2 * 1024 * 1024)
            result["result_export"] = {
                "status": "COMMITTED", "kind": "verification-result-export",
                "artifacts": artifacts,
            }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except (OSError, ValueError, MCPPolicyViolation, MCPArtifactError) as exc:
        result = {
            **result, "status": "RESULT_EXPORT_FAILED",
            "claim": "NO_PROOF", "request_satisfied": False,
            "message": str(exc),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)


def validate_architecture(artifact_path: str, timeout: int = 120,
                          result_export: str | None = None) -> dict[str, Any]:
    """Check a bounded generated architecture model; no source-level proof."""
    from pipeline.architecture_validation_workflow import (
        ARCHITECTURE_BUDGET, ArchitectureValidationRequest, run_architecture_validation)
    try:
        request = ArchitectureValidationRequest(artifact_path, timeout, result_export)
        admission = authorize_mcp_invocation("validate_architecture", mode="validate", language="model",
            backend="tlc", effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root(), resource_budget=ARCHITECTURE_BUDGET)
        return run_architecture_validation(request, context)
    except (OSError, ValueError, RuntimeError, MCPPolicyViolation) as exc:
        return {"status": "ARCHITECTURE_INVALID", "claim": "NO_PROOF", "request_satisfied": False,
                "code": getattr(exc, "code", "INVALID_INPUT"), "message": str(exc)}


def implement_code(spec_path: str, provider: str = "ollama",
                   assurance_level: str = "critical",
                   v2_reviewed_domain: str | None = None,
                   v2_validation_evidence: str | None = None,
                   domain_candidate: str | None = None,
                   candidate: str | None = None, model: str | None = None,
                   out_file: str | None = None) -> dict[str, Any]:
    """Check one contract-preserving sequential reviewed V2 Java candidate.

    Strict mode captures the original domain, reviewed domain and validation
    bytes. A supplied implementation needs no provider; otherwise one bounded
    provider response is allowed. Native ESC never claims source/model refinement.
    """
    if _strict_mcp_isolation_enabled() or domain_candidate is not None:
        if assurance_level != "critical":
            return {"status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False,
                "code": "UNSUPPORTED_PROFILE", "message": "only the critical reviewed Java profile is supported"}
        return _reviewed_java_operation("implement", reviewed_domain=v2_reviewed_domain,
            validation_evidence=v2_validation_evidence, domain_candidate=domain_candidate,
            scaffold=spec_path, candidate=candidate, provider=provider, model=model, out_file=out_file)
    from pipeline.orchestrator import run_implementation_loop
    def run() -> dict[str, Any]:
        domain = (_workspace_path(v2_reviewed_domain)
                  if v2_reviewed_domain is not None else None)
        evidence = (_workspace_path(v2_validation_evidence)
                    if v2_validation_evidence is not None else None)
        return run_implementation_loop(
            _workspace_path(spec_path), provider=provider,
            assurance_level=assurance_level,
            v2_reviewed_domain=domain, v2_validation_evidence=evidence)
    return _guarded(run)


def inspect_contract(source: str, operation: str = "extract", candidate: str | None = None) -> dict[str, Any]:
    """Read-only Java/JML surface extraction/comparison; never proof or approval."""
    from pipeline.contract_inspection import ContractInspectionRequest, inspect_contract as run
    try:
        request = ContractInspectionRequest(source, operation, candidate)
    except ValueError as exc:
        return {"status": "CONTRACT_INVALID", "claim": "NO_PROOF", "request_satisfied": False,
                "code": "INVALID_REQUEST", "message": str(exc)}
    admission = authorize_mcp_invocation("inspect_contract", mode=operation, language="java",
        backend="builtin-contract-surface", effects=request.required_effects())
    if not admission.admitted:
        return admission.rejection()
    context = WorkflowContext.for_mcp(admission, request.required_effects())
    return {**run(request, context), "mcp_admission": admission.summary()}


def inspect_project(manifest: str, operation: str = "validate", target: str | None = None,
                    changed_paths: list[str] | None = None) -> dict[str, Any]:
    """Bounded project declarations and input identities; never execute or authorize a plan."""
    from pipeline.project_planning import ProjectWorkflowRequest, inspect_project as run
    try:
        request = ProjectWorkflowRequest(manifest, operation, target, () if changed_paths is None else changed_paths)
    except ValueError as exc:
        return {"status": "PROJECT_INVALID", "claim": "NO_PROOF", "request_satisfied": False,
                "code": "INVALID_REQUEST", "message": str(exc)}
    admission = authorize_mcp_invocation("inspect_project", mode=operation, language="metadata",
        backend="builtin-project", effects=request.required_effects())
    if not admission.admitted:
        return admission.rejection()
    context = WorkflowContext.for_mcp(admission, request.required_effects())
    return {**run(request, context), "mcp_admission": admission.summary()}


def analyse_projection(operation: str, source: str | None = None, publish: bool = False,
                       expected_input_sha256: str | None = None, consumer: str | None = None,
                       expected_consumer_sha256: str | None = None) -> dict[str, Any]:
    """Operations: example, validate, prepare, check-actions, generate-consumer, test-consumer, project, replay.

    prepare consumes a rules-projection-v1 specification; check-actions consumes
    a rules-action-projection-v1 specification and compares every symbolic outcome
    and obligation without executing a judge. project/replay use isolated Pari.
    generate-consumer emits deterministic CommonJS; test-consumer requires its
    captured path/digest and isolated execution, comparing every declared input.
    Every result remains NO_PROOF and grants no operational authority.
    """
    from pipeline.pari_scope.workflow import ProjectionRequest, run
    from pipeline.generation_workflows import failure
    try:
        request = ProjectionRequest(operation, source, publish, expected_input_sha256, consumer, expected_consumer_sha256)
        admission = authorize_mcp_invocation("analyse_projection", mode=operation, language="projection",
            backend="pari-scope19" if operation in ("project", "replay") else "builtin-rules-projection" if operation == "prepare" else "builtin-action-projection" if operation == "check-actions" else "builtin-consumer-generator" if operation == "generate-consumer" else "finite-consumer-node" if operation == "test-consumer" else "builtin-projection",
            effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root() if publish else None)
        return {**run(request, context), "mcp_admission": admission.summary()}
    except (ValueError, OSError, RuntimeError) as exc:
        return failure(exc)


def engineering_workflow(operation: str, source: str, rules: str | None = None,
                         database: str | None = None, domain: str | None = None,
                         publish: bool = False, consumer_evidence: str | None = None,
                         expected_consumer_evidence_sha256: str | None = None) -> dict[str, Any]:
    """Connect candidate models and optionally replay retained consumer evidence; no new execution or review authority."""
    from pipeline.engineering_workflow import EngineeringRequest, run
    from pipeline.generation_workflows import failure
    try:
        request = EngineeringRequest(operation, source, rules, database, domain, publish, consumer_evidence, expected_consumer_evidence_sha256)
        admission = authorize_mcp_invocation("engineering_workflow", mode=operation, language="engineering",
            backend="builtin-engineering-evidence" if consumer_evidence is not None else "builtin-engineering", effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root() if publish else None)
        return {**run(request, context), "mcp_admission": admission.summary()}
    except (ValueError, OSError, RuntimeError) as exc:
        return failure(exc)


def rules_workflow(operation: str, source: str | None = None, catalogue: str | None = None,
                   max_cases: int = 4096, max_evaluations: int = 8000000,
                   max_tests: int = 256, publish: bool = False) -> dict[str, Any]:
    """Enumerate declared finite inputs; generate test specifications without execution."""
    from pipeline.rules.workflow import RulesRequest, run
    from pipeline.generation_workflows import failure
    try:
        request = RulesRequest(operation, source, catalogue, max_cases, max_evaluations, max_tests, publish)
        admission = authorize_mcp_invocation("rules_workflow", mode=operation, language="rules",
            backend="builtin-rules", effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root() if publish else None)
        return {**run(request, context), "mcp_admission": admission.summary()}
    except (ValueError, OSError, RuntimeError) as exc:
        return failure(exc)


def requirements_workflow(operation: str, source: str | None = None, provider: str | None = None,
                          model: str | None = None, publish: bool = False) -> dict[str, Any]:
    """Validate candidate catalogues or explicitly request bounded provider extraction."""
    from pipeline.requirements.workflow import RequirementsRequest, run
    from pipeline.generation_workflows import failure
    from pipeline.mcp_provider_policy import resolve_test_generation_model
    try:
        request = RequirementsRequest(operation, source, provider, model, publish)
        backend = "provider-requirements" if operation == "extract" else "builtin-requirements"
        admission = authorize_mcp_invocation("requirements_workflow", mode=operation, language="requirements",
            backend=backend, provider=provider, effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        if operation == "extract":
            resolve_test_generation_model(provider, request.model)
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root() if publish else None)
        return {**run(request, context), "mcp_admission": admission.summary()}
    except (ValueError, OSError, RuntimeError) as exc:
        return failure(exc)


def diagram_workflow(operation: str, source: str, view: str, element: str | None = None,
                     max_states: int = 64, max_edges: int = 256, publish: bool = False,
                     expected_input_sha256: str | None = None, use_case: str | None = None) -> dict[str, Any]:
    """Generate or trace model-derived views; SVG requires isolated execution and publication."""
    from pipeline.diagramming.workflow import DiagramRequest, diagram_workflow as run
    from pipeline.generation_workflows import failure
    try:
        request = DiagramRequest(operation, source, view, element, max_states, max_edges, publish, expected_input_sha256, use_case)
        backend = "plantuml-svg" if operation == "render" else "builtin-diagram"
        admission = authorize_mcp_invocation("diagram_workflow", mode=operation, language="model",
            backend=backend, effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root() if publish else None)
        return {**run(request, context), "mcp_admission": admission.summary()}
    except (ValueError, OSError, RuntimeError) as exc:
        return failure(exc)


def database_workflow(operation: str = "design", source: str | None = None,
                      publish: bool = False) -> dict[str, Any]:
    """Design relational artifacts or constraint-test specifications; never execute SQL."""
    from pipeline.database_workflow import DatabaseRequest, database_workflow as run
    from pipeline.generation_workflows import failure
    try:
        request = DatabaseRequest(operation, source, publish)
        admission = authorize_mcp_invocation("database_workflow", mode=operation, language="sql",
            backend="builtin-relational", effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root() if publish else None)
        return {**run(request, context), "mcp_admission": admission.summary()}
    except (ValueError, OSError, RuntimeError) as exc:
        return failure(exc)


def generate_tests(source: str, language: str, provider: str, model: str | None = None,
                   diagnostics: str = "", publish: bool = False) -> dict[str, Any]:
    """Explicit provider disclosure for review-only test candidates; no test execution."""
    from pipeline.test_generation_workflow import TestGenerationRequest, generate_tests as run
    from pipeline.mcp_provider_policy import resolve_test_generation_model
    from pipeline.generation_workflows import failure
    try:
        request = TestGenerationRequest(source, language, provider, model, diagnostics, publish)
        admission = authorize_mcp_invocation("generate_tests", mode="generate", language=language,
            backend="provider-test-generation", provider=provider, effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        selected = resolve_test_generation_model(provider, model)
        from dataclasses import replace
        request = replace(request, model=selected)
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root() if publish else None)
        return {**run(request, context), "mcp_admission": admission.summary()}
    except (ValueError, OSError, RuntimeError) as exc:
        return failure(exc)


def describe_capabilities(name: str | None = None) -> dict[str, Any]:
    """Static registry metadata; no probes, provider calls, or authority grants."""
    from pipeline.capability_discovery import CapabilityDiscoveryRequest, discover_capabilities
    try:
        request = CapabilityDiscoveryRequest(name)
    except ValueError as exc:
        return {"status": "CAPABILITY_NOT_RESOLVED", "claim": "NO_PROOF",
                "request_satisfied": False, "code": "INVALID_REQUEST", "message": str(exc)}
    admission = authorize_mcp_invocation(
        "describe_capabilities", mode="describe", language="metadata", backend="builtin-registry",
        effects=request.required_effects())
    if not admission.admitted:
        return admission.rejection()
    result = discover_capabilities(request, WorkflowContext.for_mcp(admission, request.required_effects()))
    return {**result, "mcp_admission": admission.summary()}


def inspect_evidence(manifest: str, operation: str = "validate",
                     expected_sha256: str | None = None,
                     comparison_manifest: str | None = None,
                     comparison_expected_sha256: str | None = None,
                     source: str | None = None) -> dict[str, Any]:
    """Read-only ledger integrity; never implies trusted authorship or source correctness."""
    from pipeline.evidence_consumer import EvidenceWorkflowRequest, inspect_evidence as run
    try:
        request = EvidenceWorkflowRequest(manifest, operation, expected_sha256,
                                          comparison_manifest, comparison_expected_sha256, source)
    except ValueError as exc:
        return {"status": "EVIDENCE_INVALID", "claim": "NO_PROOF",
                "request_satisfied": False, "code": "INVALID_REQUEST", "message": str(exc)}
    admission = authorize_mcp_invocation(
        "inspect_evidence", mode=operation, language="evidence", backend="builtin-ledger",
        effects=request.required_effects())
    if not admission.admitted:
        return admission.rejection()
    context = WorkflowContext.for_mcp(admission, request.required_effects())
    return {**run(request, context), "mcp_admission": admission.summary()}


def inspect_code(
        source: str, result_export: str | None = None) -> dict[str, Any]:
    """Run deterministic Java/JML inspection with an optional controlled export."""
    request = InspectionWorkflowRequest(source, result_export=result_export)
    effects = request.required_effects(WorkflowInterface.MCP)
    admission = authorize_mcp_invocation(
        "inspect_code", mode=request.mode, language=request.language,
        backend=request.effective_backend, effects=effects)
    if not admission.admitted:
        return bind_workflow_result(
            admission.rejection(), request, WorkflowInterface.MCP)
    context = None
    try:
        context = WorkflowContext.for_mcp(
            admission, effects,
            output_root=(_designated_mcp_output_root()
                         if request.result_export is not None else None),
            resource_budget={
                "max_input_bytes": MCP_INSPECT_MAX_INPUT_BYTES,
                "max_result_bytes": MCP_INSPECT_MAX_RESULT_BYTES,
            })
        result = run_java_inspection(request, context)
        result = {**result, "mcp_admission": admission.summary()}
        bound = bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
        if request.result_export is None or result.get("status") != "INSPECTED":
            return bound
        export = Path(request.result_export)
        if export.is_absolute() or ".." in export.parts or export.suffix.lower() != ".json":
            raise MCPArtifactError(
                "OUTPUT_SCOPE_VIOLATION",
                "inspection export must be a relative JSON path")
        context.require("workspace_write_new")
        assert context.output_root is not None
        artifacts = publish_new_artifacts(
            context.output_root,
            {request.result_export: json.dumps(
                bound, indent=2, ensure_ascii=False, default=str) + "\n"},
            admission, max_total_bytes=MCP_INSPECT_MAX_RESULT_BYTES)
        result["publication"] = {
            "status": "COMMITTED", "kind": "unreviewed-inspection-export",
            "artifacts": artifacts,
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except MCPArtifactError as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF", "code": exc.code,
            "message": str(exc), "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except (MCPPolicyViolation, ValueError, FileNotFoundError) as exc:
        message = str(exc)
        code = ("path_outside_workspace" if "workspace" in message
                else "input_unavailable" if isinstance(exc, FileNotFoundError)
                else "MCP_EFFECT_NOT_AUTHORIZED"
                if isinstance(exc, MCPPolicyViolation) else "invalid_request")
        result = {
            "status": "FAIL", "claim": "NO_PROOF", "code": code,
            "message": message, "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except OSError as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "ARTIFACT_PUBLICATION_FAILED", "message": str(exc),
            "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)


def analyze_codebase(
        target_dir: str, out_dir: str = "extracted",
        project_root: str = ".",
        result_export: str | None = None) -> dict[str, Any]:
    """Extract bounded, unreviewed architecture and domain candidates."""
    try:
        for label, value in (
                ("out_dir", out_dir), ("project_root", project_root)):
            relative = Path(value)
            if relative.is_absolute() or ".." in relative.parts:
                raise MCPArtifactError(
                    "OUTPUT_SCOPE_VIOLATION",
                    f"analysis {label} must be a relative output path")
        if result_export is not None:
            export = Path(result_export)
            if export.is_absolute() or ".." in export.parts or \
                    export.suffix.lower() != ".json":
                raise MCPArtifactError(
                    "OUTPUT_SCOPE_VIOLATION",
                    "analysis result export must be a relative JSON path")
        request = CodebaseAnalysisWorkflowRequest(
            target_dir, out_dir, project_root, result_export=result_export)
    except (OSError, ValueError, MCPArtifactError) as exc:
        return {
            "status": "INVALID_REQUEST", "claim": "NO_PROOF",
            "request_satisfied": False,
            "code": getattr(exc, "code", "invalid_request"),
            "message": str(exc),
        }
    effects = request.required_effects(WorkflowInterface.MCP)
    admission = authorize_mcp_invocation(
        "analyze_codebase", mode=request.mode, language=request.language,
        backend=request.effective_backend, effects=effects)
    if not admission.admitted:
        return bind_workflow_result(
            admission.rejection(), request, WorkflowInterface.MCP)
    output_root = _designated_mcp_output_root()
    try:
        context = WorkflowContext.for_mcp(
            admission, effects, output_root=output_root,
            resource_budget={
                "max_input_bytes": MCP_ANALYSIS_MAX_INPUT_BYTES,
                "max_input_files": MCP_ANALYSIS_MAX_INPUT_FILES,
                "max_traversal_entries": MCP_ANALYSIS_MAX_TRAVERSAL_ENTRIES,
                "max_traversal_depth": MCP_ANALYSIS_MAX_TRAVERSAL_DEPTH,
                "max_result_bytes": MCP_ANALYSIS_MAX_RESULT_BYTES,
            })
        service = run_codebase_analysis(request, context)
        result = {**service.payload, "mcp_admission": admission.summary()}
        artifacts: dict[str, bytes] = {}
        artifact_keys: dict[tuple[str, str], str] = {}
        for name, content in service.extraction_artifacts.items():
            key = (Path(out_dir) / name).as_posix()
            artifacts[key] = content
            artifact_keys[("extraction", name)] = key
        candidate_prefix = Path(project_root) / "domains" / "candidates"
        for name, content in service.candidate_artifacts.items():
            path = (candidate_prefix / name).as_posix()
            if path in artifacts:
                raise MCPArtifactError(
                    "OUTPUT_SCOPE_VIOLATION", "analysis output destinations overlap")
            artifacts[path] = content
            artifact_keys[("candidate", name)] = path
        normalized_export = (Path(result_export).as_posix()
                             if result_export is not None else None)
        if normalized_export is not None and normalized_export in artifacts:
            raise MCPArtifactError(
                "OUTPUT_SCOPE_VIOLATION",
                "analysis result export aliases a generated artifact")
        published = publish_new_artifacts(
            output_root, artifacts, admission,
            max_total_bytes=MCP_ANALYSIS_MAX_RESULT_BYTES)
        result = bind_codebase_analysis_publication(
            service, published, artifact_keys)
        result["mcp_admission"] = admission.summary()
        result["publication"] = {
            "status": "COMMITTED", "kind": "unreviewed-codebase-analysis",
            "artifacts": published,
        }
        result = bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
        if result_export is not None:
            exported = publish_new_artifacts(
                output_root, {normalized_export: json.dumps(
                    result, indent=2, ensure_ascii=False, default=str) + "\n"},
                admission, max_total_bytes=MCP_ANALYSIS_MAX_RESULT_BYTES)
            result["result_export"] = {
                "status": "COMMITTED", "kind": "analysis-result-export",
                "artifacts": exported,
            }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except (OSError, ValueError, FileNotFoundError, MCPPolicyViolation,
            MCPArtifactError) as exc:
        message = str(exc)
        code = getattr(exc, "code", None)
        if code is None:
            code = ("path_outside_workspace"
                    if "inside the current workspace" in message
                    else "input_unavailable"
                    if isinstance(exc, FileNotFoundError)
                    else "CODEBASE_ANALYSIS_FAILED")
        prior = (dict(result)
                 if "result" in locals() and isinstance(result, dict) else {})
        result = {
            **prior,
            "status": "FAIL", "claim": "NO_PROOF",
            "request_satisfied": False,
            "code": code, "message": message,
            "mcp_admission": admission.summary(),
        }
        active_context = context if "context" in locals() else None
        bound = bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=active_context)
        if result_export is not None and active_context is not None and \
                code != "OUTPUT_SCOPE_VIOLATION":
            try:
                normalized_export = Path(result_export).as_posix()
                exported = publish_new_artifacts(
                    output_root, {normalized_export: json.dumps(
                        bound, indent=2, ensure_ascii=False,
                        default=str) + "\n"},
                    admission, max_total_bytes=MCP_ANALYSIS_MAX_RESULT_BYTES)
                result["result_export"] = {
                    "status": "COMMITTED", "kind": "analysis-result-export",
                    "artifacts": exported,
                }
            except (OSError, ValueError, MCPPolicyViolation) as export_exc:
                result["result_export"] = {
                    "status": "FAILED", "message": str(export_exc),
                }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=active_context)


def document_code(
        source: str, out: str, project_root: str = ".",
        no_llm: bool = False, provider: str = "ollama",
        model: str | None = None,
        result_export: str | None = None) -> dict[str, Any]:
    """Create bounded, unreviewed Java documentation artifacts."""
    request = DocumentationWorkflowRequest(
        source, out, project_root=project_root, no_llm=no_llm,
        provider=provider, model=model, result_export=result_export)
    effects = request.required_effects(WorkflowInterface.MCP)
    admission = authorize_mcp_invocation(
        "document_code", mode=request.mode, language=request.language,
        backend=request.effective_backend, provider=request.provider,
        effects=effects)
    if not admission.admitted:
        return bind_workflow_result(
            admission.rejection(), request, WorkflowInterface.MCP)
    context = None
    try:
        context = WorkflowContext.for_mcp(
            admission, effects, output_root=_designated_mcp_output_root(),
            resource_budget={
                "max_input_bytes": MCP_DOCUMENT_MAX_INPUT_BYTES,
                "max_result_bytes": MCP_DOCUMENT_MAX_RESULT_BYTES,
                "max_provider_response_bytes": 128 * 1024,
            })
        output_path = Path(request.out)
        if (output_path.is_absolute() or ".." in output_path.parts
                or output_path.suffix.lower() != ".md"):
            raise MCPArtifactError(
                "OUTPUT_SCOPE_VIOLATION",
                "documentation output must be a relative Markdown path")
        project_path = Path(request.project_root)
        if project_path.is_absolute() or ".." in project_path.parts:
            raise MCPArtifactError(
                "OUTPUT_SCOPE_VIOLATION",
                "documentation project root must be a relative output namespace")
        if request.result_export is not None:
            export_path = Path(request.result_export)
            if (export_path.is_absolute() or ".." in export_path.parts
                    or export_path.suffix.lower() != ".json"):
                raise MCPArtifactError(
                    "OUTPUT_SCOPE_VIOLATION",
                    "documentation export must be a relative JSON path")
        output_root = context.output_root
        assert output_root is not None
        prepared = run_documentation_preparation(
            request, context, resolve_model=resolve_documentation_model)
        if prepared.bundle is None:
            result = {**prepared.payload, "mcp_admission": admission.summary()}
            return bind_workflow_result(
                result, request, WorkflowInterface.MCP, context=context)
        candidate_name = (project_path / "domains" / "candidates" /
                          prepared.bundle.candidate_filename).as_posix()
        document_path = str(output_root / request.out)
        candidate_path = str(output_root / candidate_name)
        result = dict(prepared.payload)
        result.update({
            "document": document_path,
            "candidate": candidate_path,
            "mcp_admission": admission.summary(),
        })
        bound = bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
        pending: dict[str, str] = {
            request.out: prepared.bundle.document_text,
            candidate_name: prepared.bundle.candidate_text,
        }
        if request.result_export is not None:
            pending[request.result_export] = json.dumps(
                bound, indent=2, ensure_ascii=False, default=str) + "\n"
        artifacts = publish_new_artifacts(
            output_root, pending, admission,
            max_total_bytes=MCP_DOCUMENT_MAX_RESULT_BYTES)
        result["artifacts"] = artifacts
        result["publication"] = {
            "status": "COMMITTED",
            "kind": "unreviewed-documentation-artifacts",
            "artifacts": artifacts,
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except MCPArtifactError as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF", "code": exc.code,
            "message": str(exc), "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except MCPPolicyViolation as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "MCP_EFFECT_NOT_AUTHORIZED", "message": str(exc),
            "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except (ValueError, FileNotFoundError) as exc:
        message = str(exc)
        code = ("path_outside_workspace" if "workspace" in message
                else "input_unavailable" if isinstance(exc, FileNotFoundError)
                else "invalid_request")
        result = {
            "status": "FAIL", "claim": "NO_PROOF", "code": code,
            "message": message, "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except OSError as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "ARTIFACT_PUBLICATION_FAILED", "message": str(exc),
            "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)


def assess_security(source: str, run_sast: bool = True,
                    result_export: str | None = "security_verdict.json") -> dict[str, Any]:
    """Assess captured Java with isolated ESC/local SAST; no general security proof."""
    from pipeline.security_workflow import SECURITY_BUDGET, SecurityAssessmentWorkflowRequest, run_security_assessment
    try:
        request = SecurityAssessmentWorkflowRequest(source, run_sast, result_export)
        admission = authorize_mcp_invocation("assess_security", mode="combined" if run_sast else "formal-only",
            language="java", backend="openjml-semgrep-local", effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root(), resource_budget=SECURITY_BUDGET)
        return run_security_assessment(request, context)
    except (OSError, ValueError, RuntimeError, MCPPolicyViolation) as exc:
        return {"status": "SECURITY_ASSESSMENT_INCOMPLETE", "claim": "NO_PROOF", "request_satisfied": False,
                "code": getattr(exc, "code", "INVALID_INPUT"), "message": str(exc)}


def security_inspect(source: str) -> dict[str, Any]:
    """Inspect sources (file or directory) for findings mapped to CWEs."""
    from pipeline.security_poc import inspect_security as run_inspection
    return _guarded(lambda: run_inspection(_workspace_path(source)))


def security_exploit(report_path: str, target: str,
                     out_dir: str = "security-pocs", result_export: str | None = None) -> dict[str, Any]:
    """Generate review-only PoC source templates from an inspection report."""
    from pipeline.security_template_workflow import SECURITY_TEMPLATE_BUDGET, run_security_template_workflow
    from pipeline.workflow_contracts import SecurityTemplateWorkflowRequest
    try:
        request = SecurityTemplateWorkflowRequest(report_path, target, out_dir, result_export)
        admission = authorize_mcp_invocation("security_exploit", mode="templates", language="text",
            backend="builtin-poc-templates", effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        root = _designated_mcp_output_root()
        context = WorkflowContext.for_mcp(admission, request.required_effects(), output_root=root,
            resource_budget=SECURITY_TEMPLATE_BUDGET)
        return run_security_template_workflow(request, context, output_root=root,
            artifact_dir=out_dir, export_key=request.effective_export)
    except (OSError, ValueError, RuntimeError, MCPPolicyViolation) as exc:
        return {"status": "SECURITY_TEMPLATE_FAILED", "claim": "NO_PROOF", "request_satisfied": False,
            "code": getattr(exc, "code", "INVALID_INPUT"), "message": str(exc), "generated": [],
            "exploit_proven": False, "executed": False, "review_status": "unreviewed"}


def remediate_code(target: str, report: str, out_dir: str = "remediated",
                   provider: str = "ollama", model: str | None = None) -> dict[str, Any]:
    """Generate a patched copy from a vulnerability report and prove it with ESC."""
    from pipeline.remediation import remediate as run_remediation
    return _guarded(lambda: run_remediation(
        _workspace_path(target), _workspace_path(report),
        _workspace_path(out_dir, must_exist=False), provider=provider, model=model))


def correct_behavior(target: str, cwe: str, out_dir: str = "corrections",
                     provider: str = "ollama", model: str | None = None,
                     max_attempts: int = 3, strategy: str | None = None,
                     hardware: str | None = None,
                     struct_size_bytes: int | None = None,
                     pool_field: str | None = None,
                     auto_strategy: bool = False) -> dict[str, Any]:
    """Strengthen a contract per CWE and prove the corrected behavior with ESC.

    ``strategy`` selects one of the nine deterministic corrections (four
    capacity-bounding strategies for CWE-400 plus the five hardening
    strategies); ``hardware`` + ``struct_size_bytes`` derive the capacity
    from silicon; ``auto_strategy`` routes the strategy from the code's
    own shape (CWE-scoped, explicit opt-in).
    """
    from pipeline.behavior_correction import correct_behavior as run_correction
    profile = _workspace_path(hardware) if hardware is not None else None
    return _guarded(lambda: run_correction(
        _workspace_path(target), cwe, _workspace_path(out_dir, must_exist=False),
        provider=provider, model=model, max_attempts=max_attempts,
        strategy=strategy, hardware=profile,
        struct_size_bytes=struct_size_bytes, pool_field=pool_field,
        auto_strategy=auto_strategy))


def architecture(stub_path: str, abstraction: str = "atomic_operations",
                 clarifications: str = "") -> dict[str, Any]:
    """Check a bounded JML architecture abstraction with the real TLC gate."""
    from pipeline.tla_backend import generate_and_check
    code = _workspace_path(stub_path).read_text(encoding="utf-8")
    return _guarded(lambda: generate_and_check(
        code, clarifications=clarifications, abstraction=abstraction))


def system(plan_path: str, mode: str = "implement", out_dir: str = "runs/system",
           max_workers: int = 4) -> dict[str, Any]:
    """Run the parallel system orchestrator over an architecture artifact.

    Modes mirror the CLI: ``implement`` (isolated component proofs plus the
    composition gate), ``refactor`` (bounded extract-method modernization),
    and ``correct`` (isolated one-CWE-per-subagent hardening sub-agents).
    """
    from pipeline import system_orchestrator
    def dispatch() -> dict[str, Any]:
        if mode not in {"implement", "refactor", "correct"}:
            raise ValueError(f"unknown system mode {mode!r}: expected implement, "
                             "refactor, or correct")
        plan = _load_system_plan(plan_path, mode)
        destination = _workspace_path(out_dir, must_exist=False)
        if mode == "implement":
            return system_orchestrator.verify_system(plan, out_dir=destination,
                                                     max_workers=max_workers)
        if mode == "refactor":
            return system_orchestrator.refactor_system(plan, out_dir=destination,
                                                       max_workers=max_workers)
        if mode == "correct":
            return system_orchestrator.correct_system(plan, out_dir=destination,
                                                      max_workers=max_workers)
        raise AssertionError("unreachable")
    return _guarded(dispatch)


def apply_refactor(
        source: str, method: str, out: str,
        pattern: str = "extract-method", inspection: str | None = None,
        result_export: str | None = None) -> dict[str, Any]:
    """Stage a deterministic candidate and publish preservation evidence."""
    try:
        request = ApplyRefactorWorkflowRequest(
            source, inspection, pattern, method, out,
            result_export=result_export)
    except (OSError, ValueError) as exc:
        return {
            "status": "INVALID_REQUEST", "claim": "NO_PROOF",
            "request_satisfied": False, "code": "invalid_apply_refactor_request",
            "message": str(exc),
        }
    effects = request.required_effects(WorkflowInterface.MCP)
    admission = authorize_mcp_invocation(
        "apply_refactor", mode=request.mode, language=request.language,
        backend=request.effective_backend, effects=effects)
    if not admission.admitted:
        return bind_workflow_result(
            admission.rejection(), request, WorkflowInterface.MCP)
    try:
        output_root = _designated_mcp_output_root()
        context = WorkflowContext.for_mcp(
            admission, effects, output_root=output_root,
            resource_budget={
                "max_input_bytes": MCP_REFACTOR_MAX_INPUT_BYTES,
                "max_input_files": MCP_REFACTOR_MAX_INPUT_FILES,
                "max_result_bytes": MCP_REFACTOR_MAX_RESULT_BYTES,
            })
    except (OSError, ValueError, MCPPolicyViolation) as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "request_satisfied": False,
            "code": getattr(exc, "code", "invalid_apply_refactor_policy"),
            "message": str(exc), "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(result, request, WorkflowInterface.MCP)
    try:
        out_path = _controlled_refactor_output_path(request.out, multifile=None)
        if request.result_export is not None:
            export = Path(request.result_export)
            if export.is_absolute() or ".." in export.parts or \
                    export.suffix.lower() != ".json":
                raise MCPArtifactError(
                    "OUTPUT_SCOPE_VIOLATION",
                    "apply-refactor result export must be a relative JSON path")
        service = run_apply_refactor(request, context)
    except (OSError, ValueError, FileNotFoundError, MCPPolicyViolation,
            MCPArtifactError) as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "request_satisfied": False,
            "code": getattr(exc, "code", "invalid_apply_refactor_request"),
            "message": str(exc), "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)

    result = {
        **service.payload, "mcp_admission": admission.summary(),
        "strict_isolation_supported": True,
    }
    if service.artifacts:
        if service.multifile:
            candidate_artifacts = {
                f"{out_path.as_posix().rstrip('/')}/{name}": content
                for name, content in service.artifacts.items()
            }
        else:
            candidate_artifacts = {
                out_path.as_posix(): next(iter(service.artifacts.values()))}
        try:
            published = publish_new_artifacts(
                output_root, candidate_artifacts, admission,
                max_total_bytes=MCP_REFACTOR_MAX_RESULT_BYTES)
            result["candidate_publication"] = {
                "status": "COMMITTED", "kind": "unreviewed-refactor-candidate",
                "artifacts": published,
            }
        except (OSError, ValueError, MCPPolicyViolation) as exc:
            result.update({
                "status": "CANDIDATE_PUBLICATION_FAILED", "claim": "NO_PROOF",
                "request_satisfied": False,
                "candidate_publication": {"status": "FAILED", "message": str(exc)},
            })

    semantic_bindings = {
        key: result.get(key) for key in (
            "contract_sha256", "method_surface_sha256", "semantic_surface",
            "proof_trust", "refactored_manifest_sha256", "candidate_manifest")
        if result.get(key) is not None
    }
    semantic_bindings["transformation"] = result.get("transformation", {})
    semantic_bindings["sha256"] = canonical_digest(semantic_bindings)
    claim_limits = {
        "contract_surface_preserved": bool(
            result.get("contract_surface_preserved", False)),
        "behavior_equivalence_proved": False,
        "bounded": request.language == "cpp",
        "candidate_is_unreviewed": True,
    }
    try:
        context.require("evidence_publication")
        receipt = publish_multistage_evidence(
            Path.cwd() / ".formalspecgen" / "mcp-evidence",
            workflow="apply-refactor", status=str(result.get("status", "FAIL")),
            claim=str(result.get("claim", "NO_PROOF")), request=request.as_dict(),
            admission=admission.summary(), inputs=service.inputs,
            stages=service.stages, semantic_bindings=semantic_bindings,
            claim_limits=claim_limits)
    except (OSError, RuntimeError, ValueError, MCPPolicyViolation) as exc:
        result.update({
            "status": "EVIDENCE_PUBLICATION_FAILED", "claim": "NO_PROOF",
            "request_satisfied": False, "durable_publication_supported": False,
            "evidence": {"publication_status": "FAILED", "message": str(exc)},
        })
    else:
        result["evidence"] = receipt
        result["durable_publication_supported"] = True

    if request.result_export is not None:
        try:
            bound = bind_workflow_result(
                result, request, WorkflowInterface.MCP, context=context)
            exported = publish_new_artifacts(
                output_root, {request.result_export: json.dumps(
                    bound, indent=2, ensure_ascii=False, default=str) + "\n"},
                admission, max_total_bytes=MCP_REFACTOR_MAX_RESULT_BYTES)
            result["result_export"] = {
                "status": "COMMITTED", "kind": "apply-refactor-result-export",
                "artifacts": exported,
            }
        except (OSError, ValueError, MCPPolicyViolation) as exc:
            result.update({
                "status": "RESULT_EXPORT_FAILED", "claim": "NO_PROOF",
                "request_satisfied": False,
                "result_export": {"status": "FAILED", "message": str(exc)},
            })
    return bind_workflow_result(
        result, request, WorkflowInterface.MCP, context=context)


def _controlled_refactor_output_path(
        value: str, *, multifile: bool | None) -> Path:
    relative = Path(value)
    if not value or relative.is_absolute() or ".." in relative.parts:
        raise MCPArtifactError(
            "OUTPUT_SCOPE_VIOLATION",
            "apply-refactor output must be a nonempty relative path")
    if multifile is False and not relative.suffix:
        raise MCPArtifactError(
            "OUTPUT_SCOPE_VIOLATION",
            "single-file refactor output must name a file")
    return relative


def verify_refactor(
        baseline: str, refactored: str, result_export: str | None = None,
        signing_intent: bool = False) -> dict[str, Any]:
    """Prove preservation without granting an agent reviewer-signing authority."""
    if signing_intent and not result_export:
        return {
            "status": "INVALID_REQUEST", "claim": "NO_PROOF",
            "request_satisfied": False,
            "code": "signing_requires_controlled_export",
            "message": (
                "signed refactor verification requires a controlled JSON export; "
                "no backend or signer was invoked"),
        }
    request = RefactorWorkflowRequest(
        baseline, refactored, result_export=result_export,
        signing_intent=signing_intent)

    effects = request.required_effects(WorkflowInterface.MCP)
    admission = authorize_mcp_invocation(
        "verify_refactor", mode=request.mode, language=request.language,
        backend=request.effective_backend, effects=effects)
    if _strict_mcp_isolation_enabled() and not admission.admitted:
        return bind_workflow_result(
            admission.rejection(), request, WorkflowInterface.MCP)
    if not admission.admitted:
        return bind_workflow_result(
            admission.rejection(), request, WorkflowInterface.MCP)
    context = WorkflowContext.for_mcp(
        admission, effects,
        output_root=(_designated_mcp_output_root()
                     if request.result_export is not None else None),
        resource_budget={
            "max_input_bytes": MCP_REFACTOR_MAX_INPUT_BYTES,
            "max_input_files": MCP_REFACTOR_MAX_INPUT_FILES,
        })
    try:
        service = run_refactor_verification(request, context)
    except (OSError, ValueError, FileNotFoundError, MCPPolicyViolation) as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "request_satisfied": False, "code": "invalid_refactor_request",
            "message": str(exc), "mcp_admission": admission.summary(),
        }
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)

    result = {
        **service.payload,
        "mcp_admission": admission.summary(),
        "strict_isolation_supported": True,
    }
    semantic_bindings = {
        key: result.get(key) for key in (
            "contract_sha256", "method_surface_sha256", "semantic_surface",
            "proof_trust", "refactored_manifest_sha256")
        if result.get(key) is not None
    }
    if result.get("verification") is not None:
        # Pre-execution preservation failures carry the compared surfaces or
        # proof-trust inventories here.  Bind that negative evidence too.
        semantic_bindings["gate_evidence"] = result["verification"]
    semantic_bindings["sha256"] = canonical_digest(semantic_bindings)
    claim_limits = {
        "contract_surface_preserved": bool(
            result.get("contract_surface_preserved", False)),
        "behavior_equivalence_proved": False,
        "heap_topology_equivalence_proved": bool(
            result.get("heap_topology_equivalence_proved", False)),
        "bounded": request.language == "cpp",
        "human_signature_present": False,
    }
    try:
        context.require("evidence_publication")
        receipt = publish_multistage_evidence(
            Path.cwd() / ".formalspecgen" / "mcp-evidence", workflow="verify-refactor",
            status=str(result.get("status", "FAIL")),
            claim=str(result.get("claim", "NO_PROOF")),
            request=request.as_dict(), admission=admission.summary(),
            inputs=service.inputs, stages=service.stages,
            semantic_bindings=semantic_bindings, claim_limits=claim_limits)
    except (OSError, RuntimeError, ValueError, MCPPolicyViolation) as exc:
        result = {
            **result, "status": "EVIDENCE_PUBLICATION_FAILED",
            "claim": "NO_PROOF", "request_satisfied": False,
            "message": str(exc), "durable_publication_supported": False,
            "evidence": {
                "publication_status": "FAILED", "message": str(exc),
            },
        }
    else:
        result["evidence"] = receipt
        result["durable_publication_supported"] = True
    try:
        exported_artifact: Path | None = None
        if request.result_export is not None:
            export = Path(request.result_export)
            if export.is_absolute() or ".." in export.parts or \
                    export.suffix.lower() != ".json":
                raise MCPArtifactError(
                    "OUTPUT_SCOPE_VIOLATION",
                    "refactor result export must be a relative JSON path")
            context.require("workspace_write_new")
            assert context.output_root is not None
            bound = bind_workflow_result(
                result, request, WorkflowInterface.MCP, context=context)
            artifacts = publish_new_artifacts(
                context.output_root,
                {request.result_export: json.dumps(
                    bound, indent=2, ensure_ascii=False, default=str) + "\n"},
                admission, max_total_bytes=MCP_REFACTOR_MAX_RESULT_BYTES)
            result["result_export"] = {
                "status": "COMMITTED", "kind": "refactor-result-export",
                "artifacts": artifacts,
            }
            exported_artifact = Path(artifacts[request.result_export]["path"])

        if request.signing_intent:
            if result.get("evidence", {}).get("publication_status") != "COMMITTED":
                raise ApprovalError(
                    "APPROVAL_EVIDENCE_UNAVAILABLE",
                    "signing requires committed immutable verification evidence")
            if exported_artifact is None:
                raise ApprovalError(
                    "APPROVAL_ARTIFACT_UNAVAILABLE",
                    "signing requires a committed controlled result export")
            context.require("service_state_write")
            approval = _configured_approval_service(
                require_signer=False).create_request(
                    artifact=exported_artifact,
                    evidence_manifest=Path(result["evidence"]["manifest_path"]),
                    admission_profile_sha256=str(
                        admission.summary()["profile_sha256"]),
                    claim=str(result.get("claim", "NO_PROOF")),
                    verification_status=str(result.get("status", "FAIL")),
                    ttl_seconds=int(os.environ.get(
                        "FORMALSPECGEN_APPROVAL_TTL_SECONDS", "900")))
            result.update({
                "status": "APPROVAL_REQUIRED",
                "request_satisfied": False,
                "code": "authenticated_human_approval_required",
                "message": (
                    "unsigned evidence is complete; an authenticated human "
                    "decision is required before the protected signer may run"),
                "approval": approval["approval"],
            })
        return bind_workflow_result(
            result, request, WorkflowInterface.MCP, context=context)
    except ApprovalError as exc:
        failed = {
            **result, **exc.as_dict(),
            "verification": {
                "status": service.payload.get("status"),
                "claim": service.payload.get("claim", "NO_PROOF"),
                "request_satisfied": service.payload.get(
                    "request_satisfied", False),
            },
        }
        return bind_workflow_result(
            failed, request, WorkflowInterface.MCP, context=context)
    except (OSError, ValueError, MCPPolicyViolation, MCPArtifactError) as exc:
        failed = {
            **result, "status": "RESULT_EXPORT_FAILED", "claim": "NO_PROOF",
            "request_satisfied": False, "message": str(exc),
        }
        return bind_workflow_result(
            failed, request, WorkflowInterface.MCP, context=context)


def verify_bisimulation(baseline: str, refactored: str, mapping: str,
                       result_export: str | None = None) -> dict[str, Any]:
    """Validate a bisimulation preflight mapping without claiming equivalence."""
    from pipeline.bisimulation_workflow import BISIMULATION_BUDGET, BisimulationWorkflowRequest, run_bisimulation_workflow
    try:
        request = BisimulationWorkflowRequest(baseline, refactored, mapping, result_export)
        admission = authorize_mcp_invocation("verify_bisimulation", mode="preflight", language="text",
            backend="builtin-mapping-preflight", effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        output_root = _designated_mcp_output_root() if result_export is not None else None
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=output_root, resource_budget=BISIMULATION_BUDGET)
        return run_bisimulation_workflow(request, context, output_root=output_root, export_key=result_export)
    except (OSError, ValueError, MCPPolicyViolation) as exc:
        return {"status": "BISIMULATION_INPUT_INVALID", "claim": "NO_PROOF", "request_satisfied": False,
                "code": getattr(exc, "code", "INVALID_INPUT"), "message": str(exc),
                "behavior_equivalence_proved": False, "heap_topology_equivalence_proved": False}


def optimize_algorithm(source: str, out: str, strategy: str,
                       provider: str = "ollama", model: str | None = None) -> dict[str, Any]:
    """Request a constrained algorithm rewrite and re-run ESC plus the refactor gate."""
    from pipeline.algorithm_optimization import optimize_algorithm as run_optimize
    return _guarded(lambda: run_optimize(
        _workspace_path(source), _workspace_path(out, must_exist=False),
        strategy=strategy, provider=provider, model=model))


def discover_algorithms(source: str, out_dir: str = "discovered",
                        strategies: list[str] | None = None, provider: str = "ollama",
                        model: str | None = None, max_workers: int = 3) -> dict[str, Any]:
    """Fan a specification out across strategy prompts, keeping ESC-verified candidates."""
    from pipeline.algorithm_discovery import discover_algorithms as run_discovery
    return _guarded(lambda: run_discovery(
        _workspace_path(source), _workspace_path(out_dir, must_exist=False),
        strategies=strategies, provider=provider, model=model, max_workers=max_workers))


def validate_domain(name: str, project_root: str = ".",
                    timeout: int = 120, emit_tla: str | None = None,
                    result_export: str | None = None, max_states: int = 100_000,
                    max_transitions: int = 1_000_000, max_work_items: int = 2_000_000) -> dict[str, Any]:
    """Validate a captured finite V2 model; evidence never promotes a domain.

    Exports are relative to the operator-designated output root and never replace files.
    """
    from pipeline.domain_validation_workflow import (
        DOMAIN_VALIDATION_LIMITS, DomainValidationWorkflowRequest, run_domain_validation)
    try:
        request = DomainValidationWorkflowRequest.for_candidate(name, project_root,
            timeout=timeout, emit_tla=emit_tla, result_export=result_export,
            max_states=max_states, max_transitions=max_transitions, max_work_items=max_work_items)
        admission = authorize_mcp_invocation("validate_domain", mode="validate", language="model",
            backend="tlc", effects=request.required_effects())
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, request.required_effects(),
            output_root=_designated_mcp_output_root(), resource_budget=DOMAIN_VALIDATION_LIMITS)
        return run_domain_validation(request, context)
    except (OSError, ValueError, RuntimeError, MCPPolicyViolation) as exc:
        return {"status": "DOMAIN_VALIDATION_FAILED", "claim": "NO_PROOF", "request_satisfied": False,
                "code": getattr(exc, "code", "INVALID_REQUEST"), "message": str(exc)}


def compose(artifact_path: str, v2_dir: str | None = None, run_esc: bool = True,
            actors: list[str] | None = None) -> dict[str, Any]:
    """Compose reviewed V2 domains and prove the glue with OpenJML ESC."""
    def run() -> dict[str, Any]:
        from pipeline.composition_render import verify_composition
        value = json.loads(_workspace_path(artifact_path).read_text(encoding="utf-8"))
        resolved = _workspace_path(v2_dir) if v2_dir else None
        return verify_composition(json.dumps(value), resolved, run_esc=run_esc, actors=actors)
    return _guarded(run)


def reverify_composition(artifact_path: str, changed_module: str,
                         v2_dir: str | None = None, run_esc: bool = True) -> dict[str, Any]:
    """Re-prove composition after a reviewed module contract changed."""
    def run() -> dict[str, Any]:
        from pipeline.composition_render import reverify_composition as run_reverify
        value = json.loads(_workspace_path(artifact_path).read_text(encoding="utf-8"))
        resolved = _workspace_path(v2_dir) if v2_dir else None
        return run_reverify(json.dumps(value), changed_module, resolved, run_esc=run_esc)
    return _guarded(run)


def unified_system(artifact_path: str, evidence_path: str, out_dir: str,
                   language: str = "java") -> dict[str, Any]:
    """Lower a validated unified architecture into sources and prove the core."""
    from pipeline.unified_system_runner import run_unified_system as run_lowering
    return _guarded(lambda: run_lowering(
        _workspace_path(artifact_path), _workspace_path(evidence_path),
        _workspace_path(out_dir, must_exist=False), language=language))


def _reviewed_java_operation(operation: str, **values) -> dict[str, Any]:
    from pipeline.reviewed_java_workflow import ReviewedJavaRequest, REVIEWED_JAVA_LIMITS, run_reviewed_java
    try:
        request = ReviewedJavaRequest(operation=operation, **values)
        effects = request.required_effects()
        admission = authorize_mcp_invocation(
            "draft_canonical_contract" if operation == "draft" else "implement_code",
            mode="draft" if operation == "draft" else "esc", language="java",
            backend="builtin-v2-jml" if operation == "draft" else "openjml",
            effects=effects, provider=request.provider if "provider_access" in effects else None)
        if not admission.admitted:
            return admission.rejection()
        context = WorkflowContext.for_mcp(admission, effects,
            output_root=_designated_mcp_output_root(), resource_budget=REVIEWED_JAVA_LIMITS)
        return {**run_reviewed_java(request, context), "mcp_admission": admission.summary()}
    except (OSError, ValueError, RuntimeError, RecursionError) as exc:
        return {"status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False,
            "code": getattr(exc, "code", "INVALID_REQUEST"), "message": str(exc)}


def draft_canonical_contract(domain: str, lang: str = "java", out_file: str | None = None,
                             project_root: str = ".", requirement: str = "",
                             validation_evidence: str | None = None,
                             domain_candidate: str | None = None) -> dict[str, Any]:
    """Generate sequential reviewed V2 Java/JML without a provider or compiler.

    Strict mode requires the original candidate and applicable validation
    artifact. Other language and V1 lowering remain legacy operator paths.
    """
    if _strict_mcp_isolation_enabled() or domain_candidate is not None:
        if lang != "java":
            return {"status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False,
                "code": "UNSUPPORTED_PROFILE", "message": "only sequential reviewed V2 Java generation is admitted"}
        from pipeline.canonical_draft import _requested
        try:
            reviewed = str(Path(project_root) / "domains" / "v2" / f"{_requested(domain)}.json")
        except ValueError as exc:
            return {"status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False,
                "code": "INVALID_REQUEST", "message": str(exc)}
        return _reviewed_java_operation("draft", reviewed_domain=reviewed,
            validation_evidence=validation_evidence, domain_candidate=domain_candidate,
            requirement=requirement, out_file=out_file)
    def run() -> dict[str, Any]:
        from pipeline.canonical_draft import canonical_draft
        resolved_out = str(_workspace_path(out_file, must_exist=False)) if out_file else None
        return canonical_draft(domain, lang=lang, out_file=resolved_out,
                               project_root=str(_workspace_path(
                                   project_root, must_exist=False)),
                               requirement=requirement)
    return _guarded(run)


def prove_equivalence(baseline: str, refactored: str,
                      mapping: str) -> dict[str, Any]:
    """Prove bounded behavioral bisimulation between two V2 machines."""
    from pipeline.equivalence import prove_equivalence as run_proof
    return _guarded(lambda: run_proof(
        _workspace_path(baseline), _workspace_path(refactored),
        _workspace_path(mapping)))


def generate_traceability_matrix(
        domain: str, source: str, requirements: str,
        out: str = "traceability-matrix.md",
        result_export: str | None = None) -> dict[str, Any]:
    """Generate deterministic no-proof trace links and a controlled JSON sidecar."""
    from pipeline.traceability_workflow import (
        TRACEABILITY_BUDGET, run_traceability_workflow,
    )
    try:
        output = Path(out)
        export = (Path(result_export) if result_export is not None
                  else output.with_suffix(".json"))
        for path in (output, export):
            if path.is_absolute() or ".." in path.parts or not path.name:
                raise MCPArtifactError(
                    "OUTPUT_SCOPE_VIOLATION",
                    "traceability outputs must be relative artifact paths")
        request = TraceabilityWorkflowRequest(
            domain, source, requirements, out=out, result_export=result_export)
        effects = request.required_effects(WorkflowInterface.MCP)
        admission = authorize_mcp_invocation(
            "generate_traceability_matrix", mode=request.mode,
            language=request.language, backend=request.effective_backend,
            effects=effects)
        if not admission.admitted:
            return bind_workflow_result(
                admission.rejection(), request, WorkflowInterface.MCP)
        output_root = _designated_mcp_output_root()
        context = WorkflowContext.for_mcp(
            admission, effects, output_root=output_root,
            resource_budget={
                **TRACEABILITY_BUDGET,
                "max_input_bytes": MCP_TRACEABILITY_MAX_INPUT_BYTES,
                "max_input_files": MCP_TRACEABILITY_MAX_INPUT_FILES,
                "max_traversal_entries": MCP_TRACEABILITY_MAX_TRAVERSAL_ENTRIES,
                "max_traversal_depth": MCP_TRACEABILITY_MAX_TRAVERSAL_DEPTH,
                "max_result_bytes": MCP_TRACEABILITY_MAX_RESULT_BYTES,
            })
        return run_traceability_workflow(
            request, context, output_root=output_root,
            matrix_key=output.as_posix(), export_key=export.as_posix())
    except (OSError, ValueError, MCPPolicyViolation) as exc:
        return {
            "status": "INVALID_REQUEST", "claim": "NO_PROOF",
            "request_satisfied": False,
            "code": getattr(exc, "code", "invalid_request"), "message": str(exc),
        }


def verify_unbounded(source: str, invariant: str | None = None,
                     provider: str = "ollama") -> dict[str, Any]:
    """Prove a loop invariant inductive (k-induction, no unrolling)."""
    from pipeline.unbounded import verify_unbounded as run_unbounded
    return _guarded(lambda: run_unbounded(
        _workspace_path(source), invariant=invariant, provider=provider))


def verify_linearizability(source: str, domain: str) -> dict[str, Any]:
    """Java lock correspondence plus bounded-history linearizability."""
    from pipeline.linearizability import (
        verify_linearizability as run_linearizability,
    )
    return _guarded(lambda: run_linearizability(
        _workspace_path(source), _workspace_path(domain)))


def verify_distributed(domain: str, message_fields: str,
                       faults: str = "message_loss,duplication,reordering"
                       ) -> dict[str, Any]:
    """Safety under injected network faults (comma-separated fields/faults)."""
    from pipeline.distributed import verify_distributed as run_distributed
    def run() -> dict[str, Any]:
        fields = [item.strip() for item in message_fields.split(",") if item.strip()]
        fault_list = [item.strip() for item in faults.split(",") if item.strip()]
        return run_distributed(_workspace_path(domain),
                               faults=fault_list, message_fields=fields)
    return _guarded(run)


def verify_heap(source: str, provider: str = "ollama") -> dict[str, Any]:
    """Unbounded heap-shape verification via ghost predicates (Rust/Prusti;
    C .c/.h intrusive lists on Frama-C WP)."""
    from pipeline.heap import verify_heap as run_heap
    return _guarded(lambda: run_heap(_workspace_path(source),
                                     provider=provider))


def verify_lockfree(source: str) -> dict[str, Any]:
    """OS lane 1: lock-free SPSC-ring linearizability — real ESBMC thread
    interleaving (capacity invariant under every interleaving) plus the
    structural linearization-point coverage gate; scheduler fairness is
    the human-accepted assumption."""
    from pipeline.lockfree import verify_lockfree as run_lockfree
    return _guarded(lambda: run_lockfree(_workspace_path(source)))


def verify_hal(source: str) -> dict[str, Any]:
    """HAL/MMIO register discipline: bitfield register separation and
    PADDR<->PPTR window round-trip, machine-proved by Frama-C WP; device
    semantics are recorded as human-accepted assumptions."""
    from pipeline.hal_mmio import verify_hal as run_hal
    return _guarded(lambda: run_hal(_workspace_path(source)))


def macro_translate(source: str, dictionary: str,
                    provider: str = "ollama") -> dict[str, Any]:
    """M35 semantic macro expansion: translate a C source's macro
    invocations with a macros.json dictionary (deterministic hits, recorded
    LLM proposals for unknowns) and synthesize + Z3-prove the V2 model."""
    from pipeline.macro_semantics import synthesize_v2_from_macros

    def run():
        path = _workspace_path(source)
        return synthesize_v2_from_macros(
            path, _workspace_path(dictionary), provider=provider,
            project_root=path.parent, verify=True)
    return _guarded(run)


def verify_weak_memory(source: str, memory_model: str = "x86_tso") -> dict[str, Any]:
    """OS lane 2: weak-memory barrier correspondence under an x86-TSO or
    ARMv8 profile — every cross-thread access must sit under an explicit
    ordering primitive; the full RC11/herd7 claim is honestly judge-pending."""
    from pipeline.weak_memory import barrier_correspondence
    return _guarded(lambda: barrier_correspondence(
        _workspace_path(source), memory_model))


def verify_wcet(source: str, timing: dict[str, Any]) -> dict[str, Any]:
    """OS lane 3: deterministic WCET bound under a human-declared hardware
    cost model ({"max_cycles": N, "loop_bounds": {...}}); unbounded loops
    and missed deadlines fail closed (aiT remains judge-pending)."""
    from pipeline.realtime import wcet_bound
    return _guarded(lambda: wcet_bound(_workspace_path(source), timing))


def verify_liveness(domain: dict[str, Any]) -> dict[str, Any]:
    """OS lane 3: bounded liveness over a transition domain — no non-ready
    sink states; scheduler fairness is the human-accepted assumption
    (SPIN LTL remains judge-pending)."""
    from pipeline.realtime import liveness_check
    return _guarded(lambda: liveness_check(domain))


def verify_dma(source: str, memory_map: dict[str, Any],
               contracts: dict[str, Any]) -> dict[str, Any]:
    """OS lane 4: DMA isolation by deterministic range disjointness — each
    dma_map/ioremap window inside its device contract and outside every
    kernel pool (the CN/Kani hardware memory model remains judge-pending)."""
    from pipeline.dma_isolation import dma_isolation as run_dma
    return _guarded(lambda: run_dma(_workspace_path(source),
                                    memory_map, contracts))


def extract_intrusive_list(source: str, capacity: int) -> dict[str, Any]:
    """OS lane 5: abstract the intrusive list_head dialect to a bounded size
    counter (0 <= size <= capacity); capacity is a human declaration — the
    tool never guesses it."""
    from pipeline.os_patterns import extract_intrusive_list as run_extract

    def run() -> dict[str, Any]:
        path = _workspace_path(source)
        return run_extract(path.read_text(encoding="utf-8"), capacity)
    return _guarded(run)


def resolve_callbacks(source: str) -> dict[str, Any]:
    """OS lane 5: resolve file_operations-style callback registrations;
    extern targets are named unresolved, and machines_for_extraction lists
    only the callbacks whose bodies live in the source."""
    from pipeline.os_patterns import resolve_callbacks as run_resolve
    return _guarded(lambda: run_resolve(
        _workspace_path(source).read_text(encoding="utf-8")))


def submit_work_item(
        work_item_id: str, base_revision: str, objective: str, workflow: str,
        variant: dict[str, str], allowed_paths: list[str],
        protected_paths: list[str], acceptance_plan_ref: str,
        authority_ref: str, deliverables: list[str],
        requested_effects: list[str], resource_budget: dict[str, int],
        worker_id: str | None = None,
        parent_work_item_id: str | None = None) -> dict[str, Any]:
    """Submit a bounded proposal to an operator-approved A2A worker.

    The authority reference is resolved server-side. Worker completion never
    means that the patch was accepted, proved, signed, or merged.
    """
    effects = (
        "workspace_read", "service_state_write", "remote_worker_dispatch")
    admission = authorize_mcp_invocation(
        "submit_work_item", mode="submit", language="none",
        backend="a2a-1.0", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        from pipeline.a2a_coordination import WorkItem, current_git_revision

        require_mcp_effect(admission, "workspace_read")
        if current_git_revision(Path.cwd()) != base_revision:
            raise ValueError("base_revision does not identify the current checkout")
        item = WorkItem(
            work_item_id=work_item_id,
            base_revision=base_revision,
            objective=objective,
            workflow=workflow,
            variant=variant,
            allowed_paths=tuple(allowed_paths),
            protected_paths=tuple(protected_paths),
            acceptance_plan_ref=acceptance_plan_ref,
            authority_ref=authority_ref,
            deliverables=tuple(deliverables),
            requested_effects=tuple(requested_effects),
            resource_budget=resource_budget,
            parent_work_item_id=parent_work_item_id,
        )
        require_mcp_effect(admission, "service_state_write")
        coordinator = _configured_a2a_coordinator(create_state=True)
        require_mcp_effect(admission, "remote_worker_dispatch")
        record = coordinator.submit(item, _a2a_principal(), worker_id)
        return _coordination_response(record, admission)
    except Exception as exc:
        return _coordination_error(exc)


def get_work_item(
        work_item_id: str, refresh: bool = True) -> dict[str, Any]:
    """Read an authorized work item, optionally refreshing it over A2A."""
    effects = (("service_state_read", "service_state_write",
                "remote_worker_dispatch") if refresh else ("service_state_read",))
    admission = authorize_mcp_invocation(
        "get_work_item", mode="refresh" if refresh else "local",
        language="none", backend="a2a-1.0", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        require_mcp_effect(admission, "service_state_read")
        coordinator = _configured_a2a_coordinator(create_state=False)
        if refresh:
            require_mcp_effect(admission, "remote_worker_dispatch")
            require_mcp_effect(admission, "service_state_write")
        record = coordinator.get(
            work_item_id, _a2a_principal(), refresh=refresh)
        return _coordination_response(record, admission)
    except Exception as exc:
        return _coordination_error(exc)


def get_work_artifacts(work_item_id: str) -> dict[str, Any]:
    """Return digest-bound worker artifact references, never implicit files."""
    from pipeline.worker_queries import WorkerArtifactsRequest, read_worker_artifacts
    admission = authorize_mcp_invocation(
        "get_work_artifacts", mode="artifacts", language="none",
        backend="a2a-1.0", effects=("service_state_read",))
    if not admission.admitted:
        return admission.rejection()
    try:
        require_mcp_effect(admission, "service_state_read")
        request = WorkerArtifactsRequest(work_item_id)
        coordinator = _configured_a2a_coordinator(create_state=False)
        result = read_worker_artifacts(request,
            WorkflowContext.for_mcp(admission, request.required_effects()),
            coordinator=coordinator, principal=_a2a_principal())
        return {**result, "mcp_admission": admission.summary()}
    except Exception as exc:
        return _coordination_error(exc)


def cancel_work_item(work_item_id: str) -> dict[str, Any]:
    """Cancel a principal-owned work item and its remote A2A task."""
    effects = (
        "service_state_read", "service_state_write", "remote_worker_dispatch")
    admission = authorize_mcp_invocation(
        "cancel_work_item", mode="cancel", language="none",
        backend="a2a-1.0", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        require_mcp_effect(admission, "service_state_read")
        coordinator = _configured_a2a_coordinator(create_state=False)
        require_mcp_effect(admission, "remote_worker_dispatch")
        require_mcp_effect(admission, "service_state_write")
        record = coordinator.cancel(work_item_id, _a2a_principal())
        return _coordination_response(record, admission)
    except Exception as exc:
        return _coordination_error(exc)


def start_agent_run(
        run_id: str, objective: str, base_revision: str, source: str,
        source_sha256: str,
        mode: str = "esc", proposed_actions: list[str] | None = None,
        allowed_paths: list[str] | None = None,
        protected_paths: list[str] | None = None,
        resource_budget: dict[str, int] | None = None) -> dict[str, Any]:
    """Run the supervised inspect-and-verify profile over approved source bytes.

    The proposed actions are untrusted input. This release accepts only the
    reviewed ``inspect`` then ``verify`` plan and performs no source writes,
    provider calls, delegation, contract changes, approval, signing, or merge.
    """
    effects = (
        "workspace_read", "external_execution", "evidence_publication",
        "service_state_read", "service_state_write")
    language = {
        ".java": "java", ".jml": "jml",
    }.get(Path(source).suffix.lower(), "unsupported")
    admission = authorize_mcp_invocation(
        "start_agent_run", mode="supervise", language=language,
        backend="openjml", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        from pipeline.a2a_coordination import current_git_revision
        from pipeline.agentic.contracts import AGENT_ACTIONS, AgentGoal

        require_mcp_effect(admission, "workspace_read")
        path = _workspace_path(source)
        relative = path.relative_to(Path.cwd().resolve()).as_posix()
        if current_git_revision(Path.cwd()) != base_revision:
            raise ValueError("base_revision does not identify the current checkout")
        ceilings = {
            "max_actions": 2, "max_failures": 1,
            "max_input_bytes": MCP_INSPECT_MAX_INPUT_BYTES,
        }
        requested_budget = resource_budget or {}
        unknown_budget = sorted(set(requested_budget) - set(ceilings))
        if unknown_budget:
            raise ValueError(
                "unknown agent resource budgets: " + ", ".join(unknown_budget))
        for name, value in requested_budget.items():
            if not isinstance(value, int) or value < 0 or value > ceilings[name]:
                raise ValueError(f"agent resource budget exceeds server ceiling: {name}")
        budget = {**ceilings, **requested_budget}
        if path.stat().st_size > budget["max_input_bytes"]:
            raise ValueError("source exceeds the approved input budget")
        normalized_allowed = tuple(allowed_paths or (relative,))
        if normalized_allowed != (relative,):
            raise ValueError(
                "the initial supervised profile permits only the approved source path")
        observed_source_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        if observed_source_sha256 != source_sha256:
            raise ValueError("source_sha256 does not identify the approved source bytes")
        goal = AgentGoal(
            run_id=run_id, objective=objective, base_revision=base_revision,
            source=relative, source_sha256=observed_source_sha256, mode=mode,
            proposed_actions=tuple(proposed_actions or AGENT_ACTIONS),
            allowed_paths=normalized_allowed,
            protected_paths=tuple(protected_paths or ()),
            resource_budget=budget,
        )
        require_mcp_effect(admission, "service_state_write")
        principal = _agent_principal()
        supervisor = _configured_agent_supervisor(admission, create_state=True)
        record = supervisor.start(goal, principal)
        return _agent_response(record, admission)
    except Exception as exc:
        return _agent_error(exc)


def get_agent_run(run_id: str) -> dict[str, Any]:
    """Read durable supervised-run state without executing or resuming it."""
    from pipeline.agentic.run_reader import RunReadRequest, read_agent_run
    effects = ("service_state_read",)
    admission = authorize_mcp_invocation(
        "get_agent_run", mode="local", language="none",
        backend="builtin-supervisor", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        request = RunReadRequest(run_id)
        result = read_agent_run(request, WorkflowContext.for_mcp(admission, effects))
        return {**result, "mcp_admission": admission.summary()}
    except Exception as exc:
        return _agent_error(exc)


def resume_agent_run(run_id: str) -> dict[str, Any]:
    """Resume between recorded actions; never replay an uncertain action."""
    effects = (
        "workspace_read", "external_execution", "evidence_publication",
        "service_state_read", "service_state_write")
    admission = authorize_mcp_invocation(
        "resume_agent_run", mode="resume", language="none",
        backend="builtin-supervisor", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        principal = _agent_principal()
        supervisor = _configured_agent_supervisor(admission, create_state=False)
        record = supervisor.resume(run_id, principal)
        return _agent_response(record, admission)
    except Exception as exc:
        return _agent_error(exc)


def cancel_agent_run(run_id: str) -> dict[str, Any]:
    """Cancel a supervised run without granting execution or trust authority."""
    effects = (
        "service_state_read", "service_state_write", "evidence_publication")
    admission = authorize_mcp_invocation(
        "cancel_agent_run", mode="cancel", language="none",
        backend="builtin-supervisor", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        principal = _agent_principal()
        supervisor = _configured_agent_supervisor(admission, create_state=False)
        record = supervisor.cancel(run_id, principal)
        return _agent_response(record, admission)
    except Exception as exc:
        return _agent_error(exc)


def get_approval_request(request_id: str) -> dict[str, Any]:
    """Read approval state without acquiring protected signing authority."""
    effects = ("service_state_read",)
    admission = authorize_mcp_invocation(
        "get_approval_request", mode="status", language="none",
        backend="protected-signer-v1", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        require_mcp_effect(admission, "service_state_read")
        result = _configured_approval_service(
            require_signer=False).status(request_id)
        result["mcp_admission"] = admission.summary()
        return result
    except ApprovalError as exc:
        return {**exc.as_dict(), "mcp_admission": admission.summary()}
    except (OSError, ValueError) as exc:
        return {
            "status": "APPROVAL_SERVICE_UNAVAILABLE", "claim": "NO_PROOF",
            "request_satisfied": False, "message": str(exc),
            "mcp_admission": admission.summary(),
        }


def complete_refactor_signing(request_id: str) -> dict[str, Any]:
    """Execute an authenticated approval through the protected signer."""
    effects = ("service_state_read", "service_state_write", "protected_signing")
    admission = authorize_mcp_invocation(
        "complete_refactor_signing", mode="complete", language="none",
        backend="protected-signer-v1", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        for effect in effects:
            require_mcp_effect(admission, effect)
        result = _configured_approval_service(
            require_signer=True).execute(request_id)
        result["mcp_admission"] = admission.summary()
        return result
    except ApprovalError as exc:
        return {**exc.as_dict(), "mcp_admission": admission.summary()}
    except (OSError, ValueError) as exc:
        return {
            "status": "APPROVAL_SERVICE_UNAVAILABLE", "claim": "NO_PROOF",
            "request_satisfied": False, "message": str(exc),
            "mcp_admission": admission.summary(),
        }


def _domain_promotion_operation(tool: str, mode: str, effects: tuple[str, ...], **arguments) -> dict[str, Any]:
    from pipeline.domain_promotion_approval import configured_service
    admission = authorize_mcp_invocation(tool, mode=mode, language="model",
        backend="protected-domain-publisher-v1", effects=effects)
    if not admission.admitted:
        return admission.rejection()
    try:
        for effect in effects:
            require_mcp_effect(admission, effect)
        if mode == "request":
            for field in ("candidate", "validation"):
                path = arguments[field]
                if any(parent.is_symlink() for parent in (path, *path.parents)):
                    raise ValueError("promotion inputs must not follow symlinks")
                arguments[field] = _workspace_path(str(path))
        service = configured_service(publisher=mode == "complete")
        if mode == "request":
            result = service.request_promotion(**arguments,
                admission_profile_sha256=admission.summary()["profile_sha256"])
        elif mode == "status":
            result = service.status(arguments["request_id"])
        else:
            result = service.execute(arguments["request_id"])
        return {**result, "mcp_admission": admission.summary()}
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        return {"status": getattr(exc, "code", "PROMOTION_SERVICE_UNAVAILABLE"),
            "claim": "NO_PROOF", "request_satisfied": False, "message": str(exc),
            "mcp_admission": admission.summary()}


def request_domain_promotion(name: str, candidate: str, validation_evidence: str,
                             replace_reviewed_domain: bool = False,
                             sign: bool = False, ttl_seconds: int = 900) -> dict[str, Any]:
    """Prepare a V2 promotion for external human review; never approve it."""
    return _domain_promotion_operation("request_domain_promotion", "request",
        ("workspace_read", "service_state_read", "service_state_write"), name=name,
        candidate=Path(candidate).absolute(), validation=Path(validation_evidence).absolute(),
        replace=replace_reviewed_domain, sign=sign, ttl_seconds=ttl_seconds)


def get_domain_promotion(request_id: str) -> dict[str, Any]:
    """Inspect a V2 promotion request or authenticated publication receipt."""
    return _domain_promotion_operation("get_domain_promotion", "status",
        ("service_state_read",), request_id=request_id)


def complete_domain_promotion(request_id: str) -> dict[str, Any]:
    """Ask the operator helper to execute an already authenticated decision."""
    return _domain_promotion_operation("complete_domain_promotion", "complete",
        ("service_state_read", "service_state_write", "protected_publication", "protected_signing"),
        request_id=request_id)


def _domain_session_operation(tool: str, mode: str, **arguments) -> dict[str, Any]:
    from pipeline.domain_sessions import configured_service
    effects = ("service_state_read",) if mode == "status" else ("service_state_read", "service_state_write")
    if mode in {"start", "finalize"}: effects += ("provider_access",)
    if mode == "finalize": effects += ("workspace_read", "workspace_write_new")
    try:
        provider = arguments.get("provider")
        service = None
        if mode == "finalize":
            read_admission = authorize_mcp_invocation("get_domain_session", mode="status", language="model",
                backend="domain-session-v2", effects=("service_state_read",))
            if not read_admission.admitted: return read_admission.rejection()
            require_mcp_effect(read_admission, "service_state_read")
            service = configured_service(_designated_mcp_output_root())
            provider = service.get(arguments["session_id"])["provider"]
        admission = authorize_mcp_invocation(tool, mode=mode, language="model",
            backend="domain-session-v2", provider=provider, effects=effects)
        if not admission.admitted: return admission.rejection()
        for effect in effects: require_mcp_effect(admission, effect)
        if service is None: service = configured_service(_designated_mcp_output_root())
        if mode == "start": result = service.start(**arguments)
        elif mode == "status": result = service.get(**arguments)
        elif mode == "continue": result = service.continue_session(**arguments)
        else: result = service.finalize(**arguments, admission=admission)
        return {**result, "mcp_admission": admission.summary()}
    except (ValueError, OSError, RuntimeError, RecursionError) as exc:
        return {"status": getattr(exc, "code", "DOMAIN_SESSION_FAILED"),
                "claim": "NO_PROOF", "request_satisfied": False, "message": str(exc)}


def start_domain_session(idea: str, provider: str = "ollama", model: str | None = None) -> dict[str, Any]:
    """Elicit bounded questions for a resumable, unreviewed V2 domain candidate."""
    return _domain_session_operation("start_domain_session", "start", idea=idea, provider=provider, model=model)


def get_domain_session(session_id: str) -> dict[str, Any]:
    """Inspect a principal-owned domain session without invoking a provider."""
    return _domain_session_operation("get_domain_session", "status", session_id=session_id)


def continue_domain_session(session_id: str, answers: dict[str, str], expected_revision: int) -> dict[str, Any]:
    """Save caller-supplied answers against the exact inspected session revision."""
    return _domain_session_operation("continue_domain_session", "continue", session_id=session_id,
                                     answers=answers, expected_revision=expected_revision)


def finalize_domain_candidate(session_id: str, expected_revision: int) -> dict[str, Any]:
    """Compile and publish an immutable unreviewed candidate; validation is separate."""
    return _domain_session_operation("finalize_domain_candidate", "finalize", session_id=session_id,
                                     expected_revision=expected_revision)


def doctor_environment() -> dict[str, Any]:
    """Report hash-bound judge readiness without minting evidence."""
    from pipeline.doctor import inspect_environment
    report = inspect_environment()
    report["judge_manifest"] = {
        item["name"]: item for item in report["capabilities"]}
    return report


def _strict_dispatch_guard(tool: Callable[..., dict[str, Any]]):
    """Reject undeclared MCP routes before their workflow imports or dispatches."""
    @wraps(tool)
    def guarded(*args, **kwargs):
        if _strict_mcp_isolation_enabled():
            return _isolation_unsupported(tool.__name__)
        return tool(*args, **kwargs)
    return guarded


def _install_strict_dispatch_guards() -> None:
    """Apply the registry policy to direct calls as well as server registration.

    FastMCP's default catalogue contains only supported routes, but keeping the
    call boundary guarded prevents an adapter or future registration path from
    reaching an undeclared backend indirectly.
    """
    from pipeline.capability_registry import mcp_capabilities

    for capability in mcp_capabilities():
        if capability.mcp_isolation != "unsupported":
            continue
        name = capability.mcp_tool or ""
        tool = globals().get(name)
        if not callable(tool):
            raise RuntimeError(f"registered MCP binding is missing: {name}")
        globals()[name] = _strict_dispatch_guard(tool)


_install_strict_dispatch_guards()


def create_server():
    if FastMCP is None:
        raise RuntimeError("MCP SDK is not installed; install with: pip install 'formalspecgen[mcp]'")
    server = FastMCP("FormalSpecGen")
    from pipeline.capability_registry import mcp_capabilities
    for capability in mcp_capabilities(
            strict_isolation=_strict_mcp_isolation_enabled()):
        tool = globals().get(capability.mcp_tool or "")
        if not callable(tool):
            raise RuntimeError(f"registered MCP binding is missing: {capability.mcp_tool}")
        server.tool()(tool)
    return server


if __name__ == "__main__":
    create_server().run()
