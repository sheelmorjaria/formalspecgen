# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Application services used by terminal and MCP transport adapters."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from . import code_documentation, java_inspection
from .isolated_verification import (
    IsolatedVerificationResult,
    execute_isolated_verification,
)
from .verification_policy import decide_result, decide_verification
from .verify import VerificationExecutionResult, verify_files_detailed
from .workflow_contracts import (
    ApplyRefactorWorkflowRequest,
    CodebaseAnalysisWorkflowRequest,
    DocumentationWorkflowRequest,
    InspectionWorkflowRequest,
    RefactorWorkflowRequest,
    TraceabilityWorkflowRequest,
    VerificationWorkflowRequest,
    WorkflowContext,
)


@dataclass(frozen=True)
class VerificationServiceResult:
    payload: dict[str, Any]
    backend_result: Any


@dataclass(frozen=True)
class DocumentationServiceResult:
    payload: dict[str, Any]
    bundle: code_documentation.DocumentationBundle | None


@dataclass(frozen=True)
class CodebaseAnalysisServiceResult:
    """Prepared analysis artifacts separated by their publication scope."""

    payload: dict[str, Any]
    extraction_artifacts: dict[str, bytes]
    candidate_artifacts: dict[str, bytes]
    architecture_artifact: tuple[str, str] | None = None
    domain_artifacts: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class TraceabilityServiceResult:
    """Prepared deterministic matrix awaiting controlled publication."""

    payload: dict[str, Any]
    markdown: bytes


def bind_traceability_publication(
        service: TraceabilityServiceResult,
        published: Mapping[str, Mapping[str, Any]],
        artifact_key: str) -> dict[str, Any]:
    """Bind a prepared matrix to the path returned by its publisher."""
    try:
        path = published[artifact_key]["path"]
    except (KeyError, TypeError) as exc:
        raise ValueError(
            "traceability publication omitted the prepared matrix") from exc
    if not isinstance(path, str) or not path:
        raise ValueError("traceability publication returned no matrix path")
    return {**service.payload, "matrix_file": path}


@dataclass(frozen=True)
class RefactorServiceResult:
    payload: dict[str, Any]
    stages: tuple[dict[str, Any], ...]
    inputs: dict[str, Any]


@dataclass(frozen=True)
class ApplyRefactorServiceResult:
    """Prepared candidate plus the preservation evidence for that candidate."""

    payload: dict[str, Any]
    stages: tuple[dict[str, Any], ...]
    inputs: dict[str, Any]
    artifacts: dict[str, bytes]
    multifile: bool


@dataclass(frozen=True)
class _CapturedRefactorSource:
    """One source read exactly once before hashing and private snapshotting."""

    path: Path
    content: bytes


_ANALYSIS_SUFFIXES = frozenset({
    ".java", ".rs", ".c", ".h", ".cpp", ".cc", ".cxx", ".ll",
})
_ANALYSIS_SOURCE_REFERENCE_KEYS = frozenset({
    "file", "source", "source_file", "source_path",
})
_TRACEABILITY_SOURCE_SUFFIXES = frozenset({
    ".java", ".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".py",
})


def bind_codebase_analysis_publication(
        service: CodebaseAnalysisServiceResult,
        published: Mapping[str, Mapping[str, Any]],
        artifact_keys: Mapping[tuple[str, str], str]) -> dict[str, Any]:
    """Resolve logical analysis artifacts from an authoritative publication.

    Preparation deliberately does not claim that a requested destination is a
    published artifact.  Both interfaces call this only after the no-replace
    publisher returns the actual path and digest for every prepared artifact.
    """
    result = dict(service.payload)

    def published_path(reference: tuple[str, str]) -> str:
        try:
            key = artifact_keys[reference]
            metadata = published[key]
            path = metadata["path"]
        except (KeyError, TypeError) as exc:
            raise ValueError(
                f"analysis publication omitted prepared artifact {reference!r}") from exc
        if not isinstance(path, str) or not path:
            raise ValueError(
                f"analysis publication returned no path for {reference!r}")
        return path

    result["architecture"] = (
        published_path(service.architecture_artifact)
        if service.architecture_artifact is not None else None)
    result["domains"] = [
        published_path(reference) for reference in service.domain_artifacts]
    return result


def run_codebase_analysis(
        request: CodebaseAnalysisWorkflowRequest,
        context: WorkflowContext) -> CodebaseAnalysisServiceResult:
    """Capture a bounded tree once and extract only inside private staging.

    The legacy extractor remains the semantic implementation, but it receives
    neither the live source tree nor caller-selected output paths.  Adapters
    publish the returned bytes through their controlled publication policy.
    """
    from .codebase_analysis import analyze_codebase

    root = context.resolve_input(request.target_dir)
    if not root.is_dir():
        return CodebaseAnalysisServiceResult({
            "status": "FAIL", "claim": "NO_PROOF",
            "request_satisfied": False, "code": "input_unavailable",
            "message": f"not a source directory: {root}",
        }, {}, {})

    max_bytes = context.resource_budget.get("max_input_bytes")
    max_files = context.resource_budget.get("max_input_files")
    max_entries = context.resource_budget.get("max_traversal_entries")
    max_depth = context.resource_budget.get("max_traversal_depth")
    captured: list[tuple[Path, bytes]] = []
    visited_entries = 0
    total_bytes = 0

    def walk(directory_fd: int, relative: Path, depth: int) -> None:
        nonlocal visited_entries, total_bytes
        if max_depth is not None and depth > max_depth:
            raise ValueError(
                f"INPUT_TRAVERSAL_LIMIT_EXCEEDED: depth exceeds {max_depth}")
        try:
            with os.scandir(directory_fd) as iterator:
                entries = []
                for entry in iterator:
                    entries.append(entry)
                    if max_entries is not None and \
                            visited_entries + len(entries) > max_entries:
                        raise ValueError(
                            "INPUT_TRAVERSAL_LIMIT_EXCEEDED: source tree has too many entries")
                entries.sort(key=lambda item: item.name)
                visited_entries += len(entries)
        except OSError as exc:
            raise ValueError(f"input_unavailable: {exc}") from exc
        for entry in entries:
            child_relative = relative / entry.name
            if entry.is_symlink():
                raise ValueError(
                    f"INPUT_SYMLINK_REJECTED: {child_relative.as_posix()}")
            if entry.is_dir(follow_symlinks=False):
                try:
                    child_fd = os.open(
                        entry.name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=directory_fd)
                except OSError as exc:
                    raise ValueError(f"input_unavailable: {exc}") from exc
                try:
                    walk(child_fd, child_relative, depth + 1)
                finally:
                    os.close(child_fd)
                continue
            if not entry.is_file(follow_symlinks=False) or \
                    Path(entry.name).suffix.lower() not in _ANALYSIS_SUFFIXES:
                continue
            if max_files is not None and len(captured) >= max_files:
                raise ValueError(
                    f"INPUT_FILE_LIMIT_EXCEEDED: source set exceeds {max_files} files")
            remaining = None if max_bytes is None else max_bytes - total_bytes
            if remaining is not None and remaining < 0:
                raise ValueError("INPUT_LIMIT_EXCEEDED: source set is oversized")
            try:
                descriptor = os.open(
                    entry.name, os.O_RDONLY | os.O_NOFOLLOW,
                    dir_fd=directory_fd)
                with os.fdopen(descriptor, "rb") as handle:
                    content = handle.read(-1 if remaining is None else remaining + 1)
            except OSError as exc:
                raise ValueError(f"input_unavailable: {exc}") from exc
            if remaining is not None and len(content) > remaining:
                raise ValueError(
                    f"INPUT_LIMIT_EXCEEDED: sources exceed {max_bytes} bytes")
            total_bytes += len(content)
            captured.append((child_relative, content))

    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError(f"input_unavailable: {exc}") from exc
    try:
        walk(root_fd, Path(), 0)
    finally:
        os.close(root_fd)
    manifest = [{
        "path": relative.as_posix(), "size": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    } for relative, content in captured]
    manifest_digest = hashlib.sha256(json.dumps(
        manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    with tempfile.TemporaryDirectory(prefix="formalspecgen-analysis-") as directory:
        private = Path(directory)
        snapshot = private / "source"
        extraction = private / "extracted"
        project = private / "project"
        snapshot.mkdir()
        for relative, content in captured:
            destination = snapshot / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        legacy = analyze_codebase(snapshot, extraction, project)

        # The extractor sees only the private snapshot. Normalize structured
        # source references while the snapshot-to-input mapping is available,
        # before the artifact bytes are hashed or published. This intentionally
        # visits named source-reference fields instead of replacing arbitrary
        # strings in generated documents.
        legacy = _normalize_analysis_source_references(legacy, snapshot, root)

        extraction_artifacts = _capture_analysis_artifacts(
            extraction, context, "analysis extraction")
        extraction_artifacts = {
            name: _normalize_analysis_artifact(
                name, content, snapshot=snapshot, input_root=root)
            for name, content in extraction_artifacts.items()
        }
        result_limit = context.resource_budget.get("max_result_bytes")
        extraction_size = sum(
            len(content) for content in extraction_artifacts.values())
        if result_limit is not None and extraction_size > result_limit:
            raise ValueError(
                "RESULT_LIMIT_EXCEEDED: analysis extraction is oversized")
        remaining_result = (None if result_limit is None
                            else result_limit - extraction_size)
        candidate_root = project / "domains" / "candidates"
        candidate_artifacts = _capture_analysis_artifacts(
            candidate_root, context, "analysis candidates",
            max_bytes=remaining_result)

        def artifact_reference(value: str) -> tuple[str, str]:
            path = Path(value)
            try:
                relative = path.relative_to(extraction)
                return "extraction", relative.as_posix()
            except ValueError:
                pass
            try:
                relative = path.relative_to(candidate_root)
                return "candidate", relative.as_posix()
            except ValueError as exc:
                raise ValueError(
                    "analysis extractor returned an artifact outside private staging"
                ) from exc

        architecture_value = legacy.get("architecture")
        architecture_artifact = (
            artifact_reference(str(architecture_value))
            if architecture_value is not None else None)
        domain_artifacts = tuple(
            artifact_reference(str(value)) for value in legacy.get("domains", []))
        payload = {
            **legacy,
            "claim": "UNREVIEWED_EXTRACTION_CANDIDATE",
            "request_satisfied": legacy.get("status") == "EXTRACTED",
            # Requested locations are not published references. Adapters
            # replace these logical placeholders from publication metadata.
            "architecture": None,
            "domains": [],
            "requested_destinations": {
                "out_dir": str(request.out_dir),
                "project_root": str(request.project_root),
            },
            "input_snapshot": {
                "root": str(root), "file_count": len(captured),
                "total_bytes": total_bytes, "files": manifest,
                "manifest_sha256": manifest_digest,
            },
            "review_status": "unreviewed",
            "limitations": [
                "extracted models require human review",
                "no source behavior or correctness proof is claimed",
            ],
        }
    return CodebaseAnalysisServiceResult(
        payload, extraction_artifacts, candidate_artifacts,
        architecture_artifact, domain_artifacts)


def _normalize_analysis_source_references(
        value: Any, snapshot: Path, input_root: Path, *,
        field_name: str | None = None) -> Any:
    """Map structured private-snapshot references to captured input paths."""
    if isinstance(value, dict):
        return {
            key: _normalize_analysis_source_references(
                item, snapshot, input_root, field_name=str(key))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _normalize_analysis_source_references(
                item, snapshot, input_root, field_name=field_name)
            for item in value
        ]
    if isinstance(value, str) and field_name in _ANALYSIS_SOURCE_REFERENCE_KEYS:
        try:
            relative = Path(value).relative_to(snapshot)
        except ValueError:
            return value
        return str(input_root / relative)
    return value


def _normalize_analysis_artifact(
        name: str, content: bytes, *, snapshot: Path, input_root: Path) -> bytes:
    """Normalize structured source references before hashing artifact bytes."""
    if Path(name).suffix.lower() != ".json":
        return content
    try:
        structured = json.loads(content)
    except (UnicodeError, json.JSONDecodeError):
        return content
    normalized = _normalize_analysis_source_references(
        structured, snapshot, input_root)
    return (json.dumps(normalized, indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8")


def _capture_analysis_artifacts(
        root: Path, context: WorkflowContext, label: str, *,
        max_bytes: int | None = None) -> dict[str, bytes]:
    if not root.exists():
        return {}
    artifacts: dict[str, bytes] = {}
    total = 0
    limit = (context.resource_budget.get("max_result_bytes")
             if max_bytes is None else max_bytes)
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"unsafe symlink in {label}")
        if not path.is_file():
            continue
        remaining = None if limit is None else limit - total
        with path.open("rb") as handle:
            content = handle.read(-1 if remaining is None else remaining + 1)
        if remaining is not None and len(content) > remaining:
            raise ValueError(f"RESULT_LIMIT_EXCEEDED: {label} is oversized")
        total += len(content)
        artifacts[path.relative_to(root).as_posix()] = content
    return artifacts


def run_traceability_generation(
        request: TraceabilityWorkflowRequest,
        context: WorkflowContext) -> TraceabilityServiceResult:
    """Capture all inputs once and generate a no-proof matrix privately."""
    from .traceability import generate_traceability_matrix, render_matrix_markdown

    domain = context.resolve_input(request.domain)
    source = context.resolve_input(request.source)
    requirements = context.resolve_input(request.requirements)
    if not domain.is_file():
        raise ValueError("TRACEABILITY_INPUT_INVALID: domain must be a file")
    if not requirements.is_file():
        raise ValueError(
            "TRACEABILITY_INPUT_INVALID: requirements must be a file")
    if not (source.is_file() or source.is_dir()):
        raise ValueError(
            "TRACEABILITY_INPUT_INVALID: source must be a file or directory")
    source_is_file = source.is_file()

    def open_input(path: Path, flags: int) -> int:
        """Open each component under the checked root without following links."""
        relative = path.relative_to(context.workspace_root)
        descriptor = os.open(
            context.workspace_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for component in relative.parts[:-1]:
                child = os.open(
                    component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
            if not relative.parts:
                return os.dup(descriptor)
            return os.open(relative.name, flags | os.O_NOFOLLOW, dir_fd=descriptor)
        finally:
            os.close(descriptor)

    max_bytes = context.resource_budget.get("max_input_bytes")
    max_files = context.resource_budget.get("max_input_files")
    max_entries = context.resource_budget.get("max_traversal_entries")
    max_depth = context.resource_budget.get("max_traversal_depth")
    captured: list[tuple[str, Path, bytes]] = []
    total_bytes = 0
    visited_entries = 0

    def capture(
            path: Path, role: str, relative: Path, *,
            directory_fd: int | None = None) -> None:
        nonlocal total_bytes
        if max_files is not None and len(captured) >= max_files:
            raise ValueError(
                f"INPUT_FILE_LIMIT_EXCEEDED: traceability inputs exceed "
                f"{max_files} files")
        remaining = None if max_bytes is None else max_bytes - total_bytes
        if remaining is not None and remaining < 0:
            raise ValueError(
                "INPUT_LIMIT_EXCEEDED: traceability inputs are oversized")
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            descriptor = (os.open(path.name, flags, dir_fd=directory_fd)
                          if directory_fd is not None else open_input(path, flags))
            with os.fdopen(descriptor, "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise ValueError("TRACEABILITY_INPUT_INVALID: expected regular file")
                content = handle.read(
                    -1 if remaining is None else remaining + 1)
        except OSError as exc:
            raise ValueError(f"input_unavailable: {exc}") from exc
        if remaining is not None and len(content) > remaining:
            raise ValueError(
                f"INPUT_LIMIT_EXCEEDED: traceability inputs exceed "
                f"{max_bytes} bytes")
        total_bytes += len(content)
        content.decode("utf-8")  # No silent omission of unreadable source content.
        captured.append((role, relative, content))

    capture(domain, "domain", Path(domain.name))
    capture(requirements, "requirements", Path(requirements.name))

    if source_is_file:
        capture(source, "source", Path(source.name))
    else:
        try:
            root_fd = open_input(source, os.O_RDONLY | os.O_DIRECTORY)
        except OSError as exc:
            raise ValueError(f"input_unavailable: {exc}") from exc

        def walk(directory_fd: int, relative: Path, depth: int) -> None:
            nonlocal visited_entries
            if max_depth is not None and depth > max_depth:
                raise ValueError(
                    f"INPUT_TRAVERSAL_LIMIT_EXCEEDED: depth exceeds {max_depth}")
            try:
                with os.scandir(directory_fd) as iterator:
                    entries = []
                    for entry in iterator:
                        entries.append(entry)
                        if max_entries is not None and \
                                visited_entries + len(entries) > max_entries:
                            raise ValueError(
                                "INPUT_TRAVERSAL_LIMIT_EXCEEDED: source tree "
                                "has too many entries")
                    entries.sort(key=lambda item: item.name)
                    visited_entries += len(entries)
            except OSError as exc:
                raise ValueError(f"input_unavailable: {exc}") from exc
            for entry in entries:
                child_relative = relative / entry.name
                if entry.is_symlink():
                    raise ValueError(
                        f"INPUT_SYMLINK_REJECTED: {child_relative.as_posix()}")
                if entry.is_dir(follow_symlinks=False):
                    try:
                        child_fd = os.open(
                            entry.name,
                            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory_fd)
                    except OSError as exc:
                        raise ValueError(f"input_unavailable: {exc}") from exc
                    try:
                        walk(child_fd, child_relative, depth + 1)
                    finally:
                        os.close(child_fd)
                    continue
                if not entry.is_file(follow_symlinks=False) or \
                        Path(entry.name).suffix.lower() not in \
                        _TRACEABILITY_SOURCE_SUFFIXES:
                    continue
                capture(
                    Path(entry.name), "source", child_relative,
                    directory_fd=directory_fd)

        try:
            walk(root_fd, Path(), 0)
        finally:
            os.close(root_fd)

    manifest = [{
        "role": role,
        "path": relative.as_posix(),
        "size": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    } for role, relative, content in captured]
    manifest_digest = hashlib.sha256(json.dumps(
        manifest, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()

    with tempfile.TemporaryDirectory(
            prefix="formalspecgen-traceability-") as directory:
        private = Path(directory)
        staged_domain = private / "domain" / domain.name
        staged_requirements = private / "requirements" / requirements.name
        staged_source_root = private / "source"
        staged_domain.parent.mkdir(parents=True)
        staged_requirements.parent.mkdir(parents=True)
        staged_source_root.mkdir(parents=True)
        source_count = 0
        staged_source: Path | None = None
        for role, relative, content in captured:
            if role == "domain":
                destination = staged_domain
            elif role == "requirements":
                destination = staged_requirements
            else:
                destination = staged_source_root / relative
                source_count += 1
                if source_is_file:
                    staged_source = destination
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        if not source_is_file:
            staged_source = staged_source_root
        assert staged_source is not None
        matrix = generate_traceability_matrix(
            staged_domain, staged_source, staged_requirements,
            max_matching_steps=context.resource_budget.get("max_matching_steps"))
        if matrix.get("coverage", {}).get("total", 0) == 0:
            raise ValueError(
                "REQUIREMENTS_FORMAT_INVALID: no REQ-### requirements found")
        source_digests = {
            item["path"]: item["sha256"] for item in manifest
            if item["role"] == "source"}
        for row in matrix["rows"]:
            row["source_sha256"] = source_digests.get(row.get("source"))
        markdown = render_matrix_markdown(matrix).encode("utf-8")

    max_result = context.resource_budget.get("max_result_bytes")
    if max_result is not None and len(markdown) > max_result:
        raise ValueError(
            "RESULT_LIMIT_EXCEEDED: traceability matrix is oversized")
    payload = {
        "status": "TRACEABILITY_GENERATED",
        "claim": "NO_PROOF",
        "request_satisfied": True,
        **matrix,
        "matrix_file": None,
        "input_snapshot": {
            "file_count": len(captured),
            "source_file_count": source_count,
            "total_bytes": total_bytes,
            "files": manifest,
            "manifest_sha256": manifest_digest,
            "domain": str(domain),
            "source": str(source),
            "requirements": str(requirements),
        },
        "limitations": [
            "trace links use deterministic field and numeric-bound matching",
            "mapped requirements are not proved by this workflow",
            "unmapped requirements require manual review",
        ],
    }
    return TraceabilityServiceResult(payload, markdown)


def run_java_verification(
        request: VerificationWorkflowRequest, context: WorkflowContext,
        execute: Callable[[Path, str], Any]) -> VerificationServiceResult:
    """Run and interpret one Java verification through an injected backend.

    The backend adapter decides how the tool is executed; the shared service
    owns request interpretation, effect checks and verdict construction.
    """
    if request.language not in {"java", "jml"}:
        raise ValueError("Java verification service requires Java/JML input")
    source = context.resolve_input(request.source, must_exist=False)
    context.require("external_execution")
    backend_result = execute(source, request.mode)
    if isinstance(backend_result, tuple):
        exit_code, output = backend_result
    else:
        exit_code = int(backend_result.exit_code)
        output = str(backend_result.output)
    payload = {
        **decide_verification(
            tool="openjml", mode=request.mode,
            exit_code=int(exit_code), output=str(output),
            workspace_root=context.workspace_root),
        "exit_code": int(exit_code),
        "mode": request.mode,
        "language": "java",
        "source": str(source),
        "output": str(output),
    }
    return VerificationServiceResult(payload, backend_result)


def run_verification(
        request: VerificationWorkflowRequest, context: WorkflowContext,
        *, execute: Callable[..., IsolatedVerificationResult] | None = None
        ) -> VerificationServiceResult:
    """Execute and interpret every supported verification route uniformly."""
    source = context.resolve_input(request.source, must_exist=False)
    if request.language not in {"java", "jml", "rust", "c", "cpp"}:
        payload = {
            "status": "UNSUPPORTED_LANGUAGE", "exit_code": 2,
            "claim": "NO_PROOF", "request_satisfied": False,
            "message": f"unsupported source language: {request.language}",
        }
        return VerificationServiceResult(
            payload, IsolatedVerificationResult(payload))
    if request.language in {"c", "cpp"} and request.mode != "esc":
        payload = {
            "status": "UNSUPPORTED_MODE", "exit_code": 2,
            "claim": "NO_PROOF", "request_satisfied": False,
            "language": request.language,
            "message": f"{request.language} verification supports only esc mode",
        }
        return VerificationServiceResult(
            payload, IsolatedVerificationResult(payload))
    context.require("external_execution")
    backend_result = (execute or execute_isolated_verification)(
        source, mode=request.mode, backend=request.backend)
    raw = dict(backend_result.payload)
    tool = request.effective_backend
    decision = decide_result(raw, tool=tool, mode=request.mode,
                             workspace_root=context.workspace_root)
    payload = {
        **raw, **decision,
        "exit_code": backend_result.exit_code,
        "mode": request.mode,
        "language": request.language,
        "source": str(source),
        "output": backend_result.output,
        "execution": (backend_result.observation.as_dict()
                      if backend_result.observation else None),
        "execution_stages": [item.as_dict() for item in backend_result.observations],
    }
    return VerificationServiceResult(payload, backend_result)


def run_java_inspection(
        request: InspectionWorkflowRequest,
        context: WorkflowContext) -> dict[str, Any]:
    """Inspect one Java source after enforcing the shared read boundary."""
    if request.language not in {"java", "jml"}:
        return {
            "status": "UNSUPPORTED_LANGUAGE", "claim": "NO_PROOF",
            "request_satisfied": False,
            "message": f"inspection does not support {request.language}",
        }
    source = context.resolve_input(request.source)
    limit = context.resource_budget.get("max_input_bytes")
    try:
        with source.open("rb") as handle:
            encoded = handle.read(limit + 1 if limit is not None else -1)
    except OSError as exc:
        return {
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "source_unavailable", "message": str(exc),
        }
    if limit is not None and len(encoded) > limit:
        return {
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "INPUT_LIMIT_EXCEEDED",
            "message": f"source exceeds the inspection limit of {limit} bytes",
        }
    try:
        text = encoded.decode("utf-8")
    except UnicodeError:
        return {
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "source_unavailable", "message": "source is not valid UTF-8",
        }
    return java_inspection.inspect_java_source(text, source)


def run_documentation_preparation(
        request: DocumentationWorkflowRequest,
        context: WorkflowContext, *,
        resolve_model: Callable[[str, str | None], str] | None = None,
        generate: Callable[..., code_documentation.DocumentationNarrative] | None =
        None) -> DocumentationServiceResult:
    """Prepare documentation in memory through shared CLI/MCP semantics.

    Reading and provider disclosure are enforced here. Publication remains an
    adapter concern because CLI replacement behavior and strict MCP no-replace
    publication are deliberately different policies.
    """
    if request.language != "java":
        return DocumentationServiceResult({
            "status": "UNSUPPORTED_LANGUAGE", "claim": "NO_PROOF",
            "request_satisfied": False,
            "message": f"documentation does not support {request.language}",
        }, None)
    source = context.resolve_input(request.source)
    limit = context.resource_budget.get("max_input_bytes")
    try:
        with source.open("rb") as handle:
            encoded = handle.read(limit + 1 if limit is not None else -1)
    except OSError as exc:
        return DocumentationServiceResult({
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "input_unavailable", "message": str(exc),
        }, None)
    if limit is not None and len(encoded) > limit:
        return DocumentationServiceResult({
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "INPUT_LIMIT_EXCEEDED",
            "message": f"source exceeds the documentation limit of {limit} bytes",
        }, None)
    try:
        text = encoded.decode("utf-8")
    except UnicodeError:
        return DocumentationServiceResult({
            "status": "FAIL", "claim": "NO_PROOF",
            "code": "input_unavailable", "message": "source is not valid UTF-8",
        }, None)

    extraction = code_documentation.extract_documentation_model(source, text)
    if isinstance(extraction, dict):
        return DocumentationServiceResult(extraction, None)

    narrative = None
    narrative_source = "disabled"
    provider_observation = None
    if request.provider is not None:
        context.require("provider_access")
        selected_model = (resolve_model or (lambda _provider, value: value or ""))(
            request.provider, request.model)
        try:
            narrative_generator = generate or code_documentation.generate_narrative_strict
            generated = narrative_generator(
                extraction.payload, request.provider, selected_model or None)
        except Exception as exc:
            return DocumentationServiceResult({
                "status": "FAIL", "claim": "NO_PROOF",
                "code": "PROVIDER_FAILED", "message": str(exc),
                "provider": {
                    "status": "FAILED", "provider": request.provider,
                    "requested_model": request.model,
                    "selected_model": selected_model or None,
                    "fallback": False, "request_count": 1,
                },
            }, None)
        response_limit = context.resource_budget.get("max_provider_response_bytes")
        response_size = len(str(generated.content).encode("utf-8"))
        if response_limit is not None and response_size > response_limit:
            return DocumentationServiceResult({
                "status": "FAIL", "claim": "NO_PROOF",
                "code": "PROVIDER_RESULT_LIMIT_EXCEEDED",
                "message": "provider narrative exceeds the configured result limit",
            }, None)
        narrative = generated.content
        narrative_source = "provider"
        provider_observation = {
            "status": "COMPLETED", "provider": request.provider,
            "requested_model": request.model,
            "selected_model": selected_model or None,
            "used_model": generated.model,
            "usage": generated.usage,
            "fallback": False, "request_count": 1,
            "disclosed_source_sha256": extraction.digest,
        }

    bundle = code_documentation.build_documentation_bundle(
        extraction, source, narrative=narrative,
        narrative_source=narrative_source)
    payload = dict(bundle.result)
    if provider_observation is not None:
        payload["provider"] = provider_observation
    return DocumentationServiceResult(payload, bundle)


def run_refactor_verification(
        request: RefactorWorkflowRequest, context: WorkflowContext, *,
        execute_native: Callable[..., IsolatedVerificationResult] | None = None,
        execute_java: Callable[[tuple[Path, ...], str], VerificationExecutionResult] | None =
        None) -> RefactorServiceResult:
    """Compare and independently verify an immutable baseline/candidate pair.

    The semantic gate remains authoritative for contract and proof-trust
    preservation.  This service prepares byte-identical private copies, injects
    observation-preserving strict verifier adapters, and retains every stage for
    publication by the transport adapter.
    """
    baseline = context.resolve_input(request.baseline)
    refactored = context.resolve_input(request.refactored)
    inputs, baseline_files, refactored_files = _refactor_inputs(
        baseline, refactored, context)
    context.require("external_execution")
    stages: list[dict[str, Any]] = []
    native_executor = execute_native or execute_isolated_verification

    def java_executor(
            files: tuple[Path, ...], mode: str) -> VerificationExecutionResult:
        return (execute_java or (
            lambda values, selected: verify_files_detailed(values, mode=selected)
        ))(files, mode)

    def runner(stage: str, files: tuple[Path, ...], language: str) -> dict:
        if language == "java":
            result = _run_java_refactor_stage(
                files, java_executor, workspace_root=context.workspace_root)
        else:
            backend = "prusti" if language == "rust" else request.effective_backend
            detailed = native_executor(files[0], mode="esc", backend=backend)
            tool = {"rust": "prusti", "c": "frama-c", "cpp": "esbmc"}[language]
            result = {
                **decide_result(detailed.payload, tool=tool, mode="esc",
                                workspace_root=context.workspace_root),
                "execution": (
                    detailed.observation.as_dict() if detailed.observation else None),
                "execution_stages": [item.as_dict() for item in detailed.observations],
                "output": detailed.output,
            }
        stage_result = {"stage": stage, "language": language, **result}
        stages.append(stage_result)
        return result

    from .refactor_gate import (
        verify_contract_preserving_refactor,
        verify_multifile_contract_refactor,
    )
    with tempfile.TemporaryDirectory(prefix="formalspecgen-refactor-") as directory:
        root = Path(directory)
        prepared_baseline = _prepare_refactor_files(
            root / "baseline", baseline_files, baseline)
        prepared_refactored = _prepare_refactor_files(
            root / "refactored", refactored_files,
            refactored if refactored.is_file() else None)
        if refactored.is_dir():
            gate = verify_multifile_contract_refactor(
                prepared_baseline, root / "refactored", runner=runner)
        else:
            assert prepared_refactored is not None
            gate = verify_contract_preserving_refactor(
                prepared_baseline, prepared_refactored, runner=runner)

    success = gate.get("status") == "VERIFIED"
    payload = {
        **gate,
        "claim": gate.get("claim", "NO_PROOF") if success else "NO_PROOF",
        "request_satisfied": success,
        "language": request.language,
        "backend": request.effective_backend,
        "input_manifest": inputs,
        "verification_stages": stages,
        "approval": None,
    }
    return RefactorServiceResult(payload, tuple(stages), inputs)


_MULTIFILE_APPLY_PATTERNS = {
    "factory-method", "state", "decorator", "facade", "null-object", "strategy",
}


def run_apply_refactor(
        request: ApplyRefactorWorkflowRequest, context: WorkflowContext, *,
        execute_native: Callable[..., IsolatedVerificationResult] | None = None,
        execute_java: Callable[[tuple[Path, ...], str], VerificationExecutionResult] | None =
        None) -> ApplyRefactorServiceResult:
    """Prepare a deterministic candidate and prove preservation before publication.

    The source set is captured into private temporary storage before either the
    transformer or verifier sees it.  The returned artifact bytes are therefore
    the same bytes whose candidate digest and verification stages are reported;
    transport adapters decide where those bytes may be published.
    """
    source = context.resolve_input(request.source)
    inspection = (context.resolve_input(request.inspection)
                  if request.inspection is not None else None)
    context.require("external_execution")
    captured = _capture_apply_inputs(source, inspection, request, context)
    stages: tuple[dict[str, Any], ...] = ()
    artifacts: dict[str, bytes] = {}
    multifile = (request.language in {"java", "jml"} and
                 request.pattern in _MULTIFILE_APPLY_PATTERNS)

    with tempfile.TemporaryDirectory(prefix="formalspecgen-apply-refactor-") as value:
        root = Path(value)
        baseline_root = root / "baseline"
        baseline_root.mkdir()
        baseline_source: Path | None = None
        private_inspection: Path | None = None
        for item in captured:
            if item.path == inspection:
                private_inspection = root / "inspection.json"
                private_inspection.write_bytes(item.content)
                continue
            destination = baseline_root / item.path.name
            destination.write_bytes(item.content)
            if item.path == source:
                baseline_source = destination
        assert baseline_source is not None

        transformed = _apply_deterministic_transform(
            request, baseline_source, private_inspection)
        transform_details = {
            key: value for key, value in transformed.items()
            if key not in {"source", "files"}
        }
        inputs = {
            "transformation": _source_records(captured, context.workspace_root),
        }
        if transformed.get("status") != "TRANSFORMED":
            payload = {
                **transformed, "claim": "NO_PROOF", "request_satisfied": False,
                "language": request.language, "backend": request.effective_backend,
                "transformation": transform_details,
                "verification_stages": [], "candidate_publication": "NOT_ATTEMPTED",
            }
            return ApplyRefactorServiceResult(
                payload, stages, inputs, artifacts, multifile)

        candidate_root = root / "candidate"
        candidate_root.mkdir()
        if multifile:
            files = transformed.get("files")
            if not isinstance(files, dict) or not files:
                raise ValueError("multifile transformation produced no candidate files")
            candidate_values = {str(name): str(content) for name, content in files.items()}
            # The candidate directory is a complete private source set.  Keep
            # unchanged baseline collaborators byte-identical unless the
            # transformer deliberately emitted a replacement with that name.
            for item in captured:
                if item.path not in {source, inspection}:
                    candidate_values.setdefault(
                        item.path.name, item.content.decode("utf-8"))
            for name, content in candidate_values.items():
                safe_name = Path(str(name))
                if safe_name.name != str(name) or safe_name.suffix.lower() not in {
                        ".java", ".jml"}:
                    raise ValueError("transformation produced an unsafe candidate filename")
                encoded = str(content).encode("utf-8")
                (candidate_root / safe_name.name).write_bytes(encoded)
                artifacts[safe_name.name] = encoded
            candidate_for_gate = candidate_root
        else:
            content = transformed.get("source")
            if not isinstance(content, str):
                raise ValueError("single-file transformation produced no candidate source")
            encoded = content.encode("utf-8")
            candidate_file = candidate_root / baseline_source.name
            candidate_file.write_bytes(encoded)
            artifacts[baseline_source.name] = encoded
            candidate_for_gate = candidate_file

        result_limit = _refactor_resource_limit(context, "max_result_bytes")
        result_size = sum(len(value) for value in artifacts.values())
        if result_limit is not None and result_size > result_limit:
            raise ValueError(
                f"refactor candidate exceeds the configured limit of {result_limit} bytes")

        child = context.child(("workspace_read", "external_execution"))
        verification_context = WorkflowContext(
            child.interface, child.authority, root,
            child.required_effects, resource_budget=dict(child.resource_budget))
        verification_request = RefactorWorkflowRequest(
            str(baseline_source), str(candidate_for_gate))
        verification = run_refactor_verification(
            verification_request, verification_context,
            execute_native=execute_native, execute_java=execute_java)
        stages = verification.stages
        inputs["preservation"] = verification.inputs
        success = bool(verification.payload.get("request_satisfied", False))
        payload = {
            **verification.payload,
            "status": "VERIFIED" if success else "FAIL",
            "claim": verification.payload.get("claim", "NO_PROOF") if success
            else "NO_PROOF",
            "request_satisfied": success,
            "transformation": transform_details,
            "candidate_manifest": [
                {"path": name, "size": len(content),
                 "sha256": hashlib.sha256(content).hexdigest()}
                for name, content in sorted(artifacts.items())
            ],
            "candidate_publication": "PENDING",
            "automated_refactor_applied": True,
            "behavior_equivalence_proved": False,
            "refactor_verified": False,
        }
        return ApplyRefactorServiceResult(
            payload, stages, inputs, artifacts, multifile)


def _capture_apply_inputs(
        source: Path, inspection: Path | None,
        request: ApplyRefactorWorkflowRequest,
        context: WorkflowContext) -> tuple[_CapturedRefactorSource, ...]:
    byte_limit = _refactor_resource_limit(context, "max_input_bytes")
    file_limit = _refactor_resource_limit(context, "max_input_files")
    paths: list[Path] = [source]
    if request.language in {"java", "jml"} and \
            request.pattern in _MULTIFILE_APPLY_PATTERNS:
        collaborators = _bounded_refactor_sources(
            source.parent, suffixes={".java", ".jml"}, excluded={source},
            remaining=None if file_limit is None else file_limit - 1,
            label="baseline collaborator")
        paths.extend(collaborators)
    if inspection is not None:
        paths.append(inspection)
    if file_limit is not None and len(paths) > file_limit:
        raise ValueError(
            f"refactor inputs exceed the configured file limit of {file_limit}")
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise ValueError("apply-refactor inputs must be regular non-symlink files")
    captured, _ = _capture_refactor_sources(
        tuple(paths), remaining=byte_limit, configured_limit=byte_limit)
    return captured


def _apply_deterministic_transform(
        request: ApplyRefactorWorkflowRequest, source: Path,
        inspection: Path | None) -> dict[str, Any]:
    if request.language in {"java", "jml"}:
        assert inspection is not None
        from .deterministic_refactor import (
            extract_decorator_from_inspection,
            extract_facade_from_inspection,
            extract_factory_from_inspection,
            extract_method_from_inspection,
            extract_null_object_from_inspection,
            extract_state_from_inspection,
        )
        from .strategy_refactor import extract_strategy_from_inspection

        functions = {
            "extract-method": lambda: extract_method_from_inspection(
                source, inspection, request.method),
            "factory-method": lambda: extract_factory_from_inspection(
                source, inspection, request.method),
            "state": lambda: extract_state_from_inspection(
                source, inspection, request.method),
            "decorator": lambda: extract_decorator_from_inspection(source, inspection),
            "facade": lambda: extract_facade_from_inspection(source, inspection),
            "null-object": lambda: extract_null_object_from_inspection(
                source, inspection),
            "strategy": lambda: extract_strategy_from_inspection(
                source, inspection, request.method),
        }
        return functions[request.pattern]()
    with source.open("r", encoding="utf-8", newline="") as handle:
        text = handle.read()
    if request.language == "rust" and request.pattern == "strategy":
        from .rust_strategy_refactor import extract_strategy_rust
        return extract_strategy_rust(text, request.method)
    from .polyglot_extract_method import extract_method_polyglot
    return extract_method_polyglot(text, request.language, request.method)


def _run_java_refactor_stage(
        files: tuple[Path, ...],
        execute: Callable[[tuple[Path, ...], str], VerificationExecutionResult],
        *, workspace_root=None) -> dict[str, Any]:
    observations = []
    check = execute(files, "check")
    if check.observation is not None:
        observations.append(check.observation.as_dict())
    checked = decide_verification(
        tool="openjml", mode="check", exit_code=check.exit_code,
        output=check.output, workspace_root=workspace_root)
    if not checked["request_satisfied"]:
        return {
            "status": "FAIL", "gate": "check", "claim": "NO_PROOF",
            "request_satisfied": False, "tool_status": checked["status"],
            "output": check.output, "execution": observations[-1] if observations else None,
            "execution_stages": observations,
        }
    esc = execute(files, "esc")
    if esc.observation is not None:
        observations.append(esc.observation.as_dict())
    proved = decide_verification(
        tool="openjml", mode="esc", exit_code=esc.exit_code,
        output=esc.output, workspace_root=workspace_root)
    if not proved["request_satisfied"]:
        return {
            "status": "FAIL", "gate": "esc", "claim": "NO_PROOF",
            "request_satisfied": False, "tool_status": proved["status"],
            "output": esc.output, "execution": observations[-1] if observations else None,
            "execution_stages": observations,
        }
    return {
        "status": "VERIFIED", "gate": "esc",
        "claim": "DEDUCTIVE_PROOF", "request_satisfied": True,
        "tool_status": proved["status"], "output": esc.output,
        "execution": observations[-1] if observations else None,
        "execution_stages": observations,
    }


def _refactor_inputs(
        baseline: Path, refactored: Path,
        context: WorkflowContext) -> tuple[
            dict[str, Any], tuple[_CapturedRefactorSource, ...],
            tuple[_CapturedRefactorSource, ...]]:
    byte_limit = _refactor_resource_limit(context, "max_input_bytes")
    file_limit = _refactor_resource_limit(context, "max_input_files")
    if baseline.is_symlink() or refactored.is_symlink():
        raise ValueError("refactor inputs must not be symlinks")
    baseline_files = (baseline,)
    if refactored.is_dir():
        request_language = _language_for_path(baseline)
        if request_language not in {"java", "jml"}:
            raise ValueError("multifile refactoring supports Java/JML only")
        dependencies = _bounded_refactor_sources(
            baseline.parent, suffixes={".java"}, excluded={baseline},
            remaining=(None if file_limit is None else file_limit - 1),
            label="baseline collaborator")
        baseline_files = (baseline, *dependencies)
        refactored_files = _bounded_refactor_sources(
            refactored, suffixes={".java", ".jml"},
            excluded=set(),
            remaining=(None if file_limit is None
                       else file_limit - len(baseline_files)),
            label="refactored collaborator")
        if not refactored_files:
            raise ValueError("refactored directory contains no Java/JML sources")
    elif refactored.is_file():
        refactored_files = (refactored,)
    else:
        raise FileNotFoundError(str(refactored))
    all_files = (*baseline_files, *refactored_files)
    if file_limit is not None and len(all_files) > file_limit:
        raise ValueError(
            f"refactor inputs exceed the configured file limit of {file_limit}")
    if any(path.is_symlink() for path in all_files):
        raise ValueError("refactor source sets must not contain symlinks")
    captured_baseline, remaining = _capture_refactor_sources(
        baseline_files, remaining=byte_limit, configured_limit=byte_limit)
    captured_refactored, _ = _capture_refactor_sources(
        refactored_files, remaining=remaining, configured_limit=byte_limit)
    total = sum(len(source.content) for source in (
        *captured_baseline, *captured_refactored))
    return {
        "baseline": _source_records(captured_baseline, context.workspace_root),
        "refactored": _source_records(captured_refactored, context.workspace_root),
        "total_bytes": total, "total_files": len(all_files),
    }, captured_baseline, captured_refactored


def _refactor_resource_limit(
        context: WorkflowContext, name: str) -> int | None:
    value = context.resource_budget.get(name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _bounded_refactor_sources(
        directory: Path, *, suffixes: set[str], excluded: set[Path],
        remaining: int | None, label: str) -> tuple[Path, ...]:
    """Enumerate only as many collaborator sources as the request may retain."""
    if remaining is not None and remaining < 0:
        raise ValueError(
            f"refactor inputs exceed the configured file limit before {label} capture")
    sources: list[Path] = []
    with os.scandir(directory) as entries:
        for entry in entries:
            path = Path(entry.path)
            if path in excluded or path.suffix.lower() not in suffixes:
                continue
            if entry.is_symlink():
                raise ValueError("refactor source sets must not contain symlinks")
            if not entry.is_file(follow_symlinks=False):
                continue
            if remaining is not None and len(sources) >= remaining:
                raise ValueError(
                    "refactor inputs exceed the configured file limit while "
                    f"reading {label}s")
            sources.append(path)
    return tuple(sorted(sources))


def _capture_refactor_sources(
        paths: tuple[Path, ...], *, remaining: int | None,
        configured_limit: int | None) -> tuple[
            tuple[_CapturedRefactorSource, ...], int | None]:
    """Capture sources once without reading beyond the aggregate budget probe."""
    captured: list[_CapturedRefactorSource] = []
    for path in paths:
        if remaining is None:
            with path.open("rb") as handle:
                content = handle.read()
        else:
            maximum = remaining + 1
            chunks: list[bytes] = []
            observed = 0
            with path.open("rb") as handle:
                while observed < maximum:
                    chunk = handle.read(maximum - observed)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    observed += len(chunk)
            content = b"".join(chunks)
            if len(content) > remaining:
                raise ValueError(
                    "refactor inputs exceed the configured limit of "
                    f"{configured_limit} bytes")
            remaining -= len(content)
        captured.append(_CapturedRefactorSource(path, content))
    return tuple(captured), remaining


def _source_records(
        files: tuple[_CapturedRefactorSource, ...],
        workspace_root: Path) -> list[dict[str, Any]]:
    records = []
    for source in files:
        path, content = source.path, source.content
        try:
            logical = path.resolve().relative_to(workspace_root).as_posix()
        except ValueError:
            logical = path.name
        records.append({
            "path": logical, "name": path.name, "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        })
    return records


def _prepare_refactor_files(
        root: Path, files: tuple[_CapturedRefactorSource, ...],
        primary: Path | None) -> Path | None:
    root.mkdir(parents=True, exist_ok=False)
    prepared_primary = None
    for source in files:
        destination = root / source.path.name
        destination.write_bytes(source.content)
        if primary is not None and source.path == primary:
            prepared_primary = destination
    return prepared_primary


def _language_for_path(path: Path) -> str:
    return {
        ".java": "java", ".jml": "jml", ".rs": "rust", ".c": "c",
        ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    }.get(path.suffix.lower(), "")
