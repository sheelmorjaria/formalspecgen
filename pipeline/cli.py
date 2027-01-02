# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0

"""Terminal-native FormalSpecGen client over the local Python verification core."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import yaml
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import WordCompleter
from prompt_toolkit.history import FileHistory
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

if TYPE_CHECKING:
    from .workflow_contracts import ApplyRefactorWorkflowRequest

from . import __version__, config
from .cli_output import (CLIOutputError, result_export_path, run_machine_command,
                         write_json)
from .c_support import draft_acsl
from .canonical_contracts import (
    CanonicalContractConflict,
    canonical_contract,
)
from .canonical_draft import (
    canonical_draft_c,
    canonical_draft_cpp,
    canonical_draft_java,
    canonical_draft_rust,
)
from .domain_generator import (
    compile_domain_spec,
    compile_domain_spec_v2,
    elicit_domain_questions,
)
from .domain_v2 import DomainSpecV2
from .domain_v2_promotion import (
    candidate_sha256,
    promote_validated_candidate,
)
from .domain_v2_validation import validate_v2_candidate
from .elicit import augment_spec, extract_ambiguities
from .jml_io import class_name as java_class_name
from .isolated_verification import execute_isolated_verification
from .llm import LLMError, _chat_fn
from .orchestrator import run as draft_contract, run_implementation_loop
from .rust_support import draft_rust
from .scaffold_domain import DomainSpec, load_spec, scaffold_domain
from .system_design import design_system, design_system_staged
from .staged_architecture import UnifiedArchitecture
from .architecture_tla_renderer import render_unified_architecture
from .architecture_tlc_gate import validate_architecture_with_tlc
from .tla_backend import generate_and_check
from .validate import check_stub
from .v2_jml_serializer import render_reviewed_v2_file


SESSION_VERSION = 1
CLI_COMMAND_PLUGIN_ABI = "formalspecgen.cli-command-plugin.v1"


class CommandError(RuntimeError):
    """A plugin command failure with a stable process exit code."""

    def __init__(self, message: str, *, exit_code: int = 2):
        super().__init__(message)
        self.exit_code = exit_code


@dataclass(frozen=True)
class ArgumentDeclaration:
    flags: tuple[str, ...]
    kwargs: dict[str, Any]


@dataclass(frozen=True)
class CommandDeclaration:
    capability_name: str
    command_name: str
    handler_id: str
    handler: Callable[[argparse.Namespace], int | None]
    arguments: tuple[ArgumentDeclaration, ...] = ()
    human_only: bool = False
    mcp_exposed: bool = False


@dataclass(frozen=True)
class CommandPlugin:
    abi_id: str
    plugin_id: str
    declarations: tuple[CommandDeclaration, ...]


def register_plugin(
    subparsers: argparse._SubParsersAction,
    existing: tuple[str, ...] | set[str],
    plugin: CommandPlugin,
) -> tuple[str, ...]:
    """Register a validated external command plugin with an argparse parser."""
    if plugin.abi_id != CLI_COMMAND_PLUGIN_ABI:
        raise ValueError(
            f"unsupported command plugin ABI {plugin.abi_id!r}; "
            f"expected {CLI_COMMAND_PLUGIN_ABI!r}"
        )
    known = set(existing) | set(subparsers.choices)
    registered: list[str] = []
    for declaration in plugin.declarations:
        if declaration.command_name in known:
            raise ValueError(f"duplicate CLI command {declaration.command_name!r}")
        if declaration.human_only and declaration.mcp_exposed:
            raise ValueError(
                f"human-only command {declaration.command_name!r} cannot be MCP-exposed"
            )
        command = subparsers.add_parser(
            declaration.command_name,
            help=declaration.capability_name.replace("_", " "),
        )
        for argument in declaration.arguments:
            command.add_argument(*argument.flags, **argument.kwargs)
        command.set_defaults(
            _plugin_handler=declaration.handler,
            _plugin_handler_id=declaration.handler_id,
            _plugin_id=plugin.plugin_id,
        )
        known.add(declaration.command_name)
        registered.append(declaration.command_name)
    return tuple(registered)


class SessionStore:
    """Persist non-secret interactive progress so clarification work is resumable."""

    def __init__(self, root: Path):
        self.directory = root / ".formalspecgen"
        self.path = self.directory / "session.json"
        self.history_path = self.directory / "history"

    def load(self) -> dict[str, Any]:
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
            return value if value.get("version") == SESSION_VERSION else self.empty()
        except (OSError, ValueError, TypeError):
            return self.empty()

    @staticmethod
    def empty() -> dict[str, Any]:
        return {
            "version": SESSION_VERSION,
            "requirement": "",
            "questions": [],
            "answers": [],
            "domain_draft": {},
            "last_stub": "",
            "last_run": "",
        }

    def save(self, state: dict[str, Any]) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    def clear(self) -> None:
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


class TerminalUI:
    def __init__(
        self, console: Console | None = None, ask: Callable[[str], str] | None = None
    ):
        self.console = console or Console()
        self.ask = ask or input

    def event(self, event: dict[str, Any]) -> None:
        kind = event.get("type")
        if kind == "progress":
            self.console.print(
                f"[cyan]•[/cyan] {event.get('message', event.get('stage', 'Working'))}"
            )
        elif kind == "spec_warning":
            self.console.print(
                f"[yellow]⚠ line {event.get('line', 0)}:[/yellow] {event.get('message', '')}"
            )
        elif kind == "vc_failure":
            table = Table(title="Verification condition", show_header=False)
            table.add_row("Location", f"{event.get('file', '')}:{event.get('line', 0)}")
            table.add_row("Category", str(event.get("category", "unknown")))
            table.add_row("Message", str(event.get("message", "")))
            self.console.print(table)
            explanation = event.get("explanation") or event.get("advice")
            if explanation:
                self.console.print(
                    Panel(str(explanation), title="Explanation", border_style="yellow")
                )
        elif kind == "attempt_complete":
            style = "green" if event.get("status") == "VERIFIED" else "red"
            self.console.print(
                f"[{style}]Attempt {event.get('attempt')}: {event.get('status')}[/{style}]"
            )

    def clarify(
        self,
        requirement: str,
        provider: str,
        model: str | None,
        state: dict[str, Any],
        store: SessionStore,
    ) -> str:
        if state.get("requirement") != requirement or not state.get("questions"):
            questions, _, _ = extract_ambiguities(
                requirement, _chat_fn(provider), model
            )
            state.update(requirement=requirement, questions=questions, answers=[])
            store.save(state)
        questions = state.get("questions", [])
        answers = list(state.get("answers", []))
        for index, question in enumerate(questions, 1):
            if any(item.get("id") == question["id"] for item in answers):
                continue
            self.console.print(
                f"[bold]{index}. {question['question']}[/bold] "
                f"[dim]({question['category']}{', required' if question['required'] else ', optional'})[/dim]"
            )
            answer = self.ask("Answer: ").strip()
            if question["required"] and not answer:
                raise ValueError(
                    f"required clarification unanswered: {question['question']}"
                )
            answers.append({"id": question["id"], "answer": answer})
            state["answers"] = answers
            store.save(state)
        return augment_spec(requirement, questions, answers)


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def _write_json(value: Any, destination: str | None, console: Console) -> None:
    write_json(value, destination, console)


def _finish_canonical_draft(
    result: dict[str, Any],
    title: str,
    ui: TerminalUI,
    store: SessionStore,
    state: dict[str, Any],
) -> int:
    """Persist the drafted contract in the session and announce it."""
    destination = Path(result["code_file"])
    state["last_stub"] = str(destination.resolve())
    state["last_run"] = str(destination.parent.resolve())
    store.save(state)
    ui.console.print(
        Panel(
            f"{title}: [path]{destination}[/path]\n"
            f"Evidence: [path]{result['evidence_file']}[/path]\nHuman review is required.",
            title="Reviewed domain contract",
            border_style="green",
        )
    )
    return 0


def command_draft(
    args: argparse.Namespace, ui: TerminalUI, store: SessionStore, state: dict[str, Any]
) -> int:
    requirement = args.requirement
    if getattr(args, "generation_only", False):
        from .reviewed_java_workflow import ReviewedJavaRequest, REVIEWED_JAVA_LIMITS, run_reviewed_java
        from .workflow_contracts import WorkflowContext
        try:
            if args.lang != "java" or not args.canonical_domain or not args.no_clarify:
                raise ValueError("generation-only requires --lang java --canonical-domain and --no-clarify")
            if (args.model or args.fallback_provider or args.max_attempts is not None
                    or args.resample_budget is not None or args.feedback_budget is not None):
                raise ValueError("generation-only does not accept provider models or generation/repair budgets")
            from .canonical_draft import _requested
            request = ReviewedJavaRequest(
                str(store.directory.parent / "domains" / "v2" / f"{_requested(args.canonical_domain)}.json"),
                args.validation_evidence, args.domain_candidate, requirement=requirement, out_file=args.out_file)
            context = WorkflowContext.for_cli(request.required_effects(),
                output_root=Path(args.out or ".formalspecgen/mcp-output").absolute(), resource_budget=REVIEWED_JAVA_LIMITS)
            result = run_reviewed_java(request, context)
        except (OSError, ValueError, RuntimeError) as exc:
            result = {"status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False, "message": str(exc)}
        _write_json(result, args.json, ui.console)
        return 0 if result.get("request_satisfied") else 2
    if getattr(args, "domain_candidate", None) or getattr(args, "validation_evidence", None) or getattr(args, "json", None):
        ui.console.print("[red]Captured V2 inputs require --generation-only[/red]")
        return 2
    try:
        enriched = (
            ui.clarify(requirement, args.provider, args.model, state, store)
            if not args.no_clarify
            else requirement
        )
        if args.lang == "rust":
            if getattr(args, "canonical_domain", None):
                return _finish_canonical_draft(
                    canonical_draft_rust(
                        args.canonical_domain,
                        enriched,
                        domains_root=store.directory.parent / "domains" / "v2",
                        out_file=args.out_file,
                    ),
                    "Canonical Rust contract",
                    ui,
                    store,
                    state,
                )
            result = draft_rust(enriched, provider=args.provider)
            return _finish_language_draft(result, args, ui, store, state, "rs")
        if args.lang == "cpp":
            if getattr(args, "canonical_domain", None):
                return _finish_canonical_draft(
                    canonical_draft_cpp(
                        args.canonical_domain,
                        enriched,
                        domains_root=store.directory.parent / "domains" / "v2",
                        out_file=args.out_file,
                    ),
                    "Canonical C++ contract",
                    ui,
                    store,
                    state,
                )
            raise ValueError("C++ drafting currently requires --canonical-domain")
        if args.lang == "c":
            if getattr(args, "canonical_domain", None):
                return _finish_canonical_draft(
                    canonical_draft_c(
                        args.canonical_domain,
                        enriched,
                        domains_root=store.directory.parent / "domains" / "v2",
                        out_file=args.out_file,
                    ),
                    "Canonical C contract",
                    ui,
                    store,
                    state,
                )
            result = draft_acsl(enriched, provider=args.provider)
            return _finish_language_draft(result, args, ui, store, state, "c")
        if getattr(args, "canonical_domain", None):
            return _finish_canonical_draft(
                canonical_draft_java(
                    args.canonical_domain,
                    enriched,
                    domains_root=store.directory.parent / "domains" / "v2",
                    out_file=args.out_file,
                ),
                "Canonical contract",
                ui,
                store,
                state,
            )
        result = draft_contract(
            enriched,
            provider=args.provider,
            fallback_provider=args.fallback_provider,
            model=args.model,
            out_dir=args.out,
            max_attempts=args.max_attempts,
            on_event=ui.event,
            resample_budget=args.resample_budget,
            feedback_budget=args.feedback_budget,
        )
    except (CanonicalContractConflict, LLMError, OSError, ValueError) as exc:
        ui.console.print(f"[bold red]Draft failed:[/bold red] {escape(str(exc))}")
        return 2
    if result.stub_path:
        state["last_stub"] = result.stub_path
        state["last_run"] = str(Path(result.stub_path).parent.parent)
        store.save(state)
        ui.console.print(f"Contract: [path]{result.stub_path}[/path]")
    return 0 if result.final_status == "VERIFIED" else 1


def _finish_language_draft(
    result: dict[str, Any],
    args: argparse.Namespace,
    ui: TerminalUI,
    store: SessionStore,
    state: dict[str, Any],
    suffix: str,
) -> int:
    status = result.get("status", "UNKNOWN")
    code = result.get("code", "")
    if code:
        destination = Path(args.out_file or f"FormalSpecDraft.{suffix}")
        destination.write_text(code, encoding="utf-8")
        state["last_stub"] = str(destination.resolve())
        store.save(state)
        ui.console.print(f"Draft: [path]{destination}[/path]")
    for warning in result.get("warnings", []):
        ui.console.print(
            f"[yellow]⚠ line {warning.get('line', 0)}:[/yellow] {warning.get('message', '')}"
        )
    ui.console.print(f"Status: {status}")
    return 0 if status in {"DRAFTED", "RUST_CHECKED", "VERIFIED"} else 1


def command_implement(args: argparse.Namespace, ui: TerminalUI) -> int:
    if getattr(args, "canonical_java", False):
        from .reviewed_java_workflow import ReviewedJavaRequest, REVIEWED_JAVA_LIMITS, run_reviewed_java
        from .workflow_contracts import WorkflowContext
        try:
            if (Path(args.stub).suffix != ".java" or args.assurance_level != "critical"
                    or args.dependencies or args.method_proof_only or args.accept_pass
                    or args.parallel_wrapper or args.clarifications or args.abstraction != "atomic_operations"
                    or args.dma_profile or args.parallel_out or args.parallel_kernel != "process_chunk"
                    or args.max_attempts != 5 or args.resample_budget != 1 or args.feedback_budget != 4):
                raise ValueError("canonical Java supports the sequential critical one-candidate profile only")
            request = ReviewedJavaRequest(args.v2_reviewed_domain, args.v2_validation_evidence,
                args.domain_candidate, operation="implement", scaffold=args.stub,
                candidate=args.candidate, provider=args.provider, model=args.model)
            context = WorkflowContext.for_cli(request.required_effects(),
                output_root=Path(args.out or ".formalspecgen/mcp-output").absolute(), resource_budget=REVIEWED_JAVA_LIMITS)
            result = run_reviewed_java(request, context)
        except (OSError, ValueError, RuntimeError) as exc:
            result = {"status": "FAIL", "claim": "NO_PROOF", "request_satisfied": False, "message": str(exc)}
        _write_json(result, args.json, ui.console)
        return 0 if result.get("request_satisfied") else 2
    if getattr(args, "domain_candidate", None) or getattr(args, "candidate", None):
        ui.console.print("[red]Captured Java implementation inputs require --canonical-java[/red]")
        return 2
    suffix = Path(args.stub).suffix.lower()
    if suffix not in {".java", ".jml", ".rs", ".c", ".cpp", ".cc", ".cxx"}:
        ui.console.print(
            f"[bold red]Unsupported implementation source: {suffix or '<none>'}[/bold red]"
        )
        return 2
    dependency = getattr(args, "dependencies", None)
    if dependency:
        allowed = {
            ".java": {"stripe"},
            ".jml": {"stripe"},
            ".rs": {"aws", "kernel-driver"},
            ".cpp": {"curl"},
            ".cc": {"curl"},
            ".cxx": {"curl"},
        }
        if dependency not in allowed.get(suffix, set()):
            ui.console.print(
                f"[bold red]Dependency {dependency!r} cannot fill {suffix} adapters[/bold red]"
            )
            return 2
        dma_profile = None
        if getattr(args, "dma_profile", None):
            import json as _json

            try:
                dma_profile = _json.loads(
                    Path(args.dma_profile).read_text(encoding="utf-8")
                )
            except (OSError, ValueError) as exc:
                ui.console.print(f"[bold red]dma profile unreadable: {exc}[/bold red]")
                return 2
        from .dependency_injection import inject_dependency

        result = inject_dependency(
            args.stub,
            dependency,
            provider=args.provider,
            model=args.model,
            dma_profile=dma_profile,
        )
        _write_json(result, args.json, ui.console)
        return 0 if result["status"] == "INJECTED" else 1
    try:
        result = run_implementation_loop(
            args.stub,
            assurance_level=args.assurance_level,
            provider=args.provider,
            method_proof_only=args.method_proof_only,
            model=args.model,
            out_dir=args.out,
            max_attempts=args.max_attempts,
            resample_budget=args.resample_budget,
            feedback_budget=args.feedback_budget,
            accepted_passes=args.accept_pass,
            clarifications=args.clarifications or "",
            abstraction=args.abstraction,
            v2_reviewed_domain=getattr(args, "v2_reviewed_domain", None),
            v2_validation_evidence=getattr(args, "v2_validation_evidence", None),
            on_event=ui.event,
        )
    except (OSError, ValueError) as exc:
        ui.console.print(
            f"[bold red]Implementation failed:[/bold red] {escape(str(exc))}"
        )
        return 2
    parallel_wrapper = getattr(args, "parallel_wrapper", None)
    if parallel_wrapper is not None:
        if suffix != ".rs" or parallel_wrapper != "rayon":
            result = {
                **result,
                "final_status": "UNSUPPORTED_BOUNDARY",
                "claim": "NO_PROOF",
                "code": "unsupported_parallel_wrapper",
            }
        else:
            from .parallel_wrapper import (
                check_rayon_syntax,
                parallel_partition_gate,
                render_rayon_wrapper,
            )

            kernel_code = result.get("implementation_code") or ""
            kernel_name = getattr(args, "parallel_kernel", None) or "process_chunk"
            try:
                wrapped = render_rayon_wrapper(kernel_code, kernel_name)
            except ValueError as exc:
                partition = {
                    "status": "FAIL",
                    "claim": "NO_PROOF",
                    "code": "unsupported_kernel_boundary",
                    "message": str(exc),
                }
            else:
                wrapper_check = check_rayon_syntax(wrapped)
                partition = parallel_partition_gate(
                    kernel_code,
                    wrapped,
                    kernel_name,
                    kernel_deductive_proof=(
                        result.get("final_status") == "VERIFIED"
                        and result.get("claim")
                        in {"DEDUCTIVE_PROOF", "SOURCE_MODEL_REFINEMENT"}
                    ),
                    wrapper_compiled=wrapper_check["status"] == "RAYON_CHECKED",
                )
                partition["native_wrapper_check"] = wrapper_check
            result["parallel_partition"] = partition
            if partition["status"] == "VERIFIED":
                destination = Path(
                    getattr(args, "parallel_out", None)
                    or Path(args.stub).with_name(Path(args.stub).stem + "_parallel.rs")
                )
                destination.write_text(wrapped, encoding="utf-8")
                result.update(
                    {
                        "final_status": "PARALLEL_PARTITION_VERIFIED",
                        "claim": "PARALLEL_PARTITION_VERIFIED",
                        "parallel_implementation_path": str(destination.resolve()),
                        "parallel_implementation_code": wrapped,
                        "partition_safety_proved": True,
                        "parallel_scheduler_proved": False,
                    }
                )
            else:
                result.update(
                    {
                        "final_status": "PARALLEL_PARTITION_FAILED",
                        "claim": "NO_PROOF",
                        "partition_safety_proved": False,
                        "parallel_scheduler_proved": False,
                    }
                )
    _write_json(result, args.json, ui.console)
    return (
        0
        if result["final_status"]
        in {
            "VERIFIED",
            "STATIC_CHECKED",
            "STATIC_CHECKED_RUNTIME_TESTED",
            "COMPILED_LINTED",
            "LOCK_DISCIPLINE_VERIFIED",
            "CONCURRENT_LINEARIZABILITY_VERIFIED",
            "PARALLEL_PARTITION_VERIFIED",
            "ASYNC_STATIC_CHECKED",
        }
        else 1
    )


def command_verify(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .workflow_contracts import (
        VerificationWorkflowRequest,
        WorkflowContext,
        WorkflowInterface,
        bind_workflow_result,
    )
    from .workflow_services import run_verification

    request = VerificationWorkflowRequest(
        args.source, mode=args.mode, backend=args.backend,
        result_export=result_export_path(args.json))
    source = Path(request.source)
    qualified_native = bool(os.environ.get("FORMALSPECGEN_CLAIM_CORE_QUALIFICATION")) or \
        os.environ.get("FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE") == "1"
    context = WorkflowContext.for_cli(
        request.required_effects(WorkflowInterface.CLI, qualified_native=qualified_native),
        workspace_root=source.parent)
    service = run_verification(request, context, execute=execute_isolated_verification)
    result = service.payload
    if qualified_native:
        from .verification_evidence import publish_verification_evidence
        try:
            result = {**result, "evidence": publish_verification_evidence(
                source, request.mode, service.backend_result, result, None,
                context, request)}
        except (OSError, RuntimeError, ValueError) as exc:
            result = {**result, "status": "EVIDENCE_PUBLICATION_FAILED", "claim": "NO_PROOF",
                      "request_satisfied": False, "message": str(exc)}
    result = bind_workflow_result(
        result, request, WorkflowInterface.CLI, context=context)
    status, exit_code = result.get("status", "UNKNOWN"), int(result.get("exit_code", 1))
    output = str(result.get("output") or result.get("message") or "")
    ui.console.print(
        f"[{'green' if result.get('request_satisfied', False) else 'red'}]{status}[/]"
    )
    if output.strip():
        ui.console.print(Syntax(output, "text", word_wrap=True))
    if args.json:
        if result_export_path(args.json):
            context.require("workspace_write_new")
        _write_json(result, args.json, ui.console)
    return 0 if result.get("request_satisfied", False) else 1


def command_verify_refactor(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .workflow_contracts import (
        RefactorWorkflowRequest,
        WorkflowContext,
        WorkflowInterface,
        bind_workflow_result,
    )
    from .workflow_services import run_refactor_verification

    if getattr(args, "signing_key", None) and not result_export_path(args.json):
        ui.console.print(
            "[bold red]Signing a refactor verdict requires --json PATH (not stdout)[/bold red]"
        )
        return 2
    ui.console.print("[cyan]Checking baseline and refactored contract surfaces…[/cyan]")
    request = RefactorWorkflowRequest(
        args.baseline, args.refactored, result_export=result_export_path(args.json),
        # A local CLI invocation may perform the human's separately requested
        # signature below.  No signing authority enters the shared service.
        signing_intent=False,
    )
    paths = [Path(request.baseline), Path(request.refactored)]
    common = Path(os.path.commonpath([str(path) for path in paths]))
    workspace_root = common if common.is_dir() else common.parent
    context = WorkflowContext.for_cli(
        request.required_effects(WorkflowInterface.CLI),
        workspace_root=workspace_root)
    try:
        service = run_refactor_verification(request, context)
        result = bind_workflow_result(
            service.payload, request, WorkflowInterface.CLI, context=context)
    except (OSError, ValueError, FileNotFoundError) as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "request_satisfied": False, "code": "invalid_refactor_request",
            "message": str(exc),
        }
    _write_json(result, args.json, ui.console)
    if getattr(args, "signing_key", None) and args.json:
        from .domain_v2_promotion import sign_artifact

        try:
            signature = sign_artifact(args.json, args.signing_key)
        except ValueError as exc:
            ui.console.print(f"[bold red]{escape(str(exc))}[/bold red]")
            return 2
        ui.console.print(f"[green]Refactor verdict signature:[/green] {signature}")
    return 0 if result.get("request_satisfied", False) else 1


def command_optimize_algorithm(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .algorithm_optimization import optimize_algorithm

    result = optimize_algorithm(
        args.source,
        args.out,
        strategy=args.strategy,
        provider=args.provider,
        model=args.model,
    )
    if args.json:
        _write_json(result, args.json, ui.console)
    ui.console.print(
        f"Status: {result['status']}\nClaim: {result.get('claim', 'NO_PROOF')}"
    )
    if result["status"] != "VERIFIED":
        ui.console.print(
            f"Code: {result.get('code', 'UNKNOWN')}\n"
            f"Message: {result.get('message', 'no diagnostic available')}"
        )
    return 0 if result["status"] == "VERIFIED" else 1


def command_discover_algorithms(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .algorithm_discovery import discover_algorithms

    selected = (
        None
        if args.strategies == "all"
        else [item.strip() for item in args.strategies.split(",")]
    )
    result = discover_algorithms(
        args.source,
        args.out_dir,
        strategies=selected,
        provider=args.provider,
        model=args.model,
        max_workers=args.max_workers,
    )
    destination = args.json or str(Path(args.out_dir) / "discovery_verdict.json")
    _write_json(result, destination, ui.console)
    ui.console.print(
        f"Status: {result['status']}\nClaim: {result.get('claim', 'NO_PROOF')}\n"
        f"Verified candidates: {len(result.get('verified_candidates', []))}"
    )
    return 0 if result["status"] == "VERIFIED" else 1


def command_assess_security(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .security_workflow import SECURITY_BUDGET, SecurityAssessmentWorkflowRequest, run_security_assessment
    from .workflow_contracts import WorkflowContext
    source = Path(args.source).expanduser().absolute()
    export = None if args.json == "-" else Path(args.json or "security_verdict.json").expanduser()
    output_root = export.parent if export and export.is_absolute() else Path.cwd()
    export_key = (export.name if export.is_absolute() else str(export)) if export else None
    request = SecurityAssessmentWorkflowRequest(str(source), not args.no_sast, export_key)
    source_root = Path.cwd() if source.is_relative_to(Path.cwd()) else source.parent
    context = WorkflowContext.for_cli(request.required_effects(), workspace_root=source_root,
        output_root=output_root, resource_budget=SECURITY_BUDGET)
    result = run_security_assessment(request, context)
    _write_json(result, "-" if args.json == "-" else None, ui.console)
    ui.console.print(
        f"Status: {result['status']}\nClaim: {result.get('claim', 'NO_PROOF')}"
    )
    return 0 if result["request_satisfied"] else 1


def command_security_inspect(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .security_poc import inspect_security

    result = inspect_security(args.source)
    _write_json(result, args.json or "vulnerability_report.json", ui.console)
    ui.console.print(
        f"Status: {result['status']}\nFindings: {len(result.get('findings', []))}"
    )
    return 0 if result.get("request_satisfied", False) else 1


def command_security_exploit(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .security_template_workflow import SECURITY_TEMPLATE_BUDGET, run_security_template_workflow
    from .workflow_contracts import SecurityTemplateWorkflowRequest, WorkflowContext
    request = SecurityTemplateWorkflowRequest(args.report, args.target, args.out_dir, args.json)
    source_root = Path(os.path.commonpath([Path(request.report_path).parent, Path(request.target).parent]))
    destination = Path(request.out_dir).expanduser().absolute()
    export = Path(request.effective_export).expanduser().absolute() if request.effective_export else None
    output_root = Path(os.path.commonpath([destination.parent, export.parent])) if export else destination.parent
    context = WorkflowContext.for_cli(request.required_effects(), workspace_root=source_root,
        output_root=output_root, resource_budget=SECURITY_TEMPLATE_BUDGET)
    result = run_security_template_workflow(request, context, output_root=output_root,
        artifact_dir=str(destination.relative_to(output_root)),
        export_key=str(export.relative_to(output_root)) if export else None)
    _write_json(result, "-" if args.json == "-" else None, ui.console)
    ui.console.print(
        f"Status: {result['status']}\nGenerated PoCs: {len(result.get('generated', []))}"
    )
    return 0 if result["request_satisfied"] else 1


def command_remediate(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .remediation import remediate

    result = remediate(
        args.target, args.report, args.out_dir, provider=args.provider, model=args.model
    )
    _write_json(
        result,
        args.json or str(Path(args.out_dir) / "remediation_verdict.json"),
        ui.console,
    )
    ui.console.print(
        f"Status: {result['status']}\nClaim: {result.get('claim', 'NO_PROOF')}"
    )
    return 0 if result["status"] == "REMEDIATION_VERIFIED" else 1


def command_correct_behavior(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .behavior_correction import correct_behavior

    result = correct_behavior(
        args.target,
        args.cwe,
        args.out_dir,
        provider=args.provider,
        model=args.model,
        max_attempts=args.max_attempts,
        strategy=getattr(args, "strategy", None),
        hardware=getattr(args, "hardware", None),
        struct_size_bytes=getattr(args, "struct_size_bytes", None),
        pool_field=getattr(args, "pool_field", None),
        auto_strategy=getattr(args, "auto_strategy", False),
    )
    _write_json(
        result,
        args.json or str(Path(args.out_dir) / "correction_verdict.json"),
        ui.console,
    )
    ui.console.print(
        f"Status: {result['status']}\nClaim: {result.get('claim', 'NO_PROOF')}"
    )
    return (
        0
        if result["status"]
        in {"BEHAVIOR_CORRECTION_VERIFIED", "CAPACITY_BOUND_CANDIDATE_GENERATED"}
        else 1
    )


def command_verify_bisimulation(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .bisimulation_workflow import BISIMULATION_BUDGET, BisimulationWorkflowRequest, run_bisimulation_workflow
    from .workflow_contracts import WorkflowContext
    request = BisimulationWorkflowRequest(args.baseline, args.refactored, args.mapping,
                                         result_export_path(args.json))
    root = Path(os.path.commonpath([Path(value).parent for value in
                                  (request.baseline, request.refactored, request.mapping)]))
    output = Path(request.result_export).expanduser().absolute() if request.result_export is not None else None
    context = WorkflowContext.for_cli(request.required_effects(), workspace_root=root,
        output_root=output.parent if output else None, resource_budget=BISIMULATION_BUDGET)
    result = run_bisimulation_workflow(request, context,
        output_root=output.parent if output else None, export_key=output.name if output else None)
    _write_json(result, "-" if args.json == "-" else None, ui.console)
    ui.console.print(
        f"[{'green' if result['status'] == 'BISIMULATION_PREFLIGHT_READY' else 'red'}]"
        f"{result['status']}[/]"
    )
    return 0 if result["request_satisfied"] else 1


def command_inspect(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .workflow_contracts import (
        InspectionWorkflowRequest,
        WorkflowContext,
        WorkflowInterface,
        bind_workflow_result,
    )
    from .workflow_services import run_java_inspection

    request = InspectionWorkflowRequest(args.source, result_export=result_export_path(args.json))
    source = Path(request.source)
    context = WorkflowContext.for_cli(
        request.required_effects(WorkflowInterface.CLI),
        workspace_root=source.parent)
    result = run_java_inspection(request, context)
    result = bind_workflow_result(
        result, request, WorkflowInterface.CLI, context=context)
    if result_export_path(args.json):
        context.require("workspace_write_new")
    _write_json(result, args.json, ui.console)
    return 0 if result["status"] == "INSPECTED" else 1


def command_apply_refactor(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .mcp_artifacts import MCPArtifactError, publish_new_artifacts
    from .workflow_contracts import (
        ApplyRefactorWorkflowRequest,
        WorkflowContext,
        WorkflowInterface,
        bind_workflow_result,
    )
    from .workflow_services import run_apply_refactor

    try:
        request = ApplyRefactorWorkflowRequest(
            args.source, getattr(args, "inspection", None), args.pattern,
            args.method, args.out, result_export=result_export_path(args.json))
    except (OSError, ValueError) as exc:
        ui.console.print(f"[bold red]{escape(str(exc))}[/bold red]")
        return 2
    context = None
    export_allowed = True
    try:
        inputs = [Path(request.source)]
        if request.inspection is not None:
            inputs.append(Path(request.inspection))
        common = Path(os.path.commonpath([str(path) for path in inputs]))
        workspace_root = common if common.is_dir() else common.parent
        context = WorkflowContext.for_cli(
            request.required_effects(WorkflowInterface.CLI),
            workspace_root=workspace_root,
            resource_budget={"max_input_bytes": 4 * 1024 * 1024,
                             "max_input_files": 256,
                             "max_result_bytes": 4 * 1024 * 1024})
        try:
            _validate_apply_refactor_destinations(request)
        except ValueError:
            export_allowed = False
            raise
        service = run_apply_refactor(request, context)
        result = dict(service.payload)
        if service.artifacts:
            context.require("workspace_write_new")
            destination = Path(request.out).expanduser().resolve()
            if service.multifile:
                output_root = destination
                artifacts = service.artifacts
            else:
                output_root = destination.parent
                artifacts = {destination.name: next(iter(service.artifacts.values()))}
            published = publish_new_artifacts(
                output_root, artifacts, context.authority,
                max_total_bytes=4 * 1024 * 1024)
            result["candidate_publication"] = {
                "status": "COMMITTED", "artifacts": published,
            }
        result = bind_workflow_result(
            result, request, WorkflowInterface.CLI, context=context)
    except (OSError, ValueError, FileNotFoundError, MCPArtifactError) as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "request_satisfied": False, "code": "invalid_apply_refactor_request",
            "message": str(exc),
        }
    if result_export_path(args.json) and export_allowed:
        try:
            if context is None:
                raise ValueError("apply-refactor publication authority is unavailable")
            destination = Path(args.json).expanduser().resolve()
            encoded = json.dumps(
                result, indent=2, ensure_ascii=False, default=str) + "\n"
            publish_new_artifacts(
                destination.parent, {destination.name: encoded}, context.authority,
                max_total_bytes=4 * 1024 * 1024)
            ui.console.print(f"Evidence written to [path]{args.json}[/path]")
        except (OSError, ValueError, MCPArtifactError) as exc:
            ui.console.print(
                f"[bold red]Result publication failed:[/bold red] {escape(str(exc))}")
            return 1
    else:
        _write_json(result, None, ui.console)
    return 0 if result.get("request_satisfied", False) else 1


def _validate_apply_refactor_destinations(
        request: "ApplyRefactorWorkflowRequest") -> None:
    """Reject result destinations that could overwrite an input or candidate."""
    if request.result_export is None:
        return
    export = Path(request.result_export).expanduser().resolve()
    protected = {Path(request.source).expanduser().resolve()}
    if request.inspection is not None:
        protected.add(Path(request.inspection).expanduser().resolve())
    if export in protected:
        raise ValueError("apply-refactor result export aliases a protected input")

    output = Path(request.out).expanduser().resolve()
    multifile = (request.language in {"java", "jml"} and request.pattern in {
        "factory-method", "state", "decorator", "facade", "null-object",
        "strategy",
    })
    if (multifile and (export == output or output in export.parents)) or \
            (not multifile and export == output):
        raise ValueError("apply-refactor result export aliases a candidate destination")

    # Every Java/JML sibling is captured as a collaborator for multifile
    # preservation. Reject an existing collaborator alias before that capture.
    if multifile and export.parent == Path(request.source).parent.resolve() and \
            export.suffix.lower() in {".java", ".jml"}:
        raise ValueError("apply-refactor result export aliases a collaborator input")


def command_architecture(args: argparse.Namespace, ui: TerminalUI) -> int:
    result = generate_and_check(
        _read(args.stub),
        clarifications=args.clarifications or "",
        abstraction=args.abstraction,
    )
    status = result.get("status", "UNKNOWN")
    message = str(result.get("message") or "")
    ui.console.print(
        Panel(
            f"Status: {status}\nClaim: {result.get('claim', 'NO_PROOF')}\n"
            f"Domain: {result.get('domain', 'none')}\n"
            "Bounded TLC evidence does not prove Java/JML source refinement."
            + (f"\n\nReason: {message}" if message else ""),
            title="Architecture evidence",
            border_style="green" if status == "VERIFIED" else "red",
        )
    )
    if args.emit_tla and result.get("tla"):
        Path(args.emit_tla).write_text(result["tla"], encoding="utf-8")
        Path(args.emit_tla).with_suffix(".cfg").write_text(
            result["cfg"], encoding="utf-8"
        )
    if args.json:
        _write_json(result, args.json, ui.console)
    return 0 if status == "VERIFIED" else 1


def command_design_system(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Generate a bounded architecture artifact from natural language."""
    ui.console.print(
        f"[bold cyan]Designing architecture via {args.provider}…[/bold cyan]"
    )
    try:
        generator = design_system_staged if args.staged else design_system
        repair_feedback = ""
        result = None
        rounds = 2 if args.staged else 1
        for _ in range(rounds):
            result = (
                generator(
                    args.requirement,
                    provider=args.provider,
                    max_attempts=args.max_attempts,
                    timeout=args.timeout,
                    target_lang=getattr(args, "lang", "java"),
                    repair_feedback=repair_feedback,
                )
                if args.staged
                else generator(
                    args.requirement,
                    provider=args.provider,
                    max_attempts=args.max_attempts,
                    timeout=args.timeout,
                )
            )
            if result.get("status") == "VERIFIED":
                break
            tlc = result.get("tlc", {})
            repair_feedback = str(tlc.get("output", result.get("message", "")))[:12000]
    except Exception as exc:  # fail closed at the CLI boundary
        ui.console.print(
            f"[bold red]Architecture generation failed:[/bold red] {escape(str(exc))}"
        )
        return 1
    if result.get("status") != "VERIFIED" or not result.get("architecture"):
        if args.json:
            _write_json(result, args.json, ui.console)
        ui.console.print(
            f"[bold red]Architecture generation failed:[/bold red] "
            f"{escape(str(result.get('message', result.get('status', 'UNKNOWN'))))}"
        )
        return 1
    destination = Path(args.out_file)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(result["architecture"], indent=2) + "\n", encoding="utf-8"
    )
    evidence = {key: value for key, value in result.items() if key != "architecture"}
    if args.json:
        _write_json(
            {
                "status": "VERIFIED",
                "architecture": result["architecture"],
                "evidence": evidence,
            },
            args.json,
            ui.console,
        )
    ui.console.print(f"[green]Architecture artifact written to {destination}[/green]")
    return 0


def command_validate_architecture(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Validate captured architecture bytes with shared isolated TLC and publication."""
    from .architecture_validation_workflow import (
        ARCHITECTURE_BUDGET, ArchitectureValidationRequest, run_architecture_validation)
    from .workflow_contracts import WorkflowContext
    source = Path(args.artifact).expanduser().absolute()
    export = Path(args.json).expanduser() if args.json and args.json != "-" else None
    output_root = (export.parent if export.is_absolute() else Path.cwd()) if export else Path.cwd() / ".formalspecgen/cli-output"
    export_key = (export.name if export.is_absolute() else str(export)) if export else None
    request = ArchitectureValidationRequest(str(source), args.timeout, export_key)
    source_root = Path.cwd() if source.is_relative_to(Path.cwd()) else source.parent
    context = WorkflowContext.for_cli(request.required_effects(), workspace_root=source_root,
        output_root=output_root, resource_budget=ARCHITECTURE_BUDGET)
    result = run_architecture_validation(request, context)
    _write_json(result, "-" if args.json == "-" else None, ui.console)
    ui.console.print(f"Status: {result['status']}\nClaim: {result['claim']}")
    return 0 if result["request_satisfied"] else 1


def command_analyze_codebase(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .mcp_artifacts import MCPArtifactError, publish_new_artifacts
    from .workflow_contracts import (
        CodebaseAnalysisWorkflowRequest,
        WorkflowContext,
        WorkflowInterface,
        bind_workflow_result,
    )
    from .workflow_services import (
        bind_codebase_analysis_publication,
        run_codebase_analysis,
    )

    try:
        request = CodebaseAnalysisWorkflowRequest(
            args.target_dir, args.out_dir, args.project_root,
            result_export=result_export_path(args.json))
        context = WorkflowContext.for_cli(
            request.required_effects(WorkflowInterface.CLI),
            workspace_root=Path(request.target_dir),
            resource_budget={
                "max_input_bytes": 8 * 1024 * 1024,
                "max_input_files": 512,
                "max_traversal_entries": 4096,
                "max_traversal_depth": 32,
                "max_result_bytes": 8 * 1024 * 1024,
            })
        service = run_codebase_analysis(request, context)
        result = dict(service.payload)
        targets: dict[Path, bytes] = {}
        artifact_targets: dict[tuple[str, str], Path] = {}
        for name, content in service.extraction_artifacts.items():
            target = Path(request.out_dir) / name
            targets[target] = content
            artifact_targets[("extraction", name)] = target
        candidate_root = Path(request.project_root) / "domains" / "candidates"
        for name, content in service.candidate_artifacts.items():
            target = candidate_root / name
            targets[target] = content
            artifact_targets[("candidate", name)] = target
        if request.result_export is not None:
            export = Path(request.result_export)
            if export in targets or export == Path(request.target_dir) or \
                    Path(request.target_dir) in export.parents:
                raise ValueError(
                    "analysis result export aliases an input or generated artifact")
        if targets:
            context.require("workspace_write_new")
            parents = [path.parent.resolve() for path in targets]
            publication_root = Path(os.path.commonpath([str(path) for path in parents]))
            artifacts = {
                path.resolve().relative_to(publication_root).as_posix(): content
                for path, content in targets.items()
            }
            published = publish_new_artifacts(
                publication_root, artifacts, context.authority,
                max_total_bytes=8 * 1024 * 1024)
            artifact_keys = {
                reference: target.resolve().relative_to(
                    publication_root).as_posix()
                for reference, target in artifact_targets.items()
            }
            result = bind_codebase_analysis_publication(
                service, published, artifact_keys)
            result["publication"] = {
                "status": "COMMITTED", "kind": "unreviewed-codebase-analysis",
                "artifacts": published,
            }
        result = bind_workflow_result(
            result, request, WorkflowInterface.CLI, context=context)
    except (OSError, ValueError, FileNotFoundError, MCPArtifactError) as exc:
        result = {
            "status": "FAIL", "claim": "NO_PROOF",
            "request_satisfied": False,
            "code": getattr(exc, "code", "CODEBASE_ANALYSIS_FAILED"),
            "message": str(exc),
        }
    if result_export_path(args.json):
        try:
            if "context" not in locals():
                raise ValueError("analysis publication authority is unavailable")
            destination = Path(args.json).expanduser().resolve()
            encoded = json.dumps(
                result, indent=2, ensure_ascii=False, default=str) + "\n"
            publish_new_artifacts(
                destination.parent, {destination.name: encoded}, context.authority,
                max_total_bytes=8 * 1024 * 1024)
            ui.console.print(f"Evidence written to [path]{args.json}[/path]")
        except (OSError, ValueError, MCPArtifactError) as exc:
            ui.console.print(
                f"[bold red]Result publication failed:[/bold red] {escape(str(exc))}")
            return 1
    else:
        _write_json(result, None, ui.console)
    ui.console.print(
        f"Status: {result['status']}\nComponents: {len(result.get('components', []))}"
    )
    return 0 if result.get("request_satisfied", False) else 1


def command_document_code(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .workflow_services import run_documentation_preparation
    from .workflow_contracts import (
        DocumentationWorkflowRequest,
        WorkflowContext,
        WorkflowInterface,
        bind_workflow_result,
    )

    request = DocumentationWorkflowRequest(
        args.source, args.out, project_root=args.project_root,
        provider=args.provider, model=args.model, no_llm=args.no_llm,
        result_export=result_export_path(args.json))
    context = WorkflowContext.for_cli(
        request.required_effects(WorkflowInterface.CLI),
        workspace_root=Path(request.source).parent,
        output_root=Path(request.out).expanduser().resolve().parent)
    defaults = {
        "glm": config.GLM_MODEL,
        "openai": config.OPENAI_MODEL,
        "ollama": config.OLLAMA_MODEL,
    }
    prepared = run_documentation_preparation(
        request, context,
        resolve_model=lambda provider, model: model or defaults[provider])
    result = dict(prepared.payload)
    if prepared.bundle is not None:
        context.require("workspace_write_new")
        destination = Path(request.out)
        candidate = (Path(request.project_root) / "domains" / "candidates" /
                     prepared.bundle.candidate_filename)
        destination.parent.mkdir(parents=True, exist_ok=True)
        candidate.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(prepared.bundle.document_text, encoding="utf-8")
        candidate.write_text(prepared.bundle.candidate_text, encoding="utf-8")
        result.update({"document": str(destination), "candidate": str(candidate)})
    result = bind_workflow_result(
        result, request, WorkflowInterface.CLI, context=context)
    if args.json:
        _write_json(result, args.json, ui.console)
    ui.console.print(f"Status: {result['status']}")
    if result.get("document"):
        ui.console.print(f"Document: {result['document']}")
    return 0 if result["status"] == "DOCUMENTED" else 1


def command_worker(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .a2a_coordination import A2ACoordinationError
    from .worker_queries import WorkerArtifactsRequest, read_worker_artifacts
    from .workflow_contracts import WorkflowContext
    try:
        request = WorkerArtifactsRequest(args.work_item_id)
        worker = read_worker_artifacts(request, WorkflowContext.for_cli(request.required_effects()))
        result = {"status": "WORKER_ARTIFACTS_READ", "claim": "NO_PROOF", "request_satisfied": True,
                  "workflow_request": request.as_dict(), "worker_result": worker}
    except (A2ACoordinationError, ValueError, OSError) as exc:
        result = {"status": "WORKER_ARTIFACTS_READ_FAILED", "claim": "NO_PROOF", "request_satisfied": False,
                  "code": exc.code if isinstance(exc, A2ACoordinationError) else "invalid_request",
                  "message": str(exc)}
    _write_json(result, args.json, ui.console)
    return 0 if result["request_satisfied"] else 1


def command_run(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .agentic.contracts import AgentRunError
    from .agentic.run_reader import RunReadRequest, read_agent_run
    from .workflow_contracts import WorkflowContext
    try:
        request = RunReadRequest(args.run_id)
        run = read_agent_run(request, WorkflowContext.for_cli(request.required_effects()))
        result = {"status": "RUN_READ", "claim": "NO_PROOF", "request_satisfied": True,
                  "workflow_request": request.as_dict(), "run_result": run}
    except (AgentRunError, ValueError, OSError) as exc:
        result = {"status": "RUN_READ_FAILED", "claim": "NO_PROOF", "request_satisfied": False,
                  "code": exc.code if isinstance(exc, AgentRunError) else "invalid_request",
                  "message": str(exc)}
    _write_json(result, args.json, ui.console)
    return 0 if result["request_satisfied"] else 1


def command_generation(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .generation_workflows import failure
    from .workflow_contracts import WorkflowContext
    try:
        if args.command == "reason":
            from .pari_scope.workflow import ProjectionRequest, run
            request = ProjectionRequest(args.operation, args.source, args.publish, args.expected_input_sha256, args.consumer, args.expected_consumer_sha256)
        elif args.command == "engineering":
            from .engineering_workflow import EngineeringRequest, run
            request = EngineeringRequest(args.operation, args.source, args.rules, args.database, args.domain, args.publish, args.consumer_evidence, args.expected_consumer_evidence_sha256)
        elif args.command == "rules":
            from .rules.workflow import RulesRequest, run
            request = RulesRequest(args.operation, args.source, args.catalogue, args.max_cases,
                                   args.max_evaluations, args.max_tests, args.publish)
        elif args.command == "requirements":
            from .requirements.workflow import RequirementsRequest, run
            request = RequirementsRequest(args.operation, args.source, args.provider, args.model, args.publish)
        elif args.command == "diagram":
            from .diagramming.workflow import DiagramRequest, diagram_workflow as run
            request = DiagramRequest(args.operation, args.source, args.view, args.element,
                                     args.max_states, args.max_edges, args.publish, args.expected_input_sha256, args.use_case)
        elif args.command == "db":
            from .database_workflow import DatabaseRequest, database_workflow as run
            request = DatabaseRequest(args.operation, args.source, args.publish)
        else:
            from .test_generation_workflow import TestGenerationRequest, generate_tests as run
            request = TestGenerationRequest(args.source, args.language, args.provider,
                                            args.model, args.diagnostics, args.publish)
        context = WorkflowContext.for_cli(request.required_effects(),
            output_root=Path.cwd() / ".formalspecgen/generated" if args.publish else None)
        result = run(request, context)
    except (ValueError, OSError, RuntimeError) as exc:
        result = failure(exc)
    _write_json(result, args.json, ui.console)
    return 0 if result["request_satisfied"] else 1


def command_contract(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .contract_inspection import ContractInspectionRequest, inspect_contract
    from .workflow_contracts import WorkflowContext
    try:
        request = ContractInspectionRequest(args.source, args.operation, args.candidate)
        result = inspect_contract(request, WorkflowContext.for_cli(request.required_effects()))
    except ValueError as exc:
        result = {"status": "CONTRACT_INVALID", "claim": "NO_PROOF", "request_satisfied": False,
                  "code": "INVALID_REQUEST", "message": str(exc)}
    _write_json(result, args.json, ui.console)
    return 0 if result["request_satisfied"] else 1


def command_project(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .project_planning import ProjectWorkflowRequest, inspect_project
    from .workflow_contracts import WorkflowContext
    try:
        request = ProjectWorkflowRequest(args.manifest, args.operation, args.target, args.changed or ())
        result = inspect_project(request, WorkflowContext.for_cli(request.required_effects()))
    except ValueError as exc:
        result = {"status": "PROJECT_INVALID", "claim": "NO_PROOF", "request_satisfied": False,
                  "code": "INVALID_REQUEST", "message": str(exc)}
    _write_json(result, args.json, ui.console)
    return 0 if result["request_satisfied"] else 1


def command_capabilities(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .capability_discovery import CapabilityDiscoveryRequest, discover_capabilities
    from .workflow_contracts import WorkflowContext
    try:
        request = CapabilityDiscoveryRequest(args.name)
    except ValueError as exc:
        result = {"status": "CAPABILITY_NOT_RESOLVED", "claim": "NO_PROOF",
                  "request_satisfied": False, "code": "INVALID_REQUEST", "message": str(exc)}
    else:
        result = discover_capabilities(request, WorkflowContext.for_cli(()))
    _write_json(result, args.json, ui.console)
    return 0 if result["request_satisfied"] else 1


def command_evidence(args: argparse.Namespace, ui: TerminalUI) -> int:
    from .evidence_consumer import EvidenceWorkflowRequest, inspect_evidence
    from .workflow_contracts import WorkflowContext

    try:
        request = EvidenceWorkflowRequest(args.manifest, args.operation, args.expected_sha256,
            args.comparison_manifest, args.comparison_expected_sha256, args.source)
    except ValueError as exc:
        _write_json({"status": "EVIDENCE_INVALID", "claim": "NO_PROOF",
                     "request_satisfied": False, "code": "INVALID_REQUEST",
                     "message": str(exc)}, args.json, ui.console)
        return 1
    manifest = Path(request.manifest).expanduser().absolute()
    comparison = (Path(request.comparison_manifest).expanduser().absolute()
                  if request.comparison_manifest else None)
    source = Path(request.source).expanduser().absolute() if request.source else None
    root = Path(os.path.commonpath([p.parent for p in (manifest, comparison, source) if p is not None]))
    context = WorkflowContext.for_cli(request.required_effects(), workspace_root=root)
    result = inspect_evidence(EvidenceWorkflowRequest(
        str(manifest) if comparison or source else manifest.name, request.operation, request.expected_sha256,
        str(comparison) if comparison else None, request.comparison_expected_sha256,
        str(source) if source else None), context)
    _write_json(result, args.json, ui.console)
    return 0 if result["request_satisfied"] else 1


def command_doctor(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Report judge readiness without minting verification evidence."""
    from .doctor import inspect_environment, required_failures

    report = inspect_environment()
    if args.judges:
        report["judge_manifest"] = {
            item["name"]: item for item in report["capabilities"]
        }
    failures = required_failures(report, args.require)
    report["required_failures"] = failures
    if args.json:
        _write_json(report, args.json, ui.console)
    else:
        table = Table(title="FormalSpecGen judge readiness")
        table.add_column("Judge")
        table.add_column("Status")
        table.add_column("Evidence ceiling")
        for item in report["capabilities"]:
            enabled = ", ".join(item["claims_enabled"])
            ceiling = (
                enabled
                if item["status"] == "READY"
                else f"judge_pending:{item['judge_pending']}"
            )
            table.add_row(item["name"], item["status"], ceiling)
        ui.console.print(table)
        ui.console.print(
            "[dim]Readiness is not verification evidence; doctor always reports claim=NO_PROOF.[/dim]"
        )
        for item in report["capabilities"]:
            if item.get("message"):
                ui.console.print(
                    f"[yellow]{item['name']}:[/yellow] {escape(item['message'])}"
                )
        domains = Table(title="Domain adapter maturity")
        domains.add_column("Domain")
        domains.add_column("Maturity")
        domains.add_column("Evidence ceiling")
        for domain in report["domains"]:
            domains.add_row(
                domain["name"], domain["maturity"], domain["evidence_ceiling"]
            )
        ui.console.print(domains)
        lanes = Table(title="Milestone lane readiness")
        lanes.add_column("Lane")
        lanes.add_column("Step")
        lanes.add_column("Maturity")
        lanes.add_column("Status")
        lanes.add_column("Locked claims")
        for lane in report["lanes"]:
            lanes.add_row(
                lane["lane"],
                str(lane["current_step"]),
                lane["maturity"],
                lane["status"],
                ", ".join(lane["claims_locked"]) or "none",
            )
        ui.console.print(lanes)
    return 1 if failures or (args.strict and report["status"] != "READY") else 0


def command_domain(
    args: argparse.Namespace, ui: TerminalUI, store: SessionStore, state: dict[str, Any]
) -> int:
    draft = state.get("domain_draft") or {}
    idea = args.idea
    schema_version = int(getattr(args, "schema_version", 1))
    validation_evidence = None
    validation_path = None
    try:
        if getattr(args, "restart_clarifications", False):
            draft = {}
            state["domain_draft"] = {}
            store.save(state)
        if (
            draft.get("idea") != idea
            or not draft.get("questions")
            or int(draft.get("schema_version", 1)) != schema_version
        ):
            questions, _, _ = elicit_domain_questions(
                idea, _chat_fn(args.provider), args.model
            )
            draft = {
                "idea": idea,
                "schema_version": schema_version,
                "questions": questions,
                "answers": [],
            }
            state["domain_draft"] = draft
            store.save(state)
        answers = draft["answers"]
        for index, question in enumerate(draft["questions"], 1):
            if any(item.get("id") == question["id"] for item in answers):
                continue
            ui.console.print(f"[bold]{index}. {question['question']}[/bold]")
            answer = ui.ask("Answer: ").strip()
            if question["required"] and not answer:
                raise ValueError(
                    f"required clarification unanswered: {question['question']}"
                )
            answers.append({"id": question["id"], "answer": answer})
            store.save(state)
        compiler = (
            compile_domain_spec_v2 if schema_version == 2 else compile_domain_spec
        )
        compiler_chat = _chat_fn(
            args.provider,
            json_schema=DomainSpecV2.model_json_schema()
            if schema_version == 2
            else None,
        )
        compiler_kwargs = (
            {
                "progress": lambda message: ui.console.print(
                    f"[bold cyan]{escape(message)}[/bold cyan]"
                )
            }
            if schema_version == 2
            else {}
        )
        spec, yaml_text, _, _ = compiler(
            idea,
            draft["questions"],
            answers,
            compiler_chat,
            args.model,
            **compiler_kwargs,
        )
        root = Path(args.project_root).resolve()
        canonical = (
            root / "domains" / "v2" / f"{spec.module_name}.json"
            if schema_version == 2
            else root / "domains" / f"{spec.module_name}.yaml"
        )
        canonical_reviewed = canonical.exists() and (
            schema_version == 2 or load_spec(canonical).review_status == "reviewed"
        )
        if canonical_reviewed and not getattr(args, "replace_reviewed_domain", False):
            raise PermissionError(
                f"{spec.module_name!r} is reviewed and locked; generation cannot replace its "
                "YAML or implementation. Use --replace-reviewed-domain only after explicit review"
            )
        suffix = ".v2.yaml" if schema_version == 2 else ".generated.yaml"
        candidate = root / "domains" / "candidates" / f"{spec.module_name}{suffix}"
        candidate.parent.mkdir(parents=True, exist_ok=True)
        if candidate.exists() and not args.force:
            raise FileExistsError(
                f"refusing to overwrite candidate {candidate}; pass --force"
            )
        candidate.write_text(yaml_text, encoding="utf-8")
        outputs = (
            []
            if schema_version == 2
            else scaffold_domain(
                candidate,
                project_root=root,
                force=args.force,
                replace_reviewed=getattr(args, "replace_reviewed_domain", False),
            )
        )
        if schema_version == 2:
            ui.console.print(
                "[bold magenta]Running deterministic schema and TLC validation…[/bold magenta]"
            )
            validation_path = candidate.with_name(
                f"{spec.module_name}.v2.validation.json"
            )
            failure_path = candidate.with_name(
                f"{spec.module_name}.v2.validation_failed.json"
            )
            validation_evidence = validate_v2_candidate(
                candidate,
                validation_path,
                failure_path=failure_path,
                tlc_jar=config.TLC_JAR,
                java=getattr(config, "JAVA_BIN", "java"),
                timeout=config.TLC_TIMEOUT,
            )
    except (LLMError, ValueError, RuntimeError, OSError) as exc:
        ui.console.print(
            f"[bold red]Domain generation failed:[/bold red] {escape(str(exc))}"
        )
        return 2
    state["domain_draft"] = {}
    store.save(state)
    ui.console.print(
        f"[green]Generated unreviewed V{schema_version} candidate {spec.module_name}[/green]"
    )
    ui.console.print(f"  [path]{candidate}[/path]")
    for output in outputs:
        ui.console.print(f"  [path]{output}[/path]")
    if schema_version == 1:
        ui.console.print(
            "[yellow]Human review is required for extractor and renderer TODOs.[/yellow]"
        )
    else:
        ui.console.print(
            Panel(
                f"Status: VALIDATED\n"
                f"Candidate SHA-256: {validation_evidence.candidate_sha256}\n"
                f"Reachable states: {validation_evidence.reachable_state_count}\n"
                f"Reachable transitions: {validation_evidence.reachable_transition_count}\n"
                f"Evidence: {validation_path}",
                title="V2 bounded evidence",
                border_style="green",
            )
        )
        ui.console.print(
            "[yellow]Human review and explicit hash-bound promotion are still required.[/yellow]"
        )
    return 0


def command_validate_domain(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Validate captured V2 bytes through strict TLC and immutable publication."""
    from .domain_validation_workflow import (
        DOMAIN_VALIDATION_LIMITS, DomainValidationWorkflowRequest, run_domain_validation)
    from .workflow_contracts import WorkflowContext
    try:
        root = Path(args.project_root).expanduser().absolute()
        export = getattr(args, "json", None)
        outputs = {"emit_tla": args.emit_tla, "result_export": None if export == "-" else export}
        # Explicit CLI exports are rooted at the declared project. Internal
        # evidence remains separate when no derived export was requested.
        output_root = root if any(outputs.values()) else root / ".formalspecgen/cli-output"
        for key, value in outputs.items():
            if value is not None and Path(value).is_absolute():
                outputs[key] = str(Path(value).relative_to(output_root))
        request = DomainValidationWorkflowRequest.for_candidate(args.name, args.project_root,
            timeout=getattr(args, "timeout", 120), **outputs,
            **{key: getattr(args, key, DOMAIN_VALIDATION_LIMITS[key])
               for key in ("max_states", "max_transitions", "max_work_items")})
        source_root = Path.cwd() if root.is_relative_to(Path.cwd()) else root
        context = WorkflowContext.for_cli(request.required_effects(), workspace_root=source_root,
            output_root=output_root, resource_budget=DOMAIN_VALIDATION_LIMITS)
        result = run_domain_validation(request, context)
    except ValueError as exc:
        result = {"status": "DOMAIN_VALIDATION_FAILED", "claim": "NO_PROOF",
                  "request_satisfied": False, "code": "INVALID_REQUEST", "message": str(exc)}
    _write_json(result, "-" if getattr(args, "json", None) == "-" else None, ui.console)
    ui.console.print(f"Status: {result['status']}\nClaim: {result['claim']}")
    return 0 if result["request_satisfied"] else 1


def command_sign_artifact(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Create a detached GPG signature over any evidence artifact."""
    from .domain_v2_promotion import sign_artifact

    try:
        signature = sign_artifact(args.artifact, args.key)
    except (ValueError, FileNotFoundError) as exc:
        ui.console.print(f"[red]Signing failed:[/red] {exc}")
        return 2
    ui.console.print(f"Signature written to [path]{signature}[/path]")
    return 0


def command_manage_trust(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Add, remove, or list authorized reviewer keys in the trust registry."""
    from . import trust

    try:
        if args.add_key:
            result = trust.add_trusted_key(args.add_key, args.registry)
        elif args.remove_key:
            result = trust.remove_trusted_key(args.remove_key, args.registry)
        else:
            args.list_keys = True
            result = None
    except ValueError as exc:
        ui.console.print(f"[red]Trust operation failed:[/red] {exc}")
        return 2
    if result is not None:
        ui.console.print(
            f"{result['status']}: {result['key_id']} ({result['registry']})"
        )
    for item in trust.list_trusted_keys(args.registry):
        ui.console.print(
            f"  trusted: {item['key_id']}  (from {item.get('source', '?')})"
        )
    return 0


def command_generate_traceability(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Map requirements to invariants with bounded shared publication."""
    from .traceability_workflow import TRACEABILITY_BUDGET, run_traceability_workflow
    from .workflow_contracts import (
        TraceabilityWorkflowRequest, WorkflowContext, WorkflowInterface,
    )

    request = TraceabilityWorkflowRequest(
        args.domain, args.source, args.requirements,
        out=args.out, result_export=result_export_path(args.json_out))
    matrix_path = Path(request.out)
    export_path = (Path(request.result_export) if request.result_export
                   else matrix_path.with_suffix(".json"))
    # Explicit CLI inputs may be anywhere the local user can access.
    input_root = Path(os.path.commonpath([
        str(Path(value).parent) for value in
        (request.domain, request.source, request.requirements)]))
    context = WorkflowContext.for_cli(
        request.required_effects(WorkflowInterface.CLI),
        workspace_root=input_root, resource_budget=TRACEABILITY_BUDGET)
    output_root = Path(os.path.commonpath(
        [str(matrix_path.parent), str(export_path.parent)]))
    result = run_traceability_workflow(
        request, context, output_root=output_root,
        matrix_key=matrix_path.relative_to(output_root).as_posix(),
        export_key=export_path.relative_to(output_root).as_posix())
    if args.json_out == "-":
        _write_json(result, "-", ui.console)
    if not result["request_satisfied"]:
        ui.console.print(
            f"[red]Traceability generation failed:[/red] "
            f"{escape(result.get('message', 'unknown failure'))}")
        return 2
    coverage = result["coverage"]
    ui.console.print(
        f"Traceability matrix written to [path]{result['matrix_file']}[/path] "
        f"({coverage['mapped']}/{coverage['total']} requirements mapped)")
    return 0


def command_prove_equivalence(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Prove bounded behavioral bisimulation between two V2 machines."""
    from .equivalence import prove_equivalence

    result = prove_equivalence(args.baseline, args.refactored, args.mapping)
    if args.json_out:
        _write_json(result, args.json_out, ui.console)
    style = "green" if result["status"] == "EQUIVALENCE_PROVED" else "red"
    ui.console.print(
        f"[{style}]{result['status']}[/{style}]: "
        f"{result.get('reason', result.get('scope', ''))}"
    )
    return 0 if result["status"] == "EQUIVALENCE_PROVED" else 1


def command_verify_unbounded(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Prove an invariant inductive over the source's loops (k-induction)."""
    from .unbounded import verify_unbounded

    result = verify_unbounded(
        args.source, invariant=args.invariant, provider=args.provider
    )
    if args.json_out:
        _write_json(result, args.json_out, ui.console)
    style = "green" if result["status"] == "UNBOUNDED_VERIFIED" else "red"
    detail = result.get("message") or f"invariant: {result.get('invariant', '')}"
    ui.console.print(f"[{style}]{result['status']}[/{style}] — {detail}")
    return 0 if result["status"] == "UNBOUNDED_VERIFIED" else 1


def command_verify_linearizability(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Java lock correspondence + bounded-history linearizability."""
    from .linearizability import verify_linearizability

    result = verify_linearizability(args.source, args.domain)
    if args.json_out:
        _write_json(result, args.json_out, ui.console)
    style = "green" if result["status"] == "LINEARIZABILITY_PROVED" else "red"
    detail = result.get("message") or result.get("scope", "")
    ui.console.print(f"[{style}]{result['status']}[/{style}] — {detail}")
    return 0 if result["status"] == "LINEARIZABILITY_PROVED" else 1


def command_verify_distributed(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Safety under injected network faults (loss/duplication/reordering)."""
    from .distributed import verify_distributed

    faults = [item.strip() for item in args.faults.split(",") if item.strip()]
    fields = [item.strip() for item in args.message_fields.split(",") if item.strip()]
    result = verify_distributed(args.domain, faults=faults, message_fields=fields)
    if args.json_out:
        _write_json(result, args.json_out, ui.console)
    style = "green" if result["status"] == "DISTRIBUTED_SAFETY_PROVED" else "red"
    detail = result.get("message") or f"faults: {result.get('fault_model', [])}"
    ui.console.print(f"[{style}]{result['status']}[/{style}] — {detail}")
    return 0 if result["status"] == "DISTRIBUTED_SAFETY_PROVED" else 1


def command_verify_heap(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Unbounded heap-shape verification via ghost predicates (Rust/Prusti,
    C/Frama-C WP on intrusive lists)."""
    from .heap import verify_heap

    result = verify_heap(args.source, provider=args.provider)
    if args.json_out:
        _write_json(result, args.json_out, ui.console)
    style = "green" if result["status"] == "HEAP_VERIFICATION_PROVED" else "red"
    detail = result.get("message") or result.get("scope", "")
    ui.console.print(f"[{style}]{result['status']}[/{style}] — {detail}")
    return 0 if result["status"] == "HEAP_VERIFICATION_PROVED" else 1


def command_verify_hal(args: argparse.Namespace, ui: TerminalUI) -> int:
    """HAL/MMIO register discipline via probed Frama-C WP witnesses."""
    from .hal_mmio import verify_hal

    result = verify_hal(args.source)
    if args.json_out:
        _write_json(result, args.json_out, ui.console)
    style = "green" if result["status"] == "HAL_VERIFICATION_PROVED" else "red"
    detail = result.get("message") or ", ".join(result.get("lanes", []))
    ui.console.print(f"[{style}]{result['status']}[/{style}] — {detail}")
    return 0 if result["status"] == "HAL_VERIFICATION_PROVED" else 1


def command_verify_lockfree(args: argparse.Namespace, ui: TerminalUI) -> int:
    """OS lane 1: lock-free SPSC ring under real ESBMC interleaving."""
    from .lockfree import verify_lockfree

    result = verify_lockfree(args.source)
    if args.json_out:
        _write_json(result, args.json_out, ui.console)
    style = "green" if result["status"] == "LOCK_FREE_LINEARIZABILITY_PROVED" else "red"
    detail = result.get("message") or result.get("scope", "concurrent_interleaving_bmc")
    ui.console.print(f"[{style}]{result['status']}[/{style}] — {detail}")
    return 0 if result["status"] == "LOCK_FREE_LINEARIZABILITY_PROVED" else 1


def command_macro_dictionary(args: argparse.Namespace, ui: TerminalUI) -> int:
    """M35: load a macros.json dictionary; with --source translate its
    macro invocations (LLM proposals for unknowns), with --synthesize run
    the full macros-to-V2 chain including the real-Z3 model proof."""
    from .macro_semantics import (
        load_macro_dictionary,
        synthesize_v2_from_macros,
        translate_macros,
    )

    if args.synthesize:
        if not args.source:
            ui.console.print("[red]--synthesize requires --source[/red]")
            return 2
        result = synthesize_v2_from_macros(
            args.source,
            args.dictionary,
            provider=args.provider,
            project_root=Path(args.source).parent,
            verify=not args.no_verify,
        )
    elif args.source:
        loaded = load_macro_dictionary(args.dictionary)
        if loaded.get("status") != "MACRO_DICTIONARY_LOADED":
            result = loaded
        else:
            result = translate_macros(
                args.source, loaded["dictionary"], provider=args.provider
            )
    else:
        result = load_macro_dictionary(args.dictionary)
    if args.json_out:
        _write_json(result, args.json_out, ui.console)
    proved = result.get("status") in {
        "MACRO_DICTIONARY_LOADED",
        "MACROS_TRANSLATED",
        "V2_SYNTHESIZED_FROM_MACROS",
    }
    style = "green" if proved else "red"
    detail = result.get("message") or result.get("status", "")
    ui.console.print(f"[{style}]{result.get('status', 'FAILED')}[/{style}] — {detail}")
    return 0 if proved else 1


def command_promote_domain(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Promote a reviewed candidate without letting generated text assign its own trust."""
    root = Path(args.project_root).resolve()
    try:
        name = _domain_candidate_name(args.name)
    except ValueError as exc:
        ui.console.print(
            f"[bold red]Domain promotion failed:[/bold red] {escape(str(exc))}"
        )
        return 2
    requested_schema = getattr(args, "schema_version", None)
    explicit_validation = getattr(args, "validation_evidence", None)
    applicability_options = (getattr(args, "accept_validation_sha256", None),
                             getattr(args, "validation_config", None))
    if requested_schema is None:
        v2_validation = root / "domains" / "candidates" / f"{name}.v2.validation.json"
        requested_schema = 2 if explicit_validation or any(applicability_options) or v2_validation.exists() else 1
    if int(requested_schema) == 1 and (explicit_validation or any(applicability_options)):
        ui.console.print("[bold red]Validation applicability options require schema version 2.[/bold red]")
        return 2
    if int(requested_schema) == 2:
        candidate = root / "domains" / "candidates" / f"{name}.v2.yaml"
        validation = (Path(explicit_validation).expanduser() if explicit_validation else
                      root / "domains" / "candidates" / f"{name}.v2.validation.json")
        if not validation.is_absolute():
            validation = root / validation
        canonical = root / "domains" / "v2" / f"{name}.json"
        try:
            if not args.accept_candidate_sha256:
                raise ValueError("V2 promotion requires --accept-candidate-sha256")
            if canonical.exists() and not args.replace_reviewed_domain:
                raise PermissionError(
                    f"reviewed V2 domain {name!r} already exists; use --replace-reviewed-domain"
                )
            from .domain_validation_identity import read_validation_config
            validation_config = getattr(args, "validation_config", None)
            reviewed = promote_validated_candidate(
                candidate,
                validation,
                canonical,
                accept_candidate_sha256=args.accept_candidate_sha256,
                signing_key=getattr(args, "signing_key", None),
                accept_validation_sha256=getattr(args, "accept_validation_sha256", None),
                validation_config=(read_validation_config(root / validation_config)
                    if validation_config else None),
            )
        except (ValueError, OSError) as exc:
            ui.console.print(
                f"[bold red]V2 domain promotion failed:[/bold red] {escape(str(exc))}"
            )
            return 2
        ui.console.print(
            f"[green]Promoted reviewed V2 domain {name}[/green]\n"
            f"  [path]{canonical}[/path]\n"
            f"  accepted candidate: {reviewed.accepted_candidate_sha256}"
        )
        if getattr(args, "signing_key", None):
            ui.console.print(f"  promotion signature: {canonical}.promotion.sig")
        return 0
    candidate = root / "domains" / "candidates" / f"{name}.generated.yaml"
    canonical = root / "domains" / f"{name}.yaml"
    try:
        spec = load_spec(candidate)
        if spec.module_name != name:
            raise ValueError(
                f"candidate declares module {spec.module_name!r}, expected {name!r}"
            )
        if (
            canonical.exists()
            and load_spec(canonical).review_status == "reviewed"
            and not (args.replace_reviewed_domain)
        ):
            raise PermissionError(
                f"reviewed domain {name!r} already exists; use --replace-reviewed-domain"
            )
        required = [
            root / "pipeline" / "domains" / f"{name}_extract.py",
            root / "pipeline" / "domains" / f"{name}_render.py",
            root / "tests" / f"test_{name}_domain.py",
        ]
        missing = [str(path) for path in required if not path.exists()]
        if missing:
            raise FileNotFoundError(
                "promotion artifacts are missing: " + ", ".join(missing)
            )
        forbidden = (
            "TODO",
            "plugin is scaffolded",
            "del code, clarifications, abstraction",
            "del model",
        )
        blocked = [
            str(path)
            for path in required[:2]
            if any(marker in path.read_text(encoding="utf-8") for marker in forbidden)
        ]
        if blocked:
            raise ValueError(
                "adapter/renderer remains an unreviewed fail-closed stub: "
                + ", ".join(blocked)
            )
        reviewed = spec.model_copy(
            update={"review_status": "reviewed", "schema_version": 1}
        )
        canonical.parent.mkdir(parents=True, exist_ok=True)
        canonical.write_text(
            yaml.safe_dump(
                reviewed.model_dump(mode="json"), sort_keys=False, allow_unicode=True
            ),
            encoding="utf-8",
        )
    except (ValueError, OSError) as exc:
        ui.console.print(
            f"[bold red]Domain promotion failed:[/bold red] {escape(str(exc))}"
        )
        return 2
    ui.console.print(
        f"[green]Promoted reviewed domain {name}[/green]\n  [path]{canonical}[/path]"
    )
    return 0




























































































































































































































































































































































def command_compose(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Compose reviewed V2 domains into orchestrators and let OpenJML ESC judge the glue."""
    from . import composition_render

    try:
        value = json.loads(Path(args.artifact).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        ui.console.print(
            f"[bold red]Composition artifact unreadable:[/bold red] {escape(str(exc))}"
        )
        return 2
    if getattr(args, "lang", "java") != "java":
        from .polyglot_composition import verify_polyglot_composition

        verdict = verify_polyglot_composition(
            value, args.v2_dir, language=args.lang, run_esc=not args.no_esc
        )
        if args.out_dir and verdict.get("files"):
            destination = Path(args.out_dir)
            destination.mkdir(parents=True, exist_ok=True)
            for name, source in verdict["files"].items():
                (destination / name).write_text(source, encoding="utf-8")
        if args.json:
            _write_json(verdict, args.json, ui.console)
        style = "green" if verdict["status"] in {"COMPOSITION_VERIFIED"} else "yellow"
        ui.console.print(
            Panel(
                f"Status: {verdict['status']}\nClaim: {verdict.get('claim', 'NO_PROOF')}\n"
                f"Scope: {verdict.get('scope', 'n/a')}",
                title="Polyglot composition verification",
                border_style=style,
            )
        )
        if verdict.get("disclaimer"):
            ui.console.print(verdict["disclaimer"], style="dim")
        return 0 if verdict["status"] == "COMPOSITION_VERIFIED" else 1
    verdict = composition_render.verify_composition(
        value,
        args.v2_dir,
        run_esc=not args.no_esc,
        actors=getattr(args, "actors", None).split(",")
        if getattr(args, "actors", None)
        else None,
    )
    if args.out_dir and verdict.get("files"):
        destination = Path(args.out_dir)
        destination.mkdir(parents=True, exist_ok=True)
        for name, source in verdict["files"].items():
            (destination / name).write_text(source, encoding="utf-8")
    if args.json:
        _write_json(verdict, args.json, ui.console)
    style = (
        "green"
        if verdict["status"] in {"COMPOSITION_VERIFIED", "COMPOSITION_CHECKED"}
        else "yellow"
    )
    ui.console.print(
        Panel(
            f"Status: {verdict['status']}\nClaim: {verdict.get('claim', 'NO_PROOF')}\n"
            f"Scope: {verdict.get('scope', 'n/a')}",
            title="Composition verification",
            border_style=style,
        )
    )
    if verdict.get("disclaimer"):
        ui.console.print(verdict["disclaimer"], style="dim")
    return (
        0 if verdict["status"] in {"COMPOSITION_VERIFIED", "COMPOSITION_CHECKED"} else 1
    )


def command_reverify(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Re-prove composition after a reviewed module contract changed."""
    from . import composition_render

    try:
        value = json.loads(Path(args.artifact).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        ui.console.print(
            f"[bold red]Composition artifact unreadable:[/bold red] {escape(str(exc))}"
        )
        return 2
    verdict = composition_render.reverify_composition(
        value, args.changed_module, args.v2_dir
    )
    if args.json:
        _write_json(verdict, args.json, ui.console)
    style = "green" if verdict["status"] in {"REVERIFIED", "NOT_IMPACTED"} else "yellow"
    ui.console.print(
        Panel(
            f"Status: {verdict['status']}\nChanged module: {verdict.get('changed_module')}\n"
            f"Impacted components: {', '.join(verdict.get('impacted_components') or [])}\n"
            f"Impacted use cases: {', '.join(verdict.get('impacted_use_cases') or [])}",
            title="Composition re-verification",
            border_style=style,
        )
    )
    return 0 if verdict["status"] in {"REVERIFIED", "NOT_IMPACTED"} else 1


def command_system(args: argparse.Namespace, ui: TerminalUI) -> int:
    """Verify component implementations in isolation before composing the system."""
    from .system_orchestrator import verify_system

    try:
        value = json.loads(Path(args.artifact).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        ui.console.print(
            f"[bold red]System artifact unreadable:[/bold red] {escape(str(exc))}"
        )
        return 2
    if getattr(args, "mode", "implement") == "refactor":
        from .system_orchestrator import refactor_system

        verdict = refactor_system(
            value, out_dir=args.out_dir, max_workers=args.max_workers
        )
    elif getattr(args, "mode", "implement") == "correct":
        from .system_orchestrator import correct_system

        verdict = correct_system(
            value,
            out_dir=args.out_dir,
            max_workers=args.max_workers,
            provider=args.provider,
            model=args.model,
            max_attempts=args.max_attempts,
            executable=args.executable,
        )
    else:
        verdict = verify_system(
            value,
            out_dir=args.out_dir,
            max_workers=args.max_workers,
            executable=args.executable,
        )
    if args.json:
        _write_json(verdict, args.json, ui.console)
    style = (
        "green"
        if verdict["status"]
        in {
            "SYSTEM_SYNTHESIS_VERIFIED",
            "SYSTEM_REFACTOR_VERIFIED",
            "SYSTEM_CORRECTION_VERIFIED",
        }
        else "red"
    )
    ui.console.print(
        Panel(
            f"Status: {verdict['status']}\nClaim: {verdict.get('claim', 'NO_PROOF')}\n"
            f"Components: {len(verdict.get('components') or [])}",
            title="System verification",
            border_style=style,
        )
    )
    return (
        0
        if verdict["status"]
        in {
            "SYSTEM_SYNTHESIS_VERIFIED",
            "SYSTEM_REFACTOR_VERIFIED",
            "SYSTEM_CORRECTION_VERIFIED",
        }
        else 1
    )


def command_unified_system(args: argparse.Namespace, ui: TerminalUI) -> int:
    if args.lang != "java":
        from .polyglot_composition import verify_polyglot_composition

        try:
            value = json.loads(Path(args.artifact).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            ui.console.print(
                f"[bold red]Artifact unreadable:[/bold red] {escape(str(exc))}"
            )
            return 2
        verdict = verify_polyglot_composition(
            value, getattr(args, "v2_dir", None), language=args.lang
        )
        if verdict.get("files"):
            destination = Path(args.out_dir)
            destination.mkdir(parents=True, exist_ok=True)
            for name, source in verdict["files"].items():
                (destination / name).write_text(source, encoding="utf-8")
        if args.json:
            _write_json(verdict, args.json, ui.console)
        ui.console.print(
            f"Status: {verdict.get('status')}\nClaim: {verdict.get('claim')}"
        )
        return 0 if verdict.get("status") in {"LOWERED", "COMPOSITION_VERIFIED"} else 1
    from .unified_system_runner import run_unified_system

    verdict = run_unified_system(args.artifact, args.evidence, args.out_dir, args.lang)
    if args.json:
        _write_json(verdict, args.json, ui.console)
    ui.console.print(f"Status: {verdict.get('status')}\nClaim: {verdict.get('claim')}")
    return 0 if verdict.get("status") in {"LOWERED", "VERIFIED"} else 1


def _domain_candidate_name(value: str) -> str:
    """Accept a module name or displayed candidate filename without allowing paths."""
    from .domain_validation_workflow import domain_candidate_name
    return domain_candidate_name(value)


def build_parser(
    plugins: tuple[CommandPlugin, ...] = (),
) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="formalspecgen",
        description="NL → contracts → bounded architecture evidence → verified implementation",
    )
    parser.add_argument(
        "--version", action="version", version=f"formalspecgen {__version__}"
    )
    sub = parser.add_subparsers(dest="command")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--provider", choices=["glm", "openai", "ollama"], default="ollama"
    )
    common.add_argument("--model")

    reason = sub.add_parser("reason", help="bounded finite projection analysis; no implementation proof")
    reason.add_argument("operation", choices=["example", "validate", "prepare", "check-actions", "generate-consumer", "test-consumer", "project", "replay"])
    reason.add_argument("source", nargs="?")
    reason.add_argument("--publish", action="store_true", help="immutable artifacts; required for prepare/check-actions/generate-consumer/test-consumer/project/replay")
    reason.add_argument("--expected-input-sha256", help="bind the exact captured source or raw audit bytes")
    reason.add_argument("--consumer", help="test-consumer only: captured CommonJS implementation")
    reason.add_argument("--expected-consumer-sha256", help="test-consumer requires the exact implementation digest")
    reason.add_argument("--json", nargs="?", const="-", choices=["-"])

    engineering = sub.add_parser("engineering", help="candidate model tests, traceability and reports")
    engineering.add_argument("operation", choices=["tests", "traceability", "report"])
    engineering.add_argument("source")
    engineering.add_argument("--rules")
    engineering.add_argument("--database")
    engineering.add_argument("--domain")
    engineering.add_argument("--consumer-evidence", help="report only: retained finite-consumer manifest")
    engineering.add_argument("--expected-consumer-evidence-sha256", help="report requires the accepted manifest digest")
    engineering.add_argument("--publish", action="store_true")
    engineering.add_argument("--json", nargs="?", const="-", choices=["-"])

    rules = sub.add_parser("rules", help="finite decision-table analysis and test plans")
    rules.add_argument("operation", choices=["example", "check", "derive-tests"])
    rules.add_argument("source", nargs="?")
    rules.add_argument("--catalogue")
    rules.add_argument("--max-cases", type=int, default=4096)
    rules.add_argument("--max-evaluations", type=int, default=8000000)
    rules.add_argument("--max-tests", type=int, default=256)
    rules.add_argument("--publish", action="store_true")
    rules.add_argument("--json", nargs="?", const="-", choices=["-"])

    requirements = sub.add_parser("requirements", help="candidate requirements, glossary and use cases")
    requirements.add_argument("operation", choices=["example", "validate", "lint", "extract"])
    requirements.add_argument("source", nargs="?", help="catalogue JSON, or UTF-8 brief for extraction")
    requirements.add_argument("--provider", choices=["openai", "ollama", "glm"])
    requirements.add_argument("--model")
    requirements.add_argument("--publish", action="store_true")
    requirements.add_argument("--json", nargs="?", const="-", choices=["-"])

    diagram = sub.add_parser("diagram", help="bounded model views, source tracing and isolated SVG export")
    diagram.add_argument("operation", choices=["generate", "validate", "trace", "render"])
    diagram.add_argument("source", help="relational or V2 JSON inside the workspace; no raw PlantUML")
    diagram.add_argument("--view", choices=["class", "erd", "state", "usecase", "activity", "sequence"], required=True)
    diagram.add_argument("--expected-input-sha256", help="captured input identity; required for trace")
    diagram.add_argument("--use-case", help="exact use-case ID; required for activity/sequence")
    diagram.add_argument("--element", help="trace only: exact diagram element identifier")
    diagram.add_argument("--max-states", type=int, default=64)
    diagram.add_argument("--max-edges", type=int, default=256)
    diagram.add_argument("--publish", action="store_true", help="immutable output; required for render")
    diagram.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured stdout")

    database = sub.add_parser("db", help="bounded relational design and constraint-test generation; no SQL execution")
    database.add_argument("operation", choices=["example", "design", "validate", "normalize", "generate-schema", "generate-tests", "build"])
    database.add_argument("source", nargs="?", help="workspace JSON model; required except for example")
    database.add_argument("--publish", action="store_true", help="publish immutable generation artifacts")
    database.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured stdout")
    test = sub.add_parser("test", help="generate review-only tests without execution")
    test.add_argument("operation", choices=["generate"])
    test.add_argument("source", help="source inside the current workspace")
    test.add_argument("--language", choices=["java", "rust", "c", "cpp"], required=True)
    test.add_argument("--provider", choices=["glm", "openai", "ollama"], required=True)
    test.add_argument("--model")
    test.add_argument("--diagnostics", default="", help="optional bounded Java ESC diagnostics")
    test.add_argument("--publish", action="store_true", help="publish immutable generation artifacts")
    test.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured stdout")

    contract = sub.add_parser("contract", help="extract or compare supported Java/JML contract surfaces; no proof")
    contract.add_argument("operation", choices=["extract", "diff"])
    contract.add_argument("source", help="baseline Java/JML source inside the current workspace")
    contract.add_argument("--candidate", help="candidate Java/JML source; required only for diff")
    contract.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured stdout only; no export")

    project = sub.add_parser("project", help="validate, plan or inspect declared change impact without executing workflows")
    project.add_argument("operation", choices=["validate", "plan", "impact"])
    project.add_argument("manifest", help="versioned JSON project manifest inside the current workspace")
    project.add_argument("--target", help="select one target and its declared dependencies")
    project.add_argument("--changed", action="append", help="impact only: changed path relative to the manifest directory; repeatable")
    project.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured stdout only; no export")
    worker = sub.add_parser("worker", help="read stored worker artifact references; never download or accept them")
    worker.add_argument("operation", choices=["artifacts"])
    worker.add_argument("work_item_id", help="principal-owned worker assignment identifier")
    worker.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured result on stdout only")
    run = sub.add_parser("run", help="read an existing supervised run; never resume or retry it")
    run.add_argument("operation", choices=["show"])
    run.add_argument("run_id", help="principal-owned supervised run identifier")
    run.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured result on stdout only")
    discovery = sub.add_parser("capabilities", help="describe capability profiles without executing probes")
    discovery.add_argument("name", nargs="?", help="exact registry, CLI, or MCP identifier; omit to list all")
    discovery.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured stdout only")
    evidence = sub.add_parser(
        "evidence", help="validate, explain or compare ledger records without asserting proof or trust")
    evidence.add_argument("operation", choices=["validate", "explain", "diff"])
    evidence.add_argument("manifest", help="RunLedger terminal manifest JSON")
    evidence.add_argument("--expected-sha256", help="optional caller-supplied manifest digest")
    evidence.add_argument("--comparison-manifest", help="second manifest, required only for diff")
    evidence.add_argument("--comparison-expected-sha256", help="optional second manifest digest, only for diff")
    evidence.add_argument("--source", help="check primary-source bytes for a supported verification receipt; not full proof applicability")
    evidence.add_argument("--json", nargs="?", const="-", choices=["-"],
                          help="structured stdout only; this command never exports files")

    doctor = sub.add_parser(
        "doctor", help="report judge readiness and evidence ceilings"
    )
    doctor.add_argument(
        "--json",
        nargs="?",
        const="-",
        metavar="PATH",
        help="write structured report to PATH, or stdout when omitted",
    )
    doctor.add_argument(
        "--require",
        action="append",
        default=[],
        metavar="JUDGE",
        help="exit non-zero unless this judge is READY (repeatable)",
    )
    doctor.add_argument(
        "--strict",
        action="store_true",
        help="exit non-zero on a misconfigured or broken installed judge",
    )
    doctor.add_argument(
        "--judges",
        action="store_true",
        help="include the executable judge manifest (always NO_PROOF)",
    )

    draft = sub.add_parser(
        "draft", parents=[common], help="clarify NL and draft checked JML"
    )
    draft.add_argument("requirement")
    draft.add_argument("--no-clarify", action="store_true")
    draft.add_argument("--lang", choices=["java", "rust", "c", "cpp"], default="java")
    draft.add_argument("--out-file", help="contract destination")
    draft.add_argument(
        "--canonical-domain",
        metavar="DOMAIN",
        help="deterministically render a reviewed domain contract after clarification",
    )
    draft.add_argument("--fallback-provider", choices=["glm", "openai", "ollama"])
    draft.add_argument("--out")
    draft.add_argument("--max-attempts", type=int)
    draft.add_argument("--resample-budget", type=int)
    draft.add_argument("--feedback-budget", type=int)
    draft.add_argument("--generation-only", action="store_true", help="capture reviewed V2 inputs and generate Java without execution")
    draft.add_argument("--domain-candidate", help="original validation candidate bytes")
    draft.add_argument("--validation-evidence", help="applicable V2 validation artifact")
    draft.add_argument("--json", nargs="?", const="-", choices=["-"], help="structured stdout for --generation-only")

    implement = sub.add_parser(
        "implement",
        parents=[common],
        help="synthesize bodies for trusted Java/JML, Rust/Prusti, or C/ACSL",
    )
    implement.add_argument("stub")
    implement.add_argument("--out")
    implement.add_argument("--json")
    implement.add_argument("--canonical-java", action="store_true", help="captured reviewed V2 Java profile; one candidate and strict ESC")
    implement.add_argument("--domain-candidate", help="original validation candidate bytes")
    implement.add_argument("--candidate", help="implementation source; omit for one bounded provider response")
    implement.add_argument("--max-attempts", type=int, default=5)
    implement.add_argument("--resample-budget", type=int, default=1)
    implement.add_argument("--feedback-budget", type=int, default=4)
    implement.add_argument("--accept-pass", action="append", default=[])
    implement.add_argument(
        "--assurance-level",
        choices=["critical", "standard", "lightweight"],
        default="critical",
    )
    implement.add_argument(
        "--method-proof-only",
        action="store_true",
        help="run method synthesis and ESC without TLC; does not claim critical assurance",
    )
    implement.add_argument(
        "--clarifications",
        help="authoritative concurrency assumptions used by critical TLC checking",
    )
    implement.add_argument(
        "--abstraction",
        choices=["atomic_operations", "lock_protocol"],
        default="atomic_operations",
    )
    implement.add_argument(
        "--v2-reviewed-domain",
        help="reviewed V2 JSON used by the generic refinement gate",
    )
    implement.add_argument(
        "--v2-validation-evidence",
        help="hash-bound VALIDATED evidence for --v2-reviewed-domain",
    )
    implement.add_argument(
        "--parallel-wrapper",
        choices=["rayon"],
        help="wrap a proved immutable scalar Rust kernel deterministically",
    )
    implement.add_argument(
        "--parallel-kernel",
        default="process_chunk",
        help="proved Rust kernel name for --parallel-wrapper",
    )
    implement.add_argument("--parallel-out", help="generated parallel Rust destination")
    implement.add_argument(
        "--dependencies",
        choices=["stripe", "aws", "curl", "kernel-driver"],
        help="fill a generated external adapter using a dependency SDK",
    )
    implement.add_argument(
        "--dma-profile",
        dest="dma_profile",
        default=None,
        metavar="PROFILE_JSON",
        help="kernel-driver adapters: the declared "
        "{memory_map, dma_contracts} the glue must "
        "respect (required for --dependencies "
        "kernel-driver)",
    )

    check = sub.add_parser(
        "verify", help="run the selected verifier on Java/JML, Rust, C, or C++ source")
    check.add_argument("source")
    check.add_argument("--mode", choices=["parse", "check", "esc"], default="esc")
    check.add_argument("--json")
    check.add_argument(
        "--backend",
        choices=["prusti", "kani"],
        default="prusti",
        help="Rust verifier; ignored for Java and C",
    )

    verify_refactor = sub.add_parser(
        "verify-refactor", help="prove a narrow Java/JML contract-preserving refactor"
    )
    verify_refactor.add_argument(
        "baseline", help="previously trusted Java/JML revision"
    )
    verify_refactor.add_argument(
        "refactored", help="refactored Java/JML revision or multi-file source directory"
    )
    verify_refactor.add_argument("--json", help="machine-readable evidence destination")
    verify_refactor.add_argument(
        "--signing-key", help="GPG key ID for a detached verdict signature"
    )

    optimize = sub.add_parser(
        "optimize-algorithm",
        parents=[common],
        help="rewrite a verified Java algorithm and re-run its proof gates",
    )
    optimize.add_argument("source")
    optimize.add_argument(
        "--strategy",
        choices=["hashmap", "two_pointer", "binary_search", "nested_loop"],
        required=True,
        help="hashmap, two_pointer, or binary_search; nested_loop is retained for compatibility but always rejected",
    )
    optimize.add_argument("--out", required=True)
    optimize.add_argument("--json")

    discover = sub.add_parser(
        "discover-algorithms",
        parents=[common],
        help="fan out verified algorithm strategy candidates",
    )
    discover.add_argument("source")
    discover.add_argument("--out-dir", default="discovered")
    discover.add_argument(
        "--strategies", default="all", help="all or comma-separated strategy names"
    )
    discover.add_argument("--max-workers", type=int, default=3)
    discover.add_argument("--json")

    security = sub.add_parser(
        "assess-security", help="run formal CWE mapping and SAST assessment"
    )
    security.add_argument("source")
    security.add_argument("--json")
    security.add_argument(
        "--no-sast",
        action="store_true",
        help="skip Semgrep; report is limited to formal evidence",
    )
    security_inspect = sub.add_parser(
        "security-inspect", help="inspect code for formal and SAST findings"
    )
    security_inspect.add_argument("source")
    security_inspect.add_argument("--json")
    security_exploit = sub.add_parser(
        "security-exploit", help="generate safe local JUnit PoC templates"
    )
    security_exploit.add_argument("report")
    security_exploit.add_argument("target")
    security_exploit.add_argument("--out-dir", default="security-pocs")
    security_exploit.add_argument("--json")
    remediation = sub.add_parser(
        "remediate", parents=[common], help="generate a verified defensive patch copy"
    )
    remediation.add_argument("target")
    remediation.add_argument("report")
    remediation.add_argument("--out-dir", default="remediated")
    remediation.add_argument("--json")
    correction = sub.add_parser(
        "correct-behavior",
        parents=[common],
        help="strengthen a contract and prove a defensive behavior correction",
    )
    correction.add_argument("target")
    correction.add_argument("--cwe", required=True)
    correction.add_argument(
        "--strategy",
        choices=[
            "bound-loop",
            "static-pool",
            "bounded-cache",
            "bounded-pool",
            "checked-math",
            "lock-timeout",
            "canonicalize",
            "fail-safe",
            "immutable-snapshot",
        ],
        help="deterministic correction strategy: capacity bounding "
        "(bound-loop/static-pool/bounded-cache/bounded-pool, CWE-400), "
        "overflow-checked arithmetic (checked-math, CWE-190), bounded "
        "lock waits (lock-timeout, CWE-667), output encoding "
        "(canonicalize, CWE-79), assert elimination (fail-safe, "
        "CWE-617), or immutable snapshots (immutable-snapshot, CWE-362)",
    )
    correction.add_argument(
        "--hardware",
        metavar="PROFILE.json",
        help="hardware profile deriving physical capacity bounds "
        "(SRAM/stack limits; mints HARDWARE_MEMORY_BOUND_PROVEN)",
    )
    correction.add_argument(
        "--struct-size-bytes",
        type=int,
        help="explicit element size for --hardware capacity derivation",
    )
    correction.add_argument(
        "--pool-field",
        help="bounded integer occupancy counter to materialize as a pool",
    )
    correction.add_argument(
        "--auto-strategy",
        action="store_true",
        help="route the correction strategy from the code's own "
        "shape (deterministic; fails closed when nothing "
        "matches)",
    )
    correction.add_argument("--out-dir", default="corrections")
    correction.add_argument("--max-attempts", type=int, default=3)
    correction.add_argument("--json")

    bisimulation = sub.add_parser(
        "verify-bisimulation",
        help="validate a scoped state mapping without claiming equivalence",
        description="Mapping/API preflight only (NO_PROOF); does not prove behavioral or heap equivalence.",
    )
    bisimulation.add_argument("baseline")
    bisimulation.add_argument("refactored")
    bisimulation.add_argument("mapping")
    bisimulation.add_argument("--json")

    inspect = sub.add_parser(
        "inspect",
        help="deterministically inspect one Java class for refactoring signals",
    )
    inspect.add_argument("source", help="Java/JML source to inspect")
    inspect.add_argument("--json", help="machine-readable findings destination")

    apply_refactor = sub.add_parser(
        "apply-refactor",
        help="apply a hash-bound deterministic Java refactoring profile",
    )
    apply_refactor.add_argument("source", help="baseline Java/JML source")
    apply_refactor.add_argument(
        "--inspection", help="hash-bound inspect JSON evidence (Java lanes)"
    )
    apply_refactor.add_argument(
        "--pattern",
        choices=[
            "extract-method",
            "factory-method",
            "state",
            "decorator",
            "facade",
            "null-object",
            "strategy",
        ],
        default="extract-method",
    )
    apply_refactor.add_argument(
        "--method", required=True, help="inspected long method name"
    )
    apply_refactor.add_argument(
        "--out", required=True, help="same-named refactored Java path"
    )
    apply_refactor.add_argument("--json", help="combined transformation/proof evidence")

    architecture = sub.add_parser(
        "architecture", help="render typed IR and run bounded TLC"
    )
    architecture.add_argument("stub")
    architecture.add_argument("--clarifications")
    architecture.add_argument(
        "--abstraction",
        choices=["atomic_operations", "lock_protocol"],
        default="atomic_operations",
    )
    architecture.add_argument("--emit-tla")
    architecture.add_argument("--json")
    design = sub.add_parser(
        "design-system",
        help="generate a bounded architecture artifact from natural language",
    )
    design.add_argument("requirement")
    design.add_argument(
        "--provider", choices=["glm", "openai", "ollama"], default="ollama"
    )
    design.add_argument("--out-file", default="architecture.json")
    design.add_argument("--json", help="machine-readable design evidence destination")
    design.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="TLC timeout in seconds; bounds unbounded model attempts",
    )
    design.add_argument("--max-attempts", type=int, default=3)
    design.add_argument(
        "--staged",
        action="store_true",
        help="use typed fragment elicitation and TLA/TLC publication gate",
    )
    design.add_argument(
        "--lang",
        choices=["java", "rust", "c", "cpp"],
        default="java",
        help="target source language for deterministic component filenames",
    )
    validate_arch = sub.add_parser(
        "validate-architecture",
        help="validate unified staged architecture JSON with TLC",
    )
    validate_arch.add_argument("artifact")
    validate_arch.add_argument("--json")
    validate_arch.add_argument("--timeout", type=int, default=120)

    domain = sub.add_parser(
        "domain", parents=[common], help="elicit and scaffold a domain plugin"
    )
    domain.add_argument("idea")
    domain.add_argument("--project-root", default=".")
    domain.add_argument("--force", action="store_true")
    domain.add_argument(
        "--replace-reviewed-domain",
        action="store_true",
        help="explicitly authorize replacing reviewed domain artifacts",
    )
    domain.add_argument(
        "--restart-clarifications",
        action="store_true",
        help="discard saved domain answers and elicit a consistent set again",
    )
    domain.add_argument(
        "--schema-version",
        type=int,
        choices=[1, 2],
        default=1,
        help="candidate schema; V2 is typed and uses validate-domain",
    )
    validate_domain = sub.add_parser(
        "validate-domain", help="validate a typed V2 candidate with traversal and TLC"
    )
    validate_domain.add_argument("name")
    validate_domain.add_argument("--project-root", default=".")
    validate_domain.add_argument("--emit-tla")
    validate_domain.add_argument("--timeout", type=int, default=120)
    validate_domain.add_argument("--json", help="New result file under project root, or '-' for stdout")
    validate_domain.add_argument("--max-states", type=int, default=100_000)
    validate_domain.add_argument("--max-transitions", type=int, default=1_000_000)
    validate_domain.add_argument("--max-work-items", type=int, default=2_000_000)
    promote = sub.add_parser(
        "promote-domain", help="promote a reviewed candidate domain"
    )
    sign_cmd = sub.add_parser(
        "sign-artifact", help="create a detached GPG signature over an artifact"
    )
    sign_cmd.add_argument("artifact")
    sign_cmd.add_argument("--key", required=True, help="local-user key id or email")
    heap = sub.add_parser(
        "verify-heap", help="unbounded heap-shape verification (ghost predicates)"
    )
    heap.add_argument(
        "source",
        help="Rust (.rs, Box-linked structs) or C (.c/.h, "
        "self-referential struct / intrusive list) source",
    )
    heap.add_argument("--provider", default="ollama")
    heap.add_argument("--json", dest="json_out", default=None)
    hal = sub.add_parser(
        "verify-hal",
        help="HAL/MMIO register discipline (Frama-C WP "
        "on bitfield registers + window translation)",
    )
    hal.add_argument(
        "source",
        help="C .c/.h HAL source (bitfield register "
        "structs, PADDR<->PPTR window macros)",
    )
    hal.add_argument("--json", dest="json_out", default=None)
    macros = sub.add_parser(
        "macro-dictionary",
        help="M35 semantic macro expansion: load macros.json, translate "
        "invocations (--source), synthesize + Z3-prove the V2 model "
        "(--synthesize)",
    )
    macros.add_argument(
        "dictionary", help="macros.json mapping macro names to V2 categories"
    )
    macros.add_argument(
        "--source",
        default=None,
        help="C .c/.h source whose macro invocations are translated",
    )
    macros.add_argument(
        "--synthesize",
        action="store_true",
        help="run the full macros-to-V2 chain (extraction + real-Z3 model proof)",
    )
    macros.add_argument(
        "--no-verify", action="store_true", help="skip the Z3 model proof"
    )
    macros.add_argument("--provider", default="ollama")
    macros.add_argument("--json", dest="json_out", default=None)
    lockfree = sub.add_parser(
        "verify-lockfree",
        help="OS lane 1: SPSC ring linearizability under real ESBMC "
        "thread interleaving + the linearization-point coverage gate",
    )
    lockfree.add_argument(
        "source",
        help="C .c pthread source (SPSC ring: buf + head/tail, one store each)",
    )
    lockfree.add_argument("--json", dest="json_out", default=None)
    dist = sub.add_parser(
        "verify-distributed", help="safety under injected network faults"
    )
    dist.add_argument("domain", help="async_message_passing V2 domain (yaml/json)")
    dist.add_argument(
        "--faults",
        default="message_loss,duplication,reordering",
        help="comma-separated: message_loss,duplication,reordering",
    )
    dist.add_argument(
        "--message-fields",
        required=True,
        help="comma-separated message-slot state fields",
    )
    dist.add_argument("--json", dest="json_out", default=None)
    lin = sub.add_parser(
        "verify-linearizability",
        help="prove lock correspondence + bounded-history linearizability",
    )
    lin.add_argument("source", help="Java source with lock sites")
    lin.add_argument(
        "--domain", required=True, help="V2 lock-protocol domain (yaml/json)"
    )
    lin.add_argument("--json", dest="json_out", default=None)
    unbounded = sub.add_parser(
        "verify-unbounded", help="prove a loop invariant inductive (k-induction)"
    )
    unbounded.add_argument("source", help="C/C++ source with simple while-loops")
    unbounded.add_argument(
        "--invariant",
        default=None,
        help="invariant expression; the provider proposes one when omitted",
    )
    unbounded.add_argument("--provider", default="ollama")
    unbounded.add_argument("--json", dest="json_out", default=None)
    equiv = sub.add_parser(
        "prove-equivalence", help="prove bounded bisimulation between two V2 machines"
    )
    equiv.add_argument("baseline", help="baseline V2 domain (yaml/json)")
    equiv.add_argument("refactored", help="refactored V2 domain (yaml/json)")
    equiv.add_argument(
        "--mapping",
        required=True,
        help="state mapping JSON (baseline_state/refactored_state pairs)",
    )
    equiv.add_argument("--json", dest="json_out", default=None)
    trace = sub.add_parser(
        "generate-traceability-matrix",
        help="map requirements to V2 invariants and source lines",
    )
    trace.add_argument("domain", help="V2 candidate/reviewed domain YAML")
    trace.add_argument("source", help="source file or directory to locate code lines")
    trace.add_argument(
        "--reqs",
        dest="requirements",
        required=True,
        help="requirements file with REQ-### lines",
    )
    trace.add_argument("--out", default="traceability-matrix.md")
    trace.add_argument("--json", dest="json_out", default=None)
    trust_cmd = sub.add_parser(
        "manage-trust", help="manage the authorized-reviewer key registry"
    )
    trust_cmd.add_argument("--add-key", help="path to an exported public key")
    trust_cmd.add_argument("--remove-key", help="key id to remove")
    trust_cmd.add_argument(
        "--list",
        dest="list_keys",
        action="store_true",
        help="list trusted keys (default when no action given)",
    )
    trust_cmd.add_argument("--registry", default="trusted_keys.json")
    promote.add_argument("name")
    promote.add_argument("--project-root", default=".")
    promote.add_argument("--replace-reviewed-domain", action="store_true")
    promote.add_argument(
        "--schema-version",
        type=int,
        choices=[1, 2],
        default=None,
        help="candidate schema; inferred from validated V2 evidence when omitted",
    )
    promote.add_argument("--accept-candidate-sha256")
    promote.add_argument("--validation-evidence", help="Explicit V2 validation artifact returned by validate-domain")
    promote.add_argument("--accept-validation-sha256", help="Explicitly accept the validation artifact byte digest after review")
    promote.add_argument("--validation-config", help="Operator JSON with expected timeout and traversal limits; defaults match validate-domain")
    promote.add_argument(
        "--signing-key", help="GPG key ID for a detached promotion signature"
    )
    compose = sub.add_parser(
        "compose",
        help="compose reviewed V2 domains and prove the glue with OpenJML ESC",
    )
    compose.add_argument("artifact", help="composition artifact JSON path")
    compose.add_argument(
        "--v2-dir",
        default=None,
        help="reviewed V2 artifact directory (default domains/v2)",
    )
    compose.add_argument(
        "--out-dir", help="write the deterministic Java/JML sources here"
    )
    compose.add_argument("--json", help="machine-readable verdict destination")
    compose.add_argument(
        "--no-esc",
        action="store_true",
        help="stop after the check gate; claims only STATIC_CHECK",
    )
    compose.add_argument(
        "--actors", help="comma-separated actor names for concurrent model preflight"
    )
    compose.add_argument(
        "--lang",
        choices=["java", "rust", "c", "cpp"],
        default="java",
        help="composition lane: java renders JML + OpenJML; rust/c/cpp render"
        " one native compilation unit proved by Prusti/Frama-C/ESBMC",
    )
    reverify = sub.add_parser(
        "reverify", help="re-prove composition after a reviewed module changed"
    )
    reverify.add_argument("artifact")
    reverify.add_argument(
        "--changed-module",
        required=True,
        help="reviewed V2 module whose contract changed",
    )
    reverify.add_argument("--v2-dir", default=None)
    reverify.add_argument("--json")
    system = sub.add_parser(
        "system", help="verify isolated components in parallel, then prove composition"
    )
    system.add_argument(
        "artifact", help="system architecture and component-input JSON path"
    )
    system.add_argument(
        "--out-dir",
        required=True,
        help="isolated component verdict and evidence directory",
    )
    system.add_argument(
        "--max-workers",
        type=int,
        default=4,
        help="maximum concurrent component subprocesses",
    )
    system.add_argument(
        "--mode",
        choices=["implement", "refactor", "correct"],
        default="implement",
        help="isolated implementation proofs, contract-preserving refactors, "
        "or parallel behavior-correction sub-agents",
    )
    system.add_argument(
        "--provider",
        default="ollama",
        help="LLM provider for correct-behavior sub-agents",
    )
    system.add_argument("--model", default=None)
    system.add_argument(
        "--max-attempts",
        type=int,
        default=3,
        help="ESC repair attempts per correcting sub-agent",
    )
    system.add_argument("--executable", default="formalspecgen", help=argparse.SUPPRESS)
    system.add_argument("--json", help="aggregate machine-readable verdict destination")
    unified = sub.add_parser(
        "unified-system", help="lower a unified architecture artifact"
    )
    unified.add_argument("artifact")
    unified.add_argument("--evidence", required=True)
    unified.add_argument("--out-dir", required=True)
    unified.add_argument("--lang", choices=["java", "rust", "c", "cpp"], default="java")
    unified.add_argument(
        "--v2-dir",
        default=None,
        help="reviewed V2 directory for non-java composition lowering",
    )
    unified.add_argument("--json")
    analyze = sub.add_parser(
        "analyze-codebase", help="extract unreviewed architecture/domain candidates"
    )
    analyze.add_argument("target_dir")
    analyze.add_argument("--out-dir", default="extracted")
    analyze.add_argument("--project-root", default=".")
    analyze.add_argument("--json")
    document = sub.add_parser(
        "document-code",
        parents=[common],
        help="document code as natural-language requirements from a formal V2 extraction",
    )
    document.add_argument("source")
    document.add_argument(
        "--out", required=True, help="Markdown documentation destination"
    )
    document.add_argument("--project-root", default=".")
    document.add_argument(
        "--no-llm",
        action="store_true",
        help="skip the optional narrative pass; deterministic sections only",
    )
    document.add_argument("--json")

    for command_parser in sub.choices.values():
        if any("--json" in action.option_strings for action in command_parser._actions):
            command_parser.epilog = (
                "--json - emits one versioned JSON response on stdout; diagnostics go to stderr. "
                "--json PATH publishes a new result file without replacing an existing file. "
                "Workflow artifacts are still produced where requested."
            )
    evidence.epilog = "Read-only: --json or --json - writes only to stdout. No signature, applicability or assurance-policy validation."
    discovery.epilog = "Metadata only: no readiness probes or authority grants. --json or --json - writes only to stdout."
    existing = tuple(sub.choices)
    for plugin in plugins:
        registered = register_plugin(sub, existing, plugin)
        existing = (*existing, *registered)
    return parser


def dispatch(
    args: argparse.Namespace, ui: TerminalUI, store: SessionStore, state: dict[str, Any]
) -> int:
    """Apply CLI presentation policy without changing shared workflow semantics."""
    machine = (getattr(args, "_plugin_handler", None) is None and
               (getattr(args, "json", None) == "-" or
                getattr(args, "json_out", None) == "-"))
    if machine:
        diagnostic_ui = TerminalUI(Console(file=sys.stderr), ui.ask)
        return run_machine_command(
            args.command, lambda: _dispatch(args, diagnostic_ui, store, state))
    try:
        return _dispatch(args, ui, store, state)
    except CLIOutputError as exc:
        Console(file=sys.stderr).print(str(exc), markup=False)
        return 1


def _dispatch(
    args: argparse.Namespace, ui: TerminalUI, store: SessionStore, state: dict[str, Any]
) -> int:
    if args.command in {"db", "test", "diagram", "requirements", "rules", "engineering", "reason"}:
        return command_generation(args, ui)
    if args.command == "contract":
        return command_contract(args, ui)
    if args.command == "project":
        return command_project(args, ui)
    if args.command == "capabilities":
        return command_capabilities(args, ui)
    if args.command == "run":
        return command_run(args, ui)
    if args.command == "worker":
        return command_worker(args, ui)
    if args.command == "evidence":
        return command_evidence(args, ui)
    plugin_handler = getattr(args, "_plugin_handler", None)
    if plugin_handler is not None:
        result = plugin_handler(args)
        return 0 if result is None else result
    if args.command == "doctor":
        return command_doctor(args, ui)
    if args.command == "draft":
        return command_draft(args, ui, store, state)
    if args.command == "implement":
        return command_implement(args, ui)
    if args.command == "verify":
        return command_verify(args, ui)
    if args.command == "verify-refactor":
        return command_verify_refactor(args, ui)
    if args.command == "optimize-algorithm":
        return command_optimize_algorithm(args, ui)
    if args.command == "discover-algorithms":
        return command_discover_algorithms(args, ui)
    if args.command == "assess-security":
        return command_assess_security(args, ui)
    if args.command == "security-inspect":
        return command_security_inspect(args, ui)
    if args.command == "security-exploit":
        return command_security_exploit(args, ui)
    if args.command == "remediate":
        return command_remediate(args, ui)
    if args.command == "correct-behavior":
        return command_correct_behavior(args, ui)
    if args.command == "verify-bisimulation":
        return command_verify_bisimulation(args, ui)
    if args.command == "inspect":
        return command_inspect(args, ui)
    if args.command == "apply-refactor":
        return command_apply_refactor(args, ui)
    if args.command == "architecture":
        return command_architecture(args, ui)
    if args.command == "design-system":
        return command_design_system(args, ui)
    if args.command == "validate-architecture":
        return command_validate_architecture(args, ui)
    if args.command == "domain":
        return command_domain(args, ui, store, state)
    if args.command == "validate-domain":
        return command_validate_domain(args, ui)
    if args.command == "promote-domain":
        return command_promote_domain(args, ui)
    if args.command == "sign-artifact":
        return command_sign_artifact(args, ui)
    if args.command == "manage-trust":
        return command_manage_trust(args, ui)
    if args.command == "verify-heap":
        return command_verify_heap(args, ui)
    if args.command == "verify-hal":
        return command_verify_hal(args, ui)
    if args.command == "macro-dictionary":
        return command_macro_dictionary(args, ui)
    if args.command == "verify-lockfree":
        return command_verify_lockfree(args, ui)
    if args.command == "verify-distributed":
        return command_verify_distributed(args, ui)
    if args.command == "verify-linearizability":
        return command_verify_linearizability(args, ui)
    if args.command == "verify-unbounded":
        return command_verify_unbounded(args, ui)
    if args.command == "prove-equivalence":
        return command_prove_equivalence(args, ui)
    if args.command == "generate-traceability-matrix":
        return command_generate_traceability(args, ui)
    if args.command == "compose":
        return command_compose(args, ui)
    if args.command == "reverify":
        return command_reverify(args, ui)
    if args.command == "system":
        return command_system(args, ui)
    if args.command == "unified-system":
        return command_unified_system(args, ui)
    if args.command == "analyze-codebase":
        return command_analyze_codebase(args, ui)
    if args.command == "document-code":
        return command_document_code(args, ui)
    return 2


def repl_commands(parser: argparse.ArgumentParser) -> frozenset[str]:
    """Use exactly the commands registered in this parser, including approved plugins."""
    return frozenset(
        name for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
        for name in action.choices
    )


def _repl_argv(line: str, parser: argparse.ArgumentParser | None = None) -> list[str]:
    """Accept slash commands, ordinary subcommands, and pasted shell invocations."""
    line = line.strip()
    text = line[1:].strip() if line.startswith("/") else line
    values = shlex.split(text)
    if values and values[0] == "formalspecgen":
        values = values[1:]
    if values and values[0] in repl_commands(parser if parser is not None else build_parser()):
        return values
    raise ValueError("Unknown command. Use /help, or explicitly draft with /draft TEXT.")


def _continued_line(first: str, ask: Callable[[str], str]) -> str:
    """Join shell-style trailing-backslash continuations before argument parsing."""
    parts = []
    current = first
    while current.rstrip().endswith("\\"):
        parts.append(current.rstrip()[:-1].rstrip())
        current = ask("... ")
    parts.append(current.strip())
    return " ".join(part for part in parts if part)


def repl(
    parser: argparse.ArgumentParser,
    ui: TerminalUI,
    store: SessionStore,
    state: dict[str, Any],
) -> int:
    store.directory.mkdir(parents=True, exist_ok=True)
    commands = repl_commands(parser)
    session = PromptSession(
        history=FileHistory(str(store.history_path)),
        completer=WordCompleter(sorted(
            commands | {"/" + name for name in commands}
            | {"/help", "/session", "/reset", "/quit", "/exit", "formalspecgen"}
        ), WORD=True),
    )
    ui.console.print(
        Panel(
            "Enter a CLI command, or use /help. Draft explicitly with /draft TEXT\n"
            "(drafting may contact the configured provider).\n"
            "The LLM proposes; deterministic compilers transform; formal tools judge.",
            title="FormalSpecGen CLI",
            border_style="cyan",
        )
    )
    while True:
        try:
            line = _continued_line(session.prompt("> ").strip(), session.prompt).strip()
        except (EOFError, KeyboardInterrupt):
            ui.console.print()
            return 0
        if not line:
            continue
        if line in {"/quit", "/exit"}:
            return 0
        if line == "/help":
            ui.console.print(parser.format_help(), markup=False)
            ui.console.print(
                "Commands also accept a / prefix. Use COMMAND --help for options.\n"
                "Session commands: /help /session /reset /quit /exit\n"
                "Draft requirements explicitly with /draft TEXT."
            )
            continue
        if line == "/session":
            _write_json(state, None, ui.console)
            continue
        if line == "/reset":
            store.clear()
            state.clear()
            state.update(store.empty())
            ui.console.print("Session cleared.")
            continue
        try:
            argv = _repl_argv(line, parser)
            args = parser.parse_args(argv)
        except ValueError as error:
            ui.console.print(f"Input error: {error}", markup=False)
            continue
        except SystemExit:
            continue
        try:
            dispatch(args, ui, store, state)
        except SystemExit:
            continue
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = SessionStore(Path.cwd())
    state = store.load()
    ui = TerminalUI()
    code = (
        dispatch(args, ui, store, state)
        if args.command
        else repl(parser, ui, store, state)
    )
    if argv is None:
        raise SystemExit(code)
    return code


if __name__ == "__main__":
    main()
