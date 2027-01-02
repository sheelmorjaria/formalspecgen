# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""One bounded projection profile; no Board actions or arbitrary JS/exports."""

from dataclasses import dataclass, asdict
import re
from pipeline import db_model
from pipeline.bounded_inputs import CaptureBudget
from pipeline.generation_workflows import (
    capture_source,
    check_path,
    effects,
    encoded,
    sha256,
    finish_generation,
)
from .models import (
    PROFILE,
    MAX_INPUT_BYTES,
    MAX_AUDIT_BYTES,
    ProjectionDocument,
    ScopeInput,
    example,
    bounded_tree,
)
from .reference import check_audit, summary
from .execution import (
    ENGINE_VERSION,
    ENGINE_SHA256,
    NODE_VERSION,
    NODE_SHA256,
    ScopeFailure,
    execute,
)


@dataclass(frozen=True)
class ProjectionRequest:
    operation: str
    source: str | None = None
    publish: bool = False
    expected_input_sha256: str | None = None
    consumer: str | None = None
    expected_consumer_sha256: str | None = None

    def __post_init__(self):
        if self.operation not in (
            "example",
            "validate",
            "prepare",
            "check-actions",
            "generate-consumer",
            "test-consumer",
            "project",
            "replay",
        ):
            raise ValueError("unsupported projection operation")
        if self.operation == "example":
            if self.source is not None or self.expected_input_sha256 is not None:
                raise ValueError("example has no source identity")
        else:
            check_path(self.source)
        if self.expected_input_sha256 is not None and (
            not isinstance(self.expected_input_sha256, str)
            or not re.fullmatch(r"[a-f0-9]{64}", self.expected_input_sha256)
        ):
            raise ValueError("expected_input_sha256 must be an exact SHA-256 digest")
        if (
            self.operation in ("prepare", "check-actions", "generate-consumer", "test-consumer", "project", "replay")
            and self.publish is not True
        ):
            raise ValueError(
                "prepare, check-actions, generate-consumer, test-consumer, project and replay require immutable publication"
            )
        if self.operation == "test-consumer":
            check_path(self.consumer)
            if not isinstance(self.expected_consumer_sha256, str) or not re.fullmatch(
                r"[a-f0-9]{64}", self.expected_consumer_sha256
            ):
                raise ValueError("test-consumer requires an exact consumer SHA-256")
        elif self.consumer is not None or self.expected_consumer_sha256 is not None:
            raise ValueError("consumer arguments are only allowed for test-consumer")
        self.required_effects()

    def required_effects(self):
        return effects(self.source, self.publish) + (
            ("external_execution",) if self.operation in ("project", "replay", "test-consumer") else ()
        )

    def as_dict(self):
        value = asdict(self)
        if self.operation != "test-consumer":
            value.pop("consumer")
            value.pop("expected_consumer_sha256")
        return value


def run(request, context, *, executor=None):
    for effect in request.required_effects():
        context.require(effect)
    content = None
    identity = None
    if request.operation == "example":
        model = example()
    else:
        limit = MAX_AUDIT_BYTES if request.operation == "replay" else MAX_INPUT_BYTES
        budget = CaptureBudget(
            min(limit, context.resource_budget.get("max_input_bytes", limit)), 1
        )
        content, identity = capture_source(request.source, context, budget)
        if (
            request.expected_input_sha256 is not None
            and identity["sha256"] != request.expected_input_sha256
        ):
            raise ValueError("captured projection input changed")
        document = db_model.decode(content)
        bounded_tree(document)
        if request.operation in ("generate-consumer", "test-consumer"):
            from .consumer_workflow import run as run_consumer

            return run_consumer(request, context, content, identity, document, executor=executor)
        if request.operation == "check-actions":
            from .action_workflow import run as check_actions

            return check_actions(request, context, content, identity, document)
        if request.operation == "prepare":
            from .rules_projection import prepare

            return prepare(request, context, content, identity, document)
        if request.operation == "replay":
            check_audit(document)
            model = ScopeInput.model_validate(document["input"])
        else:
            model = ProjectionDocument.model_validate(document)
    payload = {
        "profile": PROFILE,
        "claim": "NO_PROOF",
        "invocation_authorized": False,
        "review_authenticated": False,
        "source_refinement_proved": False,
        "tests_executed": False,
        "execution": None,
        "engine": {
            "release": ENGINE_VERSION,
            "sha256": ENGINE_SHA256,
            "identity_kind": "EXPECTED_PIN",
        },
        "runtime": {
            "version": NODE_VERSION,
            "sha256": NODE_SHA256,
            "identity_kind": "EXPECTED_PIN",
        },
        "limitations": [
            "Reasoning is only over declared finite cases and supplied target labels.",
            "Expressibility establishes existence of a receiving decision function, not implementation correctness or specification adequacy.",
            "Independent reference checking is not a Rust/Lean proof, review authentication or operational permission.",
            "Raw engine audits are retained separately from canonical FormalSpecGen receipts; replay does not authenticate premises.",
        ],
    }
    artifacts = {}
    satisfied = True
    status = "INPUT_VALIDATED"
    if request.operation in ("example", "validate"):
        payload["model"] = model.model_dump(mode="json")
        status = "EXAMPLE_GENERATED" if request.operation == "example" else status
    else:
        normalized = (
            content if request.operation == "replay" else encoded(model.engine_input())
        )
        try:
            raw, observation = execute(
                request.operation, normalized, content, context, executor=executor
            )
            payload["execution"] = observation
            # Preserve stdout even when independent checking rejects its content.
            artifacts["pari-output.txt"] = raw
            audit = db_model.decode(raw)
            checked = check_audit(audit, model)
            payload["analysis"] = summary(checked)
            payload["audit"] = {
                "sha256": sha256(raw),
                "bytes": len(raw),
                "artifact": "pari-audit.json",
                "key_order_preserved": True,
            }
            artifacts.pop("pari-output.txt")
            artifacts["pari-audit.json"] = raw
            artifacts["engine-input.json"] = normalized
            status = (
                "NO_CASES"
                if not checked["n"]
                else "PROJECTION_ANALYSED"
                if request.operation == "project"
                else "AUDIT_REPLAYED"
            )
            satisfied = bool(checked["n"])
        except (OSError, ValueError) as exc:
            status = getattr(exc, "code", "ANALYSIS_REJECTED")
            satisfied = False
            payload["error"] = {"code": status, "message": str(exc)}
            payload["execution"] = (
                getattr(exc, "observation", None) or payload["execution"]
            )
    observation = payload["execution"]
    return finish_generation(
        payload,
        request=request,
        context=context,
        input_identity=identity,
        input_content=content,
        workflow="pari-scope19",
        generated_artifacts=artifacts,
        status=status,
        request_satisfied=satisfied,
        execution_stages=[observation] if observation is not None else [],
    )
