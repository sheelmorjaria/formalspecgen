# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Typed Design Studio workflow with separate structure and rendering profiles."""
from dataclasses import asdict, dataclass
import re

from pipeline import db_model
from pipeline.generation_workflows import capture_source, check_path, effects, finish_generation
from .plantuml import generate
from .views import extract, trace


@dataclass(frozen=True)
class DiagramRequest:
    operation: str
    source: str
    view: str
    element: str | None = None
    max_states: int = 64
    max_edges: int = 256
    publish: bool = False
    expected_input_sha256: str | None = None

    use_case: str | None = None

    def __post_init__(self):
        check_path(self.source)
        if self.operation not in ("generate", "validate", "trace", "render") or self.view not in ("class", "erd", "state", "usecase", "activity", "sequence"):
            raise ValueError("unsupported diagram operation or view")
        if self.view in ("activity", "sequence"):
            if not isinstance(self.use_case, str) or not re.fullmatch(r"UC-[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", self.use_case):
                raise ValueError("activity and sequence require an exact use_case identifier")
        elif self.use_case is not None:
            raise ValueError("use_case applies only to activity and sequence")
        if self.expected_input_sha256 is not None and (not isinstance(self.expected_input_sha256, str)
                or not re.fullmatch(r"[a-f0-9]{64}", self.expected_input_sha256)):
            raise ValueError("expected_input_sha256 must be a SHA-256 digest")
        if self.operation == "trace" and self.expected_input_sha256 is None:
            raise ValueError("trace requires the input digest returned with the diagram")
        if self.operation == "trace":
            if not isinstance(self.element, str) or not re.fullmatch(r"[nae]_[a-f0-9]{64}", self.element):
                raise ValueError("trace requires an exact diagram element identifier")
        elif self.element is not None:
            raise ValueError("element is supported only for trace")
        if type(self.max_states) is not int or not 1 <= self.max_states <= 64:
            raise ValueError("max_states must be an integer from 1 to 64")
        if type(self.max_edges) is not int or not 1 <= self.max_edges <= 256:
            raise ValueError("max_edges must be an integer from 1 to 256")
        if self.view != "state" and (self.max_states != 64 or self.max_edges != 256):
            raise ValueError("custom exploration limits apply only to state views")
        effects(self.source, self.publish)
        if self.operation == "render" and not self.publish:
            raise ValueError("render requires explicit immutable publication")

    def required_effects(self):
        return effects(self.source, self.publish) + (("external_execution",) if self.operation == "render" else ())

    def as_dict(self):
        return asdict(self)


def diagram_workflow(request, context, *, executor=None):
    for effect in request.required_effects():
        context.require(effect)
    content, identity = capture_source(request.source, context)
    if request.expected_input_sha256 is not None and identity["sha256"] != request.expected_input_sha256:
        raise ValueError("captured diagram source changed; regenerate the view")
    document = db_model.decode(content)
    graph, associations = extract(document, request.view, identity["sha256"], request.max_states, request.max_edges, request.use_case)
    puml = generate(graph)
    payload = {"diagram": graph.model_dump(mode="json"), "plantuml": puml,
               "requirement_associations": associations, "claim": "NO_PROOF",
               "source_refinement_proved": False, "review_authenticated": False,
               "formal_validation": "NOT_PERFORMED", "rendering": None,
               "limitations": ["Views derive from captured models, not source-code or runtime extraction.",
                   "State views support sequential single-actor void/unavailable operations only.",
                   "No TLC check, invariant proof, authenticated review or evidence applicability is established.",
                   "Requirement associations remain caller-declared; free-form diagram editing is unsupported."]}
    if request.operation == "trace":
        payload["trace"] = trace(graph, request.element, document)
    satisfied = True
    if request.operation == "render":
        from .render import render
        try:
            svg, observation = render(puml, content, context, executor=executor)
            payload["svg"] = svg
            payload["rendering"] = observation
        except (ValueError, OSError) as exc:
            satisfied = False
            payload["render_error"] = str(exc)
            payload["rendering"] = getattr(exc, "observation", None)
    return finish_generation(payload, request=request, context=context, input_identity=identity,
        input_content=content, workflow="diagramming", status="GENERATED" if satisfied else "RENDER_FAILED",
        request_satisfied=satisfied,
        generated_artifacts={"diagram.puml": puml, **({"diagram.svg": payload["svg"]} if "svg" in payload else {})})
