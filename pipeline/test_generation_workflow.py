# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Generate review-only test candidates; never compile or execute them."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .generation_workflows import capture_source, check_path, effects, finish_generation
from .workflow_contracts import WorkflowContext


@dataclass(frozen=True)
class TestGenerationRequest:
    source: str
    language: str
    provider: str
    model: str | None = None
    diagnostics: str = ""
    publish: bool = False

    def __post_init__(self):
        check_path(self.source)
        if not isinstance(self.language, str) or self.language not in {"java", "rust", "c", "cpp"}:
            raise ValueError("test generation supports java, rust, c and cpp")
        if not isinstance(self.provider, str) or self.provider not in {"openai", "ollama", "glm"}:
            raise ValueError("an explicit supported provider is required")
        if self.model is None:
            from . import config
            object.__setattr__(self, "model", {"openai": config.OPENAI_MODEL,
                "ollama": config.OLLAMA_MODEL, "glm": config.GLM_MODEL}[self.provider])
        if self.model is not None and (not isinstance(self.model, str) or not self.model.strip()
                                       or len(self.model) > 256 or "\0" in self.model):
            raise ValueError("invalid model identifier")
        if not isinstance(self.diagnostics, str) or len(self.diagnostics) > 8000:
            raise ValueError("diagnostics must be at most 8000 characters")
        if self.language != "java" and self.diagnostics:
            raise ValueError("diagnostics are supported only for Java generation")
        self.required_effects()

    def required_effects(self):
        return effects(self.source, self.publish, provider=True)

    def as_dict(self):
        return asdict(self)


def generate_tests(request: TestGenerationRequest, context: WorkflowContext):
    from . import jml_io, llm
    from .test_generation_core import generate_java_tests, generate_native_tests

    for effect in request.required_effects():
        context.require(effect)
    content, identity = capture_source(request.source, context)
    code = content.decode("utf-8")
    # Validate Java's target before provider disclosure.
    class_name = jml_io.class_name(code) if request.language == "java" else None
    if request.language == "java" and class_name is None:
        raise ValueError("Java test generation requires a public class")
    chat = llm._chat_fn(request.provider)
    response_limit = min(512_000, context.resource_budget.get("max_provider_response_bytes", 512_000))

    def bounded_chat(messages, model=None, temperature=0.0):
        response = chat(messages, request.model or model, temperature)
        if (not isinstance(response, tuple) or len(response) != 3
                or not isinstance(response[0], str) or not isinstance(response[1], str)
                or len(response[0].encode()) > response_limit):
            raise ValueError("test provider returned an invalid or excessive response")
        return response

    context.require("provider_access")
    try:
        with llm.provider_response_limit(response_limit):
            if request.language == "java":
                test_code, used, _ = generate_java_tests(
                    code, class_name, request.diagnostics, model=request.model, chat_fn=bounded_chat)
            else:
                test_code, used = generate_native_tests(code, request.language, bounded_chat)
    except llm.LLMError as exc:
        raise ValueError("Test provider failed; check the operator-configured endpoint") from exc
    if not isinstance(test_code, str) or not test_code.strip() or len(test_code.encode()) > 512_000:
        raise ValueError("test generator returned empty or excessive source")
    payload = {"language": request.language, "provider": request.provider, "model": used,
               "test_code": test_code, "claim": "NO_PROOF", "tests_executed": False,
               "expected_results_reviewed": False,
               "limitations": ["Provider-generated test expectations require independent review.",
                               "No compiler, verifier, test runner or database was invoked."]}
    return finish_generation(payload, request=request, context=context, input_identity=identity,
                             workflow="test-generation", input_content=content)
