# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Generation only: shared prompts and parsing; no compiler or execution authority."""
import re

RAC_TEST_SYSTEM = """Write a small JUnit 5 test class for the supplied JML-annotated Java class.
Exercise valid boundary inputs and likely failing cases related to the supplied ESC diagnostics.
When testing an orchestrator, create deterministic in-memory fake implementations of its interfaces;
include timeout/failure fakes when the contracts permit those environmental outcomes.
Before every invocation print one single line `FORMALSPEC_INPUT: <method>(<literal inputs>)` so
runtime evidence can be shown in the IDE. Use only public APIs. Return only a complete Java file
in a java fence. OpenJML RAC reports violations to output and may not throw AssertionError, so use
ordinary assertions for expected valid behavior rather than assertThrows for JML violations."""


def generate_java_tests(code, class_name, diagnostics, model=None, temperature=0.1, chat_fn=None):
    from .llm import prompt_guardrails, strip_fence, _glm_chat

    messages = [
        {"role": "system", "content": RAC_TEST_SYSTEM + prompt_guardrails(code)},
        {"role": "user", "content":
         f"Class under test: {class_name}\nESC diagnostics:\n{diagnostics}\n\n```java\n{code}\n```"},
    ]
    content, used, usage = (chat_fn or _glm_chat)(messages, model, temperature)
    return strip_fence(content).strip(), used, usage


_FENCE = {
    "rust": re.compile(r"```rust\s*\n(.*?)```", re.I | re.S),
    "c": re.compile(r"```c\s*\n(.*?)```", re.I | re.S),
    "cpp": re.compile(r"```cpp\s*\n(.*?)```", re.I | re.S),
}

_PROMPTS = {
    "rust": """Generate only a Rust #[cfg(test)] module for the public API below. Use deterministic
boundary examples satisfying #[requires]. Do not use unsafe, external crates, randomness, ignored
tests, or change production code. Print FORMALSPEC_INPUT: before each case. Return one rust fence.""",
    "c": """Generate only a bounded C11 test harness with int main(void) for the public API below.
Use deterministic boundary examples satisfying ACSL requires. Use assert, no dynamic allocation,
randomness, threads, or production-code changes. Print FORMALSPEC_INPUT: before each case. Return
one c fence.""",
    "cpp": """Generate only a bounded C++17 test harness with int main() for the public API below.
Use deterministic boundary examples satisfying the assertion guards. Use assert from <cassert>, no
dynamic allocation, no std::string, no exceptions with message strings, no randomness, threads, or
production-code changes — string operations burn the sanitizer budget and hide the boundary
obligations. Print FORMALSPEC_INPUT: before each case. Return one cpp fence.""",
}


def generate_native_tests(code: str, language: str, chat_fn) -> tuple[str, str]:
    raw, model, _usage = chat_fn([
        {"role": "system", "content": _PROMPTS[language]},
        {"role": "user", "content": code},
    ], None, 0.0)
    match = _FENCE[language].search(raw)
    if not match:
        raise ValueError(f"test generator returned no {language} code fence")
    return match.group(1).strip() + "\n", model
