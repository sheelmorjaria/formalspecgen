# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Language-bound judge declarations. Discovery is neither admission nor readiness.

The existing classifier/native core remain policy schema 1. Schema 2 entries
are registration-only, with no execution authority and a NO_PROOF ceiling.
"""

from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import Literal

REGISTRY_SCHEMA = "formalspecgen-judge-registry-v1"
PROFILE_SCHEMA = "formalspecgen-judge-profile-v1"
LEGACY_POLICY_SCHEMA = 1
CANDIDATE_POLICY_SCHEMA = 2

Method = Literal[
    "parsing",
    "static_analysis",
    "deductive_verification",
    "bounded_model_checking",
    "runtime_testing",
    "symbolic_counterexample_search",
]
Claim = Literal[
    "NO_PROOF",
    "STATIC_CHECK",
    "BOUNDED_EVIDENCE",
    "BOUNDED_CPP_PROOF",
    "DEDUCTIVE_PROOF",
]

# This is a snapshot of the supported v1 verification routes, not a promotion API.
_LEGACY_ROUTES = {
    ("java", "openjml", "esc"): "DEDUCTIVE_PROOF",
    ("java", "openjml", "parse"): "NO_PROOF",
    ("java", "openjml", "check"): "STATIC_CHECK",
    ("rust", "prusti", "esc"): "DEDUCTIVE_PROOF",
    ("rust", "kani", "esc"): "BOUNDED_EVIDENCE",
    ("rust", "rustc", "parse"): "NO_PROOF",
    ("rust", "rustc", "check"): "STATIC_CHECK",
    ("c", "frama-c", "esc"): "DEDUCTIVE_PROOF",
    ("cpp", "esbmc", "esc"): "BOUNDED_CPP_PROOF",
}
_ALIASES = {"jml": "java", "c++": "cpp", "ada": "spark", "f*": "fstar", "c#": "csharp"}
_METHODS = {
    "parsing",
    "static_analysis",
    "deductive_verification",
    "bounded_model_checking",
    "runtime_testing",
    "symbolic_counterexample_search",
}


def _identifier(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,95}", value):
        raise ValueError(f"{label} must be an exact lowercase identifier")
    return value


def canonical_language(value):
    if isinstance(value, str):
        value = _ALIASES.get(value, value)
    return _identifier(value, "language")


def _bytes(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode()


@dataclass(frozen=True)
class JudgeProfile:
    profile_id: str
    language: str
    backend: str
    mode: str
    verification_method: Method
    maximum_claim: Claim
    decision_policy_schema: int
    qualification: Literal["LEGACY_POLICY_V1", "REGISTERED"]
    obligation_accounting_required: bool
    scope: str
    documentation_url: str

    def __post_init__(self):
        for name in ("profile_id", "language", "backend", "mode"):
            _identifier(getattr(self, name), name)
        if (
            not isinstance(self.verification_method, str)
            or self.verification_method not in _METHODS
        ):
            raise ValueError("unknown verification method")
        if type(self.obligation_accounting_required) is not bool:
            raise ValueError("obligation accounting flag must be Boolean")
        if (
            not isinstance(self.scope, str)
            or not 1 <= len(self.scope) <= 1024
            or "\0" in self.scope
        ):
            raise ValueError("profile scope must be bounded text")
        if not isinstance(self.documentation_url, str) or not re.fullmatch(
            r"https://[^\s\x00]{1,512}", self.documentation_url
        ):
            raise ValueError("profile requires an HTTPS documentation reference")
        if type(self.decision_policy_schema) is not int:
            raise ValueError("decision policy schema must be an integer")
        expected_id = (
            f"{self.language}-{self.backend}-{self.mode}-v{self.decision_policy_schema}"
        )
        if self.profile_id != expected_id:
            raise ValueError(
                "profile identifier must bind its exact language, backend, mode and policy schema"
            )
        route = (self.language, self.backend, self.mode)
        if self.qualification == "LEGACY_POLICY_V1":
            if (
                self.decision_policy_schema != LEGACY_POLICY_SCHEMA
                or _LEGACY_ROUTES.get(route) != self.maximum_claim
                or self.verification_method != _legacy_method(self.backend, self.mode)
                or self.obligation_accounting_required
            ):
                raise ValueError(
                    "legacy declarations must match the frozen v1 language route"
                )
        elif self.qualification == "REGISTERED":
            if (
                self.decision_policy_schema != CANDIDATE_POLICY_SCHEMA
                or self.maximum_claim != "NO_PROOF"
            ):
                raise ValueError(
                    "registered profiles cannot grant a claim or inherit v1 policy"
                )
        else:
            raise ValueError(
                "unsupported qualification state; qualification is not caller-controlled"
            )

    def as_dict(self):
        return {
            "schema": PROFILE_SCHEMA,
            **asdict(self),
            "installation": "NOT_ASSESSED",
            "readiness": "NOT_ASSESSED",
            "workflow_qualification": "NOT_ASSESSED",
            "invocation_authorized": False,
            "normalization_verified": False,
            "implementation": "EXISTING_V1_ROUTE"
            if self.qualification == "LEGACY_POLICY_V1"
            else "NOT_IMPLEMENTED",
        }


def _legacy_method(backend, mode):
    return (
        "parsing"
        if mode == "parse"
        else "static_analysis"
        if mode == "check"
        else "bounded_model_checking"
        if backend in ("kani", "esbmc")
        else "deductive_verification"
    )


def _profiles():
    profiles = []
    urls = {
        "openjml": "https://www.openjml.org/",
        "frama-c": "https://www.frama-c.com/",
        "prusti": "https://github.com/prusti/prusti",
        "kani": "https://github.com/model-checking/kani",
        "esbmc": "https://github.com/esbmc/esbmc",
        "rustc": "https://doc.rust-lang.org/rustc/",
    }
    for (language, backend, mode), claim in _LEGACY_ROUTES.items():
        method = _legacy_method(backend, mode)
        profiles.append(
            JudgeProfile(
                f"{language}-{backend}-{mode}-v1",
                language,
                backend,
                mode,
                method,
                claim,
                1,
                "LEGACY_POLICY_V1",
                False,
                "Existing v1 route only; native-core qualification and MCP admission remain independent. "
                "Unknown obligation completeness retains v1 behavior; this declaration does not strengthen normalization.",
                urls[backend],
            )
        )
    proposed = [
        (
            "dafny",
            "dafny",
            "esc",
            "deductive_verification",
            "https://dafny.org/latest/DafnyRef/DafnyRef",
            "Native Dafny source only; target-code compilation assurance is separate.",
        ),
        (
            "spark",
            "gnatprove",
            "esc",
            "deductive_verification",
            "https://docs.adacore.com/spark2014-docs/html/ug/en/",
            "SPARK subset and explicit obligation reports; successful exit alone cannot establish all checks proved.",
        ),
        (
            "python",
            "nagini",
            "esc",
            "deductive_verification",
            "https://github.com/viperproject/nagini",
            "Annotated supported Python subset; Viper and solver dependencies require independent pins.",
        ),
        (
            "python",
            "esbmc",
            "bounded",
            "bounded_model_checking",
            "https://github.com/esbmc/esbmc/tree/master/src/python-frontend",
            "Explicit Python bounds and supported semantics; never inherits the C++ claim.",
        ),
        (
            "python",
            "crosshair",
            "symbolic",
            "symbolic_counterexample_search",
            "https://crosshair.readthedocs.io/en/latest/contracts.html",
            "Counterexample search executes Python and requires isolation; absence of a counterexample is not correctness.",
        ),
        (
            "python",
            "python-ast",
            "parse",
            "parsing",
            "https://docs.python.org/3/library/ast.html",
            "Parsing only; not Python type checking or proof.",
        ),
        (
            "python",
            "mypy",
            "check",
            "static_analysis",
            "https://mypy.readthedocs.io/",
            "Static type analysis only; dynamic imports/plugins need a controlled execution boundary.",
        ),
        (
            "python",
            "pytest",
            "runtime",
            "runtime_testing",
            "https://docs.pytest.org/",
            "Runtime samples; generated and Hypothesis tests require separate pinned dependencies and execution evidence.",
        ),
        (
            "postgresql",
            "pgtap",
            "runtime",
            "runtime_testing",
            "https://pgtap.org/documentation.html",
            "Tests against disposable PostgreSQL only; no production connectivity or migration authority.",
        ),
        (
            "sql",
            "verieql",
            "bounded",
            "bounded_model_checking",
            "https://github.com/VeriEQL/VeriEQL",
            "Query equivalence under explicit finite bounds, dialect, NULL and bag semantics.",
        ),
        (
            "go",
            "gobra",
            "esc",
            "deductive_verification",
            "https://github.com/viperproject/gobra",
            "Supported annotated Gobra inputs; correspondence to delivered Go and termination require explicit evidence.",
        ),
        (
            "scala",
            "stainless",
            "esc",
            "deductive_verification",
            "https://github.com/epfl-lara/stainless",
            "Supported Scala subset only; version and solver compatibility must be qualified.",
        ),
        (
            "haskell",
            "liquidhaskell",
            "esc",
            "deductive_verification",
            "https://github.com/ucsd-progsys/liquidhaskell",
            "Refinement checking under pinned GHC and solver identities; assumptions remain explicit.",
        ),
        (
            "ocaml",
            "cameleer",
            "esc",
            "deductive_verification",
            "https://github.com/ocaml-gospel/cameleer",
            "Supported GOSPEL/OCaml translation and Why3 obligations; translation assumptions require evidence.",
        ),
        (
            "whyml",
            "why3",
            "esc",
            "deductive_verification",
            "https://www.why3.org/",
            "Native supported WhyML; selected provers and complete obligation accounting required.",
        ),
        (
            "fstar",
            "fstar",
            "esc",
            "deductive_verification",
            "https://fstar-lang.org/",
            "Supported F-star source and explicitly pinned compiler/solver assumptions.",
        ),
        (
            "kotlin",
            "esbmc-jimple",
            "bounded",
            "bounded_model_checking",
            "https://github.com/esbmc/esbmc",
            "Proposed Kotlin-to-Jimple route; source correspondence and frontend coverage are unqualified.",
        ),
        (
            "csharp",
            "coyote",
            "runtime",
            "runtime_testing",
            "https://github.com/microsoft/coyote",
            "Systematic concurrency testing; explored schedules are not an unbounded proof.",
        ),
        (
            "typescript",
            "lemmascript",
            "esc",
            "deductive_verification",
            "https://github.com/midspiral/LemmaScript",
            "Experimental proposed translation; source correspondence, dependencies and coverage remain unqualified.",
        ),
        (
            "solidity",
            "smtchecker",
            "esc",
            "deductive_verification",
            "https://docs.soliditylang.org/en/latest/smtchecker.html",
            "Supported compiler checks under declared engine, solver and language bounds; no whole-contract guarantee.",
        ),
    ]
    for language, backend, mode, method, url, scope in proposed:
        profiles.append(
            JudgeProfile(
                f"{language}-{backend}-{mode}-v2",
                language,
                backend,
                mode,
                method,
                "NO_PROOF",
                2,
                "REGISTERED",
                method in ("deductive_verification", "bounded_model_checking"),
                scope,
                url,
            )
        )
    return tuple(profiles)


PROFILES = _profiles()


def registry_document():
    entries = [p.as_dict() for p in sorted(PROFILES, key=lambda p: p.profile_id)]
    identifiers = [p["profile_id"] for p in entries]
    routes = [(p["language"], p["backend"], p["mode"]) for p in entries]
    if len(set(identifiers)) != len(entries) or len(set(routes)) != len(entries):
        raise ValueError(
            "judge registry contains duplicate identifiers or ambiguous routes"
        )
    document = {
        "schema": REGISTRY_SCHEMA,
        "profile_count": len(entries),
        "profiles": entries,
        "legacy_policy_schema": LEGACY_POLICY_SCHEMA,
        "candidate_policy_schema": CANDIDATE_POLICY_SCHEMA,
        "candidate_policy_qualified": False,
        "claim": "NO_PROOF",
        "invocation_authorized": False,
        "scope": "installed-declarations-only",
        "readiness": "NOT_ASSESSED",
        "limitations": [
            "Registration does not install a tool, add a verifier adapter or grant CLI/MCP execution.",
            "Legacy metadata describes v1 routes; it is not a new qualification receipt.",
            "All v2 profiles are registration-only with a NO_PROOF ceiling; no v2 Rust/Lean correspondence is claimed.",
            "Documentation URLs are references, never download locations or installation pins.",
        ],
    }
    return {**document, "registry_sha256": hashlib.sha256(_bytes(document)).hexdigest()}


def resolve_profile(*, language, backend, mode, profile_id=None):
    language = canonical_language(language)
    backend = _identifier(backend, "backend")
    mode = _identifier(mode, "mode")
    if profile_id is not None:
        _identifier(profile_id, "profile_id")
    matches = [
        p
        for p in PROFILES
        if (p.language, p.backend, p.mode) == (language, backend, mode)
        and (profile_id is None or p.profile_id == profile_id)
    ]
    if len(matches) != 1:
        raise ValueError(
            "judge profile is unknown, mismatched or ambiguous; language cannot be inferred from backend"
        )
    return matches[0]
