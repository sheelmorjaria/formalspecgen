# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Capture declared rules and prepare one binary decision for a separate inquiry."""

from itertools import product
from math import prod
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictStr, model_validator
from pipeline import db_model
from pipeline.bounded_inputs import CaptureBudget
from pipeline.generation_workflows import (
    MAX_INPUT,
    capture_source,
    encoded,
    finish_generation,
    sha256,
)
from pipeline.requirements.models import parse as parse_catalogue
from pipeline.rules.analysis import predicate
from pipeline.rules.models import Predicate, Table, parse as parse_table
from pipeline.rules.workflow import bind
from .models import ProjectionDocument, ScopeInput, World, bounded_tree

PROFILE = "decision-table-projection-v1"


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Source(Record):
    path: StrictStr = Field(min_length=1, max_length=4096)
    sha256: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")


class NamedPredicate(Record):
    name: StrictStr = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,31}$")
    condition: Predicate


class Specification(Record):
    schema_version: Literal["formalspecgen-rules-projection-v1"]
    question: StrictStr
    table: Source
    catalogue: Source | None = None
    outcome: StrictStr = Field(pattern=r"^ACTION-[A-Za-z0-9_.-]{1,64}$")
    predicates: tuple[NamedPredicate, ...] = Field(max_length=8)
    allowed: tuple[StrictStr, ...] = Field(max_length=8)

    @model_validator(mode="after")
    def vocabulary(self):
        ScopeInput(
            question=self.question,
            operators=tuple(p.name for p in self.predicates),
            allowed=self.allowed,
            worlds=(),
            weights=None,
        )
        return self


def enumerate_cases(table, spec):
    """Complete declared grid and unique row bindings, shared by both profiles."""
    actions = {a.id: a for a in table.actions}
    Table.model_validate(
        {
            **table.model_dump(mode="json"),
            "admissibility": [
                p.condition.model_dump(mode="json") for p in spec.predicates
            ],
        }
    )
    size = prod(len(v.values()) for v in table.variables)
    if size > 256:
        raise ValueError(
            "projection grid exceeds 256 cases; no filtering or sampling fallback"
        )
    work = size * (
        len(table.admissibility)
        + len(table.rules)
        + sum(len(r.conditions) for r in table.rules)
        + len(spec.predicates)
    )
    cases = []
    for index, values in enumerate(product(*(v.values() for v in table.variables))):
        inputs = dict(zip((v.name for v in table.variables), values))
        if not all(predicate(p, inputs) for p in table.admissibility):
            continue
        hits = [
            r for r in table.rules if all(predicate(p, inputs) for p in r.conditions)
        ]
        if len(hits) != 1:
            raise ValueError(
                "every admissible case requires exactly one rule; uncovered or overlapping rows rejected"
            )
        row = hits[0]
        outcome = next(a for a in row.actions if actions[a].kind == "outcome")
        name = "W" + str(index)
        bits = "".join(
            "1" if predicate(p.condition, inputs) else "0" for p in spec.predicates
        )
        binding = {
            "world_id": name,
            "inputs": inputs,
            "rule": row.id,
            "outcome": outcome,
            "declared_actions": list(row.actions),
            "requirements": list(row.requirements),
        }
        cases.append((name, bits, binding))
    return cases, {
        "grid_size": size,
        "admissible_cases": len(cases),
        "excluded_cases": size - len(cases),
        "comparison_budget_charged": work,
        "coverage": "EXHAUSTIVE_DECLARED_GRID",
    }


def derive(table, spec):
    """Prepare the existing selected-outcome profile without changing its scope."""
    actions = {a.id: a for a in table.actions}
    if spec.outcome not in actions or actions[spec.outcome].kind != "outcome":
        raise ValueError(
            "selected action must be a declared outcome, not an obligation"
        )
    cases, enumeration = enumerate_cases(table, spec)
    if not cases:
        raise ValueError("projection has no admissible cases; no decision is defined")
    model = ProjectionDocument(
        schema_version="formalspecgen-pari-scope19-input-v1",
        question=spec.question,
        operators=tuple(p.name for p in spec.predicates),
        allowed=spec.allowed,
        worlds=tuple(
            World(id=name, bits=bits, target=int(binding["outcome"] == spec.outcome))
            for name, bits, binding in cases
        ),
        weights=None,
    )
    return model, [binding for _, _, binding in cases], enumeration


def prepare(request, context, content, identity, document):
    spec = Specification.model_validate(document)
    limit = min(MAX_INPUT, context.resource_budget.get("max_input_bytes", MAX_INPUT))
    if len(content) > limit:
        raise ValueError("projection input budget exceeded")
    budget = CaptureBudget(limit - len(content), 2)
    identities = {"specification": identity}
    artifacts = {}

    def captured(source, name):
        raw, binding = capture_source(source.path, context, budget)
        if binding["sha256"] != source.sha256:
            raise ValueError(name + " bytes differ from the accepted digest")
        identities[name] = binding
        artifacts["source-" + name + ".json"] = raw
        value = db_model.decode(raw)
        bounded_tree(value)
        return value

    table = parse_table(captured(spec.table, "table"))
    catalogue = (
        parse_catalogue(captured(spec.catalogue, "catalogue"))
        if spec.catalogue
        else None
    )
    binding = bind(table, catalogue, identities.get("catalogue"))
    model, cases, enumeration = derive(table, spec)
    projection = encoded(model.model_dump(mode="json"))
    artifacts["projection.json"] = projection
    payload = {
        "profile": PROFILE,
        "claim": "NO_PROOF",
        "invocation_authorized": False,
        "review_authenticated": False,
        "source_refinement_proved": False,
        "tests_executed": False,
        "pari_executed": False,
        "binding": binding,
        "inputs": identities,
        "table_status": table.status,
        "projection": model.model_dump(mode="json"),
        "case_bindings": cases,
        "enumeration": enumeration,
        "decision": {
            "kind": "OUTCOME_MEMBERSHIP",
            "outcome": spec.outcome,
            "other_outcomes_collapsed": True,
            "obligations_projected": False,
            "target_reachable": any(w.target for w in model.worlds),
        },
        "next_step": {
            "tool": "analyse_projection",
            "operation": "project",
            "artifact": "projection.json",
            "publish": True,
            "expected_input_sha256": sha256(projection),
        },
        "limitations": [
            "Only the selected declared outcome is represented, not the entire table semantics.",
            "Predicates, admissibility and target outcomes are caller declarations, not authenticated requirements.",
            "No provider, Pari execution, software verification or operational action is performed.",
        ],
    }
    result = finish_generation(
        payload,
        request=request,
        context=context,
        input_identity=identities,
        input_content=content,
        workflow="rules-projection",
        generated_artifacts=artifacts,
        status="PROJECTION_PREPARED",
    )
    if result["request_satisfied"] and result["publication"]:
        record = next(
            r
            for k, r in result["publication"]["artifacts"].items()
            if k.endswith("/projection.json")
        )
        source = Path(record["path"]).relative_to(context.workspace_root).as_posix()
        result["next_request"] = {
            "tool": "analyse_projection",
            "arguments": {
                "operation": "project",
                "source": source,
                "publish": True,
                "expected_input_sha256": record["sha256"],
            },
        }
    return result
