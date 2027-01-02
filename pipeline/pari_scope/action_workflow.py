# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Full symbolic action preservation with captured, source-linked counterexamples."""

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
from pipeline.rules.models import parse as parse_table
from pipeline.rules.workflow import bind
from .models import MAX_AUDIT_BYTES, bounded_tree
from .rules_projection import enumerate_cases
from .action_model import PROFILE, ActionWorld, Projection, Specification
from .action_analysis import analyse
from .action_reference import check


def source_case(case, bits, actions, catalogue):
    requirements = {r.id: r for r in catalogue.requirements} if catalogue else {}
    documents = {d.id: d for d in catalogue.documents} if catalogue else {}
    refs = []
    for rid in case["requirements"]:
        requirement = requirements[rid]
        refs.append(
            {
                "requirement": rid,
                "text": requirement.text,
                "origin": requirement.origin,
                "sources": [
                    {
                        **r.model_dump(mode="json"),
                        "document_text_sha256": sha256(
                            documents[r.document_id].text.encode("utf-8")
                        ),
                        "span_unit": "UNICODE_CODE_POINTS",
                    }
                    for r in requirement.source_refs
                ],
            }
        )
    return {
        **case,
        "bits": bits,
        "required_actions": [
            actions[a].model_dump(mode="json") for a in sorted(case["declared_actions"])
        ],
        "requirement_sources": refs,
    }


def counterexample(witness, bindings, model, catalogue, identities):
    if witness is None:
        return None
    worlds = {w.id: w for w in model.worlds}
    cases = {c["world_id"]: c for c in bindings}
    actions = {a.id: a for a in model.actions}
    return {
        "signature": witness["signature"],
        "left": source_case(
            cases[witness["left"]], worlds[witness["left"]].bits, actions, catalogue
        ),
        "right": source_case(
            cases[witness["right"]], worlds[witness["right"]].bits, actions, catalogue
        ),
        "different_outcomes": [
            actions[a].model_dump(mode="json") for a in witness["different_outcomes"]
        ],
        "different_obligations": [
            actions[a].model_dump(mode="json") for a in witness["different_obligations"]
        ],
        "captured_sources": identities,
        "requirement_link_policy": "DECLARED_DIGEST_BOUND_REFERENCES_ONLY",
    }


def capture_model(spec, context, content, identity, *, max_sources=2):
    limit = min(MAX_INPUT, context.resource_budget.get("max_input_bytes", MAX_INPUT))
    if len(content) > limit:
        raise ValueError("complete-action input budget exceeded")
    budget = CaptureBudget(limit - len(content), max_sources)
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
    bind(table, catalogue, identities.get("catalogue"))
    cases, enumeration = enumerate_cases(table, spec)
    model = Projection(
        schema_version="formalspecgen-action-projection-input-v1",
        question=spec.question,
        operators=tuple(p.name for p in spec.predicates),
        allowed=spec.allowed,
        actions=table.actions,
        worlds=tuple(
            ActionWorld(id=name, bits=bits, outputs=case["declared_actions"])
            for name, bits, case in cases
        ),
    )
    bindings = [case for _, _, case in cases]
    artifacts["action-projection.json"] = encoded(model.model_dump(mode="json"))
    return table, catalogue, model, bindings, enumeration, identities, artifacts, budget


def run(request, context, content, identity, document):
    spec = Specification.model_validate(document)
    table, catalogue, model, bindings, enumeration, identities, artifacts, _ = (
        capture_model(spec, context, content, identity)
    )
    payload = {
        "profile": PROFILE,
        "claim": "NO_PROOF",
        "invocation_authorized": False,
        "review_authenticated": False,
        "source_refinement_proved": False,
        "tests_executed": False,
        "actual_effects_checked": False,
        "pari_executed": False,
        "execution": None,
        "binding": "DIGEST_BOUND_DECLARATIONS" if catalogue else "UNBOUND",
        "inputs": identities,
        "table_status": table.status,
        "model": model.model_dump(mode="json"),
        "case_bindings": bindings,
        "enumeration": enumeration,
        "analysis": None,
        "counterexample": None,
        "full_vocabulary_counterexample": None,
        "limitations": [
            "Only declared finite symbolic outcomes and obligations are compared.",
            "Action identifiers denote sets, not execution order, state changes or implemented effects.",
            "Requirements links are captured declarations, not authenticated review or semantic adequacy.",
            "This native checker and independent reference have no Rust/Lean correspondence proof.",
        ],
    }
    satisfied = False
    audit = analyse(model)
    raw = encoded(audit)
    if len(raw) > MAX_AUDIT_BYTES:
        status = "RESOURCE_LIMIT"
        payload["error"] = {
            "code": status,
            "message": "complete-action audit exceeds the fixed byte limit; no partial result",
        }
    else:
        artifacts["action-output.json"] = raw
        try:
            checked = check(audit, model)
            artifacts.pop("action-output.json")
            artifacts["action-audit.json"] = raw
            status = (
                "ACTION_PROJECTION_ANALYSED" if checked["case_count"] else "NO_CASES"
            )
            satisfied = bool(checked["case_count"])
            payload["analysis"] = {
                k: v for k, v in checked.items() if k not in ("input", "groups")
            }
            payload["analysis"].update(
                finding="NO_CASES"
                if not satisfied
                else "PRESERVED"
                if checked["preserving"]
                else "INFORMATION_LOSS",
                scope="DECLARED_FINITE_SYMBOLIC_ACTION_SETS",
                method="grouped-output-sets",
                reference_check={
                    "status": "MATCHED",
                    "method": "opposing-output-pair-feature-masks",
                    "formally_verified": False,
                },
            )
            payload["counterexample"] = counterexample(
                checked["witness"], bindings, model, catalogue, identities
            )
            payload["full_vocabulary_counterexample"] = counterexample(
                checked["full_vocabulary_witness"],
                bindings,
                model,
                catalogue,
                identities,
            )
        except ValueError as exc:
            status = "ANALYSIS_REJECTED"
            payload["error"] = {"code": status, "message": str(exc)}
    return finish_generation(
        payload,
        request=request,
        context=context,
        input_identity=identities,
        input_content=content,
        workflow="complete-action-projection",
        generated_artifacts=artifacts,
        status=status,
        request_satisfied=satisfied,
    )
