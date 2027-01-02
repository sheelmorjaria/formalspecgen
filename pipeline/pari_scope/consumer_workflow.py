# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Finite returned-action conformance; no external business effects or proof claim."""

from pathlib import Path
from pipeline import db_model
from pipeline.generation_workflows import (
    capture_source,
    encoded,
    sha256,
    finish_generation,
)
from .action_model import Specification
from .action_workflow import capture_model, counterexample, source_case
from .action_analysis import analyse
from .action_reference import check
from .models import MAX_AUDIT_BYTES, bounded_tree
from .consumer_codegen import generate
from .consumer_oracle import cases as oracle_cases, compare
from .consumer_execution import execute


def run(request, context, content, identity, document, *, executor=None):
    spec = Specification.model_validate(document)
    table, catalogue, model, bindings, enumeration, identities, artifacts, budget = (
        capture_model(spec, context, content, identity, max_sources=3)
    )
    consumer = None
    if request.operation == "test-consumer":
        consumer, binding = capture_source(request.consumer, context, budget)
        if (
            len(consumer) > 128000
            or binding["sha256"] != request.expected_consumer_sha256
        ):
            raise ValueError(
                "consumer exceeds byte limit or differs from accepted digest"
            )
        identities["consumer"] = binding
        artifacts["consumer.cjs"] = consumer
    expected = oracle_cases(table)
    reference_bindings = [
        {
            "id": c["world_id"],
            "inputs": c["inputs"],
            "rule": c["rule"],
            "outputs": sorted(c["declared_actions"]),
            "requirements": c["requirements"],
        }
        for c in bindings
    ]
    if encoded(expected) != encoded(reference_bindings):
        raise ValueError("table enumeration disagrees with independent consumer oracle")
    audit = analyse(model)
    if len(encoded(audit)) > MAX_AUDIT_BYTES:
        raise ValueError("complete-action audit exceeds fixed byte bound")
    checked = check(audit, model)
    artifacts["action-audit.json"] = encoded(checked)
    artifacts["oracle.json"] = encoded(expected)
    inputs = [{"id": c["id"], "inputs": c["inputs"]} for c in expected]
    artifacts["input-cases.json"] = encoded(inputs)
    payload = {
        "profile": "finite-consumer-generation-v1"
        if request.operation == "generate-consumer"
        else "finite-consumer-node-v1",
        "claim": "NO_PROOF",
        "invocation_authorized": False,
        "review_authenticated": False,
        "source_refinement_proved": False,
        "actual_effects_checked": False,
        "pari_executed": False,
        "tests_executed": False,
        "inputs": identities,
        "binding": "DIGEST_BOUND_DECLARATIONS" if catalogue else "UNBOUND",
        "table_status": table.status,
        "model": model.model_dump(mode="json"),
        "enumeration": enumeration,
        "case_bindings": bindings,
        "projection_preserving": checked["preserving"],
        "projection_counterexample": counterexample(
            checked["witness"], bindings, model, catalogue, identities
        ),
        "oracle": {
            "method": "independent-source-table-enumeration",
            "case_count": len(expected),
            "sha256": sha256(encoded(expected)),
            "provided_to_consumer": False,
        },
        "consumer_sha256": None if consumer is None else sha256(consumer),
        "execution": None,
        "comparison": None,
        "first_mismatch": None,
        "outputs_match": None,
        "scope": "RETURNED_ACTION_IDENTIFIERS_ON_DECLARED_FINITE_INPUT_GRID",
        "limitations": [
            "Returned action identifiers do not establish external notification, database or network effects.",
            "One fresh process executes cases in their declared order; other histories and inputs are untested.",
            "Requirements remain captured declarations, not authenticated review or specification adequacy.",
            "Model analysis, runtime observations and operational authority are separate; no software proof is claimed.",
        ],
    }
    status = "NO_CASES" if not expected else "PROJECTION_LOSS"
    satisfied = False
    if checked["preserving"] is True:
        if request.operation == "generate-consumer":
            consumer = generate(spec, checked)
            if len(consumer) > 128000:
                raise ValueError("generated consumer exceeds the 128000-byte limit")
            artifacts["consumer.cjs"] = consumer
            payload["consumer_sha256"] = sha256(consumer)
            status, satisfied = "CONSUMER_GENERATED", True
        else:
            try:
                raw, observation = execute(consumer, inputs, context, executor=executor)
                payload["execution"] = observation
                artifacts["consumer-output.txt"] = raw
                actual = db_model.decode(raw)
                bounded_tree(actual)
                rows = compare(actual, expected)
                artifacts.pop("consumer-output.txt")
                artifacts["consumer-output.json"] = raw
                payload["tests_executed"] = True
                payload["comparison"] = rows
                payload["outputs_match"] = all(row["matches"] for row in rows)
                satisfied = payload["outputs_match"]
                status = "CONSUMER_TESTED" if satisfied else "CONSUMER_MISMATCH"
                first = next(
                    (i for i, row in enumerate(rows) if not row["matches"]), None
                )
                if first is not None:
                    actions = {a.id: a for a in table.actions}
                    payload["first_mismatch"] = {
                        **rows[first],
                        "source": source_case(
                            bindings[first],
                            model.worlds[first].bits,
                            actions,
                            catalogue,
                        ),
                        "captured_sources": identities,
                        "requirement_link_policy": "DECLARED_DIGEST_BOUND_REFERENCES_ONLY",
                    }
            except (OSError, ValueError) as exc:
                status = getattr(exc, "code", "CONSUMER_OUTPUT_INVALID")
                payload["execution"] = (
                    getattr(exc, "observation", None) or payload["execution"]
                )
                payload["error"] = {"code": status, "message": str(exc)}
    observation = payload["execution"]
    result = finish_generation(
        payload,
        request=request,
        context=context,
        input_identity=identities,
        input_content=content,
        workflow="finite-consumer",
        generated_artifacts=artifacts,
        status=status,
        request_satisfied=satisfied,
        execution_stages=[observation] if observation is not None else [],
        tests_executed=payload["tests_executed"],
    )
    if request.operation == "generate-consumer" and result["request_satisfied"]:
        published = next(
            v
            for k, v in result["publication"]["artifacts"].items()
            if k.endswith("/consumer.cjs")
        )
        result["next_request"] = {
            "tool": "analyse_projection",
            "arguments": {
                "operation": "test-consumer",
                "source": request.source,
                "publish": True,
                "expected_input_sha256": identity["sha256"],
                "consumer": Path(published["path"])
                .relative_to(context.workspace_root)
                .as_posix(),
                "expected_consumer_sha256": published["sha256"],
            },
        }
    return result
