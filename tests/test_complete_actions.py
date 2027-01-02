"""Full-output preservation contracts, independent finite oracles and source links."""

import copy
import itertools
import json
from pathlib import Path

import pytest
import mcp_server
from pipeline import cli
from pipeline.generation_workflows import encoded, sha256
from pipeline.pari_scope.action_analysis import analyse
from pipeline.pari_scope.action_model import ActionWorld, Projection
from pipeline.pari_scope.action_reference import check, expected
from pipeline.pari_scope.models import ProjectionDocument
from pipeline.pari_scope.reference import expected_audit
from pipeline.pari_scope.workflow import ProjectionRequest, run
from pipeline.workflow_contracts import WorkflowContext

ACTIONS = [
    {"id": "ACTION-reserve", "label": "Reserve", "kind": "outcome"},
    {"id": "ACTION-refuse", "label": "Refuse", "kind": "outcome"},
    {"id": "ACTION-notify", "label": "Notify stock team", "kind": "obligation"},
    {
        "id": "ACTION-review",
        "label": "Request authorization review",
        "kind": "obligation",
    },
]
OUTPUTS = [
    ("ACTION-reserve",),
    ("ACTION-refuse", "ACTION-notify"),
    ("ACTION-refuse", "ACTION-review"),
]


def input_files():
    text = "Stock refusals require a notification. Authorization refusals require a review."
    split = text.index("Authorization")
    catalogue = {
        "title": "Declined orders",
        "documents": [{"id": "DOC-ORDERS", "title": "Order rules", "text": text}],
        "requirements": [
            {
                "id": rid,
                "text": text[start:end],
                "source_refs": [
                    {
                        "document_id": "DOC-ORDERS",
                        "start": start,
                        "end": end,
                        "quote": text[start:end],
                    }
                ],
            }
            for rid, start, end in [
                ("REQ-STOCK", 0, split - 1),
                ("REQ-AUTH", split, len(text)),
            ]
        ],
    }
    raw_catalogue = encoded(catalogue)
    table = {
        "id": "RULESET-ORDERS",
        "title": "Order decisions",
        "catalogue_sha256": sha256(raw_catalogue),
        "variables": [{"name": "reason", "kind": "int", "minimum": 0, "maximum": 2}],
        "actions": ACTIONS,
        "rules": [
            {
                "id": "RULE-STOCK",
                "conditions": [{"field": "reason", "operator": "eq", "value": 0}],
                "actions": ["ACTION-refuse", "ACTION-notify"],
                "requirements": ["REQ-STOCK"],
            },
            {
                "id": "RULE-ACCEPT",
                "conditions": [{"field": "reason", "operator": "eq", "value": 1}],
                "actions": ["ACTION-reserve"],
            },
            {
                "id": "RULE-AUTH",
                "conditions": [{"field": "reason", "operator": "eq", "value": 2}],
                "actions": ["ACTION-refuse", "ACTION-review"],
                "requirements": ["REQ-AUTH"],
            },
        ],
    }
    raw_table = encoded(table)
    spec = {
        "schema_version": "formalspecgen-rules-action-projection-v1",
        "question": "Are all declared actions preserved?",
        "table": {"path": "table.json", "sha256": sha256(raw_table)},
        "catalogue": {"path": "catalogue.json", "sha256": sha256(raw_catalogue)},
        "predicates": [
            {
                "name": "CanReserve",
                "condition": {"field": "reason", "operator": "eq", "value": 1},
            },
            {
                "name": "StockRefusal",
                "condition": {"field": "reason", "operator": "eq", "value": 0},
            },
        ],
        "allowed": ["CanReserve"],
    }
    return {
        "table.json": raw_table,
        "catalogue.json": raw_catalogue,
        "spec.json": encoded(spec),
    }


@pytest.fixture
def files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name, raw in input_files().items():
        (tmp_path / name).write_bytes(raw)
    return tmp_path


def invoke(root, mode="check-actions", source="spec.json"):
    request = ProjectionRequest(mode, source, True)
    return run(
        request,
        WorkflowContext.for_cli(
            request.required_effects(), workspace_root=root, output_root=root / "output"
        ),
    )


def rewrite(root, name, mutate):
    data = json.loads((root / name).read_bytes())
    mutate(data)
    raw = encoded(data)
    (root / name).write_bytes(raw)
    if name == "table.json":
        rewrite(root, "spec.json", lambda s: s["table"].update(sha256=sha256(raw)))
    return data


def test_binary_success_does_not_preserve_obligations(files, monkeypatch):
    monkeypatch.setattr(
        "pipeline.pari_scope.execution.asset",
        lambda *a: pytest.fail("native analysis loaded an engine"),
    )
    spec = json.loads((files / "spec.json").read_bytes())
    spec.update(
        schema_version="formalspecgen-rules-projection-v1", outcome="ACTION-reserve"
    )
    (files / "binary.json").write_bytes(encoded(spec))
    binary = invoke(files, "prepare", "binary.json")
    assert (
        expected_audit(
            ProjectionDocument.model_validate(binary["result"]["projection"])
        )["expressible"]
        is True
    )
    full = invoke(files)
    result = full["result"]
    analysis = result["analysis"]
    assert (
        full["request_satisfied"]
        and full["status"] == "ACTION_PROJECTION_ANALYSED"
        and full["claim"] == "NO_PROOF"
    )
    assert analysis["finding"] == "INFORMATION_LOSS" and analysis["preserving"] is False
    assert analysis["minimal_extensions"] == [["StockRefusal"]]
    assert (
        not result["pari_executed"]
        and not result["actual_effects_checked"]
        and result["execution"] is None
    )
    witness = result["counterexample"]
    assert witness["different_outcomes"] == []
    assert {a["id"] for a in witness["different_obligations"]} == {
        "ACTION-notify",
        "ACTION-review",
    }
    assert witness["left"]["inputs"] == {"reason": 0} and witness["right"][
        "inputs"
    ] == {"reason": 2}
    assert (
        witness["left"]["rule"] == "RULE-STOCK"
        and witness["right"]["rule"] == "RULE-AUTH"
    )
    catalogue = json.loads((files / "catalogue.json").read_bytes())
    text = catalogue["documents"][0]["text"]
    for case in (witness["left"], witness["right"]):
        for requirement in case["requirement_sources"]:
            for ref in requirement["sources"]:
                assert text[ref["start"] : ref["end"]] == ref["quote"]
                assert ref["document_text_sha256"] == sha256(text.encode())
    assert (
        result["review_authenticated"] is False
        and result["invocation_authorized"] is False
    )
    manifest = json.loads(
        Path(full["publication"]["receipt"]["manifest_path"]).read_bytes()
    )
    assert manifest["terminal"]["execution_stages"] == []


def test_restoring_predicate_preserves_all_declared_outputs(files):
    rewrite(files, "spec.json", lambda s: s["allowed"].append("StockRefusal"))
    full = invoke(files)["result"]
    assert (
        full["analysis"]["finding"] == "PRESERVED"
        and full["analysis"]["preserving"] is True
    )
    assert (
        full["counterexample"] is None and full["analysis"]["output_class_count"] == 3
    )
    assert full["analysis"]["minimal_bases"] == [["CanReserve", "StockRefusal"]]
    assert len(full["analysis"]["decision_table"]) == 3
    assert full["analysis"]["claim"] == "NO_PROOF"


def test_distinct_alternative_outcomes_are_not_collapsed(files):
    def alter(t):
        t["actions"] += [
            {"id": "ACTION-stock-refusal", "label": "Stock refusal"},
            {"id": "ACTION-auth-refusal", "label": "Auth refusal"},
        ]
        t["rules"][0]["actions"] = ["ACTION-stock-refusal"]
        t["rules"][2]["actions"] = ["ACTION-auth-refusal"]

    rewrite(files, "table.json", alter)
    result = invoke(files)["result"]
    assert result["analysis"]["preserving"] is False
    assert result["counterexample"]["different_obligations"] == []
    assert {a["id"] for a in result["counterexample"]["different_outcomes"]} == {
        "ACTION-stock-refusal",
        "ACTION-auth-refusal",
    }


def test_empty_domain_has_no_preservation_or_unreachability_claim(files):
    rewrite(
        files,
        "table.json",
        lambda t: t.update(
            admissibility=[{"field": "reason", "operator": "lt", "value": 0}]
        ),
    )
    result = invoke(files)
    assert result["status"] == "NO_CASES" and not result["request_satisfied"]
    assert result["result"]["analysis"]["preserving"] is None
    assert result["result"]["analysis"]["unreachable_actions"] is None
    assert (
        result["result"]["counterexample"] is None
        and result["publication"]["status"] == "COMMITTED"
    )


def model_for(labels, mask):
    return Projection(
        schema_version="formalspecgen-action-projection-input-v1",
        question="Full outputs?",
        operators=("A", "B"),
        allowed=tuple(p for i, p in enumerate(("A", "B")) if mask & (1 << i)),
        actions=ACTIONS,
        worlds=tuple(
            ActionWorld(id="W" + str(i), bits=format(i, "02b"), outputs=OUTPUTS[label])
            for i, label in enumerate(labels)
        ),
    )


def test_every_three_valued_two_input_function_and_projection():
    preserved = 0
    for labels in itertools.product(range(3), repeat=4):
        for mask in range(4):
            model = model_for(labels, mask)
            audit = analyse(model)
            assert check(audit, model) == expected(model)
            indices = [i for i in range(2) if mask & (1 << i)]
            signatures = [
                int("".join(w.bits[i] for i in indices) or "0", 2) for w in model.worlds
            ]
            possible = any(
                all(
                    fn[signature] == label
                    for signature, label in zip(signatures, labels)
                )
                for fn in itertools.product(range(3), repeat=1 << len(indices))
            )
            assert audit["preserving"] is possible
            preserved += possible
    assert preserved == 102


def test_arbitrary_case_order_and_inequivalent_full_vocabulary():
    base = model_for((0, 1, 2, 0), 1)
    for worlds in itertools.permutations(base.worlds):
        model = base.model_copy(update={"worlds": worlds})
        assert check(analyse(model), model) == expected(model)
    locked = base.model_copy(
        update={
            "operators": (),
            "allowed": (),
            "worlds": tuple(w.model_copy(update={"bits": ""}) for w in base.worlds),
        }
    )
    audit = check(analyse(locked), locked)
    assert audit["full_vocabulary_witness"] and audit["minimal_extensions"] == []


@pytest.mark.parametrize(
    "mutation",
    [
        lambda m: m["actions"].append(copy.deepcopy(m["actions"][0])),
        lambda m: m["worlds"][0].update(outputs=["ACTION-unknown"]),
        lambda m: m["worlds"][0].update(outputs=[]),
        lambda m: m["worlds"][0].update(outputs=["ACTION-notify"]),
        lambda m: m["worlds"][0].update(outputs=["ACTION-refuse", "ACTION-reserve"]),
        lambda m: m["worlds"][0].update(outputs=["ACTION-reserve", "ACTION-reserve"]),
        lambda m: m["worlds"][0].update(bits=True),
        lambda m: m["worlds"][0].update(bits="0"),
        lambda m: m.update(allowed=["Unknown"]),
        lambda m: m.update(weights=[1, 1, 1, 1]),
    ],
)
def test_closed_full_output_schema(mutation):
    document = model_for((0, 1, 2, 0), 0).model_dump(mode="json")
    mutation(document)
    with pytest.raises(ValueError):
        Projection.model_validate(document)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda a: a.update(preserving=True),
        lambda a: a.update(case_count=True),
        lambda a: a.update(minimal_extensions=[]),
        lambda a: a.update(canAct=True),
        lambda a: a["witness"].update(right=a["witness"]["left"]),
        lambda a: a["input"].update(question="Altered input"),
        lambda a: a.pop("input"),
    ],
)
def test_independent_audit_check_rejects_tampering(mutation):
    model = model_for((0, 1, 2, 0), 0)
    audit = analyse(model)
    mutation(audit)
    with pytest.raises(ValueError):
        check(audit, model)


def test_interfaces_and_no_execution_effect(files, capsys):
    remote = mcp_server.analyse_projection("check-actions", "spec.json", publish=True)
    assert (
        remote["request_satisfied"]
        and remote["mcp_admission"]["profile"] == "complete-action-projection-v1"
    )
    assert "external_execution" not in remote["mcp_admission"]["granted_effects"]
    assert (
        cli.main(["reason", "check-actions", "spec.json", "--publish", "--json", "-"])
        == 0
    )
    local = json.loads(capsys.readouterr().out)["result"]
    assert local["result"] == remote["result"]


def test_rejected_publication_and_reference_failure(files, monkeypatch):
    monkeypatch.setattr("pipeline.pari_scope.action_workflow.analyse", lambda m: {})
    failed = invoke(files)
    assert failed["status"] == "ANALYSIS_REJECTED" and not failed["request_satisfied"]
    assert failed["result"]["analysis"] is None
    assert any(
        k.endswith("/action-output.json") for k in failed["publication"]["artifacts"]
    )
    monkeypatch.setattr(
        "pipeline.generation_workflows.publish_controlled_multistage_evidence",
        lambda *a, **k: (_ for _ in ()).throw(OSError("publish failed")),
    )
    assert invoke(files)["status"] == "PUBLICATION_FAILED"


def test_maximum_bounds_and_constant_output_lookup():
    actions = [{"id": "ACTION-result", "kind": "outcome", "label": "Result"}] + [
        {
            "id": "ACTION-o" + str(i),
            "kind": "obligation",
            "label": "Obligation " + str(i),
        }
        for i in range(31)
    ]
    model = Projection(
        schema_version="formalspecgen-action-projection-input-v1",
        question="All outputs?",
        operators=tuple("V" + str(i) for i in range(8)),
        allowed=tuple("V" + str(i) for i in range(8)),
        actions=actions,
        worlds=tuple(
            ActionWorld(
                id="W" + str(i),
                bits=format(i, "08b"),
                outputs=tuple(a["id"] for a in actions),
            )
            for i in range(256)
        ),
    )
    audit = check(analyse(model), model)
    assert audit["preserving"] is True and audit["minimal_bases"] == [[]]
    assert len(audit["decision_table"]) == 256 and audit["output_class_count"] == 1
    assert audit["unreachable_actions"] == [] and len(encoded(audit)) <= 1000000


def test_empty_core_model_is_not_vacuous_success():
    model = model_for((0, 1, 2, 0), 0).model_copy(update={"worlds": ()})
    audit = check(analyse(model), model)
    assert audit["preserving"] is None and audit["decision_table"] is None
    assert audit["minimal_bases"] == [] and audit["unreachable_actions"] is None


@pytest.mark.parametrize(
    "alter",
    [
        lambda s: s["table"].update(sha256="0" * 64),
        lambda s: s["catalogue"].update(sha256="0" * 64),
        lambda s: s.update(schema_version="formalspecgen-rules-projection-v1"),
        lambda s: s.update(outcome="ACTION-reserve"),
        lambda s: s["predicates"][0]["condition"].update(field="unknown"),
        lambda s: s.update(allowed=["unknown"]),
        lambda s: s["table"].update(path="../outside.json"),
    ],
)
def test_invalid_or_stale_source_never_publishes_a_valid_check(files, alter):
    rewrite(files, "spec.json", alter)
    value = mcp_server.analyse_projection("check-actions", "spec.json", publish=True)
    assert not value["request_satisfied"] and value["claim"] == "NO_PROOF"
    assert value.get("result", {}).get("analysis") is None


def test_full_check_requires_publication_and_read_write_authority(files):
    from pipeline.mcp_policy import MCPPolicyViolation

    with pytest.raises(ValueError):
        ProjectionRequest("check-actions", "spec.json", False)
    request = ProjectionRequest("check-actions", "spec.json", True)
    with pytest.raises(MCPPolicyViolation):
        run(request, WorkflowContext.for_cli(("workspace_read",), workspace_root=files))
    stale = ProjectionRequest("check-actions", "spec.json", True, "0" * 64)
    with pytest.raises(ValueError, match="input changed"):
        run(
            stale,
            WorkflowContext.for_cli(
                stale.required_effects(),
                workspace_root=files,
                output_root=files / "out",
            ),
        )


def test_audit_output_budget_does_not_truncate_into_success(files, monkeypatch):
    monkeypatch.setattr(
        "pipeline.pari_scope.action_workflow.analyse",
        lambda m: {"oversized": "x" * 1000001},
    )
    result = invoke(files)
    assert result["status"] == "RESOURCE_LIMIT" and not result["request_satisfied"]
    assert result["result"]["analysis"] is None
    assert not any(
        k.endswith("/action-audit.json") for k in result["publication"]["artifacts"]
    )


def test_native_analysis_failure_retains_input_and_no_claim(files, monkeypatch):
    from pipeline.pari_scope import action_workflow

    original = action_workflow.analyse

    def corrupted(model):
        result = original(model)
        result["preserving"] = True
        return result

    monkeypatch.setattr(action_workflow, "analyse", corrupted)
    result = invoke(files)
    assert not result["request_satisfied"] and result["status"] == "ANALYSIS_REJECTED"
    assert result["claim"] == "NO_PROOF" and result["result"]["counterexample"] is None
    assert any(
        k.endswith("/source-table.json") for k in result["publication"]["artifacts"]
    )


def test_unbound_input_still_has_rule_and_case_witnesses(files):
    rewrite(files, "spec.json", lambda s: s.update(catalogue=None))

    def unbind(table):
        table["catalogue_sha256"] = None
        for row in table["rules"]:
            row["requirements"] = []

    rewrite(files, "table.json", unbind)
    value = invoke(files)["result"]
    assert value["binding"] == "UNBOUND"
    assert value["counterexample"]["left"]["requirement_sources"] == []
    assert value["counterexample"]["left"]["rule"] == "RULE-STOCK"
