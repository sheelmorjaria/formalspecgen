"""Decision preparation preserves declared outcomes without executing Pari."""

import copy
from dataclasses import replace
import json
from pathlib import Path

import pytest
import mcp_server
from pipeline import cli, db_model
from pipeline.mcp_policy import MCPPolicyViolation
from pipeline.generation_workflows import encoded, sha256
from pipeline.pari_scope.models import ProjectionDocument
from pipeline.pari_scope.reference import expected_audit
from pipeline.pari_scope.rules_projection import Specification, derive
from pipeline.pari_scope.workflow import ProjectionRequest, run
from pipeline.rules.example import example as inventory
from pipeline.rules.models import Table
from pipeline.workflow_contracts import WorkflowContext


def specification(table_bytes):
    return {
        "schema_version": "formalspecgen-rules-projection-v1",
        "question": "May stock be reserved?",
        "table": {"path": "table.json", "sha256": sha256(table_bytes)},
        "outcome": "ACTION-reserve",
        "predicates": [
            {
                "name": "Authenticated",
                "condition": {
                    "field": "authenticated",
                    "operator": "eq",
                    "value": True,
                },
            },
            {
                "name": "Positive",
                "condition": {"field": "quantity", "operator": "gt", "value": 0},
            },
            {
                "name": "Enough",
                "condition": {
                    "field": "quantity",
                    "operator": "le",
                    "other_field": "stock",
                },
            },
        ],
        "allowed": ["Authenticated", "Positive"],
    }


@pytest.fixture
def files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    table = encoded(inventory().model_dump(mode="json"))
    spec = specification(table)
    (tmp_path / "table.json").write_bytes(table)
    (tmp_path / "spec.json").write_bytes(encoded(spec))
    return tmp_path, spec


def invoke(root):
    request = ProjectionRequest("prepare", "spec.json", True)
    return run(
        request,
        WorkflowContext.for_cli(
            request.required_effects(),
            workspace_root=root,
            output_root=root / "outputs",
        ),
    )


def update(root, spec=None, table=None):
    if table is not None:
        raw = encoded(table)
        (root / "table.json").write_bytes(raw)
        if spec is None:
            spec = db_model.decode((root / "spec.json").read_bytes())
        spec["table"]["sha256"] = sha256(raw)
    if spec is not None:
        (root / "spec.json").write_bytes(encoded(spec))


def test_source_truth_and_information_loss(files, monkeypatch):
    root, spec = files
    monkeypatch.setattr(
        "pipeline.pari_scope.execution.execute",
        lambda *a, **k: pytest.fail("preparation executed a judge"),
    )
    result = invoke(root)
    payload = result["result"]
    assert result["status"] == "PROJECTION_PREPARED" and result["request_satisfied"]
    assert result["claim"] == "NO_PROOF" and not payload["pari_executed"]
    assert not payload["invocation_authorized"] and not payload["review_authenticated"]
    model = ProjectionDocument.model_validate(payload["projection"])
    assert len(model.worlds) == 40
    for world, case in zip(model.worlds, payload["case_bindings"]):
        values = case["inputs"]
        expected = (
            values["authenticated"]
            and values["quantity"] > 0
            and values["quantity"] <= values["stock"]
        )
        assert world.target == int(expected)
        assert world.id == case["world_id"]
    audit = expected_audit(model)
    assert audit["expressible"] is False and audit["extensions"] == [["Enough"]]
    spec["allowed"].append("Enough")
    update(root, spec)
    restored = invoke(root)
    assert (
        expected_audit(
            ProjectionDocument.model_validate(restored["result"]["projection"])
        )["expressible"]
        is True
    )
    assert payload["decision"]["obligations_projected"] is False
    assert payload["decision"]["other_outcomes_collapsed"] is True
    request = result["next_request"]["arguments"]
    assert request["expected_input_sha256"] == sha256(
        (root / request["source"]).read_bytes()
    )
    checked = run(
        ProjectionRequest(
            "validate",
            request["source"],
            expected_input_sha256=request["expected_input_sha256"],
        ),
        WorkflowContext.for_cli(("workspace_read",), workspace_root=root),
    )
    assert checked["request_satisfied"]
    manifest = json.loads(
        Path(result["publication"]["receipt"]["manifest_path"]).read_bytes()
    )
    assert manifest["terminal"]["execution_stages"] == []
    assert payload["inputs"]["table"]["sha256"] == spec["table"]["sha256"]
    assert "pari_scope/rules_projection.py" in result["receipt"]["generator_files"]


@pytest.mark.parametrize("operation", ["prepare"])
def test_cli_mcp_same_projection(files, capsys, operation):
    root, _ = files
    remote = mcp_server.analyse_projection(operation, "spec.json", publish=True)
    assert (
        remote["request_satisfied"]
        and remote["mcp_admission"]["backend"] == "builtin-rules-projection"
    )
    assert "external_execution" not in remote["mcp_admission"]["granted_effects"]
    code = cli.main(["reason", operation, "spec.json", "--publish", "--json", "-"])
    local = json.loads(capsys.readouterr().out)["result"]
    assert code == 0 and local["result"] == remote["result"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: s.update(schema_version="unknown"),
        lambda s: s.update(outcome="ACTION-absent"),
        lambda s: s.update(outcome="ACTION-preserve"),
        lambda s: s["table"].update(sha256="0" * 64),
        lambda s: s["table"].update(path="../outside.json"),
        lambda s: s["table"].update(path="linked.json"),
        lambda s: s["predicates"][0]["condition"].update(field="unknown"),
        lambda s: s["predicates"][0]["condition"].update(value=1),
        lambda s: s["predicates"][0]["condition"].update(operator="lt"),
        lambda s: s["predicates"].append(copy.deepcopy(s["predicates"][0])),
        lambda s: s["allowed"].append("Unknown"),
        lambda s: s.update(unknown=True),
        lambda s: s.update(question="\ufeff"),
    ],
)
def test_invalid_specification_no_publication(files, mutate):
    root, spec = files
    (root / "linked.json").symlink_to(root / "table.json")
    mutate(spec)
    update(root, spec)
    result = mcp_server.analyse_projection("prepare", "spec.json", publish=True)
    assert result["claim"] == "NO_PROOF" and not result["request_satisfied"]
    assert "next_request" not in result and not (root / "outputs").exists()


@pytest.mark.parametrize(
    "mutation", ["gap", "overlap", "same-overlap", "no-cases", "oversized", "linked"]
)
def test_invalid_table_never_selects_an_outcome(files, mutation):
    root, spec = files
    table = inventory().model_dump(mode="json")
    if mutation == "gap":
        table["rules"].pop()
    elif mutation in {"overlap", "same-overlap"}:
        duplicate = copy.deepcopy(table["rules"][-1])
        duplicate["id"] = "RULE-duplicate"
        if mutation == "overlap":
            duplicate["actions"] = ["ACTION-stock"]
        table["rules"].append(duplicate)
    elif mutation == "no-cases":
        table["admissibility"] = [{"field": "quantity", "operator": "gt", "value": 100}]
    elif mutation == "oversized":
        table["variables"][1]["minimum"] = 0
        table["variables"][1]["maximum"] = 15
        table["variables"][2]["maximum"] = 15
    else:
        table["catalogue_sha256"] = "0" * 64
    update(root, spec, table)
    with pytest.raises(ValueError):
        invoke(root)


def test_empty_projection_vocabulary_and_unreachable_outcome(files):
    root, spec = files
    spec["predicates"] = []
    spec["allowed"] = []
    table = inventory().model_dump(mode="json")
    table["rules"][-1]["actions"] = ["ACTION-stock"]
    update(root, spec, table)
    result = invoke(root)
    assert result["result"]["decision"]["target_reachable"] is False
    model = ProjectionDocument.model_validate(result["result"]["projection"])
    assert expected_audit(model)["expressible"] is True


def test_admissibility_is_retained_and_world_ids_stable(files):
    root, spec = files
    table = inventory().model_dump(mode="json")
    table["admissibility"] = [
        {"field": "authenticated", "operator": "eq", "value": True}
    ]
    update(root, spec, table)
    payload = invoke(root)["result"]
    assert payload["enumeration"]["grid_size"] == 40
    assert payload["enumeration"]["admissible_cases"] == 20
    assert payload["enumeration"]["excluded_cases"] == 20
    assert payload["projection"]["worlds"][0]["id"] == "W20"


def test_permissions_budget_and_failed_publication(files, monkeypatch):
    root, spec = files
    request = ProjectionRequest("prepare", "spec.json", True)
    context = WorkflowContext.for_cli(
        request.required_effects(), workspace_root=root, output_root=root / "outputs"
    )
    with pytest.raises(ValueError):
        ProjectionRequest("prepare", "spec.json", False)
    with pytest.raises(MCPPolicyViolation):
        run(request, WorkflowContext.for_cli(("workspace_read",), workspace_root=root))
    limited = replace(
        context, resource_budget={"max_input_bytes": len(encoded(spec)) + 1}
    )
    with pytest.raises(ValueError):
        run(request, limited)
    monkeypatch.setattr(
        "pipeline.generation_workflows.publish_controlled_multistage_evidence",
        lambda *a, **k: (_ for _ in ()).throw(OSError("publication failed")),
    )
    failed = run(request, context)
    assert failed["status"] == "PUBLICATION_FAILED" and not failed["request_satisfied"]
    assert "next_request" not in failed


def test_manifest_digest_acceptance(files):
    root, _ = files
    request = ProjectionRequest("prepare", "spec.json", True, "0" * 64)
    with pytest.raises(ValueError, match="input changed"):
        run(
            request,
            WorkflowContext.for_cli(
                request.required_effects(),
                workspace_root=root,
                output_root=root / "outputs",
            ),
        )


def test_linked_catalogue_is_captured_and_bound(files):
    from pipeline.requirements.example import example as catalogue_example

    root, spec = files
    catalogue = encoded(catalogue_example().model_dump(mode="json"))
    (root / "catalogue.json").write_bytes(catalogue)
    spec["catalogue"] = {"path": "catalogue.json", "sha256": sha256(catalogue)}
    update(root, spec, inventory(sha256(catalogue)).model_dump(mode="json"))
    result = invoke(root)
    assert result["result"]["binding"] == "DIGEST_BOUND_DECLARATIONS"
    assert result["result"]["inputs"]["catalogue"]["sha256"] == sha256(catalogue)
    artifacts = result["publication"]["artifacts"]
    assert (
        next(
            Path(r["path"]).read_bytes()
            for k, r in artifacts.items()
            if k.endswith("/source-catalogue.json")
        )
        == catalogue
    )
    assert any(c["requirements"] for c in result["result"]["case_bindings"])
    (root / "catalogue.json").write_bytes(catalogue + b" ")
    with pytest.raises(ValueError, match="accepted digest"):
        invoke(root)


def test_capture_is_not_reopened_after_digest_acceptance(files, monkeypatch):
    from pipeline.pari_scope import rules_projection

    root, _ = files
    original = rules_projection.parse_table

    def replace_after_capture(value):
        (root / "table.json").write_bytes(b"changed after capture")
        return original(value)

    monkeypatch.setattr(rules_projection, "parse_table", replace_after_capture)
    result = invoke(root)
    assert result["request_satisfied"]
    artifact = next(
        Path(r["path"]).read_bytes()
        for k, r in result["publication"]["artifacts"].items()
        if k.endswith("/source-table.json")
    )
    assert sha256(artifact) == result["result"]["inputs"]["table"]["sha256"]
    assert artifact != (root / "table.json").read_bytes()


def test_exact_256_case_bound():
    table = Table.model_validate(
        {
            "id": "RULESET-BOUND",
            "title": "Constant outcome",
            "variables": [{"name": "v" + str(i), "kind": "bool"} for i in range(8)],
            "actions": [{"id": "ACTION-yes", "label": "Yes"}],
            "rules": [{"id": "RULE-all", "conditions": [], "actions": ["ACTION-yes"]}],
        }
    )
    spec = Specification.model_validate(
        {
            "schema_version": "formalspecgen-rules-projection-v1",
            "question": "Selected?",
            "table": {"path": "table.json", "sha256": "0" * 64},
            "outcome": "ACTION-yes",
            "predicates": [
                {
                    "name": "V" + str(i),
                    "condition": {
                        "field": "v" + str(i),
                        "operator": "eq",
                        "value": True,
                    },
                }
                for i in range(8)
            ],
            "allowed": ["V" + str(i) for i in range(8)],
        }
    )
    model, cases, enumeration = derive(table, spec)
    assert len(model.worlds) == len(cases) == enumeration["admissible_cases"] == 256
    assert model.worlds[0].bits == "00000000" and model.worlds[-1].bits == "11111111"
    assert all(w.target == 1 for w in model.worlds)
