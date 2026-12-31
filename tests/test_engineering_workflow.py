"""Connected views retain declared scenario semantics and exact captured identities."""

import json
from pathlib import Path
import pytest
import mcp_server
from pipeline import cli, db_model, config
from pipeline.requirements.example import example
from pipeline.generation_workflows import sha256
from pipeline.diagramming.views import extract, trace
from pipeline.diagramming.plantuml import generate
from pipeline.engineering_workflow import EngineeringRequest, run, markdown
from pipeline.workflow_contracts import WorkflowContext
from pipeline.mcp_policy import MCPPolicyViolation


@pytest.fixture
def catalogue(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "requirements.json"
    path.write_text(example().model_dump_json())
    return path


@pytest.mark.parametrize("operation", ["tests", "traceability", "report"])
def test_engineering_interfaces(catalogue, capsys, operation):
    remote = mcp_server.engineering_workflow(operation, "requirements.json")
    assert remote["request_satisfied"], remote
    assert cli.main(["engineering", operation, "requirements.json", "--json", "-"]) == 0
    assert json.loads(capsys.readouterr().out)["result"] == {
        k: v for k, v in remote.items() if k != "mcp_admission"
    }
    assert not remote["result"]["tests_executed"] and remote["claim"] == "NO_PROOF"
    assert len(remote["result"]["tests"]) == 4


@pytest.mark.parametrize("view", ["usecase", "activity", "sequence"])
def test_usecase_views_and_trace(catalogue, capsys, view):
    uc = None if view == "usecase" else "UC-RESERVE"
    remote = mcp_server.diagram_workflow(
        "generate", "requirements.json", view, use_case=uc
    )
    assert remote["request_satisfied"], remote
    assert (
        cli.main(
            [
                "diagram",
                "generate",
                "requirements.json",
                "--view",
                view,
                *(["--use-case", uc] if uc else []),
                "--json",
                "-",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["result"] == {
        k: v for k, v in remote.items() if k != "mcp_admission"
    }
    graph = remote["result"]["diagram"]
    identifier = graph["nodes"][0]["id"]
    selected = mcp_server.diagram_workflow(
        "trace",
        "requirements.json",
        view,
        element=identifier,
        expected_input_sha256=graph["input_sha256"],
        use_case=uc,
    )
    assert selected["result"]["trace"]["captured_sources"]
    if view == "sequence":
        edges = graph["edges"]
        main = [e for e in edges if e["scenario"] == "Main flow"]
        alt = [e for e in edges if e["scenario"] != "Main flow"]
        assert len(main) == 3 and len(alt) == 3
        assert "Record reservation" not in alt[-1]["label"] and alt[-1][
            "label"
        ].startswith("Reject")
        assert 'group "Main flow"' in remote["result"]["plantuml"]
    if view == "activity":
        assert "(*) -->" in remote["result"]["plantuml"]


def test_combined_report_resolves_only_declared_bindings(catalogue):
    value = json.loads(catalogue.read_text())
    database = db_model.example()
    table = database["tables"][0]
    column = table["columns"][0]
    domain = json.loads(
        config.resource_path("domains", "v2", "inventory.json").read_text()
    )
    value["model_links"] = [
        {
            "requirement": "REQ-STOCK",
            "target_kind": "database_column",
            "target": table["name"] + "." + column["name"],
        },
        {
            "requirement": "REQ-STOCK",
            "target_kind": "v2_invariant",
            "target": domain["tlc_invariants"][0]["id"],
        },
        {
            "requirement": "REQ-STOCK",
            "target_kind": "v2_operation",
            "target": domain["operations"][0]["name"],
        },
        {
            "requirement": "REQ-STOCK",
            "target_kind": "database_column",
            "target": "missing.column",
        },
    ]
    catalogue.write_text(json.dumps(value))
    Path("database.json").write_text(json.dumps(database))
    Path("domain.json").write_text(json.dumps(domain))
    rules = mcp_server.rules_workflow("example", catalogue="requirements.json")[
        "result"
    ]["table"]
    Path("rules.json").write_text(json.dumps(rules))
    result = mcp_server.engineering_workflow(
        "report",
        "requirements.json",
        "rules.json",
        "database.json",
        "domain.json",
        True,
    )
    assert result["request_satisfied"], result
    data = result["result"]
    assert len(data["views"]) == 8 and data["rule_analysis"]["analysis_complete"]
    assert len(data["traceability"]["unresolved_links"]) == 1
    assert {"database_column", "v2_invariant", "v2_operation", "rule", "test"} <= {
        n["kind"] for n in data["traceability"]["nodes"]
    }
    assert result["publication"]["status"] == "COMMITTED"
    assert any(
        k.endswith("/engineering-report.md") for k in result["publication"]["artifacts"]
    )
    alternative = next(t for t in data["tests"] if t.get("scenario") == "ALT-STOCK")
    assert (
        alternative["preconditions"][-1]
        == "Requested quantity exceeds available stock."
    )
    assert "Record reservation" not in alternative["steps"][-1]
    catalogue.write_text(catalogue.read_text() + " ")
    assert not mcp_server.engineering_workflow(
        "tests", "requirements.json", "rules.json"
    )["request_satisfied"]


def test_envelopes_preserve_resolvable_source_pointers(catalogue):
    env = mcp_server.requirements_workflow("example")
    catalogue.write_text(json.dumps(env))
    rules = mcp_server.rules_workflow("example", catalogue="requirements.json")
    Path("rules.json").write_text(json.dumps(rules))
    result = mcp_server.engineering_workflow(
        "traceability", "requirements.json", "rules.json"
    )
    assert result["request_satisfied"], result
    inputs = {"requirements": json.loads(catalogue.read_text()), "rules": rules}
    for n in result["result"]["traceability"]["nodes"]:
        value = inputs[n["id"].split(":")[0]]
        for part in n["pointer"].split("/")[1:]:
            value = value[int(part)] if isinstance(value, list) else value[part]
        assert value is not None


def test_missing_models_are_unresolved_and_markup_is_escaped(catalogue):
    value = json.loads(catalogue.read_text())
    value["model_links"] = [
        {
            "requirement": "REQ-STOCK",
            "target_kind": "database_column",
            "target": "product.stock",
        }
    ]
    value["use_cases"][0]["name"] = "<script>alert(1)</script>"
    catalogue.write_text(json.dumps(value))
    result = mcp_server.engineering_workflow("report", "requirements.json")
    assert result["result"]["traceability"]["unresolved_links"]
    report = markdown(
        {
            "tests": [
                {"id": "TEST-1", "scenario": "<script>|\n", "oracle_status": "DECLARED"}
            ],
            "limitations": ["<b>x</b>"],
        }
    )
    assert "<script>" not in report and "&#124;" in report and "&lt;b&gt;" in report


def test_permissions_paths_and_limits(catalogue):
    request = EngineeringRequest("report", "requirements.json")
    with pytest.raises(MCPPolicyViolation):
        run(request, WorkflowContext.for_cli(()))
    with pytest.raises(ValueError):
        run(
            request,
            WorkflowContext.for_cli(
                request.required_effects(), resource_budget={"max_input_bytes": 1}
            ),
        )
    assert not mcp_server.engineering_workflow("report", "../outside.json")[
        "request_satisfied"
    ]
    for view, uc in [
        ("activity", None),
        ("sequence", "UC-UNKNOWN"),
        ("class", "UC-RESERVE"),
    ]:
        assert not mcp_server.diagram_workflow(
            "generate", "requirements.json", view, use_case=uc
        )["request_satisfied"]
    with pytest.raises(ValueError):
        EngineeringRequest("execute", "requirements.json")


def test_hostile_labels_remain_quoted_and_alternative_empty(catalogue):
    value = json.loads(catalogue.read_text())
    value["use_cases"][1]["main_flow"][0]["action"] = (
        "Text ]\n!include https://invalid.example"
    )
    graph, _ = extract(
        value, "activity", sha256(catalogue.read_bytes()), use_case="UC-CANCEL"
    )
    puml = generate(graph)
    assert (
        "\n!include" not in puml and "<U+005D>" not in puml.splitlines()[5]
    )  # labels stay within quotes
    graph, _ = extract(value, "sequence", "0" * 64, use_case="UC-CANCEL")
    assert len([e for e in graph.edges if e.scenario != "Main flow"]) == 1
    with pytest.raises(ValueError):
        extract({**value, "actors": []}, "usecase", "0" * 64)


def test_optional_invalid_models_and_nonexecution(catalogue, monkeypatch):
    from pipeline import llm
    from pipeline.diagramming import render

    monkeypatch.setattr(llm, "_chat_fn", lambda *a: pytest.fail("provider invoked"))
    monkeypatch.setattr(
        render, "render", lambda *a, **kw: pytest.fail("renderer invoked")
    )
    Path("invalid.json").write_text("[]")
    assert not mcp_server.engineering_workflow(
        "report", "requirements.json", database="invalid.json"
    )["request_satisfied"]
    assert not mcp_server.engineering_workflow(
        "report", "requirements.json", domain="invalid.json"
    )["request_satisfied"]
    assert mcp_server.engineering_workflow("report", "requirements.json")[
        "request_satisfied"
    ]
