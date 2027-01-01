"""Preparation ledger validation must reject semantically forged, rehashed bundles."""

import json
from pathlib import Path

import pytest
from pipeline.generation_workflows import encoded, sha256
from pipeline.pari_scope.workflow import ProjectionRequest, run
from pipeline.workflow_contracts import WorkflowContext
from scripts.qualify_pari_scope import Bundle
from scripts.qualify_rules_projection import publication


@pytest.fixture
def record(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    example = Path(__file__).resolve().parents[1] / "examples/rules-projection"
    for name in ("table.json", "spec.json"):
        (tmp_path / name).write_bytes((example / name).read_bytes())
    request = ProjectionRequest("prepare", "spec.json", True)
    result = run(
        request,
        WorkflowContext.for_cli(
            request.required_effects(),
            workspace_root=tmp_path,
            output_root=tmp_path / "output",
        ),
    )
    root = tmp_path / "bundle"
    root.mkdir()
    artifacts = {}
    for key, binding in result["publication"]["artifacts"].items():
        dest = root / "prepare-cli-hidden" / key
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw = Path(binding["path"]).read_bytes()
        dest.write_bytes(raw)
        artifacts[str(dest.relative_to(root))] = sha256(raw)
    return root, {"result": result, "artifacts": artifacts}


def test_preparation_ledger_replays(record):
    root, case = record
    assert publication(Bundle(root), case, "prepare-cli-hidden")["projection.json"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("claim", "DEDUCTIVE_PROOF"),
        ("request_satisfied", False),
        ("execution_stages", [{}]),
        ("workflow_request", {}),
        ("semantic_bindings", {}),
    ],
)
def test_rehashed_terminal_cannot_disagree(record, field, value):
    root, case = record
    key = next(
        k
        for k in case["result"]["publication"]["artifacts"]
        if k.endswith("/manifest.json")
    )
    name = "prepare-cli-hidden/" + key
    path = root / name
    data = json.loads(path.read_bytes())
    data["terminal"][field] = value
    raw = encoded(data)
    path.write_bytes(raw)
    case["artifacts"][name] = sha256(raw)
    case["result"]["publication"]["artifacts"][key].update(
        sha256=sha256(raw), size=len(raw)
    )
    with pytest.raises(ValueError, match="preparation terminal"):
        publication(Bundle(root), case, "prepare-cli-hidden")
