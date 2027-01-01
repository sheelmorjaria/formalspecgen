"""Finite reference oracle, language bounds and isolated adapter contracts."""

import copy
from dataclasses import asdict, replace
import itertools
import json
from pathlib import Path

import pytest
import mcp_server
from pipeline import cli, db_model
from pipeline.execution import ExecutionObservation
from pipeline.generation_workflows import encoded, sha256
from pipeline.mcp_policy import MCPPolicyViolation
from pipeline.pari_scope import execution, workflow
from pipeline.pari_scope.models import (
    ScopeInput,
    ProjectionDocument,
    example,
    MAX_AUDIT_BYTES,
)
from pipeline.pari_scope.reference import expected_audit, check_audit
from pipeline.pari_scope.workflow import ProjectionRequest, run
from pipeline.workflow_contracts import WorkflowContext


class FakeExecutor:
    """Contract test double, never provisioned engine qualification evidence."""

    def __init__(self, mutate=None, observation_changes=None):
        self.mutate = mutate
        self.observation_changes = observation_changes or {}
        self.requests = []

    def execute(self, request):
        self.requests.append(request)
        assert request.snapshot.validate()
        assert request.environment == {} and request.readonly_paths == ()
        assert (
            request.command[0] == "/input/node"
            and request.command[-2] == "/input/dispatcher.cjs"
        )
        assert "NODE_OPTIONS" not in request.environment
        assert request.snapshot.root.joinpath("node").stat().st_mode & 0o222 == 0
        value = db_model.decode(
            request.snapshot.root.joinpath("data.json").read_bytes()
        )
        audit = (
            expected_audit(ScopeInput.model_validate(value))
            if request.command[-1] == "project"
            else value
        )
        if self.mutate:
            self.mutate(audit)
        observation = ExecutionObservation(
            status="COMPLETED",
            exit_code=0,
            output=json.dumps(audit, separators=(",", ":"), ensure_ascii=False),
            requested_policy=asdict(request.policy),
            enforced_policy=asdict(request.policy),
            policy_compliance="ENFORCED",
            snapshot_manifest_sha256=request.snapshot.manifest_sha256,
            snapshot_files=request.snapshot.manifest,
            tool=request.tool,
            command=request.command,
        )
        return replace(observation, **self.observation_changes)


@pytest.fixture
def model_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "projection.json"
    path.write_text(example().model_dump_json())
    return path


@pytest.fixture
def assets(monkeypatch):
    monkeypatch.setattr(
        execution,
        "asset",
        lambda variable, *a: b"fixture engine"
        if variable.endswith("ENGINE")
        else b"fixture runtime",
    )


def invoke(path, operation="project", executor=None):
    request = ProjectionRequest(operation, path.name, True)
    return run(
        request,
        WorkflowContext.for_cli(
            request.required_effects(),
            workspace_root=path.parent,
            output_root=path.parent / "outputs",
        ),
        executor=executor or FakeExecutor(),
    )


@pytest.mark.parametrize("operation", ["example", "validate"])
def test_projection_interfaces(model_file, capsys, monkeypatch, operation):
    monkeypatch.setattr(
        execution,
        "asset",
        lambda *a: pytest.fail("pure operation loaded an executable"),
    )
    source = None if operation == "example" else "projection.json"
    remote = mcp_server.analyse_projection(operation, source)
    assert remote["request_satisfied"], remote
    assert (
        cli.main(["reason", operation, *([source] if source else []), "--json", "-"])
        == 0
    )
    assert json.loads(capsys.readouterr().out)["result"] == {
        k: v for k, v in remote.items() if k != "mcp_admission"
    }
    assert (
        remote["claim"] == "NO_PROOF" and not remote["result"]["invocation_authorized"]
    )


def test_project_publication_raw_audit_and_replay(model_file, assets):
    executor = FakeExecutor()
    projected = invoke(model_file, executor=executor)
    assert (
        projected["request_satisfied"] and projected["status"] == "PROJECTION_ANALYSED"
    )
    result = projected["result"]
    assert result["analysis"]["finding"] == "INEXPRESSIBLE"
    assert result["analysis"]["minimal_extensions"] == [["Hold"]]
    assert result["analysis"]["witness"] == {"yes": "W6", "no": "W7", "signature": "11"}
    assert (
        not result["invocation_authorized"]
        and not result["review_authenticated"]
        and result["claim"] == "NO_PROOF"
    )
    assert projected["publication"]["status"] == "COMMITTED"
    artifacts = projected["publication"]["artifacts"]
    audit_path = Path(
        next(v["path"] for k, v in artifacts.items() if k.endswith("/pari-audit.json"))
    )
    raw = audit_path.read_bytes()
    assert raw == result["execution"]["output"].encode()
    assert sha256(raw) == result["audit"]["sha256"]
    assert (
        encoded(json.loads(raw)) != raw
    )  # canonical envelope must not replace raw engine bytes
    (model_file.parent / "audit.json").write_bytes(raw)
    replayed = invoke(model_file.parent / "audit.json", "replay")
    assert replayed["request_satisfied"] and replayed["status"] == "AUDIT_REPLAYED"
    assert replayed["result"]["analysis"] == result["analysis"]
    captured = executor.requests[0].snapshot.manifest
    assert {r["path"] for r in captured} == {
        "captured-source.json",
        "data.json",
        "dispatcher.cjs",
        "node",
        "pari.cjs",
    }
    manifest = json.loads(
        Path(projected["publication"]["receipt"]["manifest_path"]).read_text()
    )
    assert encoded(manifest["terminal"]["execution_stages"]) == encoded(
        [result["execution"]]
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"status": "TIMEOUT", "timed_out": True},
        {"exit_code": 1},
        {"policy_compliance": "UNENFORCED"},
        {"output_truncated": True},
        {"tool": "other"},
        {"readonly_paths": ("/unrequested",)},
        {"command": ("other",)},
        {"snapshot_manifest_sha256": "0" * 64},
        {"snapshot_files": ()},
        {"requested_policy": {}},
        {"enforced_policy": {}},
        {"output": "x" * (MAX_AUDIT_BYTES + 1)},
    ],
)
def test_failed_or_mismatched_execution_never_succeeds(model_file, assets, changes):
    result = invoke(model_file, executor=FakeExecutor(observation_changes=changes))
    assert not result["request_satisfied"] and result["claim"] == "NO_PROOF"
    assert result["result"]["execution"] is not None
    assert result["publication"]["status"] == "COMMITTED"


@pytest.mark.parametrize(
    "mutation",
    [
        lambda d: d.update(n=True),
        lambda d: d.update(expressible=True),
        lambda d: d["witness"].update(no="W6"),
        lambda d: d.update(extensions=[]),
        lambda d: d["input"].update(question="Different source"),
        lambda d: d.update(canAct=True),
        lambda d: d.update(groups=[]),
        lambda d: d.update(locked={}),
    ],
)
def test_corrupt_engine_results_fail_independent_check(model_file, assets, mutation):
    result = invoke(model_file, executor=FakeExecutor(mutate=mutation))
    assert not result["request_satisfied"] and result["status"] == "ANALYSIS_REJECTED"
    assert result["result"]["execution"]["status"] == "COMPLETED"
    assert any(
        k.endswith("/pari-output.txt") for k in result["publication"]["artifacts"]
    )


def test_empty_scope_and_weighted_constant_do_not_become_proof(model_file, assets):
    value = example().model_dump(mode="json")
    value.update(operators=[], allowed=[], worlds=[], weights=[])
    model_file.write_text(json.dumps(value))
    empty = invoke(model_file)
    assert empty["status"] == "NO_CASES" and not empty["request_satisfied"]
    assert empty["result"]["analysis"]["decision_preserving"] is None
    value = example().model_dump(mode="json")
    value["allowed"] = value["operators"]
    value["weights"] = [1, 2, 3, 4, 5, 6, 7, 8]
    model_file.write_text(json.dumps(value))
    weighted = invoke(model_file)
    assert (
        weighted["request_satisfied"]
        and weighted["result"]["analysis"]["finding"] == "EXPRESSIBLE"
    )
    assert weighted["result"]["analysis"]["probability"] == {
        "positive": 7,
        "total": 36,
        "fraction": "7/36",
    }
    assert weighted["claim"] == "NO_PROOF"
    for w in value["worlds"]:
        w["target"] = 0
    model_file.write_text(json.dumps(value))
    constant = invoke(model_file)
    assert constant["result"]["analysis"]["state"] == "settled"
    assert constant["result"]["analysis"]["definitions"][0]["term_count"] == 0


@pytest.mark.parametrize(
    "mutation",
    [
        lambda d: d.pop("schema_version"),
        lambda d: d.update(schema_version="unknown"),
        lambda d: d.update(canAct=True),
        lambda d: d["worlds"][0].update(target=True),
        lambda d: d["worlds"][0].update(target=1.0),
        lambda d: d["worlds"][0].update(bits=100),
        lambda d: d["worlds"][0].update(bits="2"),
        lambda d: d["worlds"].append(d["worlds"][0]),
        lambda d: d.update(allowed=["Missing"]),
        lambda d: d.update(allowed=["Hold", "Hold"]),
        lambda d: d.update(operators=["A"] * 3),
        lambda d: d.update(operators=["__proto__"]),
        lambda d: d.update(operators=list("ABCDEFGHI")),
        lambda d: d.update(weights=[True] * 8),
        lambda d: d.update(weights=[0] * 8),
        lambda d: d.update(weights=[1000001] * 8),
        lambda d: d.update(weights=[1]),
        lambda d: d.update(question="\0"),
        lambda d: d.update(question=" " * 10),
        lambda d: d.update(question="😀" * 151),
    ],
)
def test_malformed_models_rejected_before_engine(model_file, monkeypatch, mutation):
    value = example().model_dump(mode="json")
    mutation(value)
    model_file.write_text(json.dumps(value))
    monkeypatch.setattr(
        execution,
        "asset",
        lambda *a: pytest.fail("invalid input reached an executable"),
    )
    assert not mcp_server.analyse_projection("project", "projection.json", True)[
        "request_satisfied"
    ]


def test_duplicate_json_identity_capture_and_permissions(model_file, monkeypatch):
    monkeypatch.setattr(
        execution,
        "asset",
        lambda *a: pytest.fail("untrusted source reached executable"),
    )
    request = ProjectionRequest("project", "projection.json", True)
    with pytest.raises(MCPPolicyViolation):
        run(request, WorkflowContext.for_cli(("workspace_read",)))
    assert not mcp_server.analyse_projection(
        "validate", "projection.json", expected_input_sha256="0" * 64
    )["request_satisfied"]
    model_file.write_text('{"input":{},"canAct":true,"canAct":false}')
    duplicate = mcp_server.analyse_projection("replay", "projection.json", True)
    assert (
        not duplicate["request_satisfied"] and "Duplicate JSON" in duplicate["message"]
    )
    model_file.write_text(" " * 128001 + "{}")
    assert not mcp_server.analyse_projection("validate", "projection.json")[
        "request_satisfied"
    ]
    model_file.write_text(json.dumps(["x"] * 32769))
    assert not mcp_server.analyse_projection("replay", "projection.json", True)[
        "request_satisfied"
    ]
    value = 0
    for _ in range(18):
        value = [value]
    model_file.write_text(json.dumps(value))
    assert not mcp_server.analyse_projection("validate", "projection.json")[
        "request_satisfied"
    ]
    link = model_file.parent / "link.json"
    link.symlink_to(model_file)
    assert not mcp_server.analyse_projection("validate", "link.json")[
        "request_satisfied"
    ]


def test_missing_asset_and_publication_failure(model_file, monkeypatch, assets):
    monkeypatch.setattr(
        execution,
        "asset",
        lambda *a: (_ for _ in ()).throw(
            execution.ScopeFailure("TOOL_UNAVAILABLE", "Not provisioned")
        ),
    )
    missing = invoke(model_file)
    assert missing["status"] == "TOOL_UNAVAILABLE" and not missing["request_satisfied"]
    assert missing["result"]["execution"] is None
    monkeypatch.setattr(
        "pipeline.generation_workflows.publish_controlled_multistage_evidence",
        lambda *a, **kw: (_ for _ in ()).throw(OSError("export failed")),
    )
    failed = invoke(model_file)
    assert failed["status"] == "PUBLICATION_FAILED" and not failed["request_satisfied"]


def test_asset_capture_is_bounded_regular_and_hash_checked(tmp_path, monkeypatch):
    path = tmp_path / "asset"
    path.write_bytes(b"pinned")
    monkeypatch.setenv("PARI_TEST_ASSET", str(path))
    assert execution.asset("PARI_TEST_ASSET", sha256(b"pinned"), 6) == b"pinned"
    for maximum, digest in [(5, sha256(b"pinned")), (6, "0" * 64)]:
        with pytest.raises(execution.ScopeFailure):
            execution.asset("PARI_TEST_ASSET", digest, maximum)
    link = tmp_path / "link"
    link.symlink_to(path)
    monkeypatch.setenv("PARI_TEST_ASSET", str(link))
    with pytest.raises(execution.ScopeFailure):
        execution.asset("PARI_TEST_ASSET", sha256(b"pinned"), 6)
    monkeypatch.setenv("PARI_TEST_ASSET", str(tmp_path))
    with pytest.raises(execution.ScopeFailure):
        execution.asset("PARI_TEST_ASSET", "0" * 64, 6)
    monkeypatch.setenv("PARI_TEST_ASSET", "relative")
    with pytest.raises(execution.ScopeFailure):
        execution.asset("PARI_TEST_ASSET", "0" * 64, 6)
    monkeypatch.delenv("PARI_TEST_ASSET")
    with pytest.raises(execution.ScopeFailure):
        execution.asset("PARI_TEST_ASSET", "0" * 64, 6)


@pytest.mark.parametrize(
    "args",
    [
        ("execute",),
        ("example", "source"),
        ("validate",),
        ("project", "source"),
        ("replay", "source", False),
        ("example", None, False, "0" * 64),
        ("validate", "source", False, "bad"),
    ],
)
def test_invalid_request_surface(args):
    with pytest.raises(ValueError):
        ProjectionRequest(*args)


def test_reference_against_every_three_input_receiving_function():
    bits = [format(i, "03b") for i in range(8)]
    count = 0

    def possible(truth, indices):
        for fn in range(1 << (1 << len(indices))):
            if all(
                ((fn >> int("".join(w[i] for i in indices) or "0", 2)) & 1)
                == ((truth >> j) & 1)
                for j, w in enumerate(bits)
            ):
                return True
        return False

    for truth, mask in itertools.product(range(256), range(8)):
        indices = [i for i in range(3) if mask & (1 << i)]
        model = ScopeInput(
            question="Finite decision?",
            operators=("A", "B", "C"),
            allowed=tuple("ABC"[i] for i in indices),
            weights=None,
            worlds=tuple(
                {"id": f"W{i}", "bits": w, "target": (truth >> i) & 1}
                for i, w in enumerate(bits)
            ),
        )
        audit = expected_audit(model)
        assert audit["expressible"] is possible(truth, indices)
        assert check_audit(audit, model) == audit
        if audit["witness"]:
            w = audit["witness"]
            yes = int(w["yes"][1:])
            no = int(w["no"][1:])
            assert ((truth >> yes) & 1) == 1 and ((truth >> no) & 1) == 0
            assert all(bits[yes][i] == bits[no][i] for i in indices)
        count += audit["expressible"]
    assert count == 318


def test_reference_detects_full_vocabulary_collision_and_input_change():
    model = ScopeInput(
        question="Collision",
        operators=("A",),
        allowed=("A",),
        worlds=(
            {"id": "W0", "bits": "0", "target": 0},
            {"id": "W1", "bits": "0", "target": 1},
        ),
        weights=None,
    )
    audit = expected_audit(model)
    assert audit["locked"] and audit["extensions"] == [] and not audit["expressible"]
    with pytest.raises(ValueError):
        check_audit([], model)
    with pytest.raises(ValueError):
        check_audit(audit, example())
    changed = copy.deepcopy(audit)
    changed["no"] = 1.0
    with pytest.raises(ValueError):
        check_audit(changed)


def test_source_is_used_from_captured_snapshot(model_file, assets):
    original = model_file.read_bytes()

    class ChangingExecutor(FakeExecutor):
        def execute(self, request):
            model_file.write_text('{"changed":"after capture"}')
            assert (
                request.snapshot.root.joinpath("captured-source.json").read_bytes()
                == original
            )
            return super().execute(request)

    result = invoke(model_file, executor=ChangingExecutor())
    assert result["request_satisfied"] and result["receipt"]["input"][
        "sha256"
    ] == sha256(original)
    assert result["receipt"]["input"]["sha256"] != sha256(model_file.read_bytes())


def test_replay_output_is_bound_to_original_input(model_file, assets):
    audit = expected_audit(example())
    path = model_file.parent / "audit.json"
    path.write_text(json.dumps(audit))

    def unrelated_output(value):
        value["input"]["question"] = "A different captured inquiry"

    result = invoke(path, "replay", FakeExecutor(mutate=unrelated_output))
    assert not result["request_satisfied"]


def test_maximum_profile_reference_and_exact_weights():
    names = tuple("V" + str(i) for i in range(8))
    worlds = tuple(
        {
            "id": "W" + str(i),
            "bits": format(i, "08b"),
            "target": format(i, "08b").count("1") % 2,
        }
        for i in range(256)
    )
    model = ScopeInput(
        question="Parity?",
        operators=names,
        allowed=(),
        worlds=worlds,
        weights=(1000000,) * 256,
    )
    audit = expected_audit(model)
    assert (
        audit["extensions"] == [list(names)]
        and audit["probability"]["fraction"] == "1/2"
    )
    assert check_audit(audit) == audit
    model = model.model_copy(update={"allowed": names})
    audit = expected_audit(model)
    assert (
        audit["expressible"]
        and len(audit["definitions"]) == 1
        and len(audit["definitions"][0]["terms"]) == 128
    )


def test_cli_mcp_project_share_analysis_with_contract_executor(
    model_file, assets, monkeypatch, capsys
):
    monkeypatch.setattr(execution, "StrictSandboxExecutor", FakeExecutor)
    monkeypatch.setenv("NODE_OPTIONS", "--require /workspace/untrusted.js")
    monkeypatch.setenv("NODE_PATH", "/workspace")
    remote = mcp_server.analyse_projection("project", "projection.json", True)
    assert remote["request_satisfied"], remote
    assert (
        cli.main(["reason", "project", "projection.json", "--publish", "--json", "-"])
        == 0
    )
    local = json.loads(capsys.readouterr().out)["result"]
    for key in ("analysis", "audit", "engine", "runtime"):
        assert local["result"][key] == remote["result"][key]
    assert local["claim"] == remote["claim"] == "NO_PROOF"


def test_sparse_worlds_have_alternative_minimal_vocabularies():
    worlds = (
        {"id": "Zero", "bits": "000", "target": 0},
        {"id": "Left", "bits": "110", "target": 1},
        {"id": "Right", "bits": "101", "target": 1},
    )
    model = ScopeInput(
        question="Sparse observations?",
        operators=("A", "B", "C"),
        allowed=(),
        worlds=worlds,
        weights=None,
    )
    audit = expected_audit(model)
    assert audit["extensions"] == [["A"], ["B", "C"]]
    full = model.model_copy(update={"allowed": ("A", "B", "C")})
    audit = expected_audit(full)
    assert audit["definitions"] == [
        {"ops": ["A"], "terms": ["1"], "text": "(A)"},
        {"ops": ["B", "C"], "terms": ["10", "01"], "text": "(B & !C) | (!B & C)"},
    ]
    with pytest.raises(ValueError):
        ProjectionDocument.model_validate(
            {**example().model_dump(mode="json"), "question": "\ufeff"}
        )


def test_validate_binds_an_explicit_accepted_digest(model_file):
    identity = sha256(model_file.read_bytes())
    accepted = mcp_server.analyse_projection(
        "validate", "projection.json", expected_input_sha256=identity
    )
    assert (
        accepted["request_satisfied"]
        and accepted["request"]["expected_input_sha256"] == identity
    )
    assert accepted["receipt"]["input"]["sha256"] == identity
