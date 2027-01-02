"""Finite consumer generation, oracle separation and retained execution failures."""

import copy
from dataclasses import asdict, replace
import json
from pathlib import Path
import pytest
import mcp_server
from pipeline.execution import ExecutionObservation
from pipeline.generation_workflows import encoded, sha256
from pipeline.pari_scope.workflow import ProjectionRequest, run
from pipeline.pari_scope import consumer_execution as execution
from pipeline.pari_scope import consumer_workflow as workflow
from pipeline.pari_scope.consumer_oracle import cases, compare
from pipeline.rules.models import parse as parse_table
from pipeline.workflow_contracts import WorkflowContext

OUTPUTS = [
    ["ACTION-refuse", "ACTION-notify"],
    ["ACTION-reserve"],
    ["ACTION-refuse", "ACTION-review"],
]


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1] / "examples/complete-actions"
    for name in ("table.json", "catalogue.json", "spec.json"):
        (tmp_path / name).write_bytes((root / name).read_bytes())
    spec = json.loads((tmp_path / "spec.json").read_bytes())
    spec["allowed"].append("StockRefusal")
    (tmp_path / "spec.json").write_bytes(encoded(spec))
    (tmp_path / "candidate.cjs").write_bytes(b"exports.decide = input => [];\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FORMALSPECGEN_MCP_OUTPUT_ROOT", "output")
    return tmp_path


def request(workspace, operation="test-consumer", **updates):
    args = dict(
        operation=operation,
        source="spec.json",
        publish=True,
        expected_input_sha256=sha256((workspace / "spec.json").read_bytes()),
    )
    if operation == "test-consumer":
        args.update(
            consumer="candidate.cjs",
            expected_consumer_sha256=sha256((workspace / "candidate.cjs").read_bytes()),
        )
    return ProjectionRequest(**{**args, **updates})


def invoke(workspace, req=None, executor=None):
    req = req or request(workspace)
    return run(
        req,
        WorkflowContext.for_cli(
            req.required_effects(),
            workspace_root=workspace,
            output_root=workspace / "output",
        ),
        executor=executor,
    )


def output(outputs=None):
    return encoded(
        {
            "schema_version": "formalspecgen-consumer-output-v1",
            "cases": [
                {"id": "W" + str(i), "outputs": a}
                for i, a in enumerate(outputs or OUTPUTS)
            ],
        }
    ).decode()


class Executor:
    def __init__(self, raw=None, mutate=None, during=None):
        self.raw = raw if raw is not None else output()
        self.mutate = mutate
        self.during = during
        self.requests = []

    def execute(self, req):
        self.requests.append(req)
        assert req.snapshot.validate()
        assert {f["path"] for f in req.snapshot.manifest} == {
            "node",
            "consumer.cjs",
            "consumer_driver.cjs",
            "cases.json",
        }
        inputs = json.loads((req.snapshot.root / "cases.json").read_bytes())
        assert all(set(c) == {"id", "inputs"} for c in inputs)
        if self.during:
            self.during(req)
        value = ExecutionObservation(
            status="COMPLETED",
            exit_code=0,
            output=self.raw,
            requested_policy=asdict(req.policy),
            enforced_policy=asdict(req.policy),
            policy_compliance="ENFORCED",
            snapshot_manifest_sha256=req.snapshot.manifest_sha256,
            snapshot_files=req.snapshot.manifest,
            tool=req.tool,
            command=req.command,
        )
        return self.mutate(value) if self.mutate else value


@pytest.fixture
def runtime(monkeypatch):
    monkeypatch.setattr(
        execution, "asset", lambda *a: b"unit-test-runtime-never-executed"
    )


def test_deterministic_generation_returns_digest_bound_continuation(workspace):
    result = invoke(workspace, request(workspace, "generate-consumer"))
    assert result["status"] == "CONSUMER_GENERATED" and result["request_satisfied"]
    assert result["receipt"]["tests_executed"] is False
    assert result["result"]["execution"] is None and result["claim"] == "NO_PROOF"
    next_request = result["next_request"]["arguments"]
    assert next_request["operation"] == "test-consumer"
    source = (workspace / next_request["consumer"]).read_bytes()
    assert sha256(source) == next_request["expected_consumer_sha256"]
    assert (
        b"exports.decide" in source
        and b"ACTION-notify" in source
        and b"ACTION-review" in source
    )
    assert result["result"]["profile"] == "finite-consumer-generation-v1"


def test_success_requires_every_case_and_retains_source_bound_observation(
    workspace, runtime
):
    result = invoke(workspace, executor=Executor())
    value = result["result"]
    assert result["status"] == "CONSUMER_TESTED" and result["request_satisfied"]
    assert (
        value["tests_executed"]
        and value["outputs_match"]
        and result["receipt"]["tests_executed"]
    )
    assert value["oracle"]["provided_to_consumer"] is False
    assert (
        not value["actual_effects_checked"]
        and not value["source_refinement_proved"]
        and not value["review_authenticated"]
    )
    assert len(value["comparison"]) == 3 and value["first_mismatch"] is None
    artifacts = result["publication"]["artifacts"]
    manifest = json.loads(
        Path(
            next(
                v["path"] for k, v in artifacts.items() if k.endswith("/manifest.json")
            )
        ).read_bytes()
    )
    assert (
        manifest["terminal"]["execution_stages"][0]["snapshot_manifest_sha256"]
        == value["execution"]["snapshot_manifest_sha256"]
    )
    assert manifest["terminal"]["claim_limits"] == {
        "proof": False,
        "tests_executed": True,
    }


@pytest.mark.parametrize(
    "index,missing,requirement",
    [(0, "ACTION-notify", "REQ-STOCK"), (2, "ACTION-review", "REQ-AUTH")],
)
def test_missing_obligation_is_source_linked_even_when_binary_outcome_matches(
    workspace, runtime, index, missing, requirement
):
    outputs = copy.deepcopy(OUTPUTS)
    outputs[index].remove(missing)
    result = invoke(workspace, executor=Executor(output(outputs)))
    value = result["result"]
    mismatch = value["first_mismatch"]
    assert result["status"] == "CONSUMER_MISMATCH" and not result["request_satisfied"]
    assert (
        value["tests_executed"]
        and value["outputs_match"] is False
        and len(value["comparison"]) == 3
    )
    assert mismatch["missing"] == [missing] and mismatch["unexpected"] == []
    ref = mismatch["source"]["requirement_sources"][0]
    assert (
        ref["requirement"] == requirement
        and ref["sources"][0]["span_unit"] == "UNICODE_CODE_POINTS"
    )
    catalogue = json.loads((workspace / "catalogue.json").read_bytes())
    document = catalogue["documents"][0]["text"]
    span = ref["sources"][0]
    assert document[span["start"] : span["end"]] == span["quote"]
    assert result["claim"] == "NO_PROOF"


def test_extra_action_and_wrong_outcome_remain_observed_mismatches(workspace, runtime):
    outputs = copy.deepcopy(OUTPUTS)
    outputs[1] = ["ACTION-invented"]
    value = invoke(workspace, executor=Executor(output(outputs)))["result"][
        "first_mismatch"
    ]
    assert value["missing"] == ["ACTION-reserve"] and value["unexpected"] == [
        "ACTION-invented"
    ]


@pytest.mark.parametrize("empty", [False, True])
def test_nonpreserving_and_empty_models_do_not_execute(workspace, runtime, empty):
    spec = json.loads((workspace / "spec.json").read_bytes())
    spec["allowed"] = ["CanReserve"]
    if empty:
        table = json.loads((workspace / "table.json").read_bytes())
        table["admissibility"] = [{"field": "reason", "operator": "lt", "value": 0}]
        raw = encoded(table)
        (workspace / "table.json").write_bytes(raw)
        spec["table"]["sha256"] = sha256(raw)
    (workspace / "spec.json").write_bytes(encoded(spec))
    executor = Executor()
    result = invoke(workspace, executor=executor)
    assert (
        result["status"] == ("NO_CASES" if empty else "PROJECTION_LOSS")
        and not result["request_satisfied"]
    )
    assert executor.requests == [] and result["result"]["outputs_match"] is None
    assert not result["receipt"]["tests_executed"]


@pytest.mark.parametrize(
    "raw",
    [
        "{}",
        '{"schema_version":"wrong","cases":[]}',
        '{"schema_version":"formalspecgen-consumer-output-v1","cases":[]}',
        output([["ACTION-refuse", "ACTION-refuse"], [], []]),
        output([None, [], []]),
        output([[True], [], []]),
        output([["wrong"], [], []]),
        output().replace('"W0"', '"W1"'),
        output().replace('"cases":', '"cases":[],"cases":'),
    ],
)
def test_invalid_or_incomplete_outputs_cannot_satisfy_tests(workspace, runtime, raw):
    result = invoke(workspace, executor=Executor(raw))
    assert (
        result["status"] == "CONSUMER_OUTPUT_INVALID"
        and not result["request_satisfied"]
    )
    assert (
        result["result"]["outputs_match"] is None
        and not result["result"]["tests_executed"]
    )
    assert (
        result["result"]["execution"] is not None
        and not result["receipt"]["tests_executed"]
    )


@pytest.mark.parametrize(
    "updates,code",
    [
        ({"status": "SANDBOX_UNAVAILABLE"}, "EXECUTION_FAILED"),
        ({"exit_code": 1}, "EXECUTION_FAILED"),
        ({"policy_compliance": "UNENFORCED"}, "EXECUTION_FAILED"),
        ({"timed_out": True}, "RESOURCE_LIMIT"),
        ({"output_truncated": True}, "RESOURCE_LIMIT"),
        ({"status": "MEMORY_LIMIT"}, "RESOURCE_LIMIT"),
        ({"tool": "different"}, "OBSERVATION_MISMATCH"),
        ({"command": ("node", "consumer")}, "OBSERVATION_MISMATCH"),
        ({"readonly_paths": ("/home",)}, "OBSERVATION_MISMATCH"),
        ({"snapshot_manifest_sha256": "0" * 64}, "OBSERVATION_MISMATCH"),
        ({"snapshot_files": ()}, "OBSERVATION_MISMATCH"),
        ({"enforced_policy": {}}, "OBSERVATION_MISMATCH"),
        ({"requested_policy": {}}, "OBSERVATION_MISMATCH"),
        ({"output": "x" * 1_000_001}, "RESOURCE_LIMIT"),
    ],
)
def test_execution_identity_and_resource_failures_retain_no_success(
    workspace, runtime, updates, code
):
    result = invoke(
        workspace, executor=Executor(mutate=lambda o: replace(o, **updates))
    )
    assert result["status"] == code and not result["request_satisfied"]
    assert (
        result["result"]["execution"] is not None
        and result["result"]["outputs_match"] is None
    )
    assert not result["receipt"]["tests_executed"]


def test_unavailable_runtime_still_publishes_captured_inputs(workspace, monkeypatch):
    monkeypatch.delenv("FORMALSPECGEN_CONSUMER_NODE", raising=False)
    result = invoke(workspace)
    assert result["status"] == "TOOL_UNAVAILABLE" and not result["request_satisfied"]
    assert (
        result["result"]["execution"] is None
        and result["publication"]["status"] == "COMMITTED"
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"consumer": None},
        {"expected_consumer_sha256": None},
        {"expected_consumer_sha256": "bad"},
        {"publish": False},
        {"operation": "generate-consumer"},
        {"operation": "check-actions"},
    ],
)
def test_invalid_request_never_starts_execution(workspace, changes):
    with pytest.raises(ValueError):
        request(
            workspace,
            **{
                **changes,
                **(
                    {"consumer": "candidate.cjs", "expected_consumer_sha256": "0" * 64}
                    if "operation" in changes
                    else {}
                ),
            },
        )


def test_stale_digest_and_oversized_consumer_rejected_before_execution(
    workspace, runtime
):
    with pytest.raises(ValueError, match="accepted digest"):
        invoke(workspace, request(workspace, expected_consumer_sha256="0" * 64))
    (workspace / "candidate.cjs").write_bytes(b"x" * 128001)
    with pytest.raises(ValueError, match="byte limit"):
        invoke(workspace)


def test_captured_consumer_is_not_reread_after_snapshot(workspace, runtime):
    original = (workspace / "candidate.cjs").read_bytes()

    def change(req):
        (workspace / "candidate.cjs").write_text("changed after capture")
        assert (req.snapshot.root / "consumer.cjs").read_bytes() == original

    result = invoke(workspace, executor=Executor(during=change))
    assert (
        result["result"]["consumer_sha256"] == sha256(original)
        and result["request_satisfied"]
    )


def test_independent_oracle_detects_enumerator_disagreement(workspace, monkeypatch):
    monkeypatch.setattr(workflow, "oracle_cases", lambda table: [])
    with pytest.raises(ValueError, match="independent consumer oracle"):
        invoke(workspace)


def test_cli_and_mcp_enforce_same_request_and_effects(
    workspace, runtime, monkeypatch, capsys
):
    from pipeline.cli import main

    monkeypatch.setattr(execution, "StrictSandboxExecutor", Executor)
    args = request(workspace).as_dict()
    remote = mcp_server.analyse_projection(**args)
    assert remote["mcp_admission"]["profile"] == "finite-consumer-node-v1"
    assert (
        main(
            [
                "reason",
                "test-consumer",
                "spec.json",
                "--publish",
                "--json",
                "-",
                "--consumer",
                "candidate.cjs",
                "--expected-consumer-sha256",
                args["expected_consumer_sha256"],
                "--expected-input-sha256",
                args["expected_input_sha256"],
            ]
        )
        == 0
    )
    local = json.loads(capsys.readouterr().out)["result"]
    assert (
        encoded(local["result"]) == encoded(remote["result"])
        and local["request"] == remote["request"]
    )
    assert "external_execution" in request(workspace).required_effects()
    assert (
        "external_execution"
        not in request(workspace, "generate-consumer").required_effects()
    )


def test_publication_failure_preserves_truthful_execution_without_success(
    workspace, runtime, monkeypatch
):
    import pipeline.generation_workflows as generation

    monkeypatch.setattr(
        generation,
        "publish_controlled_multistage_evidence",
        lambda *a, **k: (_ for _ in ()).throw(OSError("publication unavailable")),
    )
    result = invoke(workspace, executor=Executor())
    assert result["status"] == "PUBLICATION_FAILED" and not result["request_satisfied"]
    assert result["result"]["tests_executed"] and result["receipt"]["tests_executed"]


def test_independent_oracle_rejects_ambiguous_and_oversized_domains(workspace):
    document = json.loads((workspace / "table.json").read_bytes())
    overlap = copy.deepcopy(document)
    row = copy.deepcopy(overlap["rules"][0])
    row["id"] = "RULE-duplicate"
    overlap["rules"].append(row)
    with pytest.raises(ValueError, match="one matching"):
        cases(parse_table(overlap))
    large = copy.deepcopy(document)
    large["variables"] = [{"name": f"b{i}", "kind": "bool"} for i in range(8)] + []
    large["variables"][0] = {
        "name": "reason",
        "kind": "int",
        "minimum": 0,
        "maximum": 15,
    }
    with pytest.raises(ValueError, match="exceeds 256"):
        cases(parse_table(large))
    with pytest.raises(ValueError):
        compare(
            {"schema_version": "formalspecgen-consumer-output-v1", "cases": []},
            [{"id": "W0"}],
        )


@pytest.fixture
def synthetic_consumer_evidence(workspace, runtime, monkeypatch):
    """Deliberately synthetic consistency fixtures, never published as qualification."""
    import base64
    import anyio
    from scripts.consumer_acceptance_cases import fixtures
    import scripts.qualify_finite_consumer as qualifier
    from pipeline.generation_workflows import failure

    unit_runtime = b"unit-test-runtime-never-executed"
    monkeypatch.setattr(qualifier, "NODE_SIZE", len(unit_runtime))
    monkeypatch.setattr(qualifier, "NODE_SHA256", sha256(unit_runtime))
    files, contracts = fixtures()
    for name, raw in files.items():
        (workspace / name).write_bytes(raw)
    root = workspace / "synthetic-bundle"
    root.mkdir()
    python = "/operator/test-install/bin/python"
    records = []
    for interface in ("cli", "mcp"):
        continuation = None
        for contract in contracts:
            name = contract["name"]
            args = dict(continuation if name == "generated" else contract["arguments"])

            def unit_asset(*a):
                if name == "unavailable":
                    from pipeline.pari_scope.execution import ScopeFailure

                    raise ScopeFailure(
                        "TOOL_UNAVAILABLE",
                        "FORMALSPECGEN_CONSUMER_NODE requires an absolute operator-configured asset path",
                    )
                return unit_runtime

            monkeypatch.setattr(execution, "asset", unit_asset)
            out = copy.deepcopy(OUTPUTS)
            if name == "missing-notify":
                out[0] = ["ACTION-refuse"]
            if name == "missing-review":
                out[2] = ["ACTION-refuse"]
            executor = Executor(
                "" if name in ("invalid", "timeout") else output(out),
                mutate=(
                    lambda o: replace(
                        o, status="TIMEOUT", exit_code=124, timed_out=True
                    )
                )
                if name == "timeout"
                else None,
            )
            monkeypatch.setattr(execution, "StrictSandboxExecutor", lambda: executor)
            if interface == "mcp":
                result = mcp_server.analyse_projection(**args)
                invocation = {"tool": "analyse_projection", "arguments": args}
            else:
                try:
                    req = ProjectionRequest(**args)
                    result = run(
                        req,
                        WorkflowContext.for_cli(
                            req.required_effects(),
                            workspace_root=workspace,
                            output_root=workspace / ".formalspecgen/generated",
                        ),
                    )
                except ValueError as exc:
                    result = failure(exc)
                command = [
                    python,
                    "-I",
                    "-m",
                    "pipeline.cli",
                    "reason",
                    args["operation"],
                    args["source"],
                    "--json",
                    "-",
                    "--expected-input-sha256",
                    args["expected_input_sha256"],
                ]
                if args["publish"]:
                    command += ["--publish"]
                if args.get("consumer"):
                    command += [
                        "--consumer",
                        args["consumer"],
                        "--expected-consumer-sha256",
                        args["expected_consumer_sha256"],
                    ]
                invocation = {
                    "command": command,
                    "exit_code": 0 if contract["satisfied"] else 1,
                    "response": {"result": result},
                }
            if name == "generate":
                continuation = result["next_request"]["arguments"]
            artifacts = {}
            for key, binding in (
                (result.get("publication") or {}).get("artifacts", {}).items()
            ):
                path = root / (interface + "-" + name) / key
                path.parent.mkdir(parents=True, exist_ok=True)
                raw = Path(binding["path"]).read_bytes()
                path.write_bytes(raw)
                artifacts[str(path.relative_to(root))] = sha256(raw)
            records.append(
                {
                    "interface": interface,
                    "name": name,
                    "arguments": args,
                    "invocation": invocation,
                    "result": result,
                    "artifacts": artifacts,
                }
            )
    tools = anyio.run(mcp_server.create_server().list_tools)
    record = {
        "schema": "formalspecgen-finite-consumer-acceptance-v1",
        "revision": "synthetic-test-only",
        "tree": "synthetic-test-only",
        "working_tree_clean": True,
        "installed_python": python,
        "installed_server": "/operator/test-install/lib/python3.12/site-packages/mcp_server.py",
        "schemas": {
            t.name: t.inputSchema for t in tools if t.name == "analyse_projection"
        },
        "inputs": {n: base64.b64encode(raw).decode() for n, raw in files.items()},
        "cases": records,
    }
    (root / "acceptance.json").write_bytes(encoded(record))
    return root, record


def test_synthetic_replay_checks_consistency_not_origin(synthetic_consumer_evidence):
    from scripts.qualify_finite_consumer import evaluate

    root, _ = synthetic_consumer_evidence
    report = evaluate(root, revision="synthetic-test-only", tree="synthetic-test-only")
    assert (
        report["cases"] == 20
        and report["status"] == "REPLAY_MATCHED"
        and report["origin_authentication"] == "NOT_ASSESSED"
    )


@pytest.mark.parametrize(
    "change", ["missing", "arguments", "source", "review", "snapshot"]
)
def test_replay_rejects_mutated_consumer_evidence(synthetic_consumer_evidence, change):
    from scripts.qualify_finite_consumer import evaluate

    root, record = synthetic_consumer_evidence
    if change == "missing":
        record["cases"].pop()
    elif change == "arguments":
        record["cases"][0]["arguments"]["publish"] = False
    elif change == "source":
        record["inputs"]["good.cjs"] = "e30="
    else:
        from test_complete_action_replay import rehash

        case = next(
            c
            for c in record["cases"]
            if c["name"] == "generated" and c["interface"] == "mcp"
        )
        if change == "review":
            case["result"]["result"]["review_authenticated"] = True
        else:
            case["result"]["result"]["execution"]["snapshot_manifest_sha256"] = "0" * 64
        rehash(root, case)
    (root / "acceptance.json").write_bytes(encoded(record))
    with pytest.raises(ValueError):
        evaluate(root, revision="synthetic-test-only", tree="synthetic-test-only")


def test_generated_consumer_cannot_exceed_accepted_handoff_bound(
    workspace, monkeypatch
):
    monkeypatch.setattr(workflow, "generate", lambda *args: b"x" * 128001)
    with pytest.raises(ValueError, match="generated consumer exceeds"):
        invoke(workspace, request(workspace, "generate-consumer"))
