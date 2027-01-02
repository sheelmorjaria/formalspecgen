"""Retained observations remain separate from new execution and human authority."""

from dataclasses import replace
import copy
import json
from pathlib import Path
import pytest
import mcp_server
from pipeline import cli
from pipeline.generation_workflows import encoded, sha256
from pipeline.engineering_workflow import EngineeringRequest, run
from pipeline import engineering_evidence as reader
from pipeline.pari_scope import consumer_execution as execution
from pipeline.pari_scope.workflow import ProjectionRequest, run as consume
from pipeline.workflow_contracts import WorkflowContext
from test_finite_consumer import Executor, output, OUTPUTS


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FORMALSPECGEN_MCP_OUTPUT_ROOT", "output")
    source = Path(__file__).resolve().parents[1] / "examples/finite-consumer"
    for name in ("spec.json", "table.json", "catalogue.json"):
        (tmp_path / name).write_bytes((source / name).read_bytes())
    (tmp_path / "candidate.cjs").write_bytes(b"exports.decide = input => [];\n")
    runtime = b"unit-test-runtime-never-executed"
    monkeypatch.setattr(execution, "asset", lambda *a: runtime)
    monkeypatch.setattr(reader, "NODE_SHA256", sha256(runtime))
    monkeypatch.setattr(reader, "NODE_SIZE", len(runtime))
    return tmp_path


def evidence(workspace, kind="matched"):
    spec = json.loads((workspace / "spec.json").read_bytes())
    table = json.loads((workspace / "table.json").read_bytes())
    outputs = copy.deepcopy(OUTPUTS)
    if kind == "mismatch":
        outputs[0] = ["ACTION-refuse"]
    if kind == "lost":
        spec["allowed"] = ["CanReserve"]
    if kind == "empty":
        table["admissibility"] = [{"field": "reason", "operator": "lt", "value": 0}]
        raw = encoded(table)
        (workspace / "table.json").write_bytes(raw)
        spec["table"]["sha256"] = sha256(raw)
    (workspace / "spec.json").write_bytes(encoded(spec))
    req = ProjectionRequest(
        "test-consumer",
        "spec.json",
        True,
        sha256((workspace / "spec.json").read_bytes()),
        "candidate.cjs",
        sha256((workspace / "candidate.cjs").read_bytes()),
    )
    changes = {
        "timeout": {"status": "TIMEOUT", "exit_code": 124, "timed_out": True},
        "failed": {"exit_code": 1},
        "identity": {"command": ("different",)},
    }
    executor = Executor(
        "" if kind in ("timeout", "invalid") else output(outputs),
        mutate=(lambda o: replace(o, **changes[kind])) if kind in changes else None,
    )
    result = consume(
        req,
        WorkflowContext.for_cli(
            req.required_effects(),
            workspace_root=workspace,
            output_root=workspace / "producer",
        ),
        executor=executor,
    )
    manifest = Path(result["publication"]["receipt"]["manifest_path"])
    return manifest, result


def request(workspace, manifest, publish=True, **updates):
    args = {
        "operation": "report",
        "source": "catalogue.json",
        "rules": "table.json",
        "publish": publish,
        "consumer_evidence": str(manifest.relative_to(workspace)),
        "expected_consumer_evidence_sha256": sha256(manifest.read_bytes()),
    }
    return EngineeringRequest(**{**args, **updates})


def report(workspace, manifest, publish=True, **updates):
    req = request(workspace, manifest, publish, **updates)
    return run(
        req,
        WorkflowContext.for_cli(
            req.required_effects(),
            workspace_root=workspace,
            output_root=workspace / "reports" if publish else None,
        ),
    )


def test_retained_success_does_not_become_new_tests_or_review_authority(workspace):
    manifest, _ = evidence(workspace)
    result = report(workspace, manifest)
    payload = result["result"]
    retained = payload["retained_consumer"]
    assert (
        result["status"] == "ENGINEERING_EVIDENCE_REPORT"
        and result["request_satisfied"]
        and result["claim"] == "NO_PROOF"
    )
    assert (
        payload["tests_executed"] is False
        and result["receipt"]["tests_executed"] is False
        and not payload["review_authenticated"]
    )
    assert (
        retained["retained_tests_executed"] is True
        and retained["outputs_match"] is True
    )
    assert (
        retained["authenticity"]["status"] == "NOT_ASSESSED"
        and retained["input_binding"]["full_applicability_established"] is False
    )
    assert retained["input_binding"]["evidence_reuse_authorized"] is False
    assert (
        retained["execution"]["identity_status"] == "MATCH"
        and retained["report_executed_tests"] is False
    )
    assert all(t["execution"] == "NOT_EXECUTED" for t in payload["tests"])
    assert (
        len(
            [
                n
                for n in payload["traceability"]["nodes"]
                if n["kind"] == "retained_runtime_case"
            ]
        )
        == 3
    )
    assert (
        "NOT_SUPPLIED" not in payload["markdown"]
        and "This report executed no tests." in payload["markdown"]
    )
    files = result["publication"]["artifacts"]
    assert any("/retained-consumer/generated.json" in key for key in files)
    published_manifest = json.loads(
        Path(
            next(
                v["path"]
                for k, v in files.items()
                if k.endswith("/manifest.json") and "/retained-consumer/" not in k
            )
        ).read_bytes()
    )
    assert published_manifest["terminal"]["execution_stages"] == []


@pytest.mark.parametrize(
    "kind,verdict",
    [
        ("mismatch", "CONSUMER_MISMATCH"),
        ("timeout", "RESOURCE_LIMIT"),
        ("invalid", "CONSUMER_OUTPUT_INVALID"),
        ("failed", "EXECUTION_FAILED"),
        ("identity", "OBSERVATION_MISMATCH"),
        ("empty", "NO_CASES"),
        ("lost", "PROJECTION_LOSS"),
    ],
)
def test_retained_disagreements_and_incomplete_runs_are_not_hidden(
    workspace, kind, verdict
):
    manifest, _ = evidence(workspace, kind)
    result = report(workspace, manifest, False)
    retained = result["result"]["retained_consumer"]
    assert result["request_satisfied"] and retained["recorded_status"] == verdict
    assert retained["outputs_match"] is (False if kind == "mismatch" else None)
    assert retained["retained_tests_executed"] is (kind == "mismatch")
    assert not result["result"]["tests_executed"] and result["publication"] is None
    if kind == "mismatch":
        witness = retained["first_mismatch"]
        assert witness["source"]["rule"] == "RULE-STOCK" and witness["missing"] == [
            "ACTION-notify"
        ]
        assert (
            witness["source"]["requirement_sources"][0]["sources"][0]["quote"]
            == "Stock refusals require a notification."
        )
        assert "ACTION-notify" in result["result"]["markdown"]
    if kind == "identity":
        assert retained["execution"]["identity_status"] == "MISMATCH_RECORDED"
    if kind in ("empty", "lost"):
        assert retained["execution"]["status"] == "NOT_EXECUTED"


def test_unavailable_runtime_is_retained_without_new_asset_lookup(
    workspace, monkeypatch
):
    from pipeline.pari_scope.execution import ScopeFailure

    monkeypatch.setattr(
        execution,
        "asset",
        lambda *a: (_ for _ in ()).throw(
            ScopeFailure("TOOL_UNAVAILABLE", "missing operator asset")
        ),
    )
    manifest, _ = evidence(workspace)
    monkeypatch.setattr(
        execution,
        "asset",
        lambda *a: (_ for _ in ()).throw(
            AssertionError("report attempted runtime lookup")
        ),
    )
    assert (
        report(workspace, manifest, False)["result"]["retained_consumer"][
            "recorded_status"
        ]
        == "TOOL_UNAVAILABLE"
    )


@pytest.mark.parametrize("name", ["catalogue.json", "table.json"])
def test_only_exact_report_source_bytes_can_use_the_retained_bindings(workspace, name):
    manifest, _ = evidence(workspace)
    (workspace / name).write_bytes((workspace / name).read_bytes() + b" ")
    if name == "catalogue.json":
        table = json.loads((workspace / "table.json").read_bytes())
        table["catalogue_sha256"] = sha256((workspace / name).read_bytes())
        (workspace / "table.json").write_bytes(encoded(table))
    result = mcp_server.engineering_workflow(**request(workspace, manifest).as_dict())
    assert (
        not result["request_satisfied"] and result["code"] == "EVIDENCE_SOURCE_MISMATCH"
    )
    assert not result.get("publication")


@pytest.mark.parametrize(
    "updates",
    [
        {"consumer_evidence": None},
        {"expected_consumer_evidence_sha256": None},
        {"expected_consumer_evidence_sha256": "bad"},
        {"operation": "tests"},
        {"operation": "traceability"},
        {"rules": None},
    ],
)
def test_report_evidence_requires_exact_digest_mode_and_rules(workspace, updates):
    manifest, _ = evidence(workspace)
    with pytest.raises(ValueError):
        request(workspace, manifest, **updates)


def test_invalid_manifest_digest_stops_before_other_artifact_reads(
    workspace, monkeypatch
):
    manifest, _ = evidence(workspace)
    reads = []
    original = reader.capture

    def capture(name, *a):
        reads.append(name)
        return original(name, *a)

    monkeypatch.setattr(reader, "capture", capture)
    result = mcp_server.engineering_workflow(
        **request(
            workspace, manifest, expected_consumer_evidence_sha256="0" * 64
        ).as_dict()
    )
    assert not result["request_satisfied"] and reads == ["manifest.json"]


@pytest.mark.parametrize(
    "name",
    [
        "consumer.cjs",
        "source-table.json",
        "source-catalogue.json",
        "captured-input",
        "consumer-output.json",
        "action-audit.json",
        "generated.json",
        "generation-receipt.json",
        "run.json",
        "001-proof.json",
    ],
)
def test_modified_or_missing_retained_artifacts_fail_closed(workspace, name):
    manifest, _ = evidence(workspace)
    path = manifest.parent / name
    path.write_bytes(b"{}")
    result = mcp_server.engineering_workflow(**request(workspace, manifest).as_dict())
    assert not result["request_satisfied"] and result["claim"] == "NO_PROOF"


def rehash_bundle(manifest):
    root = manifest.parent
    receipt = json.loads((root / "generation-receipt.json").read_bytes())
    receipt["output_sha256"] = sha256((root / "generated.json").read_bytes())
    (root / "generation-receipt.json").write_bytes(encoded(receipt))
    value = json.loads(manifest.read_bytes())
    proof = json.loads((root / "001-proof.json").read_bytes())
    proof["evidence"]["semantic_bindings"] = receipt
    value["terminal"]["semantic_bindings"] = receipt
    (root / "001-proof.json").write_bytes(encoded(proof))
    for item in value["artifacts"]:
        raw = (root / item["path"]).read_bytes()
        item.update(sha256=sha256(raw), size=len(raw))
    manifest.write_bytes(encoded(value))


@pytest.mark.parametrize(
    "alter", ["claim", "outcomes", "span", "runtime", "profile", "tests", "extra"]
)
def test_fully_rehashed_semantic_contradictions_are_rejected(workspace, alter):
    manifest, _ = evidence(workspace, "mismatch")
    path = manifest.parent / "generated.json"
    payload = json.loads(path.read_bytes())
    if alter == "claim":
        payload["review_authenticated"] = True
    elif alter == "outcomes":
        payload["comparison"][0]["matches"] = True
        payload["outputs_match"] = True
    elif alter == "span":
        payload["first_mismatch"]["source"]["requirement_sources"][0]["sources"][0][
            "start"
        ] = 1
    elif alter == "runtime":
        payload["execution"]["snapshot_files"][0]["sha256"] = "0" * 64
    elif alter == "profile":
        payload["profile"] = "future-consumer-v2"
    elif alter == "tests":
        payload["tests_executed"] = False
    else:
        payload["canAct"] = True
    path.write_bytes(encoded(payload))
    rehash_bundle(manifest)
    result = mcp_server.engineering_workflow(**request(workspace, manifest).as_dict())
    assert not result["request_satisfied"] and result["code"] == "EVIDENCE_REJECTED"


def test_recorded_absolute_paths_never_authorize_transitive_reads(
    workspace, monkeypatch
):
    manifest, _ = evidence(workspace)
    # Historical identity paths are presentation only. The reader uses fixed names.
    reads = []
    original = reader.capture

    def capture(name, *args):
        reads.append(name)
        return original(name, *args)

    monkeypatch.setattr(reader, "capture", capture)
    assert report(workspace, manifest, False)["request_satisfied"]
    assert set(reads) == set(reader.BASE_FILES) | {
        "manifest.json",
        "consumer-output.json",
    }
    assert all(reads.count(name) == 1 for name in reads)


@pytest.mark.parametrize("name", ["consumer.cjs", "manifest.json"])
def test_symlinks_are_not_followed(workspace, name):
    manifest, _ = evidence(workspace)
    path = manifest.parent / name
    raw = path.read_bytes()
    destination = workspace / "outside-artifact"
    destination.write_bytes(raw)
    path.unlink()
    path.symlink_to(destination)
    result = mcp_server.engineering_workflow(**request(workspace, manifest).as_dict())
    assert not result["request_satisfied"]


def test_aggregate_evidence_budget_and_report_publication_budget_are_enforced(
    workspace,
):
    manifest, _ = evidence(workspace)
    req = request(workspace, manifest)
    for budget in ({"max_evidence_bytes": 20}, {"max_evidence_files": 1}):
        context = WorkflowContext.for_cli(
            req.required_effects(),
            workspace_root=workspace,
            output_root=workspace / "reports",
            resource_budget=budget,
        )
        with pytest.raises(ValueError):
            run(req, context)
    context = WorkflowContext.for_cli(
        req.required_effects(),
        workspace_root=workspace,
        output_root=workspace / "reports",
        resource_budget={"max_publication_bytes": 20},
    )
    value = run(req, context)
    assert value["status"] == "PUBLICATION_FAILED" and not value["request_satisfied"]


def test_cli_mcp_same_report_without_execution_permissions(workspace, capsys):
    manifest, _ = evidence(workspace, "mismatch")
    req = request(workspace, manifest, False)
    remote = mcp_server.engineering_workflow(**req.as_dict())
    assert remote["mcp_admission"]["profile"] == "engineering-consumer-evidence-v1"
    assert "external_execution" not in remote["mcp_admission"]["granted_effects"]
    assert (
        cli.main(
            [
                "engineering",
                "report",
                "catalogue.json",
                "--rules",
                "table.json",
                "--consumer-evidence",
                req.consumer_evidence,
                "--expected-consumer-evidence-sha256",
                req.expected_consumer_evidence_sha256,
                "--json",
                "-",
            ]
        )
        == 0
    )
    local = json.loads(capsys.readouterr().out)["result"]
    assert local["result"] == remote["result"]
    assert remote["result"]["retained_consumer"]["outputs_match"] is False


def test_recorded_producer_hashes_are_not_silently_claimed_current_or_authenticated(
    workspace,
):
    manifest, _ = evidence(workspace)
    path = manifest.parent / "generation-receipt.json"
    receipt = json.loads(path.read_bytes())
    receipt["generator_files"]["generation_workflows.py"] = "0" * 64
    path.write_bytes(encoded(receipt))
    rehash_bundle(manifest)
    value = report(workspace, manifest, False)["result"]["retained_consumer"]
    assert value["producer"]["generator_files"]["generation_workflows.py"] == "0" * 64
    assert value["producer"]["identity_status"] == "RECORDED_NOT_AUTHENTICATED"
    assert value["input_binding"]["full_applicability_established"] is False


@pytest.mark.parametrize(
    "change",
    [
        "schema",
        "inventory",
        "run-id",
        "unknown-terminal",
        "claim",
        "receipt-schema",
        "driver",
        "recorded-path",
        "request",
        "source-digest",
        "oracle",
        "input-cases",
        "model",
        "ledger-chain",
    ],
)
def test_unsupported_and_contradictory_bundle_records_fail_closed(workspace, change):
    manifest, _ = evidence(workspace)
    root = manifest.parent
    m = json.loads(manifest.read_bytes())
    if change == "schema":
        m["schema"] = "future-evidence-v2"
    elif change == "inventory":
        m["artifacts"][0]["path"] = "../outside.json"
    elif change == "run-id":
        m["run_id"] = "not-a-supported-run"
    elif change == "unknown-terminal":
        m["terminal"]["authority"] = True
    elif change == "claim":
        m["terminal"]["claim"] = "DEDUCTIVE_PROOF"
    elif change == "ledger-chain":
        m["artifacts"][0]["sha256"] = "0" * 64
    elif change in ("receipt-schema", "driver", "recorded-path", "source-digest"):
        path = root / "generation-receipt.json"
        r = json.loads(path.read_bytes())
        if change == "receipt-schema":
            r["schema"] = "future-generation-v2"
        elif change == "driver":
            r["generator_files"]["pari_scope/consumer_driver.cjs"] = "0" * 64
        elif change == "recorded-path":
            r["input"]["consumer"]["path"] = "../outside"
        else:
            r["input"]["consumer"]["sha256"] = "0" * 64
        path.write_bytes(encoded(r))
        rehash_bundle(manifest)
        m = json.loads(manifest.read_bytes())
    elif change == "request":
        m["terminal"]["workflow_request"]["operation"] = "generate-consumer"
    else:
        name = {
            "oracle": "oracle.json",
            "input-cases": "input-cases.json",
            "model": "action-projection.json",
        }[change]
        (root / name).write_bytes(b"{}")
    manifest.write_bytes(encoded(m))
    result = mcp_server.engineering_workflow(**request(workspace, manifest).as_dict())
    assert not result["request_satisfied"] and result["claim"] == "NO_PROOF"


def test_retained_directory_is_pinned_for_all_reads(workspace, monkeypatch):
    manifest, _ = evidence(workspace)
    original = reader.capture
    renamed = workspace / "pinned-old-bundle"

    def changing_capture(name, *args):
        raw = original(name, *args)
        if name == "manifest.json":
            manifest.parent.rename(renamed)
            manifest.parent.mkdir()
            manifest.write_bytes(raw)
            (manifest.parent / "consumer.cjs").write_bytes(
                b"changed replacement directory"
            )
        return raw

    monkeypatch.setattr(reader, "capture", changing_capture)
    result = report(workspace, manifest, False)
    assert (
        result["request_satisfied"]
        and result["result"]["retained_consumer"]["outputs_match"] is True
    )


def test_assumptions_render_as_literal_text_without_html_or_markdown_links(workspace):
    catalogue = json.loads((workspace / "catalogue.json").read_bytes())
    catalogue["assumptions"] = [
        "<script>alert(1)</script> [click](javascript:evil) | unsafe"
    ]
    raw = encoded(catalogue)
    (workspace / "catalogue.json").write_bytes(raw)
    table = json.loads((workspace / "table.json").read_bytes())
    table["catalogue_sha256"] = sha256(raw)
    raw_table = encoded(table)
    (workspace / "table.json").write_bytes(raw_table)
    spec = json.loads((workspace / "spec.json").read_bytes())
    spec["catalogue"]["sha256"] = sha256(raw)
    spec["table"]["sha256"] = sha256(raw_table)
    (workspace / "spec.json").write_bytes(encoded(spec))
    manifest, _ = evidence(workspace)
    value = report(workspace, manifest, False)
    text = value["result"]["markdown"]
    assert (
        "<script>" not in text
        and "[click](javascript:evil)" not in text
        and "&#124;" in text
    )
    assert (
        value["result"]["retained_consumer"]["catalogue_assumptions"]
        == catalogue["assumptions"]
    )
