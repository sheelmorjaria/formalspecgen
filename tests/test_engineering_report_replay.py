"""Synthetic transcript checks do not establish transport origin or real execution."""

import json
from pathlib import Path
import shutil
import anyio
import pytest
import mcp_server
from pipeline.generation_workflows import encoded, sha256
from pipeline.engineering_workflow import EngineeringRequest, run
from pipeline.workflow_contracts import WorkflowContext
from pipeline import engineering_evidence as reader
from scripts.engineering_report_cases import CONTRACTS, prepare
from scripts.qualify_engineering_report import evaluate
from test_finite_consumer import workspace as _workspace_fixture
from test_finite_consumer import runtime as _runtime_fixture
from test_finite_consumer import synthetic_consumer_evidence as _consumer_fixture

workspace = _workspace_fixture
runtime = _runtime_fixture
synthetic_consumer_evidence = _consumer_fixture


@pytest.fixture
def reports(synthetic_consumer_evidence, monkeypatch):
    source, source_record = synthetic_consumer_evidence
    project = source.parent
    root = project / "report-bundle"
    root.mkdir()
    shutil.copytree(source, root / "source-consumers")
    unit_runtime = b"unit-test-runtime-never-executed"
    monkeypatch.setattr(reader, "NODE_SIZE", len(unit_runtime))
    monkeypatch.setattr(reader, "NODE_SHA256", sha256(unit_runtime))
    monkeypatch.setenv("FORMALSPECGEN_MCP_OUTPUT_ROOT", "reports")
    python = "/operator/test-install/bin/python"
    records = []
    (project / "stale-table.json").write_bytes(
        (project / "table.json").read_bytes() + b" "
    )
    for contract in CONTRACTS:
        c = next(
            c
            for c in source_record["cases"]
            if c["interface"] == "mcp" and c["name"] == contract["source"]
        )
        originals = {Path(n).name: (source / n).read_bytes() for n in c["artifacts"]}
        contents = prepare(originals, contract["name"])
        destination = project / "runs" / contract["name"]
        destination.mkdir(parents=True)
        for name, content in contents.items():
            (destination / name).write_bytes(content)
        args = {
            "operation": "report",
            "source": "catalogue.json",
            "rules": "stale-table.json"
            if contract["name"] == "stale"
            else "table.json",
            "publish": True,
            "consumer_evidence": "runs/" + contract["name"] + "/manifest.json",
            "expected_consumer_evidence_sha256": "0" * 64
            if contract["name"] == "digest"
            else sha256(contents["manifest.json"]),
        }
        for interface in ("mcp", "cli"):
            if interface == "mcp":
                result = mcp_server.engineering_workflow(**args)
                call = {"tool": "engineering_workflow", "arguments": args}
            else:
                try:
                    req = EngineeringRequest(**args)
                    result = run(
                        req,
                        WorkflowContext.for_cli(
                            req.required_effects(),
                            workspace_root=project,
                            output_root=project / ".formalspecgen/generated",
                        ),
                    )
                except ValueError as exc:
                    from pipeline.generation_workflows import failure

                    result = failure(exc)
                command = [
                    python,
                    "-I",
                    "-m",
                    "pipeline.cli",
                    "engineering",
                    "report",
                    args["source"],
                    "--rules",
                    args["rules"],
                    "--consumer-evidence",
                    args["consumer_evidence"],
                    "--expected-consumer-evidence-sha256",
                    args["expected_consumer_evidence_sha256"],
                    "--publish",
                    "--json",
                    "-",
                ]
                call = {
                    "command": command,
                    "exit_code": 0 if "recorded" in contract else 1,
                    "response": {"result": result},
                }
            artifacts = {}
            for key, binding in (
                (result.get("publication") or {}).get("artifacts", {}).items()
            ):
                raw = Path(binding["path"]).read_bytes()
                name = interface + "-" + contract["name"] + "/" + key
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
                artifacts[name] = sha256(raw)
            records.append(
                {
                    "name": contract["name"],
                    "interface": interface,
                    "arguments": args,
                    "invocation": call,
                    "result": result,
                    "artifacts": artifacts,
                }
            )
    tools = anyio.run(mcp_server.create_server().list_tools)
    record = {
        "schema": "formalspecgen-engineering-report-acceptance-v1",
        "revision": "synthetic-test-only",
        "tree": "synthetic-test-only",
        "working_tree_clean": True,
        "installed_python": python,
        "installed_server": "/operator/test-install/lib/python3.12/site-packages/mcp_server.py",
        "schemas": {
            t.name: t.inputSchema for t in tools if t.name == "engineering_workflow"
        },
        "source_acceptance_sha256": sha256(
            (root / "source-consumers/acceptance.json").read_bytes()
        ),
        "cases": records,
    }
    (root / "acceptance.json").write_bytes(encoded(record))
    return root, record


def test_report_replay_checks_semantics_without_authenticating_origin(reports):
    root, _ = reports
    result = evaluate(root, revision="synthetic-test-only", tree="synthetic-test-only")
    assert (
        result["cases"] == 20
        and result["source_consumer_cases"] == 20
        and result["origin_authentication"] == "NOT_ASSESSED"
    )
    assert (
        result["report_executes_tests"] is False
        and result["whole_command_parity_complete"] is False
    )


def rehash_report(root, case):
    result = case["result"]
    records = result["publication"]["artifacts"]

    def path(leaf):
        key = next(
            k
            for k in records
            if k.endswith("/" + leaf) and "/retained-consumer/" not in k
        )
        return root / (case["interface"] + "-" + case["name"]) / key

    path("generated.json").write_bytes(encoded(result["result"]))
    receipt = result["receipt"]
    receipt["output_sha256"] = sha256(path("generated.json").read_bytes())
    path("generation-receipt.json").write_bytes(encoded(receipt))
    proof = json.loads(path("001-proof.json").read_bytes())
    proof["evidence"]["semantic_bindings"] = receipt
    path("001-proof.json").write_bytes(encoded(proof))
    manifest = json.loads(path("manifest.json").read_bytes())
    manifest["terminal"]["semantic_bindings"] = receipt
    for item in manifest["artifacts"]:
        raw = path(item["path"]).read_bytes()
        item.update(sha256=sha256(raw), size=len(raw))
    path("manifest.json").write_bytes(encoded(manifest))
    result["publication"]["receipt"].update(
        manifest_sha256=sha256(path("manifest.json").read_bytes()),
        manifest_size=len(path("manifest.json").read_bytes()),
    )
    for key, binding in records.items():
        name = case["interface"] + "-" + case["name"] + "/" + key
        raw = (root / name).read_bytes()
        binding.update(sha256=sha256(raw), size=len(raw))
        case["artifacts"][name] = sha256(raw)


@pytest.mark.parametrize(
    "alter", ["new-tests", "verdict", "authority", "edge", "assumptions"]
)
def test_fully_rehashed_report_misrepresentation_is_rejected(reports, alter):
    root, record = reports
    case = next(
        c
        for c in record["cases"]
        if c["interface"] == "mcp" and c["name"] == "mismatch"
    )
    value = case["result"]["result"]
    summary = value["retained_consumer"]
    if alter == "new-tests":
        value["tests_executed"] = True
    elif alter == "verdict":
        summary["recorded_status"] = "CONSUMER_TESTED"
    elif alter == "authority":
        summary["producer"]["identity_status"] = "QUALIFIED"
    elif alter == "edge":
        next(
            e
            for e in value["traceability"]["edges"]
            if e["basis"] == "CAPTURED_RETAINED_OBSERVATION"
        )["basis"] = "DEDUCTIVE_PROOF"
    else:
        summary["unresolved_assumptions"] = []
    rehash_report(root, case)
    (root / "acceptance.json").write_bytes(encoded(record))
    with pytest.raises(ValueError):
        evaluate(root, revision="synthetic-test-only", tree="synthetic-test-only")
