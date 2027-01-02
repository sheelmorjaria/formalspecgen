"""Synthetic regression bundles test consistency only, never transport qualification."""

import copy
import json
from pathlib import Path
import base64

import anyio
import pytest
import mcp_server
from pipeline.generation_workflows import encoded, sha256
from pipeline.pari_scope.workflow import ProjectionRequest, run
from pipeline.workflow_contracts import WorkflowContext
from scripts.action_acceptance_cases import fixtures
from scripts.qualify_complete_actions import evaluate


@pytest.fixture
def evidence(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv("FORMALSPECGEN_MCP_OUTPUT_ROOT", "output")
    inputs, contracts = fixtures()
    for name, raw in inputs.items():
        (workspace / name).write_bytes(raw)
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    cases = []
    python = "/operator/test-install/bin/python"
    for contract in contracts:
        arguments = contract["arguments"]
        for interface in ("cli", "mcp"):
            if interface == "mcp":
                result = mcp_server.analyse_projection(**arguments)
                invocation = {"tool": "analyse_projection", "arguments": arguments}
            else:
                try:
                    request = ProjectionRequest(**arguments)
                    result = run(
                        request,
                        WorkflowContext.for_cli(
                            request.required_effects(),
                            workspace_root=workspace,
                            output_root=workspace / "cli-output",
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
                    "reason",
                    arguments["operation"],
                    arguments["source"],
                    "--expected-input-sha256",
                    arguments["expected_input_sha256"],
                    "--json",
                    "-",
                ]
                if arguments["publish"]:
                    command.append("--publish")
                invocation = {
                    "command": command,
                    "exit_code": 0 if contract["satisfied"] else 1,
                    "response": {"result": result},
                }
            artifacts = {}
            for key, binding in (
                result.get("publication", {}).get("artifacts", {}).items()
            ):
                name = interface + "-" + contract["name"] + "/" + key
                dest = bundle / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                raw = Path(binding["path"]).read_bytes()
                dest.write_bytes(raw)
                artifacts[name] = sha256(raw)
            cases.append(
                {
                    "name": contract["name"],
                    "interface": interface,
                    "result": result,
                    "invocation": invocation,
                    "artifacts": artifacts,
                }
            )
    tools = anyio.run(mcp_server.create_server().list_tools)
    record = {
        "schema": "formalspecgen-complete-action-acceptance-v1",
        "revision": "synthetic-test-only",
        "tree": "synthetic-test-only",
        "working_tree_clean": True,
        "installed_python": python,
        "installed_server": "/operator/test-install/lib/python3.12/site-packages/mcp_server.py",
        "schemas": {
            t.name: t.inputSchema for t in tools if t.name == "analyse_projection"
        },
        "inputs": {n: base64.b64encode(raw).decode() for n, raw in inputs.items()},
        "cases": cases,
    }
    (bundle / "acceptance.json").write_bytes(encoded(record))
    return bundle, record


def replay(bundle):
    return evaluate(bundle, revision="synthetic-test-only", tree="synthetic-test-only")


def save(root, record):
    (root / "acceptance.json").write_bytes(encoded(record))


def test_synthetic_consistency_replay_is_not_origin_authentication(evidence):
    root, _ = evidence
    report = replay(root)
    assert report["cases"] == 20 and report["status"] == "REPLAY_MATCHED"
    assert (
        report["origin_authentication"] == "NOT_ASSESSED"
        and not report["whole_command_parity_complete"]
    )


@pytest.mark.parametrize(
    "change", ["missing", "duplicate", "schema", "revision", "input", "arguments"]
)
def test_replay_contract_tampering(evidence, change):
    root, record = evidence
    if change == "missing":
        record["cases"].pop()
    elif change == "duplicate":
        record["cases"][-1] = copy.deepcopy(record["cases"][0])
    elif change == "schema":
        record["schemas"] = {}
    elif change == "revision":
        record["revision"] = "other-revision"
    elif change == "input":
        record["inputs"]["table.json"] = base64.b64encode(b"{}").decode()
    else:
        next(c for c in record["cases"] if c["interface"] == "mcp")["invocation"][
            "arguments"
        ]["publish"] = False
    save(root, record)
    with pytest.raises(ValueError):
        replay(root)


def rehash(root, case):
    """An untrusted author can update hashes; they cannot change the oracle."""
    result = case["result"]
    records = result["publication"]["artifacts"]

    def path(leaf):
        key = next(k for k in records if k.endswith("/" + leaf))
        return root / (case["interface"] + "-" + case["name"]) / key

    path("generated.json").write_bytes(encoded(result["result"]))
    result["receipt"]["output_sha256"] = sha256(path("generated.json").read_bytes())
    path("generation-receipt.json").write_bytes(encoded(result["receipt"]))
    proof = json.loads(path("001-proof.json").read_bytes())
    proof["evidence"]["semantic_bindings"] = result["receipt"]
    path("001-proof.json").write_bytes(encoded(proof))
    manifest = json.loads(path("manifest.json").read_bytes())
    manifest["terminal"]["semantic_bindings"] = result["receipt"]
    for binding in manifest["artifacts"]:
        raw = path(binding["path"]).read_bytes()
        binding.update(sha256=sha256(raw), size=len(raw))
    path("manifest.json").write_bytes(encoded(manifest))
    raw = path("manifest.json").read_bytes()
    result["publication"]["receipt"].update(
        manifest_sha256=sha256(raw), manifest_size=len(raw)
    )
    for key, binding in records.items():
        name = case["interface"] + "-" + case["name"] + "/" + key
        raw = (root / name).read_bytes()
        binding.update(sha256=sha256(raw), size=len(raw))
        case["artifacts"][name] = sha256(raw)


def test_fully_rehashed_false_preservation_is_rejected(evidence):
    root, record = evidence
    case = record["cases"][0]
    result = case["result"]
    result["result"]["analysis"].update(preserving=True, finding="PRESERVED")
    result["result"]["counterexample"] = None
    name = next(n for n in case["artifacts"] if n.endswith("/action-audit.json"))
    audit = json.loads((root / name).read_bytes())
    audit["preserving"] = True
    (root / name).write_bytes(encoded(audit))
    rehash(root, case)
    save(root, record)
    with pytest.raises(ValueError, match="independent finite reference"):
        replay(root)


def test_fully_rehashed_wrong_requirement_span_is_rejected(evidence):
    root, record = evidence
    case = record["cases"][0]
    case["result"]["result"]["counterexample"]["left"]["requirement_sources"][0][
        "sources"
    ][0]["start"] = 1
    rehash(root, case)
    save(root, record)
    with pytest.raises(ValueError, match="source-linked counterexample"):
        replay(root)
