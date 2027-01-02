# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Installed-wheel integrity: no source-checkout resource fallbacks allowed."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline import config


def test_resource_path_supports_standard_virtualenv_data_layout(tmp_path, monkeypatch):
    package_root = tmp_path / "site-packages"
    prefix = tmp_path / "venv"
    resource = prefix / "security" / "cwe_manifest.json"
    resource.parent.mkdir(parents=True)
    resource.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(config, "ROOT", package_root)
    monkeypatch.setattr(config.sys, "prefix", str(prefix))
    assert config.resource_path("security", "cwe_manifest.json") == resource


@pytest.fixture(scope="module")
def installed_wheel(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("installed-wheel")
    project = Path(__file__).resolve().parents[1]
    wheels = tmp_path / "wheels"
    target = tmp_path / "installed"
    empty = tmp_path / "empty"
    wheels.mkdir(); target.mkdir(); empty.mkdir()
    built = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", str(project), "--no-deps",
         "--no-build-isolation", "--no-index", "--wheel-dir", str(wheels)],
        capture_output=True, text=True, timeout=120)
    assert built.returncode == 0, (built.stdout + built.stderr)[-4000:]
    wheel = next(wheels.glob("formalspecgen-*.whl"))
    installed = subprocess.run(
        [sys.executable, "-m", "pip", "install", str(wheel), "--no-deps", "--no-index",
         "--target", str(target)], capture_output=True, text=True, timeout=120)
    assert installed.returncode == 0, (installed.stdout + installed.stderr)[-4000:]

    environment = os.environ.copy()
    for name in list(environment):
        if name.startswith(("COVERAGE_", "COV_CORE_", "FORMALSPECGEN_")):
            environment.pop(name)
    environment["PYTHONPATH"] = str(target)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return target, empty, environment


def test_wheel_runs_from_empty_directory_with_runtime_data(installed_wheel):
    target, empty, environment = installed_wheel

    script = r'''
import json
from pathlib import Path
import mcp_server
from pipeline import config
from pipeline.agentic import AgentGoal
from pipeline.cwe_registry import entries
from pipeline.doctor import inspect_environment
from pipeline.scaffold_domain import load_spec

root = Path(config.ROOT)
elevator = load_spec(root / "domains/elevator_controller.yaml")
domain = json.loads((root / "domains/v2/inventory.json").read_text(encoding="utf-8"))
report = inspect_environment(runner=lambda command, **kwargs: __import__("subprocess").CompletedProcess(command, 0, "tool 1.0", ""),
                             which=lambda name: "/bin/true")
assert len(entries()) > 0
assert elevator.domain_name == "ElevatorController"
assert domain["domain_name"]
assert report["domains"]
assert (root / "security/cwe_manifest.json").is_file()
assert (root / "ci/rust-deps/Cargo.lock").is_file()
assert callable(mcp_server.create_server)
assert AgentGoal.__name__ == "AgentGoal"
import tree_sitter, tree_sitter_java, tree_sitter_rust, tree_sitter_c, tree_sitter_cpp
print(json.dumps({"root": str(root), "domain": domain["domain_name"],
                  "elevator": elevator.domain_name, "cwes": len(entries())}))
'''
    checked = subprocess.run([sys.executable, "-c", script], cwd=empty,
                             env=environment, capture_output=True, text=True, timeout=30)
    assert checked.returncode == 0, (checked.stdout + checked.stderr)[-4000:]
    result = json.loads(checked.stdout.strip().splitlines()[-1])
    assert Path(result["root"]).resolve() == target.resolve()
    assert result["cwes"] > 0
    doctor = subprocess.run(
        [sys.executable, "-m", "pipeline.cli", "doctor", "--json", "-"],
        cwd=empty, env=environment, capture_output=True, text=True, timeout=30)
    assert doctor.returncode == 0, (doctor.stdout + doctor.stderr)[-4000:]
    envelope = json.loads(doctor.stdout)
    assert envelope["schema"] == "formalspecgen-cli-result-v1"
    assert envelope["operation_satisfied"] is True
    doctor_report = envelope["result"]
    assert doctor_report["claim"] == "NO_PROOF"
    assert doctor_report["domains"]


# Executed by a separate interpreter with only the installed wheel on PYTHONPATH.
# Dependencies come from the provisioned test environment; this is not a fresh
# dependency-resolution or real-backend qualification.
_EVIDENCE_SCRIPT = r'''
import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

target = Path(os.environ["PYTHONPATH"]).resolve()
guard = """
import sys
from pathlib import Path
import mcp_server
import pipeline.cli
import pipeline.cli_output
import pipeline.evidence_consumer
import pipeline.capability_discovery
import pipeline.agentic.run_reader
import pipeline.operator_configuration
import pipeline.worker_queries
import pipeline.bisimulation_workflow
import pipeline.lifecycle
import formalspec_core
root = Path(__import__('os').environ['PYTHONPATH']).resolve()
for name, module in tuple(sys.modules.items()):
    if name == 'mcp_server' or name.split('.')[0] in ('pipeline', 'formalspec_core'):
        location = getattr(module, '__file__', None)
        if location:
            assert Path(location).resolve().is_relative_to(root), (name, location)
"""
exec(guard)
from pipeline.lifecycle import RunLedger, PipelineState, EvidenceClaim

def fixture(name):
    ledger = RunLedger(Path.cwd() / name)
    ledger.record(PipelineState.PROOF, "FAIL", claim=EvidenceClaim.NO_PROOF,
                  evidence={"diagnostic": "synthetic installed-wheel fixture"})
    return ledger.commit({"final_status": "FAIL", "claim": "NO_PROOF"})

manifest = fixture("valid")
tampered = fixture("tampered")
(tampered.parent / "001-proof.json").write_text("changed", encoding="utf-8")
digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
cases = [
    ({"manifest": str(manifest), "expected_sha256": digest}, True),
    ({"manifest": str(manifest), "operation": "explain"}, True),
    ({"manifest": str(manifest), "operation": "diff",
      "comparison_manifest": str(manifest)}, True),
    ({"manifest": str(manifest), "expected_sha256": "0" * 64}, False),
    ({"manifest": str(tampered)}, False),
    ({"manifest": str(Path.cwd() / "missing.json")}, False),
]

def snapshot():
    return {str(p.relative_to(Path.cwd())): p.read_bytes()
            for p in Path.cwd().rglob("*") if p.is_file()}

Path("Legacy.java").write_text("class Legacy { public int go() { return 1; } }")
Path("Modern.java").write_text("class Idle { public int go() { return 1; } }")
Path("mapping.json").write_text('{"0":"Idle"}')
before = snapshot()
import tempfile
from pipeline.agentic.contracts import AgentGoal
from pipeline.agentic.state_store import AgentRunStore
run_directory = tempfile.TemporaryDirectory(prefix="installed-run-read-")
run_store = AgentRunStore(Path(run_directory.name))
run_store.create(AgentGoal("read-001", "Synthetic run fixture", "a" * 40,
                          "Probe.java", "b" * 64), "installed-reader")
os.environ["FORMALSPECGEN_AGENT_STATE_ROOT"] = run_directory.name
os.environ["FORMALSPECGEN_AGENT_PRINCIPAL"] = "installed-reader"
from pipeline.a2a_coordination import TaskStore
worker_policy = run_store.root / "worker-policy.json"
worker_policy.write_text(json.dumps({"schema": "formalspecgen-a2a-policy-v1", "authorities": [], "workers": []}))
worker_policy.chmod(0o600)
worker_store = TaskStore(run_store.root / "workers")
worker_store.create({"work_item_id": "work-001", "principal_id": "installed-reader", "state": "completed",
                     "request_sha256": "a" * 64, "acceptance": {"status": "pending", "claim": "NO_PROOF"},
                     "worker_result": {"patch_sha256": "b" * 64, "artifacts": [
                         {"artifact_id": "patch", "sha256": "c" * 64, "uri": "https://invalid.example/patch"}]}})
os.environ["FORMALSPECGEN_A2A_POLICY"] = str(worker_policy)
os.environ["FORMALSPECGEN_A2A_STATE_ROOT"] = str(worker_store.root)
os.environ["FORMALSPECGEN_A2A_PRINCIPAL"] = "installed-reader"
def run_snapshot():
    return {str(p.relative_to(run_store.root)): p.read_bytes()
            for p in run_store.root.rglob("*") if p.is_file()}
run_before = run_snapshot()
read_process = subprocess.run([str(target / "bin/formalspecgen"), "run", "show", "read-001",
    "--json", "-"], capture_output=True, text=True, timeout=30)
assert read_process.returncode == 0, read_process.stderr
read_envelope = json.loads(read_process.stdout)
assert read_envelope["operation_satisfied"] and read_envelope["result"]["claim"] == "NO_PROOF"
read_result = read_envelope["result"]["run_result"]
assert read_result["status"] == "PLANNED" and not read_result["request_satisfied"]
worker_process = subprocess.run([str(target / "bin/formalspecgen"), "worker", "artifacts", "work-001",
    "--json", "-"], capture_output=True, text=True, timeout=30)
assert worker_process.returncode == 0, worker_process.stderr
worker_result = json.loads(worker_process.stdout)["result"]["worker_result"]
assert worker_result["acceptance"]["status"] == "pending" and not worker_result["implementation_accepted"]
assert not worker_result["artifact_bytes_validated"] and not worker_result["artifact_retrieval_performed"]
preflight_process = subprocess.run([str(target / "bin/formalspecgen"), "verify-bisimulation",
    "Legacy.java", "Modern.java", "mapping.json", "--json", "-"], capture_output=True, text=True, timeout=30)
assert preflight_process.returncode == 0, preflight_process.stderr
preflight_result = json.loads(preflight_process.stdout)["result"]
assert preflight_result["request_satisfied"] and preflight_result["claim"] == "NO_PROOF"
assert not preflight_result["behavior_equivalence_proved"]
local = []
for arguments, satisfied in cases:
    command = [str(target / "bin/formalspecgen"), "evidence",
               arguments.get("operation", "validate"), arguments["manifest"], "--json", "-"]
    for key in ("expected_sha256", "comparison_manifest"):
        if key in arguments:
            command += ["--" + key.replace("_", "-"), arguments[key]]
    process = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert (process.returncode == 0) == satisfied, (command, process.stderr)
    envelope = json.loads(process.stdout)
    assert envelope["schema"] == "formalspecgen-cli-result-v1"
    assert envelope["operation_satisfied"] is satisfied
    result = envelope["result"]
    assert result["request_satisfied"] is satisfied
    assert result["claim"] == "NO_PROOF"
    local.append(result)
assert local[0]["integrity"]["status"] == "VALID"
assert local[1]["explanation"]["recorded_claim"] == "NO_PROOF"
assert local[3]["code"] == "MANIFEST_DIGEST_MISMATCH"
assert local[4]["status"] == "EVIDENCE_INVALID"

capability_process = subprocess.run([str(target / "bin/formalspecgen"), "capabilities", "verify",
    "--json", "-"], capture_output=True, text=True, timeout=30)
assert capability_process.returncode == 0, capability_process.stderr
capability_result = json.loads(capability_process.stdout)["result"]
assert capability_result["request_satisfied"] and capability_result["claim"] == "NO_PROOF"
assert capability_result["capabilities"][0]["name"] == "verify_code"
assert capability_result["readiness"] == "NOT_ASSESSED" and not capability_result["invocation_authorized"]

async def transport():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    parameters = StdioServerParameters(command=sys.executable,
        args=["-c", guard + "\nmcp_server.create_server().run()"],
        cwd=str(Path.cwd()), env=dict(os.environ))
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            discovered = await session.list_tools()
            tool = next(tool for tool in discovered.tools if tool.name == "inspect_evidence")
            assert set(tool.inputSchema["properties"]) == {
                "manifest", "operation", "expected_sha256", "comparison_manifest",
                "comparison_expected_sha256", "source"}
            for (arguments, satisfied), expected in zip(cases, local):
                response = await session.call_tool("inspect_evidence", arguments)
                assert not response.isError
                actual = response.structuredContent
                assert actual["request_satisfied"] is satisfied
                assert {k: v for k, v in actual.items() if k != "mcp_admission"} == expected
            denied = await session.call_tool("inspect_evidence", {
                "manifest": str(Path.cwd().parent / "outside.json")})
            assert not denied.isError
            assert denied.structuredContent["code"] == "PATH_OUTSIDE_WORKSPACE"
            assert not denied.structuredContent["request_satisfied"]
            capability_response = await session.call_tool("describe_capabilities", {"name": "verify"})
            assert not capability_response.isError
            assert {k: v for k, v in capability_response.structuredContent.items()
                    if k != "mcp_admission"} == capability_result
            run_response = await session.call_tool("get_agent_run", {"run_id": "read-001"})
            assert not run_response.isError
            assert {k: v for k, v in run_response.structuredContent.items()
                    if k != "mcp_admission"} == read_result
            worker_response = await session.call_tool("get_work_artifacts", {"work_item_id": "work-001"})
            assert not worker_response.isError
            assert {k: v for k, v in worker_response.structuredContent.items()
                    if k != "mcp_admission"} == worker_result
            preflight_response = await session.call_tool("verify_bisimulation", {
                "baseline": "Legacy.java", "refactored": "Modern.java", "mapping": "mapping.json"})
            assert not preflight_response.isError
            def semantic(value):
                return {k: v for k, v in value.items() if k not in {"workflow_result", "mcp_admission"}}
            assert semantic(preflight_response.structuredContent) == semantic(preflight_result)
            assert preflight_response.structuredContent["workflow_result"]["request"] == preflight_result["workflow_result"]["request"]

remote = sys.argv[1] == "mcp"
if remote:
    asyncio.run(asyncio.wait_for(transport(), timeout=45))
assert before == snapshot(), "Read-only inspection changed its workspace"
assert run_before == run_snapshot(), "Run query changed durable state"
run_directory.cleanup()
print(json.dumps({"installed_root": str(target), "cli_calls": len(cases) + 4,
                  "mcp_calls": len(cases) + 5 if remote else 0, "read_only": True}))
'''


@pytest.mark.parametrize("interface", ["cli", "mcp"])
def test_installed_evidence_interfaces(installed_wheel, tmp_path, interface):
    if interface == "mcp" and os.environ.get("FORMALSPECGEN_REQUIRE_INSTALLED_MCP_ACCEPTANCE") != "1":
        pytest.skip("set FORMALSPECGEN_REQUIRE_INSTALLED_MCP_ACCEPTANCE=1 for real installed MCP")
    target, _, environment = installed_wheel
    checked = subprocess.run(
        [sys.executable, "-c", _EVIDENCE_SCRIPT, interface], cwd=tmp_path,
        env=environment, capture_output=True, text=True, timeout=120)
    assert checked.returncode == 0, (checked.stdout + checked.stderr)[-6000:]
    result = json.loads(checked.stdout)
    assert result == {"installed_root": str(target.resolve()), "cli_calls": 10,
                      "mcp_calls": 11 if interface == "mcp" else 0, "read_only": True}


@pytest.mark.parametrize("interface", ["cli", "mcp"])
def test_installed_project_interfaces(installed_wheel, tmp_path, interface):
    if interface == "mcp" and os.environ.get("FORMALSPECGEN_REQUIRE_INSTALLED_MCP_ACCEPTANCE") != "1":
        pytest.skip("requires installed MCP acceptance")
    target, _, environment = installed_wheel
    script = r'''
import asyncio, hashlib, json, os, subprocess, sys
from pathlib import Path
root = Path(os.environ["PYTHONPATH"]).resolve()
guard = """
import sys
from pathlib import Path
import mcp_server
import pipeline.project_planning
import pipeline.cli
root = Path(__import__('os').environ['PYTHONPATH']).resolve()
for name, module in tuple(sys.modules.items()):
    if name == 'mcp_server' or name.split('.')[0] in ('pipeline', 'formalspec_core'):
        location = getattr(module, '__file__', None)
        if location:
            assert Path(location).resolve().is_relative_to(root), (name, location)
"""
exec(guard)
Path("src").mkdir()
Path("lib").mkdir()
Path("src/S.java").write_text("class S {}\n")
Path("lib/S.java").write_text("class S {} // dependency\n")
document = {"schema": "formalspecgen-project-v1", "targets": [
    {"name": "app", "sources": ["src/S.java"], "depends_on": ["base"], "workflows": [
        {"capability": "verify_code", "profile": "java-openjml-verification"}]},
    {"name": "base", "sources": ["lib/S.java"], "workflows": [
        {"capability": "inspect_code", "profile": "java-readonly-inspection"}]}]}
Path("project.json").write_text(json.dumps(document))
missing_input = json.loads(json.dumps(document))
missing_input["targets"][0]["sources"] = ["missing.java"]
Path("missing-input.json").write_text(json.dumps(missing_input))
document["targets"][0]["workflows"][0]["profile"] = "unavailable"
Path("blocked.json").write_text(json.dumps(document))
Path("invalid.json").write_text('{"schema":1,"schema":2}')
Path("oversize.json").write_bytes(b" " * (4 * 1024**2 + 1))
Path("linked.json").symlink_to("project.json")
cases = [
    ({"manifest": "project.json"}, "PROJECT_VALIDATED"),
    ({"manifest": "project.json", "operation": "plan"}, "PROJECT_PLANNED"),
    ({"manifest": "project.json", "operation": "plan", "target": "base"}, "PROJECT_PLANNED"),
    ({"manifest": "blocked.json", "operation": "plan"}, "PROJECT_BLOCKED"),
    ({"manifest": "invalid.json"}, "PROJECT_INVALID"),
    ({"manifest": "missing.json"}, "PROJECT_INVALID"),
    ({"manifest": "../outside.json"}, "PROJECT_INVALID"),
    ({"manifest": "oversize.json"}, "PROJECT_INVALID"),
    ({"manifest": "linked.json"}, "PROJECT_INVALID"),
    ({"manifest": "project.json", "operation": "impact", "changed_paths": ["lib/S.java"]}, "PROJECT_IMPACT_ANALYZED"),
    ({"manifest": "project.json", "operation": "impact", "changed_paths": ["project.json"]}, "PROJECT_IMPACT_ANALYZED"),
    ({"manifest": "project.json", "operation": "impact", "changed_paths": ["unknown.java"]}, "PROJECT_BLOCKED"),
]
cases += [({"manifest": "project.json", "operation": "impact", **arguments}, "PROJECT_INVALID")
          for arguments in ({}, {"target": "base", "changed_paths": ["lib/S.java"]},
              {"changed_paths": ["../outside"]}, {"changed_paths": ["lib/S.java", "lib/./S.java"]},
              {"changed_paths": [f"file-{i}.java" for i in range(129)]},
              {"operation": "plan", "changed_paths": ["lib/S.java"]})]
cases.append(({"manifest": "missing-input.json", "operation": "impact",
               "changed_paths": ["missing.java"]}, "PROJECT_INVALID"))
def snapshot():
    return {str(p): ("symlink", os.readlink(p)) if p.is_symlink() else
            ("file", hashlib.sha256(p.read_bytes()).hexdigest()) if p.is_file() else ("directory",)
            for p in Path.cwd().rglob("*")}
before = snapshot()
local = []
bindings = 0
for arguments, status in cases:
    command = [str(root / "bin/formalspecgen"), "project", arguments.get("operation", "validate"),
               arguments["manifest"], "--json", "-"]
    if "target" in arguments:
        command += ["--target", arguments["target"]]
    for path in arguments.get("changed_paths", []):
        command += ["--changed", path]
    process = subprocess.run(command, capture_output=True, text=True, timeout=30)
    satisfied = status in {"PROJECT_VALIDATED", "PROJECT_PLANNED", "PROJECT_IMPACT_ANALYZED"}
    assert process.returncode == (0 if satisfied else 1), (arguments, process.stderr)
    envelope = json.loads(process.stdout)
    assert envelope["schema"] == "formalspecgen-cli-result-v1"
    assert envelope["operation_satisfied"] is satisfied
    result = envelope["result"]
    assert result["status"] == status and result["request_satisfied"] is satisfied
    if result.get("code") == "INVALID_REQUEST":
        assert result["claim"] == "NO_PROOF" and not result["request_satisfied"]
        assert not {"inputs", "impact", "steps"} & result.keys()
        local.append(result)
        continue
    assert result["claim"] == "NO_PROOF" and not result["invocation_authorized"]
    assert result["readiness"] == result["assurance"] == result["contract_approval"] == "NOT_ASSESSED"
    if "registry_sha256" in result:
        preview = result["effect_preview"]
        assert not preview["invocation_authorized"]
        assert preview["invocation_effects"] == preview["provider_disclosure"] == "NOT_ASSESSED"
        assert all(preview[key] == result[key] for key in ("manifest_sha256", "registry_sha256", "policy_version"))
        resolved = [step for step in preview["steps"] if step["resolved"]]
        assert preview["resolution_complete"] == (len(resolved) == len(preview["steps"]))
        assert preview["effect_ceiling_union"] == sorted({effect for step in resolved for effect in step["effect_ceiling"]})
        for step in preview["steps"]:
            if not step["resolved"]:
                assert all(step[key] is None for key in ("effect_ceiling", "provider_options", "output_scope"))
    for item in result["inputs"]:
        content = Path(item["path"]).read_bytes()
        assert item["size"] == len(content) and item["sha256"] == hashlib.sha256(content).hexdigest()
        bindings += 1
    if "inputs_sha256" in result:
        canonical = json.dumps(result["inputs"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        assert result["inputs_sha256"] == hashlib.sha256(canonical).hexdigest()
    local.append(result)
assert local[1]["targets"] == ["base", "app"] and len(local[1]["steps"]) == 2
assert local[2]["targets"] == ["base"] and local[2]["unselected_targets"] == ["app"]
assert any(f["blocking"] for f in local[3]["findings"])
assert local[9]["impact"]["affected_targets"] == local[10]["impact"]["affected_targets"] == ["base", "app"]
assert local[11]["impact"]["unmapped_changes"] == ["unknown.java"]
assert not local[9]["impact"]["evidence_reuse_authorized"]
assert all(result["code"] == "INVALID_REQUEST" for result in local[12:-1])
assert local[9]["impact"]["input_capture_complete"] is True
assert local[-1]["impact"]["affected_targets"] == ["app"]
assert local[-1]["impact"]["input_capture_complete"] is False
assert not local[-1]["request_satisfied"] and "inputs_sha256" not in local[-1]
assert not local[-1]["impact"]["evidence_reuse_authorized"]
for result in local:
    if result.get("code") == "INVALID_REQUEST":
        continue
    assert set(result["target_inputs"]) == set(result["targets"])
    assert set(result["target_fingerprints"]) == {
        name for name, binding in result["target_inputs"].items() if binding["capture_complete"]}
    for name, fingerprint in result["target_fingerprints"].items():
        binding = fingerprint["binding"]
        encoded = json.dumps(binding, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        assert fingerprint["sha256"] == hashlib.sha256(encoded).hexdigest()
        assert fingerprint["evidence_reuse_authorized"] is False
        assert binding["target"] == name and binding["registry_sha256"] == result["registry_sha256"]
        assert binding["sources"] == result["target_inputs"][name]["sources"]
        assert binding["contracts"] == result["target_inputs"][name]["contracts"]
        assert all(dep["sha256"] == result["target_fingerprints"][dep["target"]]["sha256"]
                   for dep in binding["dependencies"])
    for name, target_binding in result["target_inputs"].items():
        assert target_binding["capture_complete"] is not (result is local[-1] and name == "app")
        for field in ("sources", "contracts"):
            expected = [{key: item[key] for key in ("path", "size", "sha256")}
                        for item in result["inputs"] if f"{name}:{field}" in item["roles"]]
            assert target_binding[field] == expected

async def transport():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    parameters = StdioServerParameters(command=sys.executable,
        args=["-c", guard + "\nmcp_server.create_server().run()"], cwd=str(Path.cwd()), env=dict(os.environ))
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tool = next(t for t in (await session.list_tools()).tools if t.name == "inspect_project")
            assert set(tool.inputSchema["properties"]) == {"manifest", "operation", "target", "changed_paths"}
            for (arguments, _), expected in zip(cases, local):
                response = await session.call_tool("inspect_project", arguments)
                assert not response.isError
                actual = response.structuredContent
                if expected.get("code") == "INVALID_REQUEST":
                    assert "mcp_admission" not in actual
                else:
                    assert actual["mcp_admission"]["granted_effects"] == ["workspace_read"]
                assert {k: v for k, v in actual.items() if k != "mcp_admission"} == expected

remote = sys.argv[1] == "mcp"
if remote:
    asyncio.run(asyncio.wait_for(transport(), timeout=45))
assert snapshot() == before, "Project inspection changed its workspace"
print(json.dumps({"cli_calls": len(cases), "mcp_calls": len(cases) if remote else 0,
                  "input_bindings": bindings, "installed_root": str(root), "read_only": True}))
'''
    checked = subprocess.run([sys.executable, "-c", script, interface], cwd=tmp_path,
        env=environment, capture_output=True, text=True, timeout=120)
    assert checked.returncode == 0, (checked.stdout + checked.stderr)[-6000:]
    assert json.loads(checked.stdout) == {
        "cli_calls": 19, "mcp_calls": 19 if interface == "mcp" else 0,
        "input_bindings": 23, "installed_root": str(target.resolve()), "read_only": True}


@pytest.mark.parametrize("interface", ["cli", "mcp"])
def test_installed_contract_interfaces(installed_wheel, tmp_path, interface):
    if interface == "mcp" and os.environ.get("FORMALSPECGEN_REQUIRE_INSTALLED_MCP_ACCEPTANCE") != "1":
        pytest.skip("requires installed MCP acceptance")
    target, _, environment = installed_wheel
    script = r'''
import asyncio, hashlib, json, os, subprocess, sys
from pathlib import Path
root = Path(os.environ["PYTHONPATH"]).resolve()
guard = """
import sys
from pathlib import Path
import mcp_server
import pipeline.cli
import pipeline.contract_inspection
import pipeline.java_contracts
import pipeline.jml_io
import pipeline.bounded_inputs
root = Path(__import__('os').environ['PYTHONPATH']).resolve()
for name, module in tuple(sys.modules.items()):
    if name == 'mcp_server' or name.split('.')[0] in ('pipeline', 'formalspec_core'):
        location = getattr(module, '__file__', None)
        if location:
            assert Path(location).resolve().is_relative_to(root), (name, location)
"""
exec(guard)
source = "public class Account {\n //@ requires true;\n //@ ensures \\result >= 0;\n public int balance() { return 1; }\n}\n"
fixtures = {
    "Account.java": source, "Account.jml": source,
    "Body.java": source.replace("return 1", "return 2"),
    "Clause.java": source.replace(">= 0", ">= 1"),
    "Trust.java": source.replace("return 1;", "\n//@ assume true;\nreturn 1;"),
    "Mixed.java": "public class Account {\n public Account() {}\n protected void reset() {}\n //@ requires true;\n //@ ensures \\result >= 0;\n public int balance() { return 1; }\n}",
    "NoClauses.java": "public class Account { public void reset() {} }",
    "Empty.java": "public class Account {}",
    "Syntax.java": "public class {", "Oversized.java": " " * (1024 * 1024 + 1),
}
for name, content in fixtures.items():
    Path(name).write_text(content)
Path("Linked.java").symlink_to("Account.java")
cases = [
    ("extract-java", {"source": "Account.java"}, "CONTRACT_EXTRACTED"),
    ("extract-jml", {"source": "Account.jml"}, "CONTRACT_EXTRACTED"),
    ("body", {"source": "Account.java", "operation": "diff", "candidate": "Body.java"}, "CONTRACT_COMPARED"),
    ("clause", {"source": "Account.java", "operation": "diff", "candidate": "Clause.java"}, "CONTRACT_COMPARED"),
    ("trust", {"source": "Account.java", "operation": "diff", "candidate": "Trust.java"}, "CONTRACT_COMPARED"),
    ("mixed", {"source": "Mixed.java"}, "CONTRACT_EXTRACTED"),
    ("no-clauses", {"source": "NoClauses.java"}, "CONTRACT_EXTRACTED"),
    ("empty", {"source": "Empty.java"}, "CONTRACT_EXTRACTED"),
    ("missing", {"source": "Missing.java"}, "CONTRACT_INVALID"),
    ("missing-candidate", {"source": "Account.java", "operation": "diff", "candidate": "Missing.java"}, "CONTRACT_INVALID"),
    ("syntax", {"source": "Syntax.java"}, "CONTRACT_UNSUPPORTED"),
    ("limit", {"source": "Oversized.java"}, "CONTRACT_INVALID"),
    ("symlink", {"source": "Linked.java"}, "CONTRACT_INVALID"),
    ("denied", {"source": "../Outside.java"}, "CONTRACT_INVALID"),
    ("invalid", {"source": "Account.java", "operation": "diff"}, "CONTRACT_INVALID"),
    ("unsupported", {"source": "file.c"}, "CONTRACT_INVALID"),
]
def snapshot():
    return {str(p.relative_to(Path.cwd())): ("symlink", os.readlink(p)) if p.is_symlink()
            else ("file", hashlib.sha256(p.read_bytes()).hexdigest()) if p.is_file() else ("directory",)
            for p in Path.cwd().rglob("*")}
before = snapshot()
local, bindings = [], 0
for variant, arguments, status in cases:
    command = [str(root / "bin/formalspecgen"), "contract", arguments.get("operation", "extract"),
               arguments["source"], "--json", "-"]
    if "candidate" in arguments:
        command += ["--candidate", arguments["candidate"]]
    process = subprocess.run(command, capture_output=True, text=True, timeout=30)
    satisfied = status in ("CONTRACT_EXTRACTED", "CONTRACT_COMPARED")
    assert process.returncode == (0 if satisfied else 1), (variant, process.stderr)
    envelope = json.loads(process.stdout)
    assert envelope["schema"] == "formalspecgen-cli-result-v1"
    assert envelope["operation_satisfied"] is satisfied
    result = envelope["result"]
    assert result["status"] == status and result["request_satisfied"] is satisfied
    assert result["claim"] == "NO_PROOF"
    local.append(result)
    if variant in ("invalid", "unsupported"):
        assert result["code"] == "INVALID_REQUEST"
        continue
    assert result["review_status"] == "NOT_ASSESSED"
    assert not result["semantic_equivalence_proved"] and not result["behavior_equivalence_proved"]
    def resolve(pointer):
        value = result
        for token in pointer[1:].split("/"):
            value = value[token.replace("~1", "/").replace("~0", "~")]
        return value
    for item in result["inputs"].values():
        content = Path(item["path"]).read_bytes()
        assert item["sha256"] == hashlib.sha256(content).hexdigest() and item["size"] == len(content)
        bindings += 1
    for role, inventory in result["clause_inventory"].items():
        assert inventory["adequacy"] == inventory["effective_contracts"] == "NOT_ASSESSED"
        assert resolve(inventory["input_pointer"]) == result["inputs"][role]
        assert inventory["member_count"] == len(inventory["members"])
        assert inventory["members_without_explicit_clauses"] == sum(m["clause_count"] == 0 for m in inventory["members"])
        for member in inventory["members"]:
            assert len(resolve(member["clauses_pointer"])) == member["clause_count"] == sum(member["keywords"].values())
    if variant in ("mixed", "no-clauses", "empty"):
        inventory = result["clause_inventory"]["source"]
        expected = {"mixed": (3, 2), "no-clauses": (1, 1), "empty": (0, 0)}[variant]
        assert (inventory["member_count"], inventory["members_without_explicit_clauses"]) == expected
    if status == "CONTRACT_COMPARED":
        comparison = result["comparison"]
        assert comparison["surface_equal"] is (variant == "body")
        changes = comparison["review_changes"]
        if variant == "body":
            assert changes == []
        else:
            category = "CONTRACT_CLAUSES" if variant == "clause" else "PROOF_TRUST"
            assert category in {item["category"] for item in changes}
        for change in changes:
            for role in ("source", "candidate"):
                reference = change[role]
                assert resolve(reference["input_pointer"]) == result["inputs"][role]
                if reference["present"]:
                    assert resolve(reference["surface_pointer"]) == reference["value"]
                else:
                    assert reference["surface_pointer"] is None and reference["value"] is None
    if variant == "missing-candidate":
        assert set(result["clause_inventory"]) == {"source"} and "comparison" not in result
    if variant == "syntax":
        assert result["clause_inventory"] == {}

async def transport():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    parameters = StdioServerParameters(command=sys.executable,
        args=["-c", guard + "\nmcp_server.create_server().run()"], cwd=str(Path.cwd()), env=dict(os.environ))
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tool = next(t for t in (await session.list_tools()).tools if t.name == "inspect_contract")
            assert set(tool.inputSchema["properties"]) == {"source", "operation", "candidate"}
            for (_, arguments, _), expected in zip(cases, local):
                response = await session.call_tool("inspect_contract", arguments)
                assert not response.isError
                actual = response.structuredContent
                if expected.get("code") == "INVALID_REQUEST":
                    assert "mcp_admission" not in actual
                else:
                    assert actual["mcp_admission"]["granted_effects"] == ["workspace_read"]
                assert {k: v for k, v in actual.items() if k != "mcp_admission"} == expected
remote = sys.argv[1] == "mcp"
if remote:
    asyncio.run(asyncio.wait_for(transport(), timeout=45))
assert snapshot() == before, "Installed contract inspection changed its workspace"
print(json.dumps({"cli_calls": len(cases), "mcp_calls": len(cases) if remote else 0,
                  "input_bindings": bindings, "installed_root": str(root), "read_only": True}))
'''
    checked = subprocess.run([sys.executable, "-c", script, interface], cwd=tmp_path,
        env=environment, capture_output=True, text=True, timeout=120)
    assert checked.returncode == 0, (checked.stdout + checked.stderr)[-6000:]
    assert json.loads(checked.stdout) == {
        "cli_calls": 16, "mcp_calls": 16 if interface == "mcp" else 0,
        "input_bindings": 13, "installed_root": str(target.resolve()), "read_only": True}


@pytest.mark.parametrize("interface", ["cli", "mcp"])
def test_installed_security_template_interfaces(installed_wheel, tmp_path, interface):
    if interface == "mcp" and os.environ.get("FORMALSPECGEN_REQUIRE_INSTALLED_MCP_ACCEPTANCE") != "1":
        pytest.skip("requires installed MCP acceptance")
    target, _, environment = installed_wheel
    script = r'''
import asyncio, hashlib, json, os, subprocess, sys
from pathlib import Path
import mcp_server
import pipeline.security_template_workflow as workflow
root = Path(os.environ["PYTHONPATH"]).resolve()
assert Path(workflow.__file__).resolve().is_relative_to(root)
assert Path(mcp_server.__file__).resolve().is_relative_to(root)
Path("Target.java").write_text("class Target { public int get(int[] a, int i) { return a[i]; } }")
Path("report.json").write_text('[{"cwe":"CWE-125"}]')
before = {name: Path(name).read_bytes() for name in ("Target.java", "report.json")}
process = subprocess.run([str(root / "bin/formalspecgen"), "security-exploit", "report.json",
    "Target.java", "--json", "-"], capture_output=True, text=True, timeout=30)
assert process.returncode == 0, process.stderr
local = json.loads(process.stdout)["result"]
def validate(result):
    assert result["request_satisfied"] and result["claim"] == "NO_PROOF"
    assert not result["executed"] and not result["exploit_proven"]
    for entry in result["generated"]:
        assert hashlib.sha256(Path(entry["file"]).read_bytes()).hexdigest() == entry["sha256"]
        assert entry["file"] == result["publication"]["artifacts"][entry["publication_key"]]["path"]
validate(local)
async def transport():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    parameters = StdioServerParameters(command=sys.executable, args=["-c",
        "import mcp_server; mcp_server.create_server().run()"], cwd=str(Path.cwd()), env=dict(os.environ))
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            assert "security_exploit" in {tool.name for tool in (await session.list_tools()).tools}
            response = await session.call_tool("security_exploit", {
                "report_path":"report.json", "target":"Target.java", "result_export":"-"})
            assert not response.isError
            remote = response.structuredContent
            validate(remote)
            assert remote["workflow_result"]["request"] == local["workflow_result"]["request"]
            assert remote["input_manifest"] == local["input_manifest"]
            assert [e["sha256"] for e in remote["generated"]] == [e["sha256"] for e in local["generated"]]
if sys.argv[1] == "mcp":
    asyncio.run(asyncio.wait_for(transport(), timeout=45))
assert before == {name: Path(name).read_bytes() for name in before}
print("installed review-only templates passed")
'''
    checked = subprocess.run([sys.executable, "-c", script, interface], cwd=tmp_path,
        env=environment, capture_output=True, text=True, timeout=120)
    assert checked.returncode == 0, (checked.stdout + checked.stderr)[-6000:]
    assert "installed review-only templates passed" in checked.stdout


def test_installed_persistence_and_test_generation_interfaces(installed_wheel):
    """Actual stdio, HTTP fixture and CLI calls use installed modules outside source."""
    target, empty, environment = installed_wheel
    script = r'''
import asyncio, hashlib, json, os, subprocess, sys, threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from pipeline import db_model
import pipeline.database_workflow, pipeline.test_generation_workflow
for module in (db_model, pipeline.database_workflow, pipeline.test_generation_workflow):
    assert Path(module.__file__).resolve().is_relative_to(Path(os.environ['PYTHONPATH']).resolve())
model = db_model.example()
Path('persistence-model.json').write_text(json.dumps(model))
Path('Sample.java').write_text('public class Sample {}')
Path('sample.rs').write_text('pub fn value() {}')
Path('sample.c').write_text('void value(void) {}')
Path('sample.cpp').write_text('void value() {}')
Path('linked-model.json').symlink_to('persistence-model.json')
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert request['model'] == 'fixture'
        prompt = request['messages'][0]['content']
        if 'Rust' in prompt: content='```rust\n#[test] fn value_test() {}\n```'
        elif 'C++17' in prompt: content='```cpp\nint main() { return 0; }\n```'
        elif 'C11' in prompt: content='```c\nint main(void) { return 0; }\n```'
        else: content='```java\npublic class SampleTest {}\n```'
        body = json.dumps({'choices':[{'message':{'content':content},'finish_reason':'stop'}],
                           'model':'fixture','usage':{}}).encode()
        self.send_response(200); self.send_header('Content-Length',str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self,*args): pass
server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
thread = threading.Thread(target=server.serve_forever,daemon=True); thread.start()
env = dict(os.environ, OPENAI_BASE_URL=f'http://127.0.0.1:{server.server_port}/v1',
           OPENAI_MODEL='fixture', OPENAI_API_KEY='local', FORMALSPECGEN_MCP_STRICT_JAVA_ONLY='1')
def local(args):
    proc = subprocess.run([sys.executable,'-m','pipeline.cli',*args,'--json','-'],
                          env=env,capture_output=True,text=True,timeout=30)
    result = json.loads(proc.stdout)['result']
    assert proc.returncode == (0 if result['request_satisfied'] else 1),proc.stderr
    return result
async def run():
    params = StdioServerParameters(command=sys.executable,args=['-u','-m','mcp_server'],env=env)
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            await session.initialize()
            names = {t.name for t in (await session.list_tools()).tools}
            assert {'database_workflow','generate_tests'} <= names
            async def call(name,args):
                result = await session.call_tool(name,args)
                assert not result.isError,result
                return json.loads(result.content[0].text)
            for operation in ['example','design','validate','normalize','generate-schema','generate-tests','build']:
                args = {'operation':operation}
                argv = ['db',operation]
                if operation != 'example':
                    args['source']='persistence-model.json'; argv += ['persistence-model.json']
                remote = await call('database_workflow',args)
                assert remote['request_satisfied'] and remote['claim']=='NO_PROOF',remote
                assert local(argv) == {k:v for k,v in remote.items() if k!='mcp_admission'}
            for source in ['missing.json','linked-model.json','../outside.json']:
                remote = await call('database_workflow',{'operation':'design','source':source})
                assert not remote['request_satisfied'] and remote['claim']=='NO_PROOF'
            published = await call('database_workflow',{'operation':'build','source':'persistence-model.json','publish':True})
            assert published['request_satisfied'],published
            receipt = published['publication']['receipt']
            assert hashlib.sha256(Path(receipt['manifest_path']).read_bytes()).hexdigest()==receipt['manifest_sha256']
            for source,language in [('Sample.java','java'),('sample.rs','rust'),('sample.c','c'),('sample.cpp','cpp')]:
                args={'source':source,'language':language,'provider':'openai','model':'fixture'}
                remote=await call('generate_tests',args)
                assert remote['request_satisfied'] and not remote['result']['tests_executed'],remote
                argv=['test','generate',source,'--language',language,'--provider','openai','--model','fixture']
                assert local(argv)=={k:v for k,v in remote.items() if k!='mcp_admission'}
            rejected=await call('generate_tests',{'source':'sample.rs','language':'rust','provider':'openai','model':'unapproved'})
            assert not rejected['request_satisfied']
try:
    asyncio.run(run())
finally:
    server.shutdown(); server.server_close(); thread.join(timeout=5)
print('installed persistence and test-generation transport passed')
'''
    result = subprocess.run([sys.executable, "-c", script], cwd=empty, env=environment,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (result.stdout + result.stderr)[-6000:]
    assert "installed persistence and test-generation transport passed" in result.stdout


def test_installed_diagram_interfaces(installed_wheel):
    target,empty,environment=installed_wheel
    script=r'''
import asyncio,json,os,subprocess,sys
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
from pipeline import db_model,config
import pipeline.diagramming.workflow as workflow
assert Path(workflow.__file__).resolve().is_relative_to(Path(os.environ['PYTHONPATH']).resolve())
Path('diagram-model.json').write_text(json.dumps(db_model.example()))
Path('diagram-state.json').write_bytes(config.resource_path('domains','v2','inventory.json').read_bytes())
async def run():
 async with stdio_client(StdioServerParameters(command=sys.executable,args=['-u','-m','mcp_server'],env=os.environ.copy())) as (reader,writer):
  async with ClientSession(reader,writer) as session:
   await session.initialize()
   assert 'diagram_workflow' in {t.name for t in (await session.list_tools()).tools}
   for view,source in [('class','diagram-model.json'),('erd','diagram-model.json'),('state','diagram-state.json')]:
    async def call(args):
     result=await session.call_tool('diagram_workflow',args);assert not result.isError,result
     return json.loads(result.content[0].text)
    args={'operation':'generate','source':source,'view':view}
    remote=await call(args);assert remote['request_satisfied'],remote
    local=subprocess.run([sys.executable,'-m','pipeline.cli','diagram','generate',source,'--view',view,'--json','-'],capture_output=True,text=True,timeout=30)
    assert local.returncode==0,local.stderr
    assert json.loads(local.stdout)['result']=={k:v for k,v in remote.items() if k!='mcp_admission'}
    element=remote['result']['diagram']['nodes'][0]['id']
    assert (await call({**args,'operation':'trace','element':element,'expected_input_sha256':remote['result']['diagram']['input_sha256']}))['result']['trace']['captured_sources']
    assert (await call({**args,'operation':'validate'}))['request_satisfied']
    published=await call({**args,'publish':True});assert published['publication']['status']=='COMMITTED'
asyncio.run(run())
print('installed diagram interfaces passed')
'''
    result=subprocess.run([sys.executable,'-c',script],cwd=empty,env=environment,capture_output=True,text=True,timeout=120)
    assert result.returncode==0,(result.stdout+result.stderr)[-6000:]


def test_installed_requirements_rules_engineering_transport(installed_wheel):
    """Real installed MCP transport preserves three packages and connected views."""
    target,empty,environment=installed_wheel
    script=r'''
import asyncio,json,os,subprocess,sys,threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
from pipeline.requirements.example import example
import pipeline.requirements.workflow,pipeline.rules.workflow,pipeline.engineering_workflow
for module in (pipeline.requirements.workflow,pipeline.rules.workflow,pipeline.engineering_workflow):
 assert Path(module.__file__).resolve().is_relative_to(Path(os.environ['PYTHONPATH']).resolve())
class Handler(BaseHTTPRequestHandler):
 def do_POST(self):
  request=json.loads(self.rfile.read(int(self.headers['Content-Length'])));assert request['model']=='fixture'
  text=request['messages'][-1]['content'];value=example().model_dump(mode='json')
  for r in value['requirements']:r['source_refs']=[{'document_id':'DOC-INPUT','start':0,'end':len(text),'quote':text}]
  body=json.dumps({'choices':[{'message':{'content':json.dumps(value)},'finish_reason':'stop'}],'model':'fixture','usage':{}}).encode()
  self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*args):pass
server=ThreadingHTTPServer(('127.0.0.1',0),Handler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
env=dict(os.environ,OPENAI_BASE_URL=f'http://127.0.0.1:{server.server_port}/v1',OPENAI_MODEL='fixture',OPENAI_API_KEY='local',FORMALSPECGEN_MCP_STRICT_JAVA_ONLY='1')
Path('studio-brief.txt').write_text('Reserve available inventory.')
def local(argv):
 p=subprocess.run([sys.executable,'-m','pipeline.cli',*argv,'--json','-'],env=env,capture_output=True,text=True,timeout=30)
 assert p.returncode==0,p.stderr+p.stdout
 return json.loads(p.stdout)['result']
async def run():
 async with stdio_client(StdioServerParameters(command=sys.executable,args=['-u','-m','mcp_server'],env=env)) as (reader,writer):
  async with ClientSession(reader,writer) as session:
   await session.initialize();names={t.name for t in (await session.list_tools()).tools}
   assert {'requirements_workflow','rules_workflow','engineering_workflow'}<=names
   async def call(name,args,argv=None):
    response=await session.call_tool(name,args);assert not response.isError,response
    remote=json.loads(response.content[0].text);assert remote['claim']=='NO_PROOF'
    if argv:
     assert remote['request_satisfied'],remote
     assert local(argv)=={k:v for k,v in remote.items() if k!='mcp_admission'}
    return remote
   example_result=await call('requirements_workflow',{'operation':'example'},['requirements','example'])
   Path('studio-requirements.json').write_text(json.dumps(example_result['result']['catalogue']))
   for operation in ['validate','lint']:
    await call('requirements_workflow',{'operation':operation,'source':'studio-requirements.json'},['requirements',operation,'studio-requirements.json'])
   extracted=await call('requirements_workflow',{'operation':'extract','source':'studio-brief.txt','provider':'openai'},['requirements','extract','studio-brief.txt','--provider','openai'])
   assert all(r['origin']=='AI_PROPOSED' for r in extracted['result']['catalogue']['requirements'])
   table=await call('rules_workflow',{'operation':'example','catalogue':'studio-requirements.json'},['rules','example','--catalogue','studio-requirements.json'])
   Path('studio-rules.json').write_text(json.dumps(table['result']['table']))
   for operation in ['check','derive-tests']:
    await call('rules_workflow',{'operation':operation,'source':'studio-rules.json','catalogue':'studio-requirements.json'},['rules',operation,'studio-rules.json','--catalogue','studio-requirements.json'])
   for operation in ['tests','traceability','report']:
    result=await call('engineering_workflow',{'operation':operation,'source':'studio-requirements.json','rules':'studio-rules.json'},['engineering',operation,'studio-requirements.json','--rules','studio-rules.json'])
    assert not result['result']['tests_executed']
   for view in ['usecase','activity','sequence']:
    args={'operation':'generate','source':'studio-requirements.json','view':view};argv=['diagram','generate','studio-requirements.json','--view',view]
    if view!='usecase':args['use_case']='UC-RESERVE';argv+=['--use-case','UC-RESERVE']
    await call('diagram_workflow',args,argv)
   assert not (await call('rules_workflow',{'operation':'check','source':'studio-rules.json','catalogue':'studio-requirements.json','max_cases':1}))['request_satisfied']
   published=await call('engineering_workflow',{'operation':'report','source':'studio-requirements.json','publish':True})
   assert published['publication']['status']=='COMMITTED'
   for name in ['requirements_workflow','rules_workflow','engineering_workflow']:
    assert not (await call(name,{'operation':'validate' if name=='requirements_workflow' else 'check' if name=='rules_workflow' else 'report','source':'../outside.json'}))['request_satisfied']
try:asyncio.run(run())
finally:server.shutdown();server.server_close();thread.join(timeout=5)
print('installed requirements, rules and engineering transport passed')
'''
    result=subprocess.run([sys.executable,'-c',script],cwd=empty,env=environment,capture_output=True,text=True,timeout=180)
    assert result.returncode==0,(result.stdout+result.stderr)[-8000:]


def test_installed_language_bound_judge_discovery(installed_wheel):
    """Read-only installed CLI/MCP discovery cannot qualify proposed languages."""
    target,empty,environment=installed_wheel
    script=r'''
import asyncio,json,os,subprocess,sys
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
import pipeline.judge_profiles as registry
from pipeline.profile_policy import decide_profile_result
assert Path(registry.__file__).resolve().is_relative_to(Path(os.environ['PYTHONPATH']).resolve())
assert Path(sys.modules['pipeline.profile_policy'].__file__).resolve().is_relative_to(Path(os.environ['PYTHONPATH']).resolve())
before=set(Path.cwd().iterdir())
local=subprocess.run([sys.executable,'-m','pipeline.cli','capabilities','verify','--json','-'],capture_output=True,text=True,timeout=30)
assert local.returncode==0,local.stderr
local=json.loads(local.stdout)['result']
async def run():
 async with stdio_client(StdioServerParameters(command=sys.executable,args=['-u','-m','mcp_server'],env=os.environ.copy())) as (reader,writer):
  async with ClientSession(reader,writer) as session:
   await session.initialize()
   response=await session.call_tool('describe_capabilities',{'name':'verify'})
   assert not response.isError,response
   remote=json.loads(response.content[0].text)
   assert local=={k:v for k,v in remote.items() if k!='mcp_admission'}
   assert remote['mcp_admission']['granted_effects']==[]
   catalogue=remote['judge_registry'];assert catalogue==registry.registry_document()
   assert catalogue['profile_count']==29 and not catalogue['candidate_policy_qualified']
   for profile in catalogue['profiles']:
    assert profile['readiness']=='NOT_ASSESSED' and not profile['invocation_authorized']
    if profile['decision_policy_schema']==2:
     assert profile['maximum_claim']=='NO_PROOF' and profile['implementation']=='NOT_IMPLEMENTED'
     result=decide_profile_result({'status':'VERIFIED','exit_code':0,'obligations_complete':True},language=profile['language'],backend=profile['backend'],mode=profile['mode'])
     assert result['claim']=='NO_PROOF' and not result['request_satisfied']
asyncio.run(run())
assert set(Path.cwd().iterdir())==before
print('installed judge discovery and language binding passed')
'''
    result=subprocess.run([sys.executable,'-c',script],cwd=empty,env=environment,capture_output=True,text=True,timeout=90)
    assert result.returncode==0,(result.stdout+result.stderr)[-6000:]


def test_installed_pari_projection_interfaces(installed_wheel):
    """Real installed transport; no private engine is bundled or inferred as ready."""
    target,empty,environment=installed_wheel
    script=r'''
import asyncio,json,os,subprocess,sys
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
import pipeline.pari_scope.workflow as workflow
import pipeline.pari_scope.execution as execution
assert Path(workflow.__file__).resolve().is_relative_to(Path(os.environ['PYTHONPATH']).resolve())
assert Path(execution.__file__).with_name('dispatcher.cjs').is_file()
assert not any(p.name in ('pari.cjs','node') for p in Path(os.environ['PYTHONPATH']).rglob('*') if p.is_file())
env={k:v for k,v in os.environ.items() if k not in ('FORMALSPECGEN_PARI_ENGINE','FORMALSPECGEN_PARI_NODE','FORMALSPECGEN_CONSUMER_NODE','NODE_OPTIONS','NODE_PATH')}
def local(args):
 p=subprocess.run([sys.executable,'-m','pipeline.cli',*args,'--json','-'],env=env,capture_output=True,text=True,timeout=30)
 result=json.loads(p.stdout)['result'];assert p.returncode==(0 if result['request_satisfied'] else 1),p.stderr
 return result
async def run():
 async with stdio_client(StdioServerParameters(command=sys.executable,args=['-u','-m','mcp_server'],env=env)) as (reader,writer):
  async with ClientSession(reader,writer) as session:
   await session.initialize()
   tools=(await session.list_tools()).tools;tool=next(t for t in tools if t.name=='analyse_projection')
   assert set(tool.inputSchema['properties'])=={'operation','source','publish','expected_input_sha256','consumer','expected_consumer_sha256'}
   async def call(args):
    response=await session.call_tool('analyse_projection',args);assert not response.isError,response
    return json.loads(response.content[0].text)
   example=await call({'operation':'example'});assert example['request_satisfied'] and example['claim']=='NO_PROOF'
   assert local(['reason','example'])=={k:v for k,v in example.items() if k!='mcp_admission'}
   Path('projection.json').write_text(json.dumps(example['result']['model']))
   validated=await call({'operation':'validate','source':'projection.json'})
   assert local(['reason','validate','projection.json'])=={k:v for k,v in validated.items() if k!='mcp_admission'}
   assert validated['result']['execution'] is None and not validated['result']['invocation_authorized']
   from pipeline.rules.example import example as rules_example
   import hashlib
   table=json.dumps(rules_example().model_dump(mode='json')).encode()
   Path('rules.json').write_bytes(table)
   spec={'schema_version':'formalspecgen-rules-projection-v1','question':'Reserve?',
         'table':{'path':'rules.json','sha256':hashlib.sha256(table).hexdigest()},'outcome':'ACTION-reserve',
         'predicates':[{'name':'Authenticated','condition':{'field':'authenticated','operator':'eq','value':True}}],
         'allowed':[]}
   Path('rules-spec.json').write_text(json.dumps(spec))
   prepared=await call({'operation':'prepare','source':'rules-spec.json','publish':True})
   assert prepared['request_satisfied'] and prepared['status']=='PROJECTION_PREPARED',prepared
   assert not prepared['result']['pari_executed'] and 'external_execution' not in prepared['mcp_admission']['granted_effects']
   counterpart=local(['reason','prepare','rules-spec.json','--publish'])
   assert counterpart['result']==prepared['result']
   following=prepared['next_request']['arguments']
   assert following['expected_input_sha256']==hashlib.sha256(Path(following['source']).read_bytes()).hexdigest()
   accepted=await call({**following,'operation':'validate','publish':False})
   assert accepted['request_satisfied'] and accepted['result']['execution'] is None
   rejected=await call(following)
   assert not rejected['request_satisfied'] and rejected['status']=='TOOL_UNAVAILABLE'
   full_spec={**spec,'schema_version':'formalspecgen-rules-action-projection-v1'}
   full_spec.pop('outcome')
   Path('full-spec.json').write_text(json.dumps(full_spec))
   full=await call({'operation':'check-actions','source':'full-spec.json','publish':True})
   assert full['request_satisfied'] and full['status']=='ACTION_PROJECTION_ANALYSED',full
   assert not full['result']['pari_executed'] and full['result']['analysis']['finding']=='INFORMATION_LOSS'
   assert full['result']['counterexample'] and full['result']['execution'] is None
   assert 'external_execution' not in full['mcp_admission']['granted_effects']
   assert local(['reason','check-actions','full-spec.json','--publish'])['result']==full['result']
   assert Path(workflow.__file__).with_name('consumer_driver.cjs').is_file()
   consumer_spec={**full_spec,'predicates':[
     {'name':'Authenticated','condition':{'field':'authenticated','operator':'eq','value':True}},
     {'name':'Positive','condition':{'field':'quantity','operator':'gt','value':0}},
     {'name':'Enough','condition':{'field':'quantity','operator':'le','other_field':'stock'}}],
     'allowed':['Authenticated','Positive','Enough']}
   Path('consumer-spec.json').write_text(json.dumps(consumer_spec))
   generated=await call({'operation':'generate-consumer','source':'consumer-spec.json','publish':True})
   assert generated['status']=='CONSUMER_GENERATED' and generated['request_satisfied'],generated
   assert generated['result']['execution'] is None and not generated['receipt']['tests_executed']
   assert local(['reason','generate-consumer','consumer-spec.json','--publish'])['result']==generated['result']
   unexecuted=await call(generated['next_request']['arguments'])
   assert unexecuted['status']=='TOOL_UNAVAILABLE' and not unexecuted['request_satisfied'],unexecuted
   assert unexecuted['result']['outputs_match'] is None and not unexecuted['receipt']['tests_executed']
   missing=await call({'operation':'project','source':'projection.json','publish':True})
   assert not missing['request_satisfied'] and missing['claim']=='NO_PROOF' and missing['status']=='TOOL_UNAVAILABLE'
   assert missing['publication']['status']=='COMMITTED'
   for args in [{'operation':'project','source':'projection.json'}, {'operation':'validate','source':'../escape.json'},
                {'operation':'validate','source':'projection.json','expected_input_sha256':'0'*64}]:
    assert not (await call(args))['request_satisfied']
   Path('duplicate.json').write_text('{"input":{},"canAct":true,"canAct":false}')
   rejected=await call({'operation':'replay','source':'duplicate.json','publish':True})
   assert not rejected['request_satisfied'] and 'Duplicate JSON' in rejected['message']
asyncio.run(run())
print('installed projection interfaces passed without private engine assets')
'''
    result=subprocess.run([sys.executable,'-c',script],cwd=empty,env=environment,capture_output=True,text=True,timeout=120)
    assert result.returncode==0,(result.stdout+result.stderr)[-7000:]
