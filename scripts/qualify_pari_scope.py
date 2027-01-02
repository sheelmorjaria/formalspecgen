# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Offline replay of scoped Pari observations; does not authenticate their origin."""

from __future__ import annotations

import argparse
import base64
import anyio
import mcp_server
from dataclasses import asdict
import json
from pathlib import Path
import subprocess

from pipeline import db_model
from pipeline.bounded_inputs import CaptureBudget, capture, input_directory, input_path
from pipeline.generation_workflows import encoded, sha256
from pipeline.mcp_policy import authorize_mcp_invocation
from pipeline.pari_scope.execution import ENGINE_SHA256, NODE_SHA256, POLICY
from pipeline.pari_scope.models import PROFILE, ProjectionDocument, ScopeInput, example
from pipeline.pari_scope.reference import check_audit, summary
from pipeline.workflow_contracts import WorkflowContext

PAIRS = {
    "hidden",
    "restored",
    "weighted",
    "empty",
    "sparse",
    "maximum",
    "replay",
    "key-order",
}
CASES = {(interface, name) for interface in ("cli", "mcp") for name in PAIRS} | {
    ("mcp", "duplicate-json"),
    ("mcp", "stale-source"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def same(actual, expected, message):
    require(encoded(actual) == encoded(expected), message)


class Bundle:
    """Descriptor-based reads: never follow paths recorded by the original runner."""

    def __init__(self, root):
        self.context = WorkflowContext.for_cli(
            ("workspace_read",), workspace_root=Path(root).absolute()
        )
        self.budget = CaptureBudget(32 * 1024**2, 256)

    def read(self, name):
        require(
            isinstance(name, str) and not Path(name).is_absolute(), "unsafe bundle path"
        )
        _, relative = input_path(name, self.context)
        with input_directory(relative, self.context) as directory:
            return capture(relative.name, directory, self.context, self.budget)


def generator_files():
    root = Path(__file__).resolve().parents[1] / "pipeline"
    modules = (
        "pari_scope/models.py",
        "pari_scope/reference.py",
        "pari_scope/execution.py",
        "pari_scope/workflow.py",
        "pari_scope/dispatcher.cjs",
        "generation_workflows.py",
    )
    return {p: sha256((root / p).read_bytes()) for p in modules}


def check_case(case, bundle, *, expected_request=None):
    interface, name = case["interface"], case["name"]
    require((interface, name) in CASES, "unexpected case")
    result = case["result"]
    require(result["claim"] == "NO_PROOF", "claim upgraded")
    if name in {"duplicate-json", "stale-source"}:
        require(
            result["status"] == "GENERATION_FAILED"
            and result["request_satisfied"] is False,
            "negative input accepted",
        )
        require(not case["artifacts"], "negative input published artifacts")
        require(
            ("Duplicate JSON" if name == "duplicate-json" else "input changed")
            in result["message"],
            "wrong negative-input failure",
        )
        return None
    satisfied = name not in {"empty", "key-order"}
    status = (
        "NO_CASES"
        if name == "empty"
        else "EXECUTION_FAILED"
        if name == "key-order"
        else ("AUDIT_REPLAYED" if name == "replay" else "PROJECTION_ANALYSED")
    )
    require(
        result["status"] == status and result["request_satisfied"] is satisfied,
        "outcome mismatch",
    )
    request = result["request"]
    operation = "replay" if name in {"replay", "key-order"} else "project"
    same(
        request,
        expected_request
        or {
            "operation": operation,
            "source": {"replay": "audit.json", "key-order": "sorted.json"}.get(
                name, name + ".json"
            ),
            "publish": True,
            "expected_input_sha256": None,
        },
        "request mismatch",
    )
    payload = result["result"]
    require(
        payload["profile"] == PROFILE and payload["claim"] == "NO_PROOF",
        "profile/claim mismatch",
    )
    for field in (
        "invocation_authorized",
        "review_authenticated",
        "source_refinement_proved",
        "tests_executed",
    ):
        require(payload[field] is False, "authority or assurance upgraded")
    require(
        payload["engine"]["sha256"] == ENGINE_SHA256
        and payload["runtime"]["sha256"] == NODE_SHA256,
        "asset identity mismatch",
    )
    publication = result["publication"]
    require(publication["status"] == "COMMITTED", "publication missing")
    records = publication["artifacts"]
    expected_keys = {interface + "-" + name + "/" + key for key in records}
    require(set(case["artifacts"]) == expected_keys, "artifact inventory mismatch")
    files = {}
    for key, record in records.items():
        content = bundle.read(interface + "-" + name + "/" + key)
        require(
            len(content) == record["size"]
            and sha256(content)
            == record["sha256"]
            == case["artifacts"][interface + "-" + name + "/" + key],
            "artifact digest mismatch",
        )
        leaf = Path(key).name
        require(leaf not in files, "ambiguous artifact")
        files[leaf] = content
    allowed = {
        "001-proof.json",
        "run.json",
        "manifest.json",
        "captured-input",
        "generated.json",
        "generation-receipt.json",
    } | (set() if name == "key-order" else {"pari-audit.json", "engine-input.json"})
    require(set(files) == allowed, "unexpected/missing artifact bytes")
    same(db_model.decode(files["generated.json"]), payload, "published result differs")
    receipt = result["receipt"]
    same(db_model.decode(files["generation-receipt.json"]), receipt, "receipt differs")
    require(
        receipt["output_sha256"] == sha256(files["generated.json"])
        and receipt["request_sha256"] == sha256(encoded(request)),
        "receipt output/request mismatch",
    )
    require(
        receipt["claim"] == "NO_PROOF"
        and receipt["tests_executed"] is False
        and receipt["review_authenticated"] is False,
        "receipt assurance upgraded",
    )
    require(
        receipt["input"]
        == {
            "path": request["source"],
            "size": len(files["captured-input"]),
            "sha256": sha256(files["captured-input"]),
        },
        "captured input mismatch",
    )
    source_root = Path(__file__).resolve().parents[1] / "pipeline"
    same(
        receipt["generator_files"],
        generator_files(),
        "implementation identity mismatch",
    )
    observation = payload["execution"]
    require(type(observation["exit_code"]) is int, "malformed exit status")
    require(
        observation["tool"] == "pari-scope19" and observation["readonly_paths"] == [],
        "execution identity mismatch",
    )
    same(
        observation["command"],
        [
            "/input/node",
            "--permission",
            "--allow-fs-read=/input",
            "--max-old-space-size=128",
            "/input/dispatcher.cjs",
            operation,
        ],
        "command mismatch",
    )
    same(observation["requested_policy"], asdict(POLICY), "requested policy mismatch")
    same(observation["enforced_policy"], asdict(POLICY), "enforced policy mismatch")
    require(
        observation["policy_compliance"] == "ENFORCED"
        and observation["timed_out"] is False
        and observation["output_truncated"] is False,
        "isolation not completed",
    )
    snapshots = observation["snapshot_files"]
    require(
        len(snapshots) == 5
        and {r["path"] for r in snapshots}
        == {"captured-source.json", "data.json", "dispatcher.cjs", "pari.cjs", "node"},
        "snapshot inventory mismatch",
    )
    require(
        sha256(encoded(snapshots)) == observation["snapshot_manifest_sha256"],
        "snapshot manifest mismatch",
    )
    by_name = {r["path"]: r for r in snapshots}
    for path, digest, size in [
        ("pari.cjs", ENGINE_SHA256, 1195231),
        ("node", NODE_SHA256, 126595440),
    ]:
        require(
            by_name[path] == {"path": path, "sha256": digest, "size": size},
            "snapshot asset mismatch",
        )
    for path, content in [
        ("captured-source.json", files["captured-input"]),
        ("dispatcher.cjs", (source_root / "pari_scope/dispatcher.cjs").read_bytes()),
    ]:
        require(
            by_name[path]
            == {"path": path, "sha256": sha256(content), "size": len(content)},
            "snapshot capture mismatch",
        )
    normalized = (
        files["captured-input"]
        if operation == "replay"
        else encoded(
            ProjectionDocument.model_validate(
                db_model.decode(files["captured-input"])
            ).engine_input()
        )
    )
    require(
        by_name["data.json"]
        == {"path": "data.json", "sha256": sha256(normalized), "size": len(normalized)},
        "normalized execution input mismatch",
    )
    if name == "key-order":
        require(
            observation["status"] == "TOOL_FAILED" and observation["exit_code"] == 1,
            "replay rejection not observed",
        )
        require(
            "analysis" not in payload and "audit" not in payload,
            "rejected replay has analysis",
        )
    else:
        require(
            observation["status"] == "COMPLETED" and observation["exit_code"] == 0,
            "execution unsuccessful",
        )
        require(
            observation["output"].encode() == files["pari-audit.json"],
            "stdout/audit mismatch",
        )
        model = (
            ScopeInput.model_validate(db_model.decode(normalized)["input"])
            if operation == "replay"
            else (
                ProjectionDocument.model_validate(
                    db_model.decode(files["captured-input"])
                )
            )
        )
        audit = check_audit(db_model.decode(files["pari-audit.json"]), model)
        same(
            payload["analysis"],
            summary(audit),
            "analysis differs from independent reference",
        )
        same(
            payload["audit"],
            {
                "sha256": sha256(files["pari-audit.json"]),
                "bytes": len(files["pari-audit.json"]),
                "artifact": "pari-audit.json",
                "key_order_preserved": True,
            },
            "audit binding mismatch",
        )
        require(
            files["engine-input.json"] == normalized, "retained engine input mismatch"
        )
    manifest = db_model.decode(files["manifest.json"])
    require(
        manifest["schema"] == "formalspecgen-evidence-manifest-v1"
        and manifest["publication_guarantee"] == "application-write-once",
        "manifest schema mismatch",
    )
    require(
        len(manifest["artifacts"]) == 2
        and {r["path"] for r in manifest["artifacts"]}
        == {"run.json", "001-proof.json"},
        "ledger inventory mismatch",
    )
    terminal = manifest["terminal"]
    same(terminal["workflow_request"], request, "terminal request mismatch")
    same(terminal["semantic_bindings"], receipt, "terminal receipt mismatch")
    same(terminal["execution_stages"], [observation], "terminal observation mismatch")
    require(
        terminal["final_status"] == status
        and terminal["request_satisfied"] is satisfied
        and terminal["claim"] == "NO_PROOF"
        and terminal["workflow"] == "pari-scope19",
        "terminal outcome mismatch",
    )
    same(terminal["inputs"], {"captured": receipt["input"]}, "terminal input mismatch")
    same(
        terminal["claim_limits"],
        {"proof": False, "tests_executed": False},
        "claim limits mismatch",
    )
    proof = db_model.decode(files["001-proof.json"])
    same(
        proof["evidence"],
        {
            "inputs": terminal["inputs"],
            "stages": [observation],
            "semantic_bindings": receipt,
            "claim_limits": terminal["claim_limits"],
            "stage_output_sha256": [sha256(observation["output"].encode())],
        },
        "proof evidence mismatch",
    )
    require(
        proof["claim"] == "NO_PROOF" and proof["status"] == status,
        "proof outcome mismatch",
    )
    same(proof["details"]["workflow_request"], request, "proof request mismatch")
    require(
        proof["state"] == "PROOF"
        and proof["sequence"] == 1
        and proof["details"]["stage_count"] == 1
        and proof["details"]["workflow"] == "pari-scope19",
        "proof stage identity mismatch",
    )
    require(
        proof["previous_artifact_sha256"] == sha256(files["run.json"]),
        "ledger chain mismatch",
    )
    for record in manifest["artifacts"]:
        require(
            record["path"] in {"run.json", "001-proof.json"},
            "unexpected ledger artifact",
        )
        content = files[record["path"]]
        require(
            record["sha256"] == sha256(content) and record["size"] == len(content),
            "ledger binding mismatch",
        )
    publication_receipt = publication["receipt"]
    require(
        publication_receipt["manifest_sha256"] == sha256(files["manifest.json"])
        and publication_receipt["manifest_size"] == len(files["manifest.json"]),
        "manifest receipt mismatch",
    )
    require(
        manifest["run_id"]
        == proof["run_id"]
        == db_model.decode(files["run.json"])["run_id"]
        == publication_receipt["run_id"],
        "run identity mismatch",
    )
    if interface == "mcp":
        admission = authorize_mcp_invocation(
            "analyse_projection",
            mode=operation,
            language="projection",
            backend="pari-scope19",
            effects=(
                "workspace_read",
                "external_execution",
                "workspace_write_new",
                "evidence_publication",
            ),
        ).summary()
        same(result["mcp_admission"], admission, "MCP admission mismatch")
        same(terminal["mcp_admission"], admission, "terminal admission mismatch")
        same(proof["details"]["mcp_admission"], admission, "proof admission mismatch")
    return files


def check_transport(record):
    tools = {
        t.name: t.inputSchema for t in anyio.run(mcp_server.create_server().list_tools)
    }
    same(
        record["schemas"],
        {"analyse_projection": tools["analyse_projection"]},
        "observed tool schema mismatch",
    )
    python, server = Path(record["installed_python"]), Path(record["installed_server"])
    require(
        python.is_absolute()
        and server.is_absolute()
        and server.is_relative_to(python.parent.parent),
        "installed transport paths missing",
    )
    inputs = {}
    for name, binding in record["inputs"].items():
        require(
            Path(name).name == name and name.endswith(".json"),
            "unexpected fixture path",
        )
        content = base64.b64decode(binding["base64"], validate=True)
        require(sha256(content) == binding["sha256"], "fixture digest mismatch")
        inputs[name] = content
    require(
        set(inputs)
        == {
            "hidden.json",
            "restored.json",
            "weighted.json",
            "empty.json",
            "sparse.json",
            "maximum.json",
            "audit.json",
            "sorted.json",
            "duplicate.json",
        },
        "fixture inventory mismatch",
    )
    hidden = example().model_dump(mode="json")
    expected = {
        "hidden": hidden,
        "restored": {**hidden, "allowed": hidden["operators"]},
        "weighted": {**hidden, "weights": list(range(1, 9))},
        "empty": {
            **hidden,
            "operators": [],
            "allowed": [],
            "worlds": [],
            "weights": None,
        },
        "sparse": {
            **hidden,
            "operators": ["A", "B", "C"],
            "allowed": [],
            "worlds": [
                {"id": "Zero", "bits": "000", "target": 0},
                {"id": "Left", "bits": "110", "target": 1},
                {"id": "Right", "bits": "101", "target": 1},
            ],
        },
        "maximum": {
            **hidden,
            "operators": ["V" + str(i) for i in range(8)],
            "allowed": [],
            "weights": [1000000] * 256,
            "worlds": [
                {
                    "id": "W" + str(i),
                    "bits": format(i, "08b"),
                    "target": format(i, "08b").count("1") % 2,
                }
                for i in range(256)
            ],
        },
    }
    for name, value in expected.items():
        same(
            db_model.decode(inputs[name + ".json"]),
            value,
            "declared fixture semantics differ",
        )
    require(
        inputs["sorted.json"] == encoded(db_model.decode(inputs["audit.json"])),
        "sorted replay fixture mismatch",
    )
    require(
        inputs["duplicate.json"] == inputs["audit.json"][:-1] + b',"n":8}',
        "duplicate replay fixture mismatch",
    )
    for case in record["cases"]:
        call = case["invocation"]
        result = case["result"]
        name = case["name"]
        source = {
            "replay": "audit.json",
            "key-order": "sorted.json",
            "duplicate-json": "duplicate.json",
            "stale-source": "hidden.json",
        }.get(name, name + ".json")
        operation = (
            "replay" if name in {"replay", "key-order", "duplicate-json"} else "project"
        )
        arguments = {"operation": operation, "source": source, "publish": True}
        if name == "stale-source":
            arguments["expected_input_sha256"] = "0" * 64
        if case["interface"] == "mcp":
            same(
                call,
                {"tool": "analyse_projection", "arguments": arguments},
                "actual MCP arguments differ",
            )
        else:
            same(
                call["command"],
                [
                    str(python),
                    "-I",
                    "-m",
                    "pipeline.cli",
                    "reason",
                    operation,
                    source,
                    "--publish",
                    "--json",
                    "-",
                ],
                "actual CLI arguments differ",
            )
            require(
                call["exit_code"] == (0 if result["request_satisfied"] else 1),
                "CLI exit outcome differs",
            )
            same(call["response"]["result"], result, "CLI response differs")
        if name not in {"duplicate-json", "stale-source"}:
            require(
                result["receipt"]["input"]["sha256"] == sha256(inputs[source]),
                "invocation input differs",
            )
    return inputs


def evaluate(directory, *, revision, tree):
    bundle = Bundle(directory)
    raw = bundle.read("acceptance.json")
    record = db_model.decode(raw)
    require(
        record["schema"] == "formalspecgen-pari-scope19-acceptance-v2",
        "acceptance schema mismatch",
    )
    require(
        record["revision"] == revision
        and record["tree"] == tree
        and record["working_tree_clean"] is True,
        "revision/tree/cleanliness mismatch",
    )
    require(record["claim"] == "NO_PROOF", "acceptance claim upgraded")
    cases = record["cases"]
    require(
        len(cases) == len(CASES)
        and {(c["interface"], c["name"]) for c in cases} == CASES,
        "missing or duplicate cases",
    )
    inputs = check_transport(record)
    checked = {(c["interface"], c["name"]): check_case(c, bundle) for c in cases}
    for name in PAIRS:
        left, right = checked["cli", name], checked["mcp", name]
        if name != "key-order":
            same(
                db_model.decode(left["generated.json"])["analysis"],
                db_model.decode(right["generated.json"])["analysis"],
                "CLI/MCP analysis differs",
            )
            require(
                left["pari-audit.json"] == right["pari-audit.json"],
                "CLI/MCP audit differs",
            )
    hidden = checked["mcp", "hidden"]["pari-audit.json"]
    require(
        hidden == inputs["audit.json"],
        "replayed input not bound to actual transport result",
    )
    for interface in ("cli", "mcp"):
        require(
            checked[interface, "replay"]["captured-input"] == hidden,
            "raw replay input differs",
        )
        require(
            checked[interface, "key-order"]["captured-input"]
            == encoded(db_model.decode(hidden)),
            "key-order negative case differs",
        )
    return {
        "schema": "formalspecgen-pari-scope19-replay-v1",
        "revision": revision,
        "tree": tree,
        "status": "REPLAY_MATCHED",
        "cases": len(cases),
        "acceptance_sha256": sha256(raw),
        "profile": PROFILE,
        "claim": "NO_PROOF",
        "whole_command_parity_complete": False,
        "origin_authentication": "NOT_ASSESSED",
        "scope": "declared finite Scope19 transport observations",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(
        not subprocess.check_output(
            ["git", "status", "--porcelain"], text=True
        ).strip(),
        "replay requires a clean committed revision",
    )
    report = evaluate(
        args.evidence,
        revision=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True
        ).strip(),
        tree=subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], text=True
        ).strip(),
    )
    args.output.write_bytes(encoded(report) + b"\n")
    print(json.dumps({"status": report["status"], "cases": report["cases"]}))


if __name__ == "__main__":
    main()
