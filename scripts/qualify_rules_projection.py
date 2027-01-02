# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Replay the declared inventory-to-projection fixture, not a software proof."""

import argparse
import base64
import json
from pathlib import Path
import subprocess

import anyio
import mcp_server
from pipeline import db_model
from pipeline.generation_workflows import encoded, sha256
from pipeline.mcp_policy import authorize_mcp_invocation
from pipeline.pari_scope.rules_projection import Specification, derive
from pipeline.pari_scope.workflow import ProjectionRequest
from pipeline.rules.models import parse
from scripts.qualify_pari_scope import Bundle, check_case, require, same


def publication(
    bundle,
    record,
    prefix,
    *,
    expected_workflow="rules-projection",
    expected_status="PROJECTION_PREPARED",
    expected_satisfied=True,
    additional_files=None,
    generator_modules=None,
    expected_stages=None,
    expected_tests_executed=False,
    nested_files=False,
    captured_input_required=True,
):
    stages = [] if expected_stages is None else expected_stages
    result = record["result"]
    publication = result["publication"]
    require(publication["status"] == "COMMITTED", "preparation not published")
    require(
        set(record["artifacts"])
        == {prefix + "/" + key for key in publication["artifacts"]},
        "preparation inventory mismatch",
    )
    files = {}
    for key, binding in publication["artifacts"].items():
        raw = bundle.read(prefix + "/" + key)
        require(
            sha256(raw) == binding["sha256"] == record["artifacts"][prefix + "/" + key]
            and len(raw) == binding["size"],
            "preparation artifact mismatch",
        )
        name = Path(*Path(key).parts[2:]).as_posix() if nested_files else Path(key).name
        require(name not in files, "duplicate preparation artifact")
        files[name] = raw
    require(
        set(files)
        == {
            "manifest.json",
            "run.json",
            "001-proof.json",
            "generated.json",
            "generation-receipt.json",
        }
        | ({"captured-input"} if captured_input_required else set())
        | set(
            additional_files
            if additional_files is not None
            else ("projection.json", "source-table.json")
        ),
        "unexpected preparation artifacts",
    )
    same(
        db_model.decode(files["generated.json"]),
        result["result"],
        "preparation payload differs",
    )
    receipt = result["receipt"]
    same(
        db_model.decode(files["generation-receipt.json"]),
        receipt,
        "preparation receipt differs",
    )
    require(
        receipt["output_sha256"] == sha256(files["generated.json"])
        and receipt["request_sha256"] == sha256(encoded(result["request"])),
        "preparation request/output differs",
    )
    require(
        receipt["workflow"] == expected_workflow
        and receipt["claim"] == "NO_PROOF"
        and receipt["tests_executed"] is expected_tests_executed
        and receipt["review_authenticated"] is False,
        "preparation claim differs",
    )
    modules = generator_modules or (
        "pari_scope/rules_projection.py",
        "pari_scope/models.py",
        "pari_scope/workflow.py",
        "rules/models.py",
        "rules/analysis.py",
        "rules/workflow.py",
        "requirements/models.py",
        "db_model.py",
        "bounded_inputs.py",
        "generation_workflows.py",
    )
    source = Path(__file__).resolve().parents[1] / "pipeline"
    same(
        receipt["generator_files"],
        {p: sha256((source / p).read_bytes()) for p in modules},
        "preparation implementation differs",
    )
    manifest = db_model.decode(files["manifest.json"])
    terminal = manifest["terminal"]
    proof = db_model.decode(files["001-proof.json"])
    require(
        manifest["schema"] == "formalspecgen-evidence-manifest-v1"
        and manifest["publication_guarantee"] == "application-write-once",
        "manifest schema differs",
    )
    require(
        len(manifest["artifacts"]) == 2
        and {r["path"] for r in manifest["artifacts"]}
        == {"run.json", "001-proof.json"},
        "preparation ledger inventory differs",
    )
    for r in manifest["artifacts"]:
        require(
            r["sha256"] == sha256(files[r["path"]])
            and r["size"] == len(files[r["path"]]),
            "preparation ledger digest differs",
        )
    for field, value in {
        "final_status": expected_status,
        "request_satisfied": expected_satisfied,
        "claim": "NO_PROOF",
        "workflow": expected_workflow,
        "workflow_request": result["request"],
        "execution_stages": stages,
        "inputs": {"captured": receipt["input"]},
        "semantic_bindings": receipt,
        "claim_limits": {"proof": False, "tests_executed": expected_tests_executed},
    }.items():
        same(terminal[field], value, "preparation terminal differs: " + field)
    same(
        proof["evidence"],
        {
            "inputs": terminal["inputs"],
            "stages": stages,
            "stage_output_sha256": [
                sha256(str(s.get("output", "")).encode("utf-8")) for s in stages
            ],
            "semantic_bindings": receipt,
            "claim_limits": terminal["claim_limits"],
        },
        "preparation ledger semantics differ",
    )
    require(
        proof["claim"] == "NO_PROOF"
        and proof["status"] == expected_status
        and proof["state"] == "PROOF"
        and proof["sequence"] == 1,
        "preparation proof state differs",
    )
    same(
        proof["details"]["workflow_request"],
        result["request"],
        "preparation proof request differs",
    )
    require(
        proof["details"]["workflow"] == expected_workflow
        and proof["details"]["stage_count"] == len(stages),
        "preparation stages differ",
    )
    require(
        proof["previous_artifact_sha256"] == sha256(files["run.json"]),
        "preparation ledger chain differs",
    )
    pub = publication["receipt"]
    require(
        pub["manifest_sha256"] == sha256(files["manifest.json"])
        and pub["manifest_size"] == len(files["manifest.json"]),
        "preparation manifest receipt differs",
    )
    require(
        pub["run_id"]
        == manifest["run_id"]
        == proof["run_id"]
        == db_model.decode(files["run.json"])["run_id"],
        "preparation run differs",
    )
    return files


def call_binding(record, interface, python, arguments):
    call = record["invocation"]
    if interface == "mcp":
        same(
            call,
            {"tool": "analyse_projection", "arguments": arguments},
            "MCP call differs",
        )
    else:
        command = [
            python,
            "-I",
            "-m",
            "pipeline.cli",
            "reason",
            arguments["operation"],
            arguments["source"],
            "--publish",
            "--json",
            "-",
        ]
        if arguments.get("expected_input_sha256"):
            command += ["--expected-input-sha256", arguments["expected_input_sha256"]]
        same(call["command"], command, "CLI call differs")
        require(
            type(call["exit_code"]) is int and call["exit_code"] == 0,
            "CLI outcome differs",
        )
        same(call["response"]["result"], record["result"], "CLI response differs")


def evaluate(directory, *, revision, tree):
    bundle = Bundle(directory)
    raw = bundle.read("acceptance.json")
    record = db_model.decode(raw)
    require(
        record["schema"] == "formalspecgen-rules-projection-acceptance-v1",
        "unsupported handoff schema",
    )
    require(
        record["revision"] == revision
        and record["tree"] == tree
        and record["working_tree_clean"] is True,
        "handoff revision/tree differs",
    )
    cases = record["cases"]
    require(
        len(cases) == 4
        and {(c["interface"], c["name"]) for c in cases}
        == {(i, n) for i in ("cli", "mcp") for n in ("hidden", "restored")},
        "handoff cases missing or duplicate",
    )
    tools = {
        t.name: t.inputSchema for t in anyio.run(mcp_server.create_server().list_tools)
    }
    same(
        record["schemas"],
        {"analyse_projection": tools["analyse_projection"]},
        "handoff schema differs",
    )
    python = Path(record["installed_python"])
    server = Path(record["installed_server"])
    require(
        python.is_absolute() and server.is_relative_to(python.parent.parent),
        "installed handoff paths differ",
    )
    inputs = {
        k: base64.b64decode(v, validate=True) for k, v in record["inputs"].items()
    }
    require(
        set(inputs) == {"table.json", "spec.json", "restored.json"},
        "handoff inputs differ",
    )
    example = Path(__file__).resolve().parents[1] / "examples/rules-projection"
    require(
        inputs["table.json"] == (example / "table.json").read_bytes()
        and inputs["spec.json"] == (example / "spec.json").read_bytes(),
        "source fixture differs",
    )
    restored = db_model.decode(inputs["spec.json"])
    restored["allowed"].append("Enough")
    require(inputs["restored.json"] == encoded(restored), "restored vocabulary differs")
    outcomes = {}
    for case in cases:
        interface, name = case["interface"], case["name"]
        source = "spec.json" if name == "hidden" else "restored.json"
        preparation = case["preparation"]
        result = preparation["result"]
        payload = result["result"]
        require(
            result["status"] == "PROJECTION_PREPARED"
            and result["request_satisfied"] is True
            and result["claim"] == "NO_PROOF",
            "handoff preparation failed",
        )
        same(
            result["request"],
            ProjectionRequest("prepare", source, True).as_dict(),
            "preparation request differs",
        )
        call_binding(
            preparation,
            interface,
            str(python),
            {"operation": "prepare", "source": source, "publish": True},
        )
        files = publication(bundle, preparation, "prepare-" + interface + "-" + name)
        require(
            files["captured-input"] == inputs[source]
            and files["source-table.json"] == inputs["table.json"],
            "captured handoff inputs differ",
        )
        identities = {
            key: {
                "path": path,
                "sha256": sha256(inputs[path]),
                "size": len(inputs[path]),
            }
            for key, path in [("specification", source), ("table", "table.json")]
        }
        same(
            result["receipt"]["input"],
            identities,
            "preparation source identity differs",
        )
        same(payload["inputs"], identities, "payload source identity differs")
        spec = Specification.model_validate(db_model.decode(inputs[source]))
        model, bindings, enumeration = derive(
            parse(db_model.decode(inputs["table.json"])), spec
        )
        same(
            payload["projection"],
            model.model_dump(mode="json"),
            "prepared model differs",
        )
        same(payload["case_bindings"], bindings, "source-world mapping differs")
        same(payload["enumeration"], enumeration, "enumeration differs")
        # Independent truth oracle for the pinned inventory fixture, not a general theorem.
        require(len(bindings) == len(model.worlds) == 40, "inventory grid incomplete")
        for world, binding in zip(model.worlds, bindings):
            values = binding["inputs"]
            auth = values["authenticated"]
            quantity = values["quantity"]
            stock = values["stock"]
            require(
                world.target == int(auth and quantity > 0 and quantity <= stock),
                "inventory target differs",
            )
            require(
                world.bits
                == "".join(
                    "1" if x else "0" for x in (auth, quantity > 0, quantity <= stock)
                ),
                "inventory predicates differ",
            )
        require(
            files["projection.json"] == encoded(model.model_dump(mode="json")),
            "published projection differs",
        )
        require(
            payload["profile"] == "decision-table-projection-v1"
            and payload["claim"] == "NO_PROOF"
            and payload["binding"] == "UNBOUND"
            and payload["table_status"] == "CANDIDATE",
            "preparation scope differs",
        )
        for field in (
            "invocation_authorized",
            "review_authenticated",
            "source_refinement_proved",
            "tests_executed",
            "pari_executed",
        ):
            require(payload[field] is False, "preparation authority upgraded")
        same(
            payload["decision"],
            {
                "kind": "OUTCOME_MEMBERSHIP",
                "outcome": "ACTION-reserve",
                "other_outcomes_collapsed": True,
                "obligations_projected": False,
                "target_reachable": True,
            },
            "decision scope differs",
        )
        projection_key = next(
            k
            for k in result["publication"]["artifacts"]
            if k.endswith("/projection.json")
        )
        output_root = "output" if interface == "mcp" else ".formalspecgen/generated"
        following = {
            "operation": "project",
            "source": output_root + "/" + projection_key,
            "publish": True,
            "expected_input_sha256": sha256(files["projection.json"]),
        }
        same(
            result["next_request"],
            {"tool": "analyse_projection", "arguments": following},
            "continuation differs",
        )
        same(
            payload["next_step"],
            {
                "tool": "analyse_projection",
                "operation": "project",
                "artifact": "projection.json",
                "publish": True,
                "expected_input_sha256": following["expected_input_sha256"],
            },
            "retained continuation differs",
        )
        if interface == "mcp":
            admission = authorize_mcp_invocation(
                "analyse_projection",
                mode="prepare",
                language="projection",
                backend="builtin-rules-projection",
                effects=(
                    "workspace_read",
                    "workspace_write_new",
                    "evidence_publication",
                ),
            ).summary()
            same(result["mcp_admission"], admission, "preparation admission differs")
            manifest = db_model.decode(files["manifest.json"])
            proof = db_model.decode(files["001-proof.json"])
            same(
                manifest["terminal"]["mcp_admission"],
                admission,
                "terminal admission differs",
            )
            same(
                proof["details"]["mcp_admission"], admission, "ledger admission differs"
            )
        analysis = case["analysis"]
        call_binding(analysis, interface, str(python), following)
        checked = check_case(analysis, bundle, expected_request={**following})
        require(
            checked["captured-input"] == files["projection.json"],
            "analysis did not capture prepared bytes",
        )
        require(
            analysis["result"]["result"]["analysis"]["decision_preserving"]
            is (name == "restored"),
            "preservation finding differs",
        )
        outcomes[interface, name] = checked["pari-audit.json"]
    for name in ("hidden", "restored"):
        require(
            outcomes["cli", name] == outcomes["mcp", name],
            "handoff CLI/MCP audit differs",
        )
    return {
        "schema": "formalspecgen-rules-projection-replay-v1",
        "revision": revision,
        "tree": tree,
        "status": "REPLAY_MATCHED",
        "cases": 4,
        "acceptance_sha256": sha256(raw),
        "claim": "NO_PROOF",
        "origin_authentication": "NOT_ASSESSED",
        "whole_command_parity_complete": False,
        "scope": "declared inventory outcome projection handoff",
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
        "handoff replay requires clean commit",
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
