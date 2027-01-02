# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Revision-bound replay of actual finite consumer outputs, not origin authentication."""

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
from pipeline.pari_scope.workflow import ProjectionRequest
from pipeline.pari_scope.action_reference import check
from pipeline.pari_scope.consumer_execution import POLICY, COMMAND, NODE_SIZE
from pipeline.pari_scope.execution import NODE_SHA256
from scripts.consumer_acceptance_cases import fixtures
from scripts.qualify_complete_actions import linked_witness
from pipeline.pari_scope.action_model import Projection, ActionWorld
from pipeline.rules.models import parse as parse_table
from scripts.qualify_pari_scope import Bundle, require, same
from scripts.qualify_rules_projection import publication

MODULES = (
    "pari_scope/consumer_workflow.py",
    "pari_scope/consumer_oracle.py",
    "pari_scope/consumer_codegen.py",
    "pari_scope/consumer_execution.py",
    "pari_scope/consumer_driver.cjs",
    "pari_scope/action_model.py",
    "pari_scope/action_workflow.py",
    "pari_scope/action_analysis.py",
    "pari_scope/action_reference.py",
    "pari_scope/models.py",
    "pari_scope/rules_projection.py",
    "pari_scope/workflow.py",
    "pari_scope/execution.py",
    "execution.py",
    "rules/models.py",
    "rules/analysis.py",
    "rules/workflow.py",
    "requirements/models.py",
    "db_model.py",
    "bounded_inputs.py",
    "generation_workflows.py",
)


def expected_model(files, contract):
    # Independent truth for the curated three-source-code fixture, including
    # every comparison operator and a field-to-field comparison.
    spec = db_model.decode(files[contract["arguments"]["source"]])
    table = parse_table(db_model.decode(files["table.json"]))
    outputs = [
        ("ACTION-notify", "ACTION-refuse"),
        ("ACTION-reserve",),
        ("ACTION-refuse", "ACTION-review"),
    ]
    worlds = []
    bindings = []
    for code in range(3):
        bits = "".join(
            "1" if b else "0"
            for b in (
                code == 1,
                code == 0,
                code != 1,
                code < 1,
                code <= 1,
                code > 1,
                code >= 1,
                True,
            )
        )
        worlds.append(ActionWorld(id="W" + str(code), bits=bits, outputs=outputs[code]))
        row = table.rules[code]
        same(
            sorted(row.actions),
            list(outputs[code]),
            "consumer source fixture outputs changed",
        )
        bindings.append(
            {
                "world_id": "W" + str(code),
                "inputs": {"reason": code},
                "rule": row.id,
                "outcome": "ACTION-reserve" if code == 1 else "ACTION-refuse",
                "declared_actions": list(row.actions),
                "requirements": list(row.requirements),
            }
        )
    model = Projection(
        schema_version="formalspecgen-action-projection-input-v1",
        question=spec["question"],
        operators=tuple(p["name"] for p in spec["predicates"]),
        allowed=spec["allowed"],
        actions=table.actions,
        worlds=tuple(worlds),
    )
    enumeration = {
        "grid_size": 3,
        "admissible_cases": 3,
        "excluded_cases": 0,
        "comparison_budget_charged": 3
        * (
            len(table.admissibility)
            + len(table.rules)
            + sum(len(r.conditions) for r in table.rules)
            + 8
        ),
        "coverage": "EXHAUSTIVE_DECLARED_GRID",
    }
    return spec, model, bindings, enumeration


def observation_check(observation, consumer, inputs, name):
    from dataclasses import asdict

    wanted = {
        "consumer.cjs": consumer,
        "consumer_driver.cjs": (
            Path(__file__).resolve().parents[1]
            / "pipeline/pari_scope/consumer_driver.cjs"
        ).read_bytes(),
        "cases.json": encoded(inputs),
    }
    records = [
        {"path": n, "size": len(b), "sha256": sha256(b)} for n, b in wanted.items()
    ]
    records.append({"path": "node", "size": NODE_SIZE, "sha256": NODE_SHA256})
    records.sort(key=lambda r: r["path"])
    # Expected outputs, tables and requirement text must not appear in the snapshot.
    same(observation["snapshot_files"], records, "consumer snapshot identity differs")
    require(
        observation["snapshot_manifest_sha256"] == sha256(encoded(records)),
        "consumer snapshot manifest differs",
    )
    same(observation["command"], list(COMMAND), "consumer command differs")
    same(
        observation["requested_policy"],
        asdict(POLICY),
        "consumer requested policy differs",
    )
    same(
        observation["enforced_policy"],
        asdict(POLICY),
        "consumer enforced policy differs",
    )
    require(
        observation["tool"] == "finite-consumer-node"
        and observation["readonly_paths"] == []
        and observation["policy_compliance"] == "ENFORCED",
        "consumer isolation missing",
    )
    if name == "timeout":
        require(
            observation["status"] == "TIMEOUT"
            and observation["timed_out"] is True
            and observation["exit_code"] == 124
            and observation["output_truncated"] is False,
            "consumer timeout was not observed",
        )
    else:
        require(
            observation["status"] == "COMPLETED"
            and observation["exit_code"] == 0
            and observation["timed_out"] is False
            and observation["output_truncated"] is False,
            "consumer did not complete",
        )
    require(
        len(observation["output"].encode()) <= POLICY.max_output_bytes,
        "consumer output bound exceeded",
    )


def evaluate(directory, *, revision, tree):
    bundle = Bundle(directory)
    raw = bundle.read("acceptance.json")
    record = db_model.decode(raw)
    require(
        record["schema"] == "formalspecgen-finite-consumer-acceptance-v1",
        "unsupported consumer acceptance schema",
    )
    require(
        record["revision"] == revision
        and record["tree"] == tree
        and record["working_tree_clean"] is True,
        "consumer revision/tree mismatch",
    )
    files, contracts = fixtures()
    same(
        {
            n: base64.b64decode(b, validate=True).decode()
            for n, b in record["inputs"].items()
        },
        {n: b.decode() for n, b in files.items()},
        "consumer fixtures differ",
    )
    tools = {
        t.name: t.inputSchema for t in anyio.run(mcp_server.create_server().list_tools)
    }
    same(
        record["schemas"],
        {"analyse_projection": tools["analyse_projection"]},
        "consumer transport schema differs",
    )
    python = Path(record["installed_python"])
    server = Path(record["installed_server"])
    require(
        python.is_absolute()
        and server.is_absolute()
        and server.is_relative_to(python.parent.parent),
        "installed consumer transport identity missing",
    )
    observed = record["cases"]
    by_name = {c["name"]: c for c in contracts}
    keys = {(i, c["name"]) for i in ("cli", "mcp") for c in contracts}
    require(
        len(observed) == len(keys)
        and {(c["interface"], c["name"]) for c in observed} == keys,
        "consumer cases missing or duplicated",
    )
    generated = {c["interface"]: c for c in observed if c["name"] == "generate"}
    payloads = {}
    for case in observed:
        interface, name = case["interface"], case["name"]
        contract = by_name[name]
        result = case["result"]
        args = dict(contract["arguments"])
        if name == "generated":
            args = dict(generated[interface]["result"]["next_request"]["arguments"])
        same(case["arguments"], args, "consumer supplied arguments differ")
        require(
            result["status"] == contract["status"]
            and result["request_satisfied"] is contract["satisfied"]
            and result["claim"] == "NO_PROOF",
            "consumer expected outcome differs",
        )
        call = case["invocation"]
        if interface == "mcp":
            same(
                call,
                {"tool": "analyse_projection", "arguments": args},
                "consumer MCP call differs",
            )
        else:
            command = [
                str(python),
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
            same(call["command"], command, "consumer CLI call differs")
            require(
                type(call["exit_code"]) is int
                and call["exit_code"] == (0 if contract["satisfied"] else 1),
                "consumer CLI exit differs",
            )
            same(call["response"]["result"], result, "consumer CLI envelope differs")
        if name in ("stale", "unpublished"):
            require(
                result["code"] == "INVALID_REQUEST"
                and not case["artifacts"]
                and not result.get("publication"),
                "invalid consumer request published",
            )
            continue
        request = ProjectionRequest(**args)
        same(
            result["request"], request.as_dict(), "consumer normalized request differs"
        )
        spec, model, bindings, enumeration = expected_model(
            files,
            {"arguments": args, "name": "hidden" if name == "lost" else "restored"},
        )
        expected = [
            {
                "id": b["world_id"],
                "inputs": b["inputs"],
                "rule": b["rule"],
                "outputs": sorted(b["declared_actions"]),
                "requirements": b["requirements"],
            }
            for b in bindings
        ]
        inputs = [{"id": c["id"], "inputs": c["inputs"]} for c in expected]
        tests = name in ("generated", "missing-notify", "missing-review")
        executing = name in (
            "generated",
            "missing-notify",
            "missing-review",
            "invalid",
            "timeout",
        )
        payload = result["result"]
        obs = payload["execution"]
        require((obs is not None) is executing, "consumer execution presence differs")
        extras = {
            "source-table.json",
            "source-catalogue.json",
            "action-projection.json",
            "action-audit.json",
            "oracle.json",
            "input-cases.json",
            "consumer.cjs",
        }
        if name == "lost":
            extras.remove("consumer.cjs") if not args.get("consumer") else None
        if tests:
            extras.add("consumer-output.json")
        if name == "invalid":
            extras.add("consumer-output.txt")
        retained = publication(
            bundle,
            case,
            interface + "-" + name,
            expected_workflow="finite-consumer",
            expected_status=contract["status"],
            expected_satisfied=contract["satisfied"],
            additional_files=extras,
            generator_modules=MODULES,
            expected_stages=[obs] if executing else [],
            expected_tests_executed=tests,
        )
        same(
            retained["captured-input"].decode(),
            files[args["source"]].decode(),
            "consumer captured spec differs",
        )
        require(
            retained["source-table.json"] == files["table.json"]
            and retained["source-catalogue.json"] == files["catalogue.json"],
            "consumer captured table/catalogue differs",
        )
        identities = {
            key: {"path": path, "sha256": sha256(files[path]), "size": len(files[path])}
            for key, path in [
                ("specification", args["source"]),
                ("table", "table.json"),
                ("catalogue", "catalogue.json"),
            ]
        }
        consumer = retained["consumer.cjs"]
        if args.get("consumer"):
            if name == "generated":
                gen = generated[interface]["result"]
                binding = next(
                    v
                    for k, v in gen["publication"]["artifacts"].items()
                    if k.endswith("/consumer.cjs")
                )
                require(
                    sha256(consumer)
                    == binding["sha256"]
                    == args["expected_consumer_sha256"],
                    "generated consumer handoff changed bytes",
                )
            else:
                require(
                    consumer == files[args["consumer"]],
                    "consumer capture differs from fixture",
                )
            identities["consumer"] = {
                "path": args["consumer"],
                "sha256": sha256(consumer),
                "size": len(consumer),
            }
        same(payload["inputs"], identities, "consumer input identities differ")
        same(
            result["receipt"]["input"], identities, "consumer receipt identities differ"
        )
        same(payload["model"], model.model_dump(mode="json"), "consumer model differs")
        require(
            retained["action-projection.json"]
            == encoded(model.model_dump(mode="json")),
            "published consumer model differs",
        )
        audit = check(db_model.decode(retained["action-audit.json"]), model)
        require(
            retained["action-audit.json"] == encoded(audit),
            "consumer audit not canonical",
        )
        same(
            payload["projection_preserving"],
            audit["preserving"],
            "consumer preservation decision differs",
        )
        same(
            payload["projection_counterexample"],
            linked_witness(audit["witness"], model, bindings, files, spec, identities),
            "consumer projection witness differs",
        )
        same(payload["case_bindings"], bindings, "consumer source-case bindings differ")
        same(payload["enumeration"], enumeration, "consumer grid differs")
        require(
            retained["oracle.json"] == encoded(expected)
            and retained["input-cases.json"] == encoded(inputs),
            "consumer oracle or input bytes differ",
        )
        same(
            payload["oracle"],
            {
                "method": "independent-source-table-enumeration",
                "case_count": 3,
                "sha256": sha256(encoded(expected)),
                "provided_to_consumer": False,
            },
            "consumer oracle identity differs",
        )
        require(
            payload["consumer_sha256"] == sha256(consumer),
            "consumer source digest differs",
        )
        if executing:
            observation_check(obs, consumer, inputs, name)
        for field in (
            "actual_effects_checked",
            "invocation_authorized",
            "review_authenticated",
            "source_refinement_proved",
            "pari_executed",
        ):
            require(payload[field] is False, "consumer authority/claim upgraded")
        require(
            payload["tests_executed"] is tests
            and payload["claim"] == "NO_PROOF"
            and payload["binding"] == "DIGEST_BOUND_DECLARATIONS"
            and payload["table_status"] == "CANDIDATE",
            "consumer assurance state differs",
        )
        require(
            payload["profile"]
            == (
                "finite-consumer-generation-v1"
                if name == "generate"
                else "finite-consumer-node-v1"
            ),
            "consumer profile differs",
        )
        require(
            payload["scope"]
            == "RETURNED_ACTION_IDENTIFIERS_ON_DECLARED_FINITE_INPUT_GRID",
            "consumer scope differs",
        )
        if tests:
            actual = db_model.decode(retained["consumer-output.json"])
            require(
                retained["consumer-output.json"] == obs["output"].encode(),
                "consumer raw output differs from observation",
            )
            outputs = [list(c["outputs"]) for c in expected]
            if name == "missing-notify":
                outputs[0] = ["ACTION-refuse"]
            if name == "missing-review":
                outputs[2] = ["ACTION-refuse"]
            require(
                isinstance(actual, dict)
                and set(actual) == {"schema_version", "cases"}
                and isinstance(actual["cases"], list)
                and len(actual["cases"]) == 3,
                "consumer output envelope differs",
            )
            for item in actual["cases"]:
                require(
                    isinstance(item, dict)
                    and set(item) == {"id", "outputs"}
                    and isinstance(item["outputs"], list)
                    and all(isinstance(v, str) for v in item["outputs"])
                    and len(item["outputs"]) == len(set(item["outputs"])),
                    "consumer output identifiers malformed",
                )
                item["outputs"] = sorted(item["outputs"])
            outputs = [sorted(row) for row in outputs]
            same(
                actual,
                {
                    "schema_version": "formalspecgen-consumer-output-v1",
                    "cases": [
                        {"id": c["id"], "outputs": out}
                        for c, out in zip(expected, outputs)
                    ],
                },
                "consumer observed outputs differ from fixture truth",
            )
            rows = [
                {
                    "id": c["id"],
                    "expected": c["outputs"],
                    "observed": sorted(out),
                    "missing": sorted(set(c["outputs"]) - set(out)),
                    "unexpected": sorted(set(out) - set(c["outputs"])),
                    "matches": set(out) == set(c["outputs"]),
                }
                for c, out in zip(expected, outputs)
            ]
            same(
                payload["comparison"],
                rows,
                "consumer comparison differs from independent oracle",
            )
            require(
                payload["outputs_match"] is (name == "generated"),
                "consumer all-case decision differs",
            )
            mismatch = next((i for i, r in enumerate(rows) if not r["matches"]), None)
            witness = None
            if mismatch is not None:
                row = rows[mismatch]
                b = bindings[mismatch]
                source = linked_witness(
                    {
                        "signature": "",
                        "left": b["world_id"],
                        "right": b["world_id"],
                        "different_outcomes": [],
                        "different_obligations": [],
                    },
                    model,
                    bindings,
                    files,
                    spec,
                    identities,
                )["left"]
                witness = {
                    **row,
                    "source": source,
                    "captured_sources": identities,
                    "requirement_link_policy": "DECLARED_DIGEST_BOUND_REFERENCES_ONLY",
                }
            same(
                payload["first_mismatch"],
                witness,
                "consumer source-linked mismatch differs",
            )
        else:
            require(
                payload["comparison"] is None
                and payload["outputs_match"] is None
                and payload["first_mismatch"] is None,
                "unexecuted/incomplete consumer claimed test results",
            )
            if name == "invalid":
                require(
                    retained["consumer-output.txt"] == obs["output"].encode(),
                    "invalid consumer stdout lost",
                )
        if name in ("invalid", "unavailable", "timeout"):
            require(
                payload["error"]["code"] == contract["status"],
                "consumer failure code differs",
            )
            if obs is not None:
                require(
                    obs["output"] == "",
                    "negative consumer fixture unexpectedly produced output",
                )
        if name == "generate":
            key = next(
                k
                for k in result["publication"]["artifacts"]
                if k.endswith("/consumer.cjs")
            )
            root = "output" if interface == "mcp" else ".formalspecgen/generated"
            same(
                result["next_request"],
                {
                    "tool": "analyse_projection",
                    "arguments": {
                        "operation": "test-consumer",
                        "source": args["source"],
                        "publish": True,
                        "expected_input_sha256": args["expected_input_sha256"],
                        "consumer": root + "/" + key,
                        "expected_consumer_sha256": sha256(consumer),
                    },
                },
                "consumer continuation binding differs",
            )
        if interface == "mcp":
            admission = authorize_mcp_invocation(
                "analyse_projection",
                mode=args["operation"],
                language="projection",
                backend="builtin-consumer-generator"
                if name == "generate"
                else "finite-consumer-node",
                effects=request.required_effects(),
            ).summary()
            same(result["mcp_admission"], admission, "consumer admission differs")
            same(
                db_model.decode(retained["manifest.json"])["terminal"]["mcp_admission"],
                admission,
                "consumer terminal admission differs",
            )
            same(
                db_model.decode(retained["001-proof.json"])["details"]["mcp_admission"],
                admission,
                "consumer proof admission differs",
            )
        normalized = json.loads(encoded(payload))
        normalized.pop("execution")
        if name == "generated":
            normalized["inputs"]["consumer"]["path"] = "GENERATED_CONSUMER"
        payloads[interface, name] = normalized
    for contract in contracts:
        name = contract["name"]
        if ("cli", name) in payloads:
            same(
                payloads["cli", name],
                payloads["mcp", name],
                "consumer CLI/MCP semantic results differ",
            )
    return {
        "schema": "formalspecgen-finite-consumer-replay-v1",
        "status": "REPLAY_MATCHED",
        "revision": revision,
        "tree": tree,
        "cases": len(observed),
        "acceptance_sha256": sha256(raw),
        "claim": "NO_PROOF",
        "origin_authentication": "NOT_ASSESSED",
        "whole_command_parity_complete": False,
        "scope": "returned action identifiers on every declared finite input; no external effects",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(
        not subprocess.check_output(
            ["git", "status", "--porcelain"], text=True
        ).strip(),
        "qualification requires a clean committed revision",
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
