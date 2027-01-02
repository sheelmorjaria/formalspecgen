# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Independent report expectations over already qualified consumer observations."""

import argparse
import json
from pathlib import Path
import subprocess
import anyio
import mcp_server
from pipeline.bounded_inputs import CaptureBudget
from pipeline.generation_workflows import encoded, sha256
from pipeline.engineering_workflow import EngineeringRequest
from pipeline.mcp_policy import authorize_mcp_invocation
from scripts.consumer_acceptance_cases import fixtures
from scripts.engineering_report_cases import CONTRACTS, prepare
from scripts.qualify_finite_consumer import evaluate as qualify_consumers
from scripts.qualify_pari_scope import Bundle, require, same
from scripts.qualify_rules_projection import publication

MODULES = (
    "engineering_workflow.py",
    "requirements/models.py",
    "rules/models.py",
    "rules/analysis.py",
    "rules/workflow.py",
    "diagramming/models.py",
    "diagramming/views.py",
    "diagramming/requirements.py",
    "diagramming/plantuml.py",
    "db_model.py",
    "domain_v2.py",
    "engineering_evidence.py",
    "engineering_report.py",
    "lifecycle.py",
    "bounded_inputs.py",
    "evidence_applicability.py",
    "domain_v2_evidence.py",
    "execution.py",
    "pari_scope/action_model.py",
    "pari_scope/action_reference.py",
    "pari_scope/action_analysis.py",
    "pari_scope/action_workflow.py",
    "pari_scope/consumer_oracle.py",
    "pari_scope/consumer_execution.py",
    "pari_scope/consumer_driver.cjs",
    "pari_scope/execution.py",
    "pari_scope/models.py",
    "pari_scope/rules_projection.py",
    "pari_scope/workflow.py",
    "generation_workflows.py",
)


def evaluate(directory, *, revision, tree):
    source_report = qualify_consumers(
        Path(directory) / "source-consumers", revision=revision, tree=tree
    )
    bundle = Bundle(directory)
    bundle.budget = CaptureBudget(64 * 1024**2, 1024)
    raw = bundle.read("acceptance.json")
    record = json.loads(raw)
    require(
        record["schema"] == "formalspecgen-engineering-report-acceptance-v1"
        and record["revision"] == revision
        and record["tree"] == tree
        and record["working_tree_clean"] is True,
        "engineering report revision/schema differs",
    )
    source_raw = bundle.read("source-consumers/acceptance.json")
    require(
        sha256(source_raw)
        == record["source_acceptance_sha256"]
        == source_report["acceptance_sha256"],
        "consumer/report acceptance binding differs",
    )
    source = json.loads(source_raw)
    by_name = {c["name"]: c for c in CONTRACTS}
    consumer_cases = {c["name"]: c for c in source["cases"] if c["interface"] == "mcp"}
    fixtures_by_name, _ = fixtures()
    corpus = {}
    for contract in CONTRACTS:
        case = consumer_cases[contract["source"]]
        files = {}
        for name, digest in case["artifacts"].items():
            content = bundle.read("source-consumers/" + name)
            require(
                sha256(content) == digest, "consumer source artifact digest differs"
            )
            files[Path(name).name] = content
        corpus[contract["name"]] = prepare(files, contract["name"])
    tools = {
        t.name: t.inputSchema for t in anyio.run(mcp_server.create_server().list_tools)
    }
    same(
        record["schemas"],
        {"engineering_workflow": tools["engineering_workflow"]},
        "engineering transport schema differs",
    )
    python = Path(record["installed_python"])
    server = Path(record["installed_server"])
    require(
        python.is_absolute()
        and server.is_absolute()
        and server.is_relative_to(python.parent.parent),
        "installed report transport identity missing",
    )
    expected = {(i, c["name"]) for i in ("cli", "mcp") for c in CONTRACTS}
    cases = record["cases"]
    require(
        len(cases) == len(expected)
        and {(c["interface"], c["name"]) for c in cases} == expected,
        "engineering report cases missing/duplicated",
    )
    outputs = {}
    for case in cases:
        name, interface = case["name"], case["interface"]
        contract = by_name[name]
        files = corpus[name]
        arguments = {
            "operation": "report",
            "source": "catalogue.json",
            "rules": "stale-table.json" if name == "stale" else "table.json",
            "publish": True,
            "consumer_evidence": "runs/" + name + "/manifest.json",
            "expected_consumer_evidence_sha256": "0" * 64
            if name == "digest"
            else sha256(files["manifest.json"]),
        }
        same(case["arguments"], arguments, "report delivered arguments differ")
        call = case["invocation"]
        result = case["result"]
        valid = "recorded" in contract
        require(
            result["request_satisfied"] is valid and result["claim"] == "NO_PROOF",
            "report outcome/claim differs",
        )
        if interface == "mcp":
            same(
                call,
                {"tool": "engineering_workflow", "arguments": arguments},
                "report MCP invocation differs",
            )
        else:
            command = [
                str(python),
                "-I",
                "-m",
                "pipeline.cli",
                "engineering",
                "report",
                arguments["source"],
                "--rules",
                arguments["rules"],
                "--consumer-evidence",
                arguments["consumer_evidence"],
                "--expected-consumer-evidence-sha256",
                arguments["expected_consumer_evidence_sha256"],
                "--publish",
                "--json",
                "-",
            ]
            same(call["command"], command, "report CLI invocation differs")
            require(
                type(call["exit_code"]) is int
                and call["exit_code"] == (0 if valid else 1),
                "report CLI exit differs",
            )
            same(call["response"]["result"], result, "report CLI envelope differs")
        if not valid:
            require(
                result["status"] == "GENERATION_FAILED"
                and result["code"] == contract["error"]
                and not case["artifacts"]
                and not result.get("publication"),
                "invalid report evidence accepted/published",
            )
            continue
        request = EngineeringRequest(**arguments)
        same(result["request"], request.as_dict(), "report normalized request differs")
        extra = {
            "inputs/requirements.json",
            "inputs/rules.json",
            "engineering-report.md",
        } | {"retained-consumer/" + n for n in files}
        retained = publication(
            bundle,
            case,
            interface + "-" + name,
            expected_workflow="engineering",
            expected_status="ENGINEERING_EVIDENCE_REPORT",
            additional_files=extra,
            generator_modules=MODULES,
            nested_files=True,
            captured_input_required=False,
        )
        require(
            retained["inputs/requirements.json"] == fixtures_by_name["catalogue.json"]
            and retained["inputs/rules.json"] == fixtures_by_name["table.json"],
            "report captured model sources differ",
        )
        for leaf, content in files.items():
            require(
                retained["retained-consumer/" + leaf] == content,
                "report changed retained source bytes: " + leaf,
            )
        inventory = {
            n: {"path": "runs/" + name + "/" + n, "sha256": sha256(b), "size": len(b)}
            for n, b in files.items()
        }
        identities = {
            "requirements": {
                "path": "catalogue.json",
                "sha256": sha256(fixtures_by_name["catalogue.json"]),
                "size": len(fixtures_by_name["catalogue.json"]),
            },
            "rules": {
                "path": "table.json",
                "sha256": sha256(fixtures_by_name["table.json"]),
                "size": len(fixtures_by_name["table.json"]),
            },
            "consumer_evidence": inventory["manifest.json"],
            "consumer_evidence_payload": inventory["generated.json"],
            "consumer_bundle": inventory,
        }
        same(
            result["receipt"]["input"],
            identities,
            "report receipt source inventory differs",
        )
        payload = result["result"]
        summary = payload["retained_consumer"]
        producer = json.loads(files["generated.json"])
        receipt = json.loads(files["generation-receipt.json"])
        manifest = json.loads(files["manifest.json"])
        require(
            payload["tests_executed"] is False
            and payload["review_authenticated"] is False
            and payload["claim"] == "NO_PROOF"
            and payload["verification_evidence"] == "RETAINED_CONSUMER_RUN_NO_PROOF",
            "report upgraded executed tests/review/claim",
        )
        same(
            summary["recorded_status"],
            contract["recorded"],
            "retained consumer verdict changed",
        )
        same(summary["scope"], producer["scope"], "retained consumer scope changed")
        same(
            summary["integrity"],
            {"status": "REPLAY_MATCHED", "valid": True},
            "retained integrity finding differs",
        )
        same(
            summary["authenticity"],
            {"status": "NOT_ASSESSED"},
            "report authenticates producer",
        )
        context = {
            k: {field: identities[k][field] for field in ("sha256", "size")}
            for k in ("requirements", "rules")
        }
        same(
            summary["input_binding"],
            {
                "status": "MATCH",
                "scope": "CAPTURED_REPORT_REQUIREMENTS_AND_RULES_ONLY",
                "expected_context_sha256": sha256(encoded(context)),
                "recorded_context_sha256": sha256(encoded(context)),
                "full_applicability_established": False,
                "evidence_reuse_authorized": False,
            },
            "report input-only applicability boundary differs",
        )
        require(
            summary["report_executed_tests"] is False
            and summary["review_authenticated"] is False
            and summary["claim"] == "NO_PROOF",
            "report retained authority differs",
        )
        same(
            summary["manifest_sha256"],
            sha256(files["manifest.json"]),
            "report accepted manifest identity differs",
        )
        same(
            summary["run_id"],
            manifest["run_id"],
            "report retained run identity differs",
        )
        same(
            summary["captured_files"],
            inventory,
            "report retained file capture inventory differs",
        )
        same(
            summary["producer"],
            {
                "generator_files": receipt["generator_files"],
                "identity_status": "RECORDED_NOT_AUTHENTICATED",
                "request": manifest["terminal"]["workflow_request"],
                "recorded_admission": manifest["terminal"]["mcp_admission"],
            },
            "report recorded producer provenance differs",
        )
        same(
            summary["model_analysis"],
            {
                "projection_preserving": producer["projection_preserving"],
                "declared_case_count": 3,
                "counterexample": producer["projection_counterexample"],
            },
            "report conflates model and execution findings",
        )
        obs = producer["execution"]
        same(
            summary["execution"],
            {
                "status": "NOT_EXECUTED" if obs is None else obs["status"],
                "exit_code": None if obs is None else obs["exit_code"],
                "timed_out": None if obs is None else obs["timed_out"],
                "output_truncated": None if obs is None else obs["output_truncated"],
                "identity_status": "NOT_OBSERVED" if obs is None else "MATCH",
                "recorded_policy_compliance": None
                if obs is None
                else obs["policy_compliance"],
                "source_claim_authenticated": False,
            },
            "report retained execution summary differs",
        )
        for key, target in [
            ("retained_tests_executed", "tests_executed"),
            ("outputs_match", "outputs_match"),
            ("comparisons", "comparison"),
            ("first_mismatch", "first_mismatch"),
        ]:
            same(
                summary[key],
                producer[target],
                "report retained test finding changed: " + key,
            )
        catalogue = json.loads(fixtures_by_name["catalogue.json"])
        same(
            summary["catalogue_assumptions"],
            catalogue.get("assumptions", []),
            "report dropped declared assumptions",
        )
        require(
            len(summary["unresolved_assumptions"]) == 4
            and all(
                isinstance(s, str) and s for s in summary["unresolved_assumptions"]
            ),
            "report omits unresolved claim assumptions",
        )
        require(
            all(t["execution"] == "NOT_EXECUTED" for t in payload["tests"]),
            "report marked model plans executed",
        )
        graph = payload["traceability"]
        nodes = {n["id"]: n for n in graph["nodes"]}
        parent = "retained:" + manifest["run_id"]
        require(parent in nodes, "report retained-run graph node missing")
        same(
            nodes[parent],
            {
                "id": parent,
                "kind": "retained_consumer_run",
                "label": contract["recorded"],
                "input_sha256": sha256(files["manifest.json"]),
                "pointer": "/terminal",
                "artifact": "retained-consumer/manifest.json",
            },
            "report retained-run graph identity differs",
        )
        wanted_nodes = []
        wanted_edges = []
        associated = set()
        for i, row in enumerate(producer["comparison"] or []):
            binding = producer["case_bindings"][i]
            key = "retained_case:" + manifest["run_id"] + ":" + row["id"]
            wanted_nodes.append(key)
            same(
                nodes[key],
                {
                    "id": key,
                    "kind": "retained_runtime_case",
                    "label": row["id"],
                    "input_sha256": sha256(files["generated.json"]),
                    "pointer": "/comparison/" + str(i),
                    "artifact": "retained-consumer/generated.json",
                },
                "report runtime-case source pointer differs",
            )
            wanted_edges += [
                {
                    "source": key,
                    "target": parent,
                    "basis": "CAPTURED_RETAINED_OBSERVATION",
                },
                {
                    "source": "rules:" + binding["rule"],
                    "target": key,
                    "basis": "REPLAYED_SOURCE_TABLE_MAPPING",
                },
            ]
            for r in binding["requirements"]:
                associated.add(r)
                wanted_edges.append(
                    {
                        "source": "requirements:" + r,
                        "target": key,
                        "basis": "DECLARED_RULE_REQUIREMENT_ASSOCIATION",
                    }
                )
        same(
            [n["id"] for n in graph["nodes"] if n["kind"] == "retained_runtime_case"],
            wanted_nodes,
            "report invented/dropped observed cases",
        )
        same(
            [
                e
                for e in graph["edges"]
                if e["source"].startswith(("retained_case:",))
                or e["target"].startswith(("retained_case:",))
            ],
            wanted_edges,
            "report promoted or dropped declared evidence links",
        )
        same(
            summary["requirements_without_retained_cases"],
            [r["id"] for r in catalogue["requirements"] if r["id"] not in associated],
            "report missing-evidence coverage differs",
        )
        require(
            retained["engineering-report.md"] == payload["markdown"].encode()
            and "This report executed no tests." in payload["markdown"]
            and "NOT_SUPPLIED" not in payload["markdown"]
            and "NOT_AUTHORIZED" in payload["markdown"],
            "report Markdown contradicts retained evidence boundary",
        )
        if interface == "mcp":
            admission = authorize_mcp_invocation(
                "engineering_workflow",
                mode="report",
                language="engineering",
                backend="builtin-engineering-evidence",
                effects=request.required_effects(),
            ).summary()
            same(
                result["mcp_admission"],
                admission,
                "report invocation admission differs",
            )
            same(
                json.loads(retained["manifest.json"])["terminal"]["mcp_admission"],
                admission,
                "report terminal admission differs",
            )
        outputs[interface, name] = payload
    for contract in CONTRACTS:
        if "recorded" in contract:
            same(
                outputs["cli", contract["name"]],
                outputs["mcp", contract["name"]],
                "report CLI/MCP semantic results differ",
            )
    return {
        "schema": "formalspecgen-engineering-report-replay-v1",
        "status": "REPLAY_MATCHED",
        "revision": revision,
        "tree": tree,
        "cases": len(cases),
        "source_consumer_cases": source_report["cases"],
        "source_acceptance_sha256": record["source_acceptance_sha256"],
        "acceptance_sha256": sha256(raw),
        "claim": "NO_PROOF",
        "origin_authentication": "NOT_ASSESSED",
        "whole_command_parity_complete": False,
        "report_executes_tests": False,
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
    result = evaluate(
        args.evidence,
        revision=subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True
        ).strip(),
        tree=subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], text=True
        ).strip(),
    )
    args.output.write_bytes(encoded(result) + b"\n")
    print(json.dumps({"status": result["status"], "cases": result["cases"]}))


if __name__ == "__main__":
    main()
