# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Replay source-linked full-output fixture observations, not a program proof."""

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
from pipeline.pari_scope.action_model import ActionWorld, Projection
from pipeline.pari_scope.action_reference import check
from pipeline.pari_scope.workflow import ProjectionRequest
from pipeline.requirements.models import parse as parse_catalogue
from pipeline.rules.models import parse as parse_table
from scripts.action_acceptance_cases import fixtures
from scripts.qualify_pari_scope import Bundle, require, same
from scripts.qualify_rules_projection import publication

MODULES = (
    "pari_scope/action_model.py",
    "pari_scope/action_analysis.py",
    "pari_scope/action_reference.py",
    "pari_scope/action_workflow.py",
    "pari_scope/models.py",
    "pari_scope/rules_projection.py",
    "pari_scope/workflow.py",
    "rules/models.py",
    "rules/analysis.py",
    "rules/workflow.py",
    "requirements/models.py",
    "db_model.py",
    "bounded_inputs.py",
    "generation_workflows.py",
)


def expected_model(files, contract):
    """Independent fixture truth: source codes 0/1/2, not the production enumerator."""
    spec = db_model.decode(files[contract["arguments"]["source"]])
    table = parse_table(db_model.decode(files[spec["table"]["path"]]))
    worlds = []
    bindings = []
    if contract["name"] != "empty":
        outputs = (
            (("ACTION-stock-refusal",), ("ACTION-reserve",), ("ACTION-auth-refusal",))
            if contract["name"] == "outcomes"
            else (
                ("ACTION-refuse", "ACTION-notify"),
                ("ACTION-reserve",),
                ("ACTION-refuse", "ACTION-review"),
            )
        )
        for code, actions in enumerate(outputs):
            row = table.rules[code]
            same(
                sorted(row.actions), sorted(actions), "fixture declared actions changed"
            )
            name = "W" + str(code)
            bits = ("1" if code == 1 else "0") + ("1" if code == 0 else "0")
            worlds.append(ActionWorld(id=name, bits=bits, outputs=actions))
            bindings.append(
                {
                    "world_id": name,
                    "inputs": {"reason": code},
                    "rule": row.id,
                    "outcome": next(
                        a
                        for a in actions
                        if next(x for x in table.actions if x.id == a).kind == "outcome"
                    ),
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
        "admissible_cases": len(worlds),
        "excluded_cases": 3 - len(worlds),
        "comparison_budget_charged": 3
        * (
            len(table.admissibility)
            + len(table.rules)
            + sum(len(r.conditions) for r in table.rules)
            + len(spec["predicates"])
        ),
        "coverage": "EXHAUSTIVE_DECLARED_GRID",
    }
    return spec, model, bindings, enumeration


def linked_witness(witness, model, bindings, files, spec, identities):
    if witness is None:
        return None
    actions = {a.id: a for a in model.actions}
    worlds = {w.id: w for w in model.worlds}
    cases = {c["world_id"]: c for c in bindings}
    catalogue = (
        parse_catalogue(db_model.decode(files[spec["catalogue"]["path"]]))
        if spec.get("catalogue")
        else None
    )
    requirements = {r.id: r for r in catalogue.requirements} if catalogue else {}
    documents = {d.id: d for d in catalogue.documents} if catalogue else {}

    def linked(name):
        case = cases[name]
        refs = []
        for rid in case["requirements"]:
            requirement = requirements[rid]
            refs.append(
                {
                    "requirement": rid,
                    "text": requirement.text,
                    "origin": requirement.origin,
                    "sources": [
                        {
                            **r.model_dump(mode="json"),
                            "document_text_sha256": sha256(
                                documents[r.document_id].text.encode()
                            ),
                            "span_unit": "UNICODE_CODE_POINTS",
                        }
                        for r in requirement.source_refs
                    ],
                }
            )
        return {
            **case,
            "bits": worlds[name].bits,
            "required_actions": [
                actions[a].model_dump(mode="json") for a in worlds[name].outputs
            ],
            "requirement_sources": refs,
        }

    return {
        "signature": witness["signature"],
        "left": linked(witness["left"]),
        "right": linked(witness["right"]),
        "different_outcomes": [
            actions[a].model_dump(mode="json") for a in witness["different_outcomes"]
        ],
        "different_obligations": [
            actions[a].model_dump(mode="json") for a in witness["different_obligations"]
        ],
        "captured_sources": identities,
        "requirement_link_policy": "DECLARED_DIGEST_BOUND_REFERENCES_ONLY",
    }


def evaluate(directory, *, revision, tree):
    bundle = Bundle(directory)
    raw = bundle.read("acceptance.json")
    record = db_model.decode(raw)
    require(
        record["schema"] == "formalspecgen-complete-action-acceptance-v1",
        "unsupported complete-action acceptance schema",
    )
    require(
        record["revision"] == revision
        and record["tree"] == tree
        and record["working_tree_clean"] is True,
        "complete-action revision/tree mismatch",
    )
    files, contracts = fixtures()
    inputs = {
        n: base64.b64decode(b, validate=True) for n, b in record["inputs"].items()
    }
    require(inputs == files, "complete-action source fixtures differ")
    tools = {
        t.name: t.inputSchema for t in anyio.run(mcp_server.create_server().list_tools)
    }
    same(
        record["schemas"],
        {"analyse_projection": tools["analyse_projection"]},
        "complete-action transport schema differs",
    )
    python = Path(record["installed_python"])
    server = Path(record["installed_server"])
    require(
        python.is_absolute()
        and server.is_absolute()
        and server.is_relative_to(python.parent.parent),
        "installed transport identity missing",
    )
    cases = record["cases"]
    expected = {(i, c["name"]) for i in ("cli", "mcp") for c in contracts}
    require(
        len(cases) == len(expected)
        and {(c["interface"], c["name"]) for c in cases} == expected,
        "complete-action cases missing or duplicate",
    )
    by_name = {c["name"]: c for c in contracts}
    payloads = {}
    for case in cases:
        interface, name = case["interface"], case["name"]
        contract = by_name[name]
        result = case["result"]
        arguments = contract["arguments"]
        require(
            result["status"] == contract["status"]
            and result["request_satisfied"] is contract["satisfied"]
            and result["claim"] == "NO_PROOF",
            "complete-action outcome differs",
        )
        invocation = case["invocation"]
        if interface == "mcp":
            same(
                invocation,
                {"tool": "analyse_projection", "arguments": arguments},
                "complete-action MCP arguments differ",
            )
        else:
            command = [
                str(python),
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
            same(invocation["command"], command, "complete-action CLI arguments differ")
            require(
                type(invocation["exit_code"]) is int
                and invocation["exit_code"] == (0 if contract["satisfied"] else 1),
                "complete-action CLI status differs",
            )
            same(
                invocation["response"]["result"],
                result,
                "complete-action CLI response differs",
            )
        if "finding" not in contract:
            require(
                result["code"] == contract["code"]
                and not case["artifacts"]
                and not result.get("publication"),
                "invalid request published or failed for another reason",
            )
            continue
        request = ProjectionRequest(**arguments)
        same(
            result["request"],
            request.as_dict(),
            "complete-action normalized request differs",
        )
        spec, model, bindings, enumeration = expected_model(files, contract)
        extras = {"action-projection.json", "action-audit.json", "source-table.json"}
        if spec.get("catalogue"):
            extras.add("source-catalogue.json")
        retained = publication(
            bundle,
            case,
            interface + "-" + name,
            expected_workflow="complete-action-projection",
            expected_status=contract["status"],
            expected_satisfied=contract["satisfied"],
            additional_files=extras,
            generator_modules=MODULES,
        )
        require(
            retained["captured-input"] == files[arguments["source"]]
            and retained["source-table.json"] == files[spec["table"]["path"]],
            "complete-action captured source differs",
        )
        identities = {
            key: {"path": path, "sha256": sha256(files[path]), "size": len(files[path])}
            for key, path in [
                ("specification", arguments["source"]),
                ("table", spec["table"]["path"]),
            ]
        }
        if spec.get("catalogue"):
            path = spec["catalogue"]["path"]
            require(
                retained["source-catalogue.json"] == files[path],
                "catalogue capture differs",
            )
            identities["catalogue"] = {
                "path": path,
                "sha256": sha256(files[path]),
                "size": len(files[path]),
            }
        same(
            result["receipt"]["input"],
            identities,
            "complete-action receipt sources differ",
        )
        payload = result["result"]
        same(payload["inputs"], identities, "complete-action payload sources differ")
        same(
            payload["model"],
            model.model_dump(mode="json"),
            "complete model differs from independent fixture oracle",
        )
        require(
            retained["action-projection.json"]
            == encoded(model.model_dump(mode="json")),
            "published complete model differs",
        )
        same(payload["case_bindings"], bindings, "complete source-case bindings differ")
        same(payload["enumeration"], enumeration, "complete grid differs")
        audit = check(db_model.decode(retained["action-audit.json"]), model)
        require(
            retained["action-audit.json"] == encoded(audit),
            "native audit is not canonical",
        )
        summary = {k: v for k, v in audit.items() if k not in ("input", "groups")}
        summary.update(
            finding=contract["finding"],
            scope="DECLARED_FINITE_SYMBOLIC_ACTION_SETS",
            method="grouped-output-sets",
            reference_check={
                "status": "MATCHED",
                "method": "opposing-output-pair-feature-masks",
                "formally_verified": False,
            },
        )
        same(
            payload["analysis"],
            summary,
            "complete-action analysis differs from independent reference",
        )
        require(
            audit["preserving"] is (None if name == "empty" else name == "restored"),
            "complete-action preservation finding differs",
        )
        for field in (
            "invocation_authorized",
            "review_authenticated",
            "source_refinement_proved",
            "tests_executed",
            "actual_effects_checked",
            "pari_executed",
        ):
            require(
                payload[field] is False, "complete-action authority/assurance upgraded"
            )
        require(
            payload["profile"] == "complete-action-projection-v1"
            and payload["claim"] == "NO_PROOF"
            and payload["execution"] is None
            and payload["table_status"] == "CANDIDATE",
            "complete-action profile or execution differs",
        )
        require(
            payload["binding"]
            == ("DIGEST_BOUND_DECLARATIONS" if spec.get("catalogue") else "UNBOUND"),
            "requirement binding differs",
        )
        same(
            payload["counterexample"],
            linked_witness(audit["witness"], model, bindings, files, spec, identities),
            "source-linked counterexample differs",
        )
        same(
            payload["full_vocabulary_counterexample"],
            linked_witness(
                audit["full_vocabulary_witness"],
                model,
                bindings,
                files,
                spec,
                identities,
            ),
            "full-vocabulary counterexample differs",
        )
        if name == "hidden":
            require(
                audit["witness"]["different_outcomes"] == []
                and set(audit["witness"]["different_obligations"])
                == {"ACTION-notify", "ACTION-review"},
                "refusal obligation distinction lost",
            )
        if name == "outcomes":
            require(
                audit["witness"]["different_obligations"] == []
                and len(audit["witness"]["different_outcomes"]) == 2,
                "alternative outcome distinction lost",
            )
        if interface == "mcp":
            admission = authorize_mcp_invocation(
                "analyse_projection",
                mode="check-actions",
                language="projection",
                backend="builtin-action-projection",
                effects=(
                    "workspace_read",
                    "workspace_write_new",
                    "evidence_publication",
                ),
            ).summary()
            same(
                result["mcp_admission"], admission, "complete-action admission differs"
            )
            same(
                db_model.decode(retained["manifest.json"])["terminal"]["mcp_admission"],
                admission,
                "complete-action terminal admission differs",
            )
            same(
                db_model.decode(retained["001-proof.json"])["details"]["mcp_admission"],
                admission,
                "complete-action ledger admission differs",
            )
        payloads[interface, name] = payload
    for c in contracts:
        if "finding" in c:
            same(
                payloads["cli", c["name"]],
                payloads["mcp", c["name"]],
                "complete-action CLI/MCP result differs",
            )
    return {
        "schema": "formalspecgen-complete-action-replay-v1",
        "revision": revision,
        "tree": tree,
        "status": "REPLAY_MATCHED",
        "cases": len(cases),
        "acceptance_sha256": sha256(raw),
        "claim": "NO_PROOF",
        "origin_authentication": "NOT_ASSESSED",
        "whole_command_parity_complete": False,
        "scope": "declared finite symbolic action sets and source-linked witnesses",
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
        "complete-action replay requires clean commit",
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
