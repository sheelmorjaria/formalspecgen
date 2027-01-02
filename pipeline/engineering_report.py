# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Presentation and declared trace links for independently replayed retained runs."""

import html
import re


def attach(payload, summary, recorded, identities):
    graph = payload["traceability"]
    run_id = summary["run_id"]
    parent = "retained:" + run_id
    evidence = identities["consumer_evidence"]
    source = identities["consumer_evidence_payload"]
    graph["nodes"].append(
        {
            "id": parent,
            "kind": "retained_consumer_run",
            "label": summary["recorded_status"],
            "input_sha256": evidence["sha256"],
            "pointer": "/terminal",
            "artifact": "retained-consumer/manifest.json",
        }
    )
    associated = set()
    for i, row in enumerate(summary["comparisons"] or []):
        binding = recorded["case_bindings"][i]
        key = "retained_case:" + run_id + ":" + row["id"]
        graph["nodes"].append(
            {
                "id": key,
                "kind": "retained_runtime_case",
                "label": row["id"],
                "input_sha256": source["sha256"],
                "pointer": "/comparison/" + str(i),
                "artifact": "retained-consumer/generated.json",
            }
        )
        graph["edges"] += [
            {"source": key, "target": parent, "basis": "CAPTURED_RETAINED_OBSERVATION"},
            {
                "source": "rules:" + binding["rule"],
                "target": key,
                "basis": "REPLAYED_SOURCE_TABLE_MAPPING",
            },
        ]
        for requirement in binding["requirements"]:
            associated.add(requirement)
            graph["edges"].append(
                {
                    "source": "requirements:" + requirement,
                    "target": key,
                    "basis": "DECLARED_RULE_REQUIREMENT_ASSOCIATION",
                }
            )
    summary["requirements_without_retained_cases"] = [
        n["id"].split(":", 1)[1]
        for n in graph["nodes"]
        if n["kind"] == "requirement" and n["id"].split(":", 1)[1] not in associated
    ]
    if len(graph["nodes"]) > 2048 or len(graph["edges"]) > 8192:
        raise ValueError(
            "engineering graph size limit exceeded after retained evidence"
        )
    payload["retained_consumer"] = summary
    payload["verification_evidence"] = "RETAINED_CONSUMER_RUN_NO_PROOF"
    payload["limitations"] += [
        "Retained consumer evidence is replayed without executing tests in this report.",
        "Input matching covers only captured report requirements and rules, not current toolchain, policy or dependency applicability.",
        "Integrity replay does not authenticate the producer, approve requirements, authorize evidence reuse or prove external business effects.",
    ]


def markdown(summary):
    def text(value):
        escaped = html.escape(str(value)).replace("|", "&#124;").replace("\n", " ")
        return re.sub(r"([\\`\[\]()*_])", r"\\\1", escaped)

    lines = [
        "",
        "## Retained consumer evidence",
        "",
        "This report executed no tests. Imported evidence remains NO_PROOF; producer authenticity is NOT_ASSESSED.",
        "",
        "| Property | Retained finding |",
        "| --- | --- |",
        "| Consumer verdict | " + text(summary["recorded_status"]) + " |",
        "| Model projection preserved | "
        + text(summary["model_analysis"]["projection_preserving"])
        + " |",
        "| Execution status | " + text(summary["execution"]["status"]) + " |",
        "| Retained exit code | " + text(summary["execution"]["exit_code"]) + " |",
        "| Timeout / output truncated | "
        + text(summary["execution"]["timed_out"])
        + " / "
        + text(summary["execution"]["output_truncated"])
        + " |",
        "| Recorded policy compliance | "
        + text(summary["execution"]["recorded_policy_compliance"])
        + " |",
        "| Observation identity | "
        + text(summary["execution"]["identity_status"])
        + " |",
        "| Retained tests completed | "
        + text(summary["retained_tests_executed"])
        + " |",
        "| Returned identifiers all matched | " + text(summary["outputs_match"]) + " |",
        "| Input binding | MATCH: captured requirements and rules only |",
        "| Full applicability / evidence reuse | NOT_ESTABLISHED / NOT_AUTHORIZED |",
        "| Manifest SHA-256 | " + text(summary["manifest_sha256"]) + " |",
        "",
        "| Case | Expected identifiers | Observed identifiers | Matches |",
        "| --- | --- | --- | --- |",
    ]
    for row in summary["comparisons"] or []:
        lines.append(
            "| "
            + text(row["id"])
            + " | "
            + text(", ".join(row["expected"]))
            + " | "
            + text(", ".join(row["observed"]))
            + " | "
            + text(row["matches"])
            + " |"
        )
    if summary["first_mismatch"]:
        witness = summary["first_mismatch"]
        lines += [
            "",
            "### First source-linked mismatch",
            "",
            "Rule: "
            + text(witness["source"]["rule"])
            + ". Missing: "
            + text(", ".join(witness["missing"]))
            + ". Unexpected: "
            + text(", ".join(witness["unexpected"]))
            + ".",
        ]
        for requirement in witness["source"]["requirement_sources"]:
            lines += [
                "",
                text(requirement["requirement"]) + ": " + text(requirement["text"]),
            ]
            for source in requirement["sources"]:
                lines.append(
                    "- "
                    + text(source["document_id"])
                    + " ["
                    + str(source["start"])
                    + ", "
                    + str(source["end"])
                    + ") Unicode code points: "
                    + text(source["quote"])
                )
    lines += ["", "### Declared and unresolved assumptions", ""]
    lines += [
        "- " + text(x)
        for x in summary["catalogue_assumptions"] + summary["unresolved_assumptions"]
    ]
    lines += [
        "",
        "Requirements without retained compared cases: "
        + text(", ".join(summary["requirements_without_retained_cases"]) or "none")
        + ".",
    ]
    return "\n".join(lines) + "\n"
