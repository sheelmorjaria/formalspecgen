"""Versioned curated consumer fixtures; human-readable source stays candidate evidence."""

import json
from pathlib import Path
from pipeline.generation_workflows import encoded, sha256


def fixtures():
    root = Path(__file__).resolve().parents[1] / "examples/complete-actions"
    files = {
        n: (root / n).read_bytes()
        for n in ("spec.json", "table.json", "catalogue.json")
    }
    spec = json.loads(files["spec.json"])
    spec["predicates"] += [
        {
            "name": name,
            "condition": {"field": "reason", "operator": operator, "value": 1},
        }
        for name, operator in [
            ("NotOne", "ne"),
            ("LessOne", "lt"),
            ("AtMostOne", "le"),
            ("GreaterOne", "gt"),
            ("AtLeastOne", "ge"),
        ]
    ]
    spec["predicates"].append(
        {
            "name": "SameReason",
            "condition": {"field": "reason", "operator": "eq", "other_field": "reason"},
        }
    )
    spec["allowed"] = [p["name"] for p in spec["predicates"]]
    files["spec.json"] = encoded(spec)
    lost = dict(spec)
    lost["allowed"] = ["CanReserve"]
    files["lost.json"] = encoded(lost)
    outputs = [
        ["ACTION-refuse", "ACTION-notify"],
        ["ACTION-reserve"],
        ["ACTION-refuse", "ACTION-review"],
    ]

    def consumer(name, values):
        files[name + ".cjs"] = (
            b'"use strict";\nconst outputs='
            + encoded(values)
            + b";\nexports.decide = input => outputs[input.reason].slice();\n"
        )

    consumer("good", outputs)
    for name, index in [("missing-notify", 0), ("missing-review", 2)]:
        altered = [list(a) for a in outputs]
        altered[index] = ["ACTION-refuse"]
        consumer(name, altered)
    files["invalid.cjs"] = b"process.exit(0);\n"
    files["timeout.cjs"] = b"exports.decide = () => { while (true) {} };\n"
    contracts = []
    for name, operation, source, impl, status, satisfied in [
        (
            "generate",
            "generate-consumer",
            "spec.json",
            None,
            "CONSUMER_GENERATED",
            True,
        ),
        ("generated", "test-consumer", "spec.json", None, "CONSUMER_TESTED", True),
        (
            "missing-notify",
            "test-consumer",
            "spec.json",
            "missing-notify.cjs",
            "CONSUMER_MISMATCH",
            False,
        ),
        (
            "missing-review",
            "test-consumer",
            "spec.json",
            "missing-review.cjs",
            "CONSUMER_MISMATCH",
            False,
        ),
        (
            "invalid",
            "test-consumer",
            "spec.json",
            "invalid.cjs",
            "CONSUMER_OUTPUT_INVALID",
            False,
        ),
        (
            "unavailable",
            "test-consumer",
            "spec.json",
            "good.cjs",
            "TOOL_UNAVAILABLE",
            False,
        ),
        (
            "timeout",
            "test-consumer",
            "spec.json",
            "timeout.cjs",
            "RESOURCE_LIMIT",
            False,
        ),
        ("lost", "test-consumer", "lost.json", "good.cjs", "PROJECTION_LOSS", False),
        ("stale", "test-consumer", "spec.json", "good.cjs", "GENERATION_FAILED", False),
        (
            "unpublished",
            "generate-consumer",
            "spec.json",
            None,
            "GENERATION_FAILED",
            False,
        ),
    ]:
        args = {
            "operation": operation,
            "source": source,
            "publish": name != "unpublished",
            "expected_input_sha256": sha256(files[source]),
        }
        if impl is not None:
            args.update(
                consumer=impl,
                expected_consumer_sha256="0" * 64
                if name == "stale"
                else sha256(files[impl]),
            )
        contracts.append(
            {"name": name, "arguments": args, "status": status, "satisfied": satisfied}
        )
    return files, contracts
