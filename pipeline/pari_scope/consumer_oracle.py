# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Independent finite-table oracle, never supplied to the executing consumer."""

from itertools import product
import re
from pipeline.generation_workflows import encoded


def cases(table):
    domains = [
        tuple((False, True) if v.kind == "bool" else range(v.minimum, v.maximum + 1))
        for v in table.variables
    ]
    size = 1
    for domain in domains:
        size *= len(domain)
    if size > 256:
        raise ValueError("consumer oracle grid exceeds 256 inputs")

    def holds(condition, values):
        left = values[condition.field]
        right = (
            values[condition.other_field] if condition.other_field else condition.value
        )
        return {
            "eq": left == right,
            "ne": left != right,
            "lt": left < right,
            "le": left <= right,
            "gt": left > right,
            "ge": left >= right,
        }[condition.operator]

    result = []
    for i, assignment in enumerate(product(*domains)):
        inputs = dict(zip((v.name for v in table.variables), assignment))
        if not all(holds(c, inputs) for c in table.admissibility):
            continue
        matching = [
            r for r in table.rules if all(holds(c, inputs) for c in r.conditions)
        ]
        if len(matching) != 1:
            raise ValueError(
                "independent oracle requires exactly one matching source rule"
            )
        row = matching[0]
        result.append(
            {
                "id": "W" + str(i),
                "inputs": inputs,
                "rule": row.id,
                "outputs": sorted(row.actions),
                "requirements": list(row.requirements),
            }
        )
    return result


def compare(document, expected):
    if (
        not isinstance(document, dict)
        or set(document) != {"schema_version", "cases"}
        or document["schema_version"] != "formalspecgen-consumer-output-v1"
    ):
        raise ValueError("unsupported consumer output envelope")
    observed = document["cases"]
    if not isinstance(observed, list) or len(observed) != len(expected):
        raise ValueError("consumer must return every declared case exactly once")
    rows = []
    for actual, wanted in zip(observed, expected):
        if (
            not isinstance(actual, dict)
            or set(actual) != {"id", "outputs"}
            or actual["id"] != wanted["id"]
        ):
            raise ValueError("consumer case identity or order differs")
        outputs = actual["outputs"]
        if (
            not isinstance(outputs, list)
            or len(outputs) > 32
            or any(
                not isinstance(a, str)
                or not re.fullmatch(r"ACTION-[A-Za-z0-9_.-]{1,64}", a)
                for a in outputs
            )
            or len(set(outputs)) != len(outputs)
        ):
            raise ValueError(
                "consumer outputs must be a bounded set of action identifiers"
            )
        rows.append(
            {
                "id": wanted["id"],
                "expected": wanted["outputs"],
                "observed": sorted(outputs),
                "missing": sorted(set(wanted["outputs"]) - set(outputs)),
                "unexpected": sorted(set(outputs) - set(wanted["outputs"])),
                "matches": encoded(sorted(outputs)) == encoded(wanted["outputs"]),
            }
        )
    return rows
