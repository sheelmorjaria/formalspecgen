# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Deterministic JavaScript over a checked finite projection, with no provider."""

from pipeline.generation_workflows import encoded


def generate(spec, audit):
    if audit["preserving"] is not True:
        raise ValueError("consumer generation requires nonempty preserved outputs")
    classes = {c["id"]: c["actions"] for c in audit["output_classes"]}
    decisions = {
        r["signature"]: classes[r["output_class"]] for r in audit["decision_table"]
    }
    operators = {"eq": "===", "ne": "!==", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}
    expressions = []
    for named in spec.predicates:
        if named.name not in spec.allowed:
            continue
        p = named.condition
        left = "input[" + encoded(p.field).decode() + "]"
        right = (
            "input[" + encoded(p.other_field).decode() + "]"
            if p.other_field
            else encoded(p.value).decode()
        )
        expressions.append(
            "(" + left + " " + operators[p.operator] + " " + right + " ? '1' : '0')"
        )
    signature = " + ".join(expressions) if expressions else "''"
    source = '"use strict";\nconst decisions = ' + encoded(decisions).decode() + ";\n"
    source += (
        "exports.decide = function(input) {\n  const signature = " + signature + ";\n"
    )
    source += "  if (!Object.hasOwn(decisions, signature)) throw new Error('undeclared signature');\n  return decisions[signature].slice();\n};\n"
    return source.encode()
